"""Moteur d'alertes : règles de détection, analyse des événements indexés et suivi des alertes.

Trois règles sont fournies ; leurs paramètres (seuil, fenêtre, pays autorisés) et leur activation se
règlent depuis la page « Règles de sécurité » et sont conservés dans MongoDB (collection ``rules``) :

* ``failed_logins`` (RM-01) : au moins ``threshold`` échecs d'authentification depuis la même adresse IP
  dans une fenêtre glissante de ``window_minutes`` minutes. Gravité *critique* si le nombre d'échecs de la
  période atteint le double du seuil, *élevée* sinon.
* ``unauthorized_country`` (RM-02) : authentification depuis un pays absent de la liste autorisée. Gravité
  *élevée* si au moins une connexion a réussi (compte potentiellement compromis), *moyenne* sinon.
* ``intrusion_attempt`` : événements de type ``intrusion_attempt`` (injection, scan de ports…). Gravité
  *critique* à partir de 3 tentatives depuis la même adresse, *élevée* sinon.

Chaque règle peut être mise en sourdine (``silenced_until`` : les alertes sont créées mais aucune notification
n'est envoyée) et a un délai de rappel (``cooldown_minutes`` : une alerte déjà notifiée n'est renotifiée que si elle
grossit et que ce délai est écoulé). Les nouvelles alertes sont notifiées dans l'application (``inbox``), sur Discord et par webhook (``notify``). Une règle peut
être testée à blanc (``test_rule``) avant d'être activée ou modifiée.

Les alertes sont enregistrées dans la collection ``alerts``. Chaque alerte a une empreinte (``fingerprint``)
unique : relancer l'analyse met à jour les alertes existantes sans les dupliquer, et ne touche jamais à leur
statut (nouvelle, en cours, résolue).
"""
import ipaddress
import json
import logging
import threading
from datetime import datetime, timedelta, timezone
from itertools import islice

from bson import ObjectId
from bson.errors import InvalidId
from elasticsearch import helpers
from pymongo import ASCENDING, DESCENDING
from pymongo.errors import PyMongoError

from .. import extensions as ext
from ..config import Config
from . import blocklist, inbox, notify

log = logging.getLogger(__name__)

MAX_EVENTS = 100000               # événements lus au maximum par règle et par analyse
SEVERITIES = ("critique", "elevee", "moyenne", "faible")
STATUSES = ("nouvelle", "en_cours", "resolue")
LOCK_KEY = "alerts:analysis"
LOCK_SECONDS = 300
DEFAULT_COOLDOWN = 60             # minutes entre deux notifications d'une même alerte
MAX_SILENCE_MINUTES = 7 * 24 * 60
MAX_NOTIFICATIONS_PER_RUN = 10    # par canal externe, pour ne pas inonder le salon (le reste part à l'analyse suivante)
WORKER_KEY = "alerts:worker"      # dernier passage du worker, lu par la page Alertes
_thread_lock = threading.Lock()

DEFAULT_RULES = [
    {"key": "failed_logins", "label": "Tentatives de connexion répétées", "severity": "critique", "enabled": True, "cooldown_minutes": 60,
     "params": {"threshold": 5, "window_minutes": 5}},
    {"key": "unauthorized_country", "label": "Connexion depuis un pays non autorisé", "severity": "moyenne", "enabled": True, "cooldown_minutes": 60,
     "params": {"authorized_countries": ["Tunisia", "France"]}},
    {"key": "intrusion_attempt", "label": "Tentative d'intrusion détectée", "severity": "elevee", "enabled": True, "cooldown_minutes": 60,
     "params": {}},
]
RULE_DESCRIPTIONS = {
    "failed_logins": "Détecter {threshold} échecs de connexion ou plus depuis la même adresse IP en {window_minutes} minutes.",
    "unauthorized_country": "Signaler une authentification depuis un pays hors de la liste autorisée : {authorized_countries}.",
    "intrusion_attempt": "Signaler les tentatives d'intrusion (injection SQL, XSS, scan de ports…) présentes dans les logs.",
}


class AlertError(ValueError):
    """Requête invalide sur les règles ou les alertes (la route répond alors 400)."""


# --------------------------------------------------------------------------- règles
def ensure_indexes():
    ext.db.alerts.create_index([("fingerprint", ASCENDING)], unique=True)
    ext.db.alerts.create_index([("last_seen", DESCENDING)])
    ext.db.rules.create_index([("key", ASCENDING)], unique=True)
    inbox.ensure_indexes()


def ensure_rules():
    """Crée les règles par défaut qui n'existent pas encore (ne modifie jamais une règle existante)."""
    for rule in DEFAULT_RULES:
        ext.db.rules.update_one({"key": rule["key"]}, {"$setOnInsert": rule}, upsert=True)


def get_rules():
    ensure_rules()
    order = {r["key"]: i for i, r in enumerate(DEFAULT_RULES)}
    rules = sorted(ext.db.rules.find({}, {"_id": 0}), key=lambda r: order.get(r["key"], 99))
    counts = {r["_id"]: r["n"] for r in ext.db.alerts.aggregate([{"$group": {"_id": "$rule", "n": {"$sum": 1}}}])}
    for rule in rules:
        if "threshold" in rule["params"]:
            rule["params"].setdefault("auto_block", True)       # règles créées avant l'option : blocage actif par défaut
        shown = {k: v for k, v in rule["params"].items() if k != "auto_block"}
        if "authorized_countries" in shown:
            shown["authorized_countries"] = ", ".join(shown["authorized_countries"])
        rule["description"] = RULE_DESCRIPTIONS.get(rule["key"], "").format(**shown)
        rule["alerts"] = counts.get(rule["key"], 0)
        rule.setdefault("cooldown_minutes", DEFAULT_COOLDOWN)
        rule["silenced_until"] = _silence_end(rule)
        rule["silenced"] = rule["silenced_until"] is not None
        rule.pop("silenced_by", None)
    return rules


def _int(value, name, low, high):
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise AlertError(f"« {name} » doit être un entier entre {low} et {high}.")
    return value


def _clean_params(params, given):
    """Applique les paramètres reçus à ceux de la règle ; lève ``AlertError`` si une valeur est invalide."""
    params = dict(params)
    if not isinstance(given, dict):
        raise AlertError("« params » doit être un objet.")
    if "threshold" in given and "threshold" in params:
        params["threshold"] = _int(given["threshold"], "threshold", 2, 100)
    if "window_minutes" in given and "window_minutes" in params:
        params["window_minutes"] = _int(given["window_minutes"], "window_minutes", 1, 1440)
    if "auto_block" in given and "threshold" in params:
        if not isinstance(given["auto_block"], bool):
            raise AlertError("« auto_block » doit être vrai ou faux.")
        params["auto_block"] = given["auto_block"]
    if "authorized_countries" in given and "authorized_countries" in params:
        countries = given["authorized_countries"]
        if (not isinstance(countries, list) or not 1 <= len(countries) <= 50 or
                not all(isinstance(c, str) and 1 <= len(c.strip()) <= 60 for c in countries)):
            raise AlertError("« authorized_countries » doit être une liste de 1 à 50 noms de pays.")
        params["authorized_countries"] = sorted({c.strip() for c in countries})
    return params


def update_rule(key, data):
    """Met à jour l'activation, le délai de rappel et les paramètres d'une règle ; ``AlertError`` si une valeur est invalide."""
    ensure_rules()
    rule = ext.db.rules.find_one({"key": key})
    if rule is None:
        return None
    if not isinstance(data, dict):
        raise AlertError("Corps de requête JSON attendu.")
    changes = {}
    if "enabled" in data:
        if not isinstance(data["enabled"], bool):
            raise AlertError("« enabled » doit être true ou false.")
        changes["enabled"] = data["enabled"]
    if "cooldown_minutes" in data:
        changes["cooldown_minutes"] = _int(data["cooldown_minutes"], "cooldown_minutes", 0, 1440)
    params = _clean_params(rule["params"], data.get("params", {}))
    if not changes and params == rule["params"]:
        raise AlertError("Aucune modification valide fournie (enabled, cooldown_minutes ou params).")
    changes["params"] = params
    ext.db.rules.update_one({"key": key}, {"$set": changes})
    return next(r for r in get_rules() if r["key"] == key)


def _silence_end(rule, now=None):
    """Fin de la sourdine (texte ISO) si elle est encore en cours, sinon ``None``."""
    end = parse_ts(rule.get("silenced_until")) if rule.get("silenced_until") else None
    return rule["silenced_until"] if end and end > (now or datetime.now(timezone.utc)) else None


def silence_rule(key, minutes, email):
    """Met une règle en sourdine pendant ``minutes`` minutes : les alertes continuent d'être créées, sans notification."""
    ensure_rules()
    if not ext.db.rules.find_one({"key": key}):
        return None
    minutes = _int(minutes, "minutes", 1, MAX_SILENCE_MINUTES)
    until = datetime.now(timezone.utc) + timedelta(minutes=minutes)
    ext.db.rules.update_one({"key": key}, {"$set": {"silenced_until": until.isoformat(), "silenced_by": email}})
    return next(r for r in get_rules() if r["key"] == key)


def unsilence_rule(key):
    ensure_rules()
    if not ext.db.rules.find_one({"key": key}):
        return None
    ext.db.rules.update_one({"key": key}, {"$unset": {"silenced_until": "", "silenced_by": ""}})
    return next(r for r in get_rules() if r["key"] == key)


# --------------------------------------------------------------------------- détection (fonctions pures)
def parse_ts(value):
    try:
        ts = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc)


def _iso(ts):
    return ts.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _users(events):
    return sorted({e["user"] for e in events if e.get("user")})[:5]


def detect_failed_logins(events, threshold, window_minutes):
    """Épisodes d'au moins ``threshold`` échecs depuis une même IP dans une fenêtre de ``window_minutes``.

    ``events`` : liste de dictionnaires ``{"ip", "ts" (datetime), "user"}``. Les périodes successives d'une même
    IP séparées par plus d'une fenêtre donnent des alertes distinctes.
    """
    window = timedelta(minutes=window_minutes)
    by_ip = {}
    for e in events:
        if e.get("ip") and e.get("ts"):
            by_ip.setdefault(e["ip"], []).append(e)
    found = []
    for ip, items in by_ip.items():
        items.sort(key=lambda e: e["ts"])
        flagged, left = set(), 0
        for right in range(len(items)):
            while items[right]["ts"] - items[left]["ts"] > window:
                left += 1
            if right - left + 1 >= threshold:
                flagged.update(range(left, right + 1))
        episode = []
        for idx in sorted(flagged) + [None]:
            if episode and (idx is None or idx != episode[-1] + 1 or items[idx]["ts"] - items[episode[-1]]["ts"] > window):
                group = [items[i] for i in episode]
                count = len(group)
                found.append({
                    "fingerprint": f"failed_logins:{ip}:{_iso(group[0]['ts'])}", "ip": ip, "count": count,
                    "first_seen": _iso(group[0]["ts"]), "last_seen": _iso(group[-1]["ts"]), "users": _users(group),
                    "country": None, "severity": "critique" if count >= 2 * threshold else "elevee",
                    "description": f"{count} échecs de connexion depuis {ip} entre {_iso(group[0]['ts'])} et "
                                   f"{_iso(group[-1]['ts'])} (seuil : {threshold} en {window_minutes} min)."})
                episode = []
            if idx is not None:
                episode.append(idx)
    return found


def detect_unauthorized_country(events, authorized):
    """Une alerte par couple (IP, pays) pour les authentifications venant d'un pays non autorisé."""
    allowed = {c.lower() for c in authorized}
    groups = {}
    for e in events:
        country = e.get("country")
        if e.get("ip") and e.get("ts") and country and country.lower() not in allowed:
            groups.setdefault((e["ip"], country), []).append(e)
    found = []
    for (ip, country), items in groups.items():
        items.sort(key=lambda e: e["ts"])
        ok = sum(1 for e in items if e.get("result") == "succes")
        found.append({
            "fingerprint": f"unauthorized_country:{ip}:{country}", "ip": ip, "country": country, "count": len(items),
            "first_seen": _iso(items[0]["ts"]), "last_seen": _iso(items[-1]["ts"]), "users": _users(items),
            "severity": "elevee" if ok else "moyenne",
            "description": f"{len(items)} authentification(s) depuis {country} ({ip}), pays non autorisé"
                           + (f", dont {ok} réussie(s)." if ok else ".")})
    return found


def detect_intrusions(events):
    """Une alerte par adresse IP ayant au moins un événement de type ``intrusion_attempt``."""
    groups = {}
    for e in events:
        if e.get("ip") and e.get("ts"):
            groups.setdefault(e["ip"], []).append(e)
    found = []
    for ip, items in groups.items():
        items.sort(key=lambda e: e["ts"])
        kinds = sorted({e["description"] for e in items if e.get("description")})[:2]
        found.append({
            "fingerprint": f"intrusion_attempt:{ip}", "ip": ip, "country": items[0].get("country"), "count": len(items),
            "first_seen": _iso(items[0]["ts"]), "last_seen": _iso(items[-1]["ts"]), "users": _users(items),
            "severity": "critique" if len(items) >= 3 else "elevee",
            "description": f"{len(items)} tentative(s) d'intrusion depuis {ip}" + (" : " + " ; ".join(kinds) if kinds else ".")})
    return found


# --------------------------------------------------------------------------- lecture des événements
FIELDS = ["@timestamp", "ip_source", "utilisateur", "resultat", "description", "geoip.country_name"]


def _scan(query):
    """Événements correspondant à la requête, au format simplifié des fonctions de détection."""
    hits = helpers.scan(ext.es, index=Config.ES_INDEX, query={"query": query, "_source": FIELDS}, size=1000)
    for hit in islice(hits, MAX_EVENTS):
        s = hit["_source"]
        yield {"ip": s.get("ip_source"), "ts": parse_ts(s.get("@timestamp")), "user": s.get("utilisateur"),
               "result": s.get("resultat"), "description": s.get("description"),
               "country": (s.get("geoip") or {}).get("country_name")}


def _auth(*extra, must_not=()):
    return {"bool": {"filter": [{"term": {"type_evenement": "authentication"}}, {"exists": {"field": "ip_source"}}, *extra],
                     "must_not": list(must_not)}}


def fetch_failed():
    return list(_scan(_auth({"term": {"resultat": "echec"}})))


def fetch_foreign(authorized):
    return list(_scan(_auth({"exists": {"field": "geoip.country_name"}},
                            must_not=[{"terms": {"geoip.country_name": list(authorized)}}])))


def fetch_intrusions():
    return list(_scan({"bool": {"filter": [{"term": {"type_evenement": "intrusion_attempt"}}, {"exists": {"field": "ip_source"}}]}}))


# --------------------------------------------------------------------------- analyse
def _epochs():
    """Date à laquelle chaque canal a été vu actif pour la première fois (enregistrée une seule fois).

    Les alertes créées avant cette date sont des alertes « d'avant » : elles ne sont pas envoyées par ce canal (on
    n'inonde ni la cloche ni un salon avec tout l'historique le jour où l'on active un canal). ``None`` = canal inactif.
    """
    now = datetime.now(timezone.utc).isoformat()
    out = {}
    for name, active in (("inapp", True), *[(n, ch["configured"]()) for n, ch in notify.CHANNELS.items()]):
        if not active:
            out[name] = None
            continue
        ext.db.meta.update_one({"_id": "epoch:" + name}, {"$setOnInsert": {"at": now}}, upsert=True)
        out[name] = ext.db.meta.find_one({"_id": "epoch:" + name})["at"]
    return out


def _decide(before, at_field, count_field, alert, epoch, cooldown, now):
    """``"send"``, ``"reminder"``, ``"backfill"`` (alerte d'avant : on la marque sans l'envoyer) ou ``None``."""
    sent_at = before.get(at_field) if before else None
    if sent_at is None:
        created = parse_ts(before.get("created_at")) if before else None
        if before is not None and created is not None and created < parse_ts(epoch):
            return "backfill"
        return "send"
    last = parse_ts(sent_at)
    if alert["count"] > before.get(count_field, 0) and last and now - last >= cooldown:
        return "reminder"
    return None


def _save(rule, found, budgets, epochs):
    """Enregistre les alertes détectées et envoie les notifications dues.

    Renvoie ``(nouvelles alertes, notifications externes envoyées, notifications créées dans l'application)``.
    Une alerte est notifiée quand elle ne l'a encore jamais été (nouvelle, ou créée pendant une sourdine), puis
    renotifiée seulement si elle a grossi et que le délai de rappel de la règle est écoulé. Une alerte résolue n'est
    jamais notifiée ; une règle en sourdine non plus. Chaque canal (application, Discord, webhook) garde son propre état.
    """
    new = sent = created = 0
    now = datetime.now(timezone.utc)
    stamp = now.isoformat()
    muted = _silence_end(rule, now) is not None
    cooldown = timedelta(minutes=rule.get("cooldown_minutes", DEFAULT_COOLDOWN))
    channels = {"inapp": {"at": "inapp_at", "count": "inapp_count"}, **notify.CHANNELS}
    projection = {"status": 1, "created_at": 1, **{f: 1 for ch in channels.values() for f in (ch["at"], ch["count"])}}
    for a in found:
        before = ext.db.alerts.find_one({"fingerprint": a["fingerprint"]}, projection)
        fields = {k: a[k] for k in ("ip", "country", "count", "first_seen", "last_seen", "users", "severity", "description")}
        res = ext.db.alerts.update_one(
            {"fingerprint": a["fingerprint"]},
            {"$set": {**fields, "rule": rule["key"], "rule_label": rule["label"], "updated_at": stamp},
             "$setOnInsert": {"fingerprint": a["fingerprint"], "status": "nouvelle", "created_at": stamp}},
            upsert=True)
        new += 1 if res.upserted_id else 0
        if res.upserted_id and rule["key"] == "failed_logins" and rule.get("params", {}).get("auto_block", True):
            blocklist.block_from_alert(a)      # nouvelle alerte de force brute : l'IP est refusée par l'application
        if muted or (before is not None and before.get("status") == "resolue"):
            continue
        alert_id = res.upserted_id or before["_id"]
        marks = {}
        for name, ch in channels.items():
            if epochs.get(name) is None:
                continue
            action = _decide(before, ch["at"], ch["count"], a, epochs[name], cooldown, now)
            if action is None:
                continue
            if action == "backfill":
                marks[ch["at"]], marks[ch["count"]] = stamp, a["count"]
                continue
            if name == "inapp":
                inbox.create(alert_id, {**a, "rule": rule["key"]}, rule["label"], reminder=action == "reminder")
                created += 1
            else:
                budget = budgets[name]
                if budget["failed"] or budget["left"] <= 0:
                    continue
                try:
                    ch["send"]({**a, "rule": rule["key"]}, rule["label"], action == "reminder")
                except notify.NotifyError as exc:
                    log.warning("%s notification not sent: %s", name, exc)
                    budget["failed"] = True          # inutile d'insister avec les autres alertes de cette analyse
                    continue
                budget["left"] -= 1
                sent += 1
            marks[ch["at"]], marks[ch["count"]] = stamp, a["count"]
        if marks:
            ext.db.alerts.update_one({"_id": alert_id}, {"$set": marks})
    return new, sent, created


def _detect(key, params):
    """Alertes que détecterait la règle ``key`` avec ces paramètres (sans rien enregistrer)."""
    if key == "failed_logins":
        return detect_failed_logins(fetch_failed(), params["threshold"], params["window_minutes"])
    if key == "unauthorized_country":
        return detect_unauthorized_country(fetch_foreign(params["authorized_countries"]), params["authorized_countries"])
    if key == "intrusion_attempt":
        return detect_intrusions(fetch_intrusions())
    return None


def _run_rules():
    ensure_rules()
    summary = {}
    epochs = _epochs()
    budgets = {name: {"left": MAX_NOTIFICATIONS_PER_RUN, "failed": False} for name in notify.CHANNELS}
    for rule in ext.db.rules.find({"enabled": True}):
        found = _detect(rule["key"], rule["params"])
        if found is None:
            continue
        new, sent, created = _save(rule, found, budgets, epochs)
        summary[rule["key"]] = {"detected": len(found), "new": new, "notified": sent, "in_app": created}
    return summary


def dry_run_rule(key, data):
    """Essai à blanc d'une règle, avec ses paramètres actuels ou ceux proposés dans ``data["params"]``.

    Ne crée aucune alerte et n'envoie aucune notification : sert à vérifier un réglage avant de l'enregistrer ou
    d'activer la règle. Renvoie ``None`` si la règle n'existe pas.
    """
    ensure_rules()
    rule = ext.db.rules.find_one({"key": key})
    if rule is None:
        return None
    if data is not None and not isinstance(data, dict):
        raise AlertError("Corps de requête JSON attendu.")
    params = _clean_params(rule["params"], (data or {}).get("params", {}))
    found = _detect(key, params) or []
    known = {d["fingerprint"] for d in ext.db.alerts.find({"fingerprint": {"$in": [a["fingerprint"] for a in found]}}, {"fingerprint": 1})}
    order = {s: i for i, s in enumerate(SEVERITIES)}
    top = sorted(found, key=lambda a: (order.get(a["severity"], 9), -a["count"]))[:5]
    return {"rule": key, "params": params, "detected": len(found), "already_known": len(known),
            "would_create": len(found) - len(known),
            "samples": [{k: a[k] for k in ("ip", "severity", "count", "description")} for a in top]}


def record_worker_run(summary=None, error=None):
    """Note dans Redis le dernier passage du worker (affiché dans la page Alertes)."""
    state = {"at": datetime.now(timezone.utc).isoformat(), "ok": error is None,
             "interval": Config.ALERT_INTERVAL_SECONDS, "error": error,
             "new": sum(r["new"] for r in (summary or {}).values()),
             "notified": sum(r["notified"] for r in (summary or {}).values()),
             "in_app": sum(r["in_app"] for r in (summary or {}).values())}
    try:
        ext.rds.set(WORKER_KEY, json.dumps(state), ex=max(600, 10 * Config.ALERT_INTERVAL_SECONDS))
    except Exception as exc:
        log.warning("worker heartbeat not saved: %s", type(exc).__name__)


def _worker_state():
    try:
        raw = ext.rds.get(WORKER_KEY)
        return json.loads(raw) if raw else None
    except Exception:
        return None


def analyze():
    """Lance l'analyse de toutes les règles actives. Renvoie le résumé, ou ``None`` si une analyse est déjà en cours.

    Un verrou Redis (avec durée de vie) empêche deux analyses simultanées, même entre plusieurs processus.
    """
    if not _thread_lock.acquire(blocking=False):
        return None
    try:
        try:
            if not ext.rds.set(LOCK_KEY, "1", nx=True, ex=LOCK_SECONDS):
                return None
            locked = True
        except Exception as exc:                       # Redis indisponible : l'analyse reste possible
            log.warning("analysis lock unavailable: %s", type(exc).__name__)
            locked = False
        try:
            return _run_rules()
        finally:
            if locked:
                try:
                    ext.rds.delete(LOCK_KEY)
                except Exception:
                    pass
    finally:
        _thread_lock.release()


def analyze_in_background():
    """Lance l'analyse dans un fil séparé (utilisé après un import : la requête de l'utilisateur n'attend pas)."""
    def work():
        try:
            analyze()
        except Exception:
            log.exception("background analysis failed")
    threading.Thread(target=work, name="alert-analysis", daemon=True).start()


def trigger_after_import():
    """Analyse automatique après un import terminé (appelée par ``ingestion.refresh``).

    N'agit que dans une vraie requête de l'application : jamais pendant les tests unitaires.
    """
    from flask import current_app, has_app_context
    if has_app_context() and not current_app.testing:
        analyze_in_background()


# --------------------------------------------------------------------------- consultation des alertes
def serialize(doc):
    out = {k: v for k, v in doc.items() if k != "_id"}
    out["id"] = str(doc["_id"])
    return out


def list_alerts(severity=None, status=None, page=1, size=20, ip=None):
    query = {}
    if ip:
        try:
            ipaddress.ip_address(ip.strip())
        except ValueError:
            raise AlertError("Adresse IP invalide : " + repr(ip) + ".")
        query["ip"] = ip.strip()
    if severity:
        if severity not in SEVERITIES:
            raise AlertError("« severity » doit valoir : " + ", ".join(SEVERITIES) + ".")
        query["severity"] = severity
    if status:
        if status not in STATUSES:
            raise AlertError("« status » doit valoir : " + ", ".join(STATUSES) + ".")
        query["status"] = status
    if page < 1 or not 1 <= size <= 100:
        raise AlertError("« page » doit être au moins 1 et « size » entre 1 et 100.")
    total = ext.db.alerts.count_documents(query)
    docs = ext.db.alerts.find(query).sort([("last_seen", DESCENDING)]).skip((page - 1) * size).limit(size)
    return {"total": total, "page": page, "size": size, "pages": max(1, -(-total // size)),
            "alerts": [serialize(d) for d in docs]}


def summary():
    """Compteurs de la page Alertes : total, critiques, par statut."""
    by_status = {s: 0 for s in STATUSES}
    by_severity = {s: 0 for s in SEVERITIES}
    for r in ext.db.alerts.aggregate([{"$group": {"_id": {"s": "$status", "v": "$severity"}, "n": {"$sum": 1}}}]):
        by_status[r["_id"]["s"]] = by_status.get(r["_id"]["s"], 0) + r["n"]
        by_severity[r["_id"]["v"]] = by_severity.get(r["_id"]["v"], 0) + r["n"]
    return {"total": sum(by_status.values()), "by_status": by_status, "by_severity": by_severity,
            "open_critical": ext.db.alerts.count_documents({"severity": "critique", "status": {"$ne": "resolue"}}),
            "mttr_minutes": _mttr(), "worker": _worker_state(), "discord_configured": notify.configured(),
            "webhook_configured": notify.generic_configured()}


def _mttr():
    """Délai moyen de résolution (minutes) : de la création de l'alerte à sa résolution ; ``None`` sans alerte résolue."""
    total, n = 0.0, 0
    for d in ext.db.alerts.find({"status": "resolue", "handled_at": {"$exists": True}}, {"created_at": 1, "handled_at": 1}):
        created, solved = parse_ts(d.get("created_at")), parse_ts(d.get("handled_at"))
        if created and solved and solved >= created:
            total += (solved - created).total_seconds()
            n += 1
    return round(total / n / 60, 1) if n else None


def set_status(alert_id, status, email):
    """Change le statut d'une alerte ; renvoie l'alerte, ou ``None`` si elle n'existe pas."""
    if status not in STATUSES:
        raise AlertError("« status » doit valoir : " + ", ".join(STATUSES) + ".")
    try:
        oid = ObjectId(alert_id)
    except (InvalidId, TypeError):
        raise AlertError("Identifiant d'alerte invalide.")
    try:
        doc = ext.db.alerts.find_one_and_update(
            {"_id": oid}, {"$set": {"status": status, "handled_by": email,
                                    "handled_at": datetime.now(timezone.utc).isoformat()}},
            return_document=True)
    except PyMongoError:
        raise
    return serialize(doc) if doc else None
