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

Les alertes sont enregistrées dans la collection ``alerts``. Chaque alerte a une empreinte (``fingerprint``)
unique : relancer l'analyse met à jour les alertes existantes sans les dupliquer, et ne touche jamais à leur
statut (nouvelle, en cours, résolue).
"""
import ipaddress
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

log = logging.getLogger(__name__)

MAX_EVENTS = 100000               # événements lus au maximum par règle et par analyse
SEVERITIES = ("critique", "elevee", "moyenne", "faible")
STATUSES = ("nouvelle", "en_cours", "resolue")
LOCK_KEY = "alerts:analysis"
LOCK_SECONDS = 300
_thread_lock = threading.Lock()

DEFAULT_RULES = [
    {"key": "failed_logins", "label": "Tentatives de connexion répétées", "severity": "critique", "enabled": True,
     "params": {"threshold": 5, "window_minutes": 5}},
    {"key": "unauthorized_country", "label": "Connexion depuis un pays non autorisé", "severity": "moyenne", "enabled": True,
     "params": {"authorized_countries": ["Tunisia", "France"]}},
    {"key": "intrusion_attempt", "label": "Tentative d'intrusion détectée", "severity": "elevee", "enabled": True,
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
        shown = dict(rule["params"])
        if "authorized_countries" in shown:
            shown["authorized_countries"] = ", ".join(shown["authorized_countries"])
        rule["description"] = RULE_DESCRIPTIONS.get(rule["key"], "").format(**shown)
        rule["alerts"] = counts.get(rule["key"], 0)
    return rules


def _int(value, name, low, high):
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise AlertError(f"« {name} » doit être un entier entre {low} et {high}.")
    return value


def update_rule(key, data):
    """Met à jour l'activation et les paramètres d'une règle ; lève ``AlertError`` si une valeur est invalide."""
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
    params = dict(rule["params"])
    given = data.get("params", {})
    if not isinstance(given, dict):
        raise AlertError("« params » doit être un objet.")
    if "threshold" in given and "threshold" in params:
        params["threshold"] = _int(given["threshold"], "threshold", 2, 100)
    if "window_minutes" in given and "window_minutes" in params:
        params["window_minutes"] = _int(given["window_minutes"], "window_minutes", 1, 1440)
    if "authorized_countries" in given and "authorized_countries" in params:
        countries = given["authorized_countries"]
        if (not isinstance(countries, list) or not 1 <= len(countries) <= 50 or
                not all(isinstance(c, str) and 1 <= len(c.strip()) <= 60 for c in countries)):
            raise AlertError("« authorized_countries » doit être une liste de 1 à 50 noms de pays.")
        params["authorized_countries"] = sorted({c.strip() for c in countries})
    if not changes and params == rule["params"]:
        raise AlertError("Aucune modification valide fournie (enabled ou params).")
    changes["params"] = params
    ext.db.rules.update_one({"key": key}, {"$set": changes})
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
def _save(rule, found):
    """Enregistre les alertes détectées ; renvoie le nombre de nouvelles alertes."""
    new, now = 0, datetime.now(timezone.utc).isoformat()
    for a in found:
        fields = {k: a[k] for k in ("ip", "country", "count", "first_seen", "last_seen", "users", "severity", "description")}
        res = ext.db.alerts.update_one(
            {"fingerprint": a["fingerprint"]},
            {"$set": {**fields, "rule": rule["key"], "rule_label": rule["label"], "updated_at": now},
             "$setOnInsert": {"fingerprint": a["fingerprint"], "status": "nouvelle", "created_at": now}},
            upsert=True)
        new += 1 if res.upserted_id else 0
    return new


def _run_rules():
    ensure_rules()
    summary = {}
    for rule in ext.db.rules.find({"enabled": True}):
        p = rule["params"]
        if rule["key"] == "failed_logins":
            found = detect_failed_logins(fetch_failed(), p["threshold"], p["window_minutes"])
        elif rule["key"] == "unauthorized_country":
            found = detect_unauthorized_country(fetch_foreign(p["authorized_countries"]), p["authorized_countries"])
        elif rule["key"] == "intrusion_attempt":
            found = detect_intrusions(fetch_intrusions())
        else:
            continue
        summary[rule["key"]] = {"detected": len(found), "new": _save(rule, found)}
    return summary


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
            "open_critical": ext.db.alerts.count_documents({"severity": "critique", "status": {"$ne": "resolue"}})}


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
