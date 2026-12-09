"""Rapport mensuel de conformité : synthèse d'un mois d'activité de sécurité (exigence RM-05).

Le rapport rassemble, pour un mois civil (UTC) : les authentifications (volume, taux de réussite, pires adresses IP
et pays), la gravité des événements, les alertes (créées, traitées, résolues, délai moyen de résolution), les imports
et l'activité tracée dans le journal d'audit. Les chiffres d'événements viennent d'Elasticsearch, le reste de MongoDB.
Il se consulte à l'écran (imprimable en PDF) ou se télécharge en CSV.
"""
import re
from datetime import date, datetime, timezone

from .. import extensions as ext
from ..config import Config
from . import alerts as alerts_svc
from . import export as export_svc

MONTH_RE = re.compile(r"^\d{4}-(0[1-9]|1[0-2])$")
AUDIT_KEYS = ("login_success", "login_failure", "login_locked", "password_changed", "user_created", "file_imported",
              "export_csv", "rule_updated", "alert_status_changed")


class ReportError(ValueError):
    """Mois invalide (la route répond alors 400)."""


def period(month=None, today=None):
    """Bornes ``(début, fin exclue)`` du mois demandé, en texte ISO UTC. Sans argument : le mois en cours."""
    today = today or datetime.now(timezone.utc).date()
    if not month:
        month = f"{today.year:04d}-{today.month:02d}"
    if not isinstance(month, str) or not MONTH_RE.match(month):
        raise ReportError("« month » doit être au format AAAA-MM (par exemple 2026-12).")
    year, mon = int(month[:4]), int(month[5:])
    if (year, mon) > (today.year, today.month):
        raise ReportError("Ce mois n'a pas encore commencé.")
    if year < 2000:
        raise ReportError("« month » doit être postérieur à 1999.")
    start = date(year, mon, 1)
    end = date(year + (mon == 12), mon % 12 + 1, 1)
    return month, start.isoformat(), end.isoformat()


def _pct(part, total):
    return round(100 * part / total, 1) if total else None


def events_part(start, end, authorized):
    """Chiffres issus d'Elasticsearch pour le mois [start, end[ (séparé pour pouvoir être remplacé dans les tests)."""
    window = {"range": {"@timestamp": {"gte": start, "lt": end, "format": "yyyy-MM-dd"}}}
    auth = {"term": {"type_evenement": "authentication"}}
    res = ext.es.search(index=Config.ES_INDEX, size=0, track_total_hits=True, query={"bool": {"filter": [window]}}, aggs={
        "auth": {"filter": auth, "aggs": {"by_result": {"terms": {"field": "resultat", "size": 5}}}},
        "failed": {"filter": {"bool": {"filter": [auth, {"term": {"resultat": "echec"}}]}}, "aggs": {
            "ips": {"terms": {"field": "ip_source", "size": 5}}, "countries": {"terms": {"field": "geoip.country_name", "size": 5}}}},
        "foreign": {"filter": {"bool": {"filter": [auth, {"exists": {"field": "geoip.country_name"}}],
                                        "must_not": [{"terms": {"geoip.country_name": list(authorized)}}]}}},
        "intrusions": {"filter": {"term": {"type_evenement": "intrusion_attempt"}}},
        "levels": {"terms": {"field": "niveau", "size": 10}}})
    a = res["aggregations"]
    results = {b["key"]: b["doc_count"] for b in a["auth"]["by_result"]["buckets"]}
    return {"events": res["hits"]["total"]["value"], "auth_total": a["auth"]["doc_count"],
            "auth_success": results.get("succes", 0), "auth_failed": results.get("echec", 0),
            "top_ips": [{"key": b["key"], "count": b["doc_count"]} for b in a["failed"]["ips"]["buckets"]],
            "countries": [{"key": b["key"], "count": b["doc_count"]} for b in a["failed"]["countries"]["buckets"]],
            "foreign_auth": a["foreign"]["doc_count"], "intrusions": a["intrusions"]["doc_count"],
            "levels": {b["key"]: b["doc_count"] for b in a["levels"]["buckets"]}}


def _alerts_part(start, end):
    created = list(ext.db.alerts.find({"created_at": {"$gte": start, "$lt": end}}, {"severity": 1, "rule": 1, "status": 1, "created_at": 1, "handled_at": 1}))
    by_severity = {s: 0 for s in alerts_svc.SEVERITIES}
    by_rule, by_status = {}, {s: 0 for s in alerts_svc.STATUSES}
    for a in created:
        by_severity[a["severity"]] = by_severity.get(a["severity"], 0) + 1
        by_rule[a.get("rule")] = by_rule.get(a.get("rule"), 0) + 1
        by_status[a["status"]] = by_status.get(a["status"], 0) + 1
    seconds = [(h - c).total_seconds() for a in created if a["status"] == "resolue"
               for c, h in [(alerts_svc.parse_ts(a.get("created_at")), alerts_svc.parse_ts(a.get("handled_at")))] if c and h and h >= c]
    return {"created": len(created), "by_severity": by_severity, "by_rule": by_rule, "by_status": by_status,
            "resolved": by_status["resolue"], "resolution_rate": _pct(by_status["resolue"], len(created)),
            "mttr_minutes": round(sum(seconds) / len(seconds) / 60, 1) if seconds else None,
            "open_critical_now": ext.db.alerts.count_documents({"severity": "critique", "status": {"$ne": "resolue"}})}


def _imports_part(start, end):
    first, last = datetime.fromisoformat(start), datetime.fromisoformat(end)
    docs = list(ext.db.file_metadata.find({"uploaded_at": {"$gte": first, "$lt": last}}, {"status": 1, "rows_indexed": 1, "rows_errors": 1}))
    by_status = {}
    for d in docs:
        by_status[d.get("status")] = by_status.get(d.get("status"), 0) + 1
    return {"files": len(docs), "rows_indexed": sum(d.get("rows_indexed", 0) for d in docs),
            "rows_errors": sum(d.get("rows_errors", 0) for d in docs), "by_status": by_status}


def _audit_part(start, end):
    window = {"$gte": start, "$lt": end}
    counts = {r["_id"]: r["n"] for r in ext.db.audit_events.aggregate(
        [{"$match": {"ts": window}}, {"$group": {"_id": "$event", "n": {"$sum": 1}}}])}
    accounts = ext.db.audit_events.distinct("email", {"ts": window, "event": "login_success"})
    return {"total": sum(counts.values()), "by_event": {k: counts.get(k, 0) for k in AUDIT_KEYS}, "active_accounts": len(accounts)}


def build(month=None, today=None):
    """Rapport du mois demandé (``AAAA-MM``, par défaut le mois en cours) sous forme de dictionnaire JSON."""
    month, start, end = period(month, today)
    rules = {r["key"]: r for r in alerts_svc.get_rules()}
    authorized = rules.get("unauthorized_country", {}).get("params", {}).get("authorized_countries") or []
    ev = events_part(start, end, authorized)
    auth_rate = _pct(ev["auth_success"], ev["auth_total"])
    alerts = _alerts_part(start, end)
    audit = _audit_part(start, end)
    return {"month": month, "from": start, "to": end, "generated_at": datetime.now(timezone.utc).isoformat(),
            "authorized_countries": list(authorized),
            "events": ev, "auth": {"total": ev["auth_total"], "success": ev["auth_success"], "failed": ev["auth_failed"],
                                   "success_rate": auth_rate, "foreign": ev["foreign_auth"]},
            "alerts": alerts, "imports": _imports_part(start, end), "audit": audit,
            "checks": _checks(ev, alerts, audit)}


def _checks(ev, alerts, audit):
    """Points de contrôle lisibles pour la conformité : chacun dit ce qui a été constaté, sans jugement automatique."""
    return [
        {"label": "Journal d'audit actif", "ok": audit["total"] > 0, "detail": f"{audit['total']} action(s) tracée(s) ce mois-ci"},
        {"label": "Alertes traitées", "ok": alerts["created"] == 0 or alerts["resolved"] + alerts["by_status"]["en_cours"] > 0,
         "detail": f"{alerts['resolved']} résolue(s) et {alerts['by_status']['en_cours']} en cours sur {alerts['created']} créée(s)"},
        {"label": "Aucune alerte critique laissée ouverte", "ok": alerts["open_critical_now"] == 0,
         "detail": f"{alerts['open_critical_now']} alerte(s) critique(s) non résolue(s) à ce jour"},
        {"label": "Connexions depuis des pays non autorisés", "ok": ev["foreign_auth"] == 0,
         "detail": f"{ev['foreign_auth']} authentification(s) hors des pays autorisés"},
        {"label": "Tentatives d'intrusion", "ok": ev["intrusions"] == 0, "detail": f"{ev['intrusions']} événement(s) d'intrusion détecté(s)"},
    ]


def csv_rows(report):
    """Le rapport à plat (rubrique, indicateur, valeur), prêt pour un tableur ; formules neutralisées."""
    r, a = report, report["alerts"]
    rows = [("Période", "Mois", r["month"]), ("Période", "Généré le (UTC)", r["generated_at"]),
            ("Événements", "Événements analysés", r["events"]["events"]),
            ("Authentifications", "Total", r["auth"]["total"]), ("Authentifications", "Réussies", r["auth"]["success"]),
            ("Authentifications", "Échouées", r["auth"]["failed"]),
            ("Authentifications", "Taux de réussite (%)", "" if r["auth"]["success_rate"] is None else r["auth"]["success_rate"]),
            ("Authentifications", "Depuis un pays non autorisé", r["auth"]["foreign"]),
            ("Événements", "Tentatives d'intrusion", r["events"]["intrusions"])]
    rows += [("Échecs par IP", b["key"], b["count"]) for b in r["events"]["top_ips"]]
    rows += [("Échecs par pays", b["key"], b["count"]) for b in r["events"]["countries"]]
    rows += [("Gravité des événements", k, v) for k, v in r["events"]["levels"].items()]
    rows += [("Alertes", "Créées", a["created"]), ("Alertes", "Résolues", a["resolved"]),
             ("Alertes", "Taux de résolution (%)", "" if a["resolution_rate"] is None else a["resolution_rate"]),
             ("Alertes", "Délai moyen de résolution (min)", "" if a["mttr_minutes"] is None else a["mttr_minutes"]),
             ("Alertes", "Critiques non résolues à ce jour", a["open_critical_now"])]
    rows += [("Alertes par gravité", k, v) for k, v in a["by_severity"].items()]
    rows += [("Alertes par règle", str(k), v) for k, v in a["by_rule"].items()]
    rows += [("Imports", "Fichiers", r["imports"]["files"]), ("Imports", "Lignes indexées", r["imports"]["rows_indexed"]),
             ("Imports", "Lignes en erreur", r["imports"]["rows_errors"])]
    rows += [("Audit", k, v) for k, v in r["audit"]["by_event"].items()]
    rows += [("Audit", "Comptes actifs", r["audit"]["active_accounts"])]
    rows += [("Contrôles", c["label"], ("conforme : " if c["ok"] else "à examiner : ") + c["detail"]) for c in r["checks"]]
    yield "﻿" + export_svc._line(["Rubrique", "Indicateur", "Valeur"])
    for row in rows:
        yield export_svc._line([export_svc.safe_cell(x) for x in row])
