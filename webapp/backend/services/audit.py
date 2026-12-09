"""Consultation du journal d'audit (collection ``audit_events``), réservée à l'administrateur.

Le journal est écrit par ``auth.audit`` à chaque action sensible (connexions, exports, imports, règles, comptes…).
Ce module le lit : filtres (événement, compte, adresse IP, période), pagination et export CSV. Les détails
enregistrés avec un événement (règle modifiée, filtres d'un export…) sont renvoyés tels quels, jamais de mot de passe.
"""
import ipaddress
import math
import re
from datetime import date, timedelta

from pymongo import DESCENDING

from .. import extensions as ext
from . import export as export_svc

EVENTS = {
    "login_success": "Connexion réussie", "login_failure": "Connexion échouée", "login_locked": "Compte verrouillé (trop d'échecs)",
    "logout": "Déconnexion", "password_changed": "Mot de passe modifié", "user_created": "Création d'un compte",
    "file_imported": "Import d'un fichier", "export_csv": "Export CSV des événements",
    "alerts_analyzed": "Analyse des alertes", "alert_status_changed": "Changement de statut d'une alerte",
    "rule_updated": "Modification d'une règle", "rule_tested": "Essai à blanc d'une règle",
    "rule_silenced": "Règle mise en sourdine", "rule_unsilenced": "Sourdine levée", "notification_tested": "Test des notifications",
    "report_generated": "Rapport mensuel généré", "audit_exported": "Export du journal d'audit",
    "ip_blocked": "Adresse IP bloquée", "ip_unblocked": "Adresse IP débloquée", "request_blocked": "Requête refusée (IP bloquée)",
}
SIZES = (1, 100)
MAX_EXPORT = 10000
HIDDEN = {"_id", "ts", "event", "email", "ip"}
_EMAIL_PART = re.compile(r"^[^\s]{1,120}$")


class AuditError(ValueError):
    """Paramètre invalide (la route répond alors 400)."""


def _day(value, name):
    try:
        return date.fromisoformat(value)
    except (TypeError, ValueError):
        raise AuditError(f"« {name} » doit être une date AAAA-MM-JJ.")


def parse_filters(args):
    """Filtres du journal : event, email, ip, from, to (tous facultatifs). Renvoie la requête MongoDB."""
    query = {}
    event = (args.get("event") or "").strip()
    if event:
        if event not in EVENTS:
            raise AuditError("« event » inconnu : " + ", ".join(EVENTS) + ".")
        query["event"] = event
    email = (args.get("email") or "").strip().lower()
    if email:
        if not _EMAIL_PART.match(email):
            raise AuditError("« email » invalide.")
        query["email"] = {"$regex": re.escape(email)}
    ip = (args.get("ip") or "").strip()
    if ip:
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            raise AuditError("« ip » doit être une adresse IP valide.")
        query["ip"] = ip
    start, end = args.get("from"), args.get("to")
    window = {}
    if start:
        window["$gte"] = _day(start, "from").isoformat()
    if end:
        window["$lt"] = (_day(end, "to") + timedelta(days=1)).isoformat()
    if window:
        if "$gte" in window and "$lt" in window and window["$gte"] >= window["$lt"]:
            raise AuditError("« from » doit précéder « to ».")
        query["ts"] = window
    return query


def _int(args, name, default, low, high):
    raw = args.get(name)
    if raw in (None, ""):
        return default
    try:
        value = int(raw)
    except ValueError:
        raise AuditError(f"« {name} » doit être un entier.")
    if not low <= value <= high:
        raise AuditError(f"« {name} » doit être entre {low} et {high}.")
    return value


def serialize(doc):
    return {"id": str(doc["_id"]), "ts": doc["ts"], "event": doc["event"], "label": EVENTS.get(doc["event"], doc["event"]),
            "email": doc.get("email"), "ip": doc.get("ip"),
            "details": {k: v for k, v in doc.items() if k not in HIDDEN}}


def list_events(args):
    """Une page du journal, du plus récent au plus ancien, avec le total et la liste des types d'événements."""
    query = parse_filters(args)
    page = _int(args, "page", 1, 1, 100000)
    size = _int(args, "size", 50, SIZES[0], SIZES[1])
    total = ext.db.audit_events.count_documents(query)
    docs = ext.db.audit_events.find(query).sort([("ts", DESCENDING), ("_id", DESCENDING)]).skip((page - 1) * size).limit(size)
    return {"events": [serialize(d) for d in docs], "total": total, "page": page, "size": size,
            "pages": max(1, math.ceil(total / size)), "event_types": [{"key": k, "label": v} for k, v in EVENTS.items()]}


def csv_rows(args):
    """``(nombre de lignes, générateur CSV)`` du journal filtré, limité à ``MAX_EXPORT`` lignes (formules neutralisées)."""
    query = parse_filters(args)
    total = min(ext.db.audit_events.count_documents(query), MAX_EXPORT)
    docs = ext.db.audit_events.find(query).sort([("ts", DESCENDING), ("_id", DESCENDING)]).limit(MAX_EXPORT)

    def stream():
        yield "﻿" + export_svc._line(["Date (UTC)", "Événement", "Compte", "Adresse IP", "Détails"])
        for doc in docs:
            item = serialize(doc)
            details = "; ".join(f"{k}={v}" for k, v in item["details"].items())
            yield export_svc._line([export_svc.safe_cell(x) for x in (item["ts"], item["label"], item["email"], item["ip"], details)])

    return total, stream()


def ensure_indexes():
    ext.db.audit_events.create_index([("ts", DESCENDING)])
    ext.db.audit_events.create_index([("event", 1), ("ts", DESCENDING)])
