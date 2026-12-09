"""Notifications dans l'application (la cloche de l'en-tête et ``/api/v1/notifications``).

Une notification est créée par le moteur d'alertes (collection MongoDB ``notifications``) quand une alerte est
créée, ou quand une alerte déjà notifiée a grossi et que le délai de rappel de sa règle est écoulé. Elle est
visible par tous les comptes, mais chaque compte la lit à son rythme : l'état « lu » est mémorisé par compte
(``read_by``). Les notifications sont supprimées automatiquement au bout de 30 jours.
"""
from datetime import datetime, timezone

from bson import ObjectId
from bson.errors import InvalidId
from pymongo import ASCENDING, DESCENDING

from .. import extensions as ext

RETENTION_DAYS = 30
MAX_LIMIT = 100


class InboxError(ValueError):
    """Requête invalide (la route répond alors 400)."""


def ensure_indexes():
    ext.db.notifications.create_index([("created_dt", DESCENDING)], expireAfterSeconds=RETENTION_DAYS * 86400)
    ext.db.notifications.create_index([("read_by", ASCENDING)])


def create(alert_id, alert, rule_label, reminder=False):
    """Enregistre la notification d'une alerte (``alert`` : champs de l'alerte détectée)."""
    now = datetime.now(timezone.utc)
    ext.db.notifications.insert_one({
        "alert_id": str(alert_id), "rule": alert.get("rule"), "rule_label": rule_label, "severity": alert["severity"],
        "ip": alert.get("ip"), "count": alert.get("count"), "reminder": reminder,
        "title": ("Rappel : " if reminder else "Nouvelle alerte : ") + rule_label,
        "message": alert.get("description") or "", "created_at": now.isoformat(), "created_dt": now, "read_by": []})


def _serialize(doc, email):
    return {"id": str(doc["_id"]), "alert_id": doc.get("alert_id"), "title": doc["title"], "message": doc["message"],
            "severity": doc["severity"], "rule": doc.get("rule"), "ip": doc.get("ip"), "count": doc.get("count"),
            "reminder": bool(doc.get("reminder")), "created_at": doc["created_at"], "read": email in doc.get("read_by", [])}


def unread_count(email):
    return ext.db.notifications.count_documents({"read_by": {"$ne": email}})


def list_for(email, unread_only=False, limit=20):
    """Notifications les plus récentes d'abord, avec l'état « lu » du compte et le nombre total de non lues."""
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= MAX_LIMIT:
        raise InboxError(f"« limit » doit être un entier entre 1 et {MAX_LIMIT}.")
    query = {"read_by": {"$ne": email}} if unread_only else {}
    docs = ext.db.notifications.find(query).sort([("created_dt", DESCENDING), ("_id", DESCENDING)]).limit(limit)
    return {"notifications": [_serialize(d, email) for d in docs], "unread": unread_count(email)}


def mark_read(email, notification_id):
    """Marque une notification comme lue pour ce compte ; ``None`` si elle n'existe pas."""
    try:
        oid = ObjectId(notification_id)
    except (InvalidId, TypeError):
        raise InboxError("Identifiant de notification invalide.")
    res = ext.db.notifications.update_one({"_id": oid}, {"$addToSet": {"read_by": email}})
    return {"unread": unread_count(email)} if res.matched_count else None


def mark_all_read(email):
    res = ext.db.notifications.update_many({"read_by": {"$ne": email}}, {"$addToSet": {"read_by": email}})
    return {"marked": res.modified_count, "unread": 0}
