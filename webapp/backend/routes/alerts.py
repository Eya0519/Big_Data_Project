"""API des alertes et des règles de sécurité."""
import logging

from flask import Blueprint, g, jsonify, request

from ..security import require_role
from ..services import alerts as svc
from ..services import auth as auth_svc
from ..services import inbox, notify

log = logging.getLogger(__name__)
bp = Blueprint("alerts", __name__, url_prefix="/api/v1")
UNAVAILABLE = "Service momentanément indisponible."


@bp.route("/alerts")
def list_alerts():
    """Liste paginée des alertes (filtres : severity, status, ip ; tri : plus récentes d'abord)."""
    try:
        page, size = int(request.args.get("page", 1)), int(request.args.get("size", 20))
    except ValueError:
        return jsonify(error="Les paramètres « page » et « size » doivent être des entiers."), 400
    try:
        return jsonify(svc.list_alerts(request.args.get("severity") or None, request.args.get("status") or None, page, size,
                                       request.args.get("ip") or None))
    except svc.AlertError as exc:
        return jsonify(error=str(exc)), 400


@bp.route("/alerts/summary")
def alerts_summary():
    """Compteurs : total, par gravité et par statut."""
    return jsonify(svc.summary())


@bp.route("/alerts/analyze", methods=["POST"])
def analyze():
    """Lance l'analyse des règles actives sur les événements indexés (409 si une analyse est déjà en cours)."""
    try:
        result = svc.analyze()
    except Exception:
        log.exception("analysis failed")
        return jsonify(error=UNAVAILABLE), 503
    if result is None:
        return jsonify(error="Une analyse est déjà en cours, réessayez dans un instant."), 409
    auth_svc.audit("alerts_analyzed", g.user["email"], request.remote_addr, result=result)
    return jsonify(rules=result, summary=svc.summary())


@bp.route("/alerts/<alert_id>", methods=["PATCH"])
def update_alert(alert_id):
    """Change le statut d'une alerte : nouvelle, en_cours ou resolue (corps JSON : {"status": "..."})."""
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify(error="Corps de requête JSON attendu."), 400
    try:
        alert = svc.set_status(alert_id, body.get("status"), g.user["email"])
    except svc.AlertError as exc:
        return jsonify(error=str(exc)), 400
    if alert is None:
        return jsonify(error="Alerte introuvable."), 404
    auth_svc.audit("alert_status_changed", g.user["email"], request.remote_addr, alert=alert["id"], status=alert["status"])
    return jsonify(alert)


@bp.route("/rules")
def list_rules():
    """Règles de détection avec leurs paramètres, leur activation et le nombre d'alertes générées."""
    return jsonify(rules=svc.get_rules())


@bp.route("/rules/<key>", methods=["PUT"])
@require_role("admin")
def update_rule(key):
    """Modifie une règle (administrateur) : {"enabled": bool, "params": {...}} ; 400 si une valeur est invalide."""
    try:
        rule = svc.update_rule(key, request.get_json(silent=True))
    except svc.AlertError as exc:
        return jsonify(error=str(exc)), 400
    if rule is None:
        return jsonify(error="Règle introuvable."), 404
    auth_svc.audit("rule_updated", g.user["email"], request.remote_addr, rule=key,
                   enabled=rule["enabled"], params=rule["params"])
    return jsonify(rule)


@bp.route("/rules/<key>/test", methods=["POST"])
@require_role("admin")
def test_rule(key):
    """Essai à blanc (administrateur) : combien d'alertes la règle créerait, avec ses paramètres actuels ou ceux
    proposés dans {"params": {...}}. Ne crée aucune alerte et n'envoie aucune notification."""
    try:
        result = svc.dry_run_rule(key, request.get_json(silent=True))
    except svc.AlertError as exc:
        return jsonify(error=str(exc)), 400
    except Exception:
        log.exception("rule test failed")
        return jsonify(error=UNAVAILABLE), 503
    if result is None:
        return jsonify(error="Règle introuvable."), 404
    auth_svc.audit("rule_tested", g.user["email"], request.remote_addr, rule=key, detected=result["detected"])
    return jsonify(result)


@bp.route("/rules/<key>/silence", methods=["POST"])
@require_role("admin")
def silence_rule(key):
    """Met la règle en sourdine (administrateur) : {"minutes": 1 à 10080}. Les alertes sont créées, sans notification."""
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify(error="Corps de requête JSON attendu."), 400
    try:
        rule = svc.silence_rule(key, body.get("minutes"), g.user["email"])
    except svc.AlertError as exc:
        return jsonify(error=str(exc)), 400
    if rule is None:
        return jsonify(error="Règle introuvable."), 404
    auth_svc.audit("rule_silenced", g.user["email"], request.remote_addr, rule=key, until=rule["silenced_until"])
    return jsonify(rule)


@bp.route("/rules/<key>/silence", methods=["DELETE"])
@require_role("admin")
def unsilence_rule(key):
    """Réactive les notifications d'une règle (administrateur)."""
    rule = svc.unsilence_rule(key)
    if rule is None:
        return jsonify(error="Règle introuvable."), 404
    auth_svc.audit("rule_unsilenced", g.user["email"], request.remote_addr, rule=key)
    return jsonify(rule)


@bp.route("/notifications/test", methods=["POST"])
@require_role("admin")
def test_notification():
    """Envoie un message de test sur chaque canal externe configuré : Discord et/ou webhook générique (administrateur)."""
    active = {name: ch for name, ch in notify.CHANNELS.items() if ch["configured"]()}
    if not active:
        return jsonify(error="Aucun canal configuré : renseignez DISCORD_WEBHOOK_URL ou ALERT_WEBHOOK_URL dans .env."), 400
    errors = {}
    for name, ch in active.items():
        try:
            ch["test"]()
        except notify.NotifyError as exc:
            errors[name] = str(exc)
    if errors:
        return jsonify(error=" ".join(errors.values()), failed=sorted(errors), sent=sorted(set(active) - set(errors))), 502
    auth_svc.audit("notification_tested", g.user["email"], request.remote_addr, channels=sorted(active))
    return jsonify(sent=True, channels=sorted(active))


@bp.route("/notifications")
def list_notifications():
    """Notifications de l'application, les plus récentes d'abord. Paramètres : unread=1 (non lues seulement), limit (1 à 100)."""
    try:
        limit = int(request.args.get("limit", 20))
    except ValueError:
        return jsonify(error="« limit » doit être un entier."), 400
    unread = request.args.get("unread", "").lower() in ("1", "true", "yes")
    try:
        return jsonify(inbox.list_for(g.user["email"], unread, limit))
    except inbox.InboxError as exc:
        return jsonify(error=str(exc)), 400


@bp.route("/notifications/read-all", methods=["POST"])
def read_all_notifications():
    """Marque toutes les notifications comme lues pour le compte connecté."""
    return jsonify(inbox.mark_all_read(g.user["email"]))


@bp.route("/notifications/<notification_id>/read", methods=["POST"])
def read_notification(notification_id):
    """Marque une notification comme lue pour le compte connecté."""
    try:
        result = inbox.mark_read(g.user["email"], notification_id)
    except inbox.InboxError as exc:
        return jsonify(error=str(exc)), 400
    if result is None:
        return jsonify(error="Notification introuvable."), 404
    return jsonify(result)
