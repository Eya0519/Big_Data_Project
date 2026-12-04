"""API des alertes et des règles de sécurité."""
import logging

from flask import Blueprint, g, jsonify, request

from ..security import require_role
from ..services import alerts as svc
from ..services import auth as auth_svc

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
