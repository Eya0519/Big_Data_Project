"""IP bloquées : liste, blocage manuel et déblocage (administrateur)."""
import logging

from flask import Blueprint, g, jsonify, request
from pymongo.errors import PyMongoError

from ..security import require_role
from ..services import blocklist as svc

log = logging.getLogger(__name__)
bp = Blueprint("blocklist", __name__, url_prefix="/api/v1")
UNAVAILABLE = "Service momentanément indisponible."


@bp.route("/blocklist")
@require_role("admin")
def list_blocked():
    """Adresses IP bloquées (actives d'abord) avec leur origine, leur fin de blocage et le nombre de requêtes refusées.

    Paramètre ``active=1`` : seulement les blocages en cours."""
    try:
        return jsonify(svc.list_blocks(active_only=request.args.get("active") in ("1", "true")))
    except PyMongoError:
        log.exception("blocklist listing failed")
        return jsonify(error=UNAVAILABLE), 503


@bp.route("/blocklist", methods=["POST"])
@require_role("admin")
def block_ip():
    """Bloque une IP à la main (JSON : ip, reason facultatif, minutes facultatif ; 0 = sans fin)."""
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify(error="Corps de requête JSON attendu."), 400
    try:
        entry, created = svc.block(data.get("ip"), data.get("reason"), "manual", by=g.user["email"],
                                   minutes=data.get("minutes"), requester_ip=request.remote_addr)
    except svc.BlockError as exc:
        return jsonify(error=str(exc)), 400
    except PyMongoError:
        log.exception("manual block failed")
        return jsonify(error=UNAVAILABLE), 503
    return jsonify(blocked=entry, created=created), 201 if created else 200


@bp.route("/blocklist/<path:ip>", methods=["DELETE"])
@require_role("admin")
def unblock_ip(ip):
    """Lève le blocage d'une IP (404 si elle n'est pas bloquée)."""
    try:
        released = svc.unblock(ip, g.user["email"])
    except svc.BlockError as exc:
        return jsonify(error=str(exc)), 400
    except PyMongoError:
        log.exception("unblock failed")
        return jsonify(error=UNAVAILABLE), 503
    if not released:
        return jsonify(error="Cette adresse n'est pas bloquée."), 404
    return jsonify(message="Adresse débloquée.")
