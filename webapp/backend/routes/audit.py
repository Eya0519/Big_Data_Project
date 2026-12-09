"""Journal d'audit : consultation et export (administrateur)."""
import logging
from datetime import datetime

from flask import Blueprint, Response, g, jsonify, request
from pymongo.errors import PyMongoError

from ..security import require_role
from ..services import audit as svc
from ..services import auth as auth_svc

log = logging.getLogger(__name__)
bp = Blueprint("audit", __name__, url_prefix="/api/v1")
UNAVAILABLE = "Service momentanément indisponible."


@bp.route("/audit")
@require_role("admin")
def list_audit():
    """Journal d'audit paginé, du plus récent au plus ancien (administrateur).

    Filtres : event, email (extrait), ip, from, to (AAAA-MM-JJ) ; pagination : page, size (100 au plus)."""
    try:
        return jsonify(svc.list_events(request.args))
    except svc.AuditError as exc:
        return jsonify(error=str(exc)), 400
    except PyMongoError:
        log.exception("audit listing failed")
        return jsonify(error=UNAVAILABLE), 503


@bp.route("/audit/export.csv")
@require_role("admin")
def export_audit():
    """Export CSV du journal filtré (mêmes filtres que /audit, 10 000 lignes au plus). L'export est lui-même journalisé."""
    try:
        total, stream = svc.csv_rows(request.args)
    except svc.AuditError as exc:
        return jsonify(error=str(exc)), 400
    except PyMongoError:
        log.exception("audit export failed")
        return jsonify(error=UNAVAILABLE), 503
    auth_svc.audit("audit_exported", g.user["email"], request.remote_addr,
                   filters={k: v for k, v in request.args.items() if k in ("event", "email", "ip", "from", "to")}, rows=total)
    name = "securelog-audit-" + datetime.now().strftime("%Y%m%d-%H%M") + ".csv"
    return Response(stream, mimetype="text/csv",
                    headers={"Content-Disposition": f'attachment; filename="{name}"', "Cache-Control": "no-store"})
