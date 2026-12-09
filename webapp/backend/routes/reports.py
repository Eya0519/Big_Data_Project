"""Rapport mensuel de conformité (administrateur)."""
import logging

from flask import Blueprint, Response, g, jsonify, request
from pymongo.errors import PyMongoError

from ..security import require_role
from ..services import auth as auth_svc
from ..services import reports as svc

log = logging.getLogger(__name__)
bp = Blueprint("reports", __name__, url_prefix="/api/v1")
UNAVAILABLE = "Service momentanément indisponible."


def _build():
    """Le rapport demandé, ou ``(None, réponse d'erreur)``."""
    try:
        report = svc.build(request.args.get("month") or None)
    except svc.ReportError as exc:
        return None, (jsonify(error=str(exc)), 400)
    except (PyMongoError, Exception):
        log.exception("report failed")
        return None, (jsonify(error=UNAVAILABLE), 503)
    auth_svc.audit("report_generated", g.user["email"], request.remote_addr, month=report["month"],
                   format="csv" if request.path.endswith(".csv") else "json")
    return report, None


@bp.route("/reports/monthly")
@require_role("admin")
def monthly():
    """Rapport mensuel de conformité en JSON (paramètre ``month`` = AAAA-MM, par défaut le mois en cours). Administrateur."""
    report, error = _build()
    return error if error else jsonify(report)


@bp.route("/reports/monthly.csv")
@require_role("admin")
def monthly_csv():
    """Le même rapport à plat en CSV (rubrique, indicateur, valeur). Administrateur."""
    report, error = _build()
    if error:
        return error
    return Response(svc.csv_rows(report), mimetype="text/csv",
                    headers={"Content-Disposition": f'attachment; filename="securelog-rapport-{report["month"]}.csv"',
                             "Cache-Control": "no-store"})
