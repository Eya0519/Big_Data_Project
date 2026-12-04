"""API REST v1 : liste des événements, détail d'un événement et statistiques globales."""
import logging
import re

from datetime import datetime

from flask import Blueprint, Response, g, jsonify, request

from ..services import auth as auth_svc
from ..services import export as export_svc
from ..services import facets as facets_svc
from ..services import logs as logs_svc
from ..services import search as search_svc
from ..services import stats as stats_svc

log = logging.getLogger(__name__)
bp = Blueprint("api", __name__, url_prefix="/api/v1")
ID_RE = re.compile(r"^[A-Za-z0-9_-]{8,64}$")  # forme attendue d'un identifiant Elasticsearch
UNAVAILABLE = "Service momentanément indisponible."


@bp.route("/logs")
def list_logs():
    """Liste paginée des événements, avec les mêmes filtres que /search.

    Contrairement à /search, la consultation n'est pas enregistrée dans l'historique.
    """
    try:
        params = search_svc.parse_params(request.args)
    except search_svc.SearchError as exc:
        return jsonify(error=str(exc)), 400
    try:
        return jsonify(search_svc.search(params))
    except Exception:
        log.exception("log listing failed")
        return jsonify(error=UNAVAILABLE), 503


@bp.route("/logs/<log_id>")
def get_log(log_id):
    """Détail complet d'un événement (404 s'il n'existe pas, 400 si l'identifiant est invalide)."""
    if not ID_RE.match(log_id):
        return jsonify(error="Identifiant invalide."), 400
    try:
        doc = logs_svc.get_log(log_id)
    except Exception:
        log.exception("log lookup failed")
        return jsonify(error=UNAVAILABLE), 503
    if doc is None:
        return jsonify(error="Événement introuvable."), 404
    return jsonify(doc)


@bp.route("/stats")
def stats():
    """Statistiques globales pour le tableau de bord (mises en cache 30 secondes)."""
    try:
        return jsonify(stats_svc.get_stats())
    except Exception:
        log.exception("stats failed")
        return jsonify(error=UNAVAILABLE), 503


@bp.route("/facets")
def facets():
    """Valeurs proposées dans les filtres (types d'événements et services présents dans les données)."""
    try:
        return jsonify(facets_svc.get_facets())
    except Exception:
        log.exception("facets failed")
        return jsonify(error=UNAVAILABLE), 503


@bp.route("/export.csv")
def export_csv():
    """Export CSV des événements correspondant aux filtres (mêmes paramètres que /search).

    La pagination est ignorée : l'export renvoie jusqu'à 10 000 lignes. Chaque export est consigné
    dans le journal d'audit (qui, quand, quels filtres, combien de lignes).
    """
    try:
        params = search_svc.parse_params(request.args)
    except search_svc.SearchError as exc:
        return jsonify(error=str(exc)), 400
    filters = {k: v for k, v in params.items() if k not in ("page", "size")}
    try:
        total, batches = export_svc.pages(filters)
    except Exception:
        log.exception("export failed")
        return jsonify(error=UNAVAILABLE), 503
    auth_svc.audit("export_csv", g.user["email"], request.remote_addr, filters=filters, rows=total)
    name = "securelog-export-" + datetime.now().strftime("%Y%m%d-%H%M") + ".csv"
    return Response(export_svc.stream_csv(batches), mimetype="text/csv",
                    headers={"Content-Disposition": f'attachment; filename="{name}"',
                             "Cache-Control": "no-store"})
