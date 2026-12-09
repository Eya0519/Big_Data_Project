import logging

from flask import Blueprint, g, jsonify, request

from ..services import search as svc

log = logging.getLogger(__name__)
bp = Blueprint("search", __name__)


@bp.route("/search")
def search_logs():
    try:
        params = svc.parse_params(request.args)
    except svc.SearchError as exc:
        return jsonify(error=str(exc)), 400
    try:
        data = svc.search(params)
    except Exception:
        log.exception("search failed")
        return jsonify(error="Recherche momentanément indisponible."), 503
    if params["page"] == 1:                 # one history entry per search, not per page turned
        svc.record_history(params, data, g.user["email"])
    return jsonify(data)


@bp.route("/api/v1/searches")
def search_history():
    """Historique des recherches du compte connecté (celles de tous les comptes pour un administrateur).

    Paramètre ``limit`` : de 1 à 100, 20 par défaut.
    """
    try:
        limit = int(request.args.get("limit", 20))
    except ValueError:
        return jsonify(error="« limit » doit être un entier."), 400
    if not 1 <= limit <= 100:
        return jsonify(error="« limit » doit être compris entre 1 et 100."), 400
    try:
        items = svc.list_history(g.user["email"], g.user["role"] == "admin", limit)
    except Exception:
        log.exception("history lookup failed")
        return jsonify(error="Historique momentanément indisponible."), 503
    return jsonify(searches=items)
