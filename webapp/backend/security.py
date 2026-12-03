"""Protection des routes : chargement de l'utilisateur connecté et contrôle des rôles.

Toutes les routes exigent une connexion, sauf celles listées dans ``PUBLIC_ENDPOINTS``.
Une requête sans session valide reçoit une erreur 401 en JSON pour l'API, ou une redirection
vers la page de connexion pour une page HTML.
"""
from functools import wraps
from urllib.parse import quote

from flask import g, jsonify, redirect, request, session
from pymongo.errors import PyMongoError

from .services import auth

# Routes accessibles sans connexion : contrôle d'état, page d'accueil de test, connexion,
# documentation de l'API (les appels eux-mêmes restent protégés) et fichiers statiques.
PUBLIC_ENDPOINTS = {"health.health", "health.home", "auth.login", "docs.apidocs", "docs.spec", "static"}


def _wants_json():
    """Vrai pour l'API : chemins /api, /search, /upload, ou client qui demande du JSON."""
    return (request.path.startswith("/api/") or request.path in ("/search", "/upload")
            or request.accept_mimetypes.best == "application/json")


def init_security(app):
    """Installe le contrôle d'accès global sur l'application."""

    @app.before_request
    def require_login():
        g.user = None
        if request.endpoint in PUBLIC_ENDPOINTS:
            return None
        uid = session.get("uid")
        if uid:
            try:
                g.user = auth.find_by_id(uid)
            except PyMongoError:
                return jsonify(error="Service d'authentification indisponible."), 503
            if g.user is None:          # compte supprimé : la session n'est plus valable
                session.clear()
        if g.user is None:
            if _wants_json():
                return jsonify(error="Authentification requise."), 401
            return redirect(f"/login?next={quote(request.full_path.rstrip('?'))}")
        return None


def require_role(*roles):
    """Décorateur : réserve une route aux rôles donnés (403 sinon). À placer sous @bp.route."""
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            if g.user is None or g.user["role"] not in roles:
                return jsonify(error="Accès refusé : droits insuffisants."), 403
            return fn(*args, **kwargs)
        return wrapper
    return decorator
