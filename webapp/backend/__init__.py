"""Package backend : fabrique de l'application Flask (pattern « application factory »)."""
import logging

from flask import Flask, jsonify, request
from werkzeug.exceptions import RequestEntityTooLarge

from . import extensions
from .config import Config
from .errors import init_errors
from .routes import alerts, api, audit, auth, blocklist, docs, health, pages, reports, search, stream, upload
from .security import init_security
from .services import alerts as alerts_svc
from .services import audit as audit_svc
from .services import auth as auth_svc
from .services import stream as stream_svc
from .services import blocklist as blocklist_svc


def create_app(overrides=None):
    """Crée et configure l'application Flask.

    Étapes : journalisation, chargement de la configuration, vérification de la clé de session,
    connexion à Elasticsearch, MongoDB et Redis (avec un test de connectivité au démarrage),
    création des comptes initiaux, contrôle d'accès global, gestion de l'erreur « fichier trop
    volumineux », puis enregistrement des blueprints (groupes de routes).

    ``overrides`` (tests uniquement) remplace des valeurs de configuration ; avec ``TESTING``,
    aucune connexion réelle n'est ouverte : les tests injectent leurs propres clients.
    """
    logging.basicConfig(level=logging.INFO,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    app = Flask(__name__)
    app.config.from_object(Config)
    app.config.update(overrides or {})
    if not app.config["SECRET_KEY"]:
        raise RuntimeError("SECRET_KEY manquant : définissez-le dans le fichier .env.")
    if not app.config.get("TESTING"):
        extensions.init_clients(app.config)
        extensions.ping_all()
        try:
            auth_svc.seed_users(app.config)
        except Exception as exc:
            logging.getLogger(__name__).warning("user seeding skipped: %s", type(exc).__name__)
        try:
            alerts_svc.ensure_indexes()
            alerts_svc.ensure_rules()
            audit_svc.ensure_indexes()
            blocklist_svc.ensure_indexes()
        except Exception as exc:
            logging.getLogger(__name__).warning("alert setup skipped: %s", type(exc).__name__)
    # Compteur de requêtes en cours (métrique « requêtes actives ») : déclaré avant le contrôle d'accès

    @app.before_request
    def _count_active():
        if not request.path.startswith("/ws/"):
            stream_svc.request_started()

    @app.teardown_request
    def _count_done(_exc):
        if not request.path.startswith("/ws/"):
            stream_svc.request_finished()

    init_security(app)
    init_errors(app)

    @app.errorhandler(RequestEntityTooLarge)
    def too_large(_):
        # Réponse JSON explicite quand un fichier dépasse MAX_CONTENT_LENGTH (100 Mo par défaut).
        limit = app.config["MAX_CONTENT_LENGTH"] // (1024 * 1024)
        return jsonify(error=f"Fichier trop volumineux (limite : {limit} Mo)."), 413

    app.register_blueprint(health.bp)
    app.register_blueprint(auth.bp)
    app.register_blueprint(pages.bp)
    app.register_blueprint(alerts.bp)
    app.register_blueprint(audit.bp)
    app.register_blueprint(reports.bp)
    app.register_blueprint(blocklist.bp)
    app.register_blueprint(stream.bp)
    stream.sock.init_app(app)
    app.register_blueprint(upload.bp)
    app.register_blueprint(search.bp)
    app.register_blueprint(api.bp)
    app.register_blueprint(docs.bp)
    return app
