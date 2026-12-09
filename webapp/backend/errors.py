"""Pages d'erreur : une page HTML lisible pour les pages, du JSON pour l'API."""
from flask import jsonify, render_template

from .security import wants_json

MESSAGES = {
    403: ("Accès refusé", "Votre rôle ne permet pas d'ouvrir cette page."),
    404: ("Page introuvable", "L'adresse demandée n'existe pas ou a été déplacée."),
}


def error_page(status):
    """Réponse d'erreur adaptée au client : JSON pour l'API, page HTML pour le navigateur."""
    title, text = MESSAGES[status]
    if wants_json():
        return jsonify(error=text), status
    return render_template("error.html", status=status, title=title, text=text), status


def init_errors(app):
    """Installe les pages 403 et 404 personnalisées."""
    app.register_error_handler(404, lambda _: error_page(404))
    app.register_error_handler(403, lambda _: error_page(403))
