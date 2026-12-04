"""Pages HTML de l'interface (gabarit commun, tableau de bord et pages à venir)."""
from flask import Blueprint, current_app, g, render_template

from ..services import kibana

bp = Blueprint("pages", __name__)

# Pages de la barre latérale : (adresse, titre, section). Les pages encore vides utilisent
# le gabarit « bientôt » et seront remplacées une par une.
ROLE_LABELS = {"admin": "Administrateur", "analyst": "Analyste"}


def _page(template, title, active, crumbs=None, **ctx):
    """Rend une page avec le gabarit commun (utilisateur, rôle, fil d'Ariane)."""
    role = g.user["role"]
    return render_template(template, title=title, active=active, crumbs=crumbs or [title],
                           user_email=g.user["email"], role_label=ROLE_LABELS.get(role, role),
                           role=role, initial=g.user["email"][:1].upper(), **ctx)


@bp.route("/dashboard")
def dashboard():
    """Tableau de bord : indicateurs, évolution des événements, alertes et derniers événements."""
    cfg = current_app.config
    return _page("dashboard.html", "Tableau de bord", "dashboard",
                 kibana_src=kibana.embed_url(cfg), kibana_open=kibana.open_url(cfg))


@bp.route("/analyses")
def analyses():
    """Tableau de bord Kibana en pleine page (visualisations analytiques)."""
    cfg = current_app.config
    return _page("analyses.html", "Analyses", "analyses",
                 kibana_src=kibana.embed_url(cfg), kibana_open=kibana.open_url(cfg))


def _soon(title, active, text):
    return _page("soon.html", title, active, text=text)


@bp.route("/import")
def import_page():
    """Import de fichiers CSV ou JSON : sélecteur de type, glisser-déposer, suivi du statut."""
    return _page("import.html", "Importer des logs", "import")


@bp.route("/recherche")
def search_page():
    """Recherche d'événements : filtres, tableau trié et paginé, détail d'un événement, export CSV."""
    return _page("search.html", "Recherche des logs", "search")


@bp.route("/alertes")
def alerts_page():
    """Gestion des alertes : compteurs, liste filtrable, détail, changement de statut, analyse manuelle."""
    return _page("alerts.html", "Alertes", "alerts", crumbs=["Alertes"])


@bp.route("/regles")
def rules_page():
    """Règles de détection : activation et paramètres (modifiables par l'administrateur uniquement)."""
    return _page("rules.html", "Règles de sécurité", "rules")


@bp.route("/profil")
def profile_page():
    return _soon("Profil", "profile", "La page de profil arrive à une prochaine étape.")
