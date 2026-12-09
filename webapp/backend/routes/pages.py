"""Pages HTML de l'interface (gabarit commun, tableau de bord et pages à venir)."""
from flask import Blueprint, current_app, g, render_template

from ..errors import error_page

from ..services import kibana

bp = Blueprint("pages", __name__)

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


@bp.route("/logs-direct")
def live_page():
    """Logs en direct : flux Kafka par WebSocket, compteurs temps réel, filtres, pause et alertes visuelles."""
    return _page("live.html", "Logs en direct", "live")


@bp.route("/analyses")
def analyses():
    """Tableau de bord Kibana en pleine page (visualisations analytiques)."""
    cfg = current_app.config
    return _page("analyses.html", "Analyses", "analyses",
                 kibana_src=kibana.embed_url(cfg), kibana_open=kibana.open_url(cfg))


@bp.route("/import")
def import_page():
    """Import de fichiers CSV ou JSON : sélecteur de type, glisser-déposer, suivi du statut."""
    return _page("import.html", "Importer des logs", "import")


@bp.route("/recherche")
def search_page():
    """Recherche d'événements : filtres, tableau trié et paginé, détail d'un événement, export CSV."""
    return _page("search.html", "Recherche des logs", "search")


@bp.route("/historique")
def history_page():
    """Historique des recherches : critères, nombre de résultats, bouton pour relancer une recherche."""
    return _page("history.html", "Historique des recherches", "history")


@bp.route("/alertes")
def alerts_page():
    """Gestion des alertes : compteurs, liste filtrable, détail, changement de statut, analyse manuelle."""
    return _page("alerts.html", "Alertes", "alerts", crumbs=["Alertes"])


@bp.route("/regles")
def rules_page():
    """Règles de détection : activation et paramètres (modifiables par l'administrateur uniquement)."""
    return _page("rules.html", "Règles de sécurité", "rules")


@bp.route("/ip-bloquees")
def blocklist_page():
    """Adresses IP bloquées : liste, blocage manuel et déblocage (administrateur uniquement)."""
    if g.user["role"] != "admin":
        return error_page(403)
    return _page("blocklist.html", "IP bloquées", "blocklist")


@bp.route("/profil")
def profile_page():
    """Profil : informations du compte, changement de mot de passe, activité récente, comptes (admin)."""
    return _page("profile.html", "Profil", "profile")


@bp.route("/utilisateurs")
def users_page():
    """Gestion des comptes : liste et création (administrateur uniquement)."""
    if g.user["role"] != "admin":
        return error_page(403)
    return _page("users.html", "Utilisateurs", "users")


@bp.route("/audit")
def audit_page():
    """Journal d'audit : qui a fait quoi et quand, avec filtres et export CSV (administrateur uniquement)."""
    if g.user["role"] != "admin":
        return error_page(403)
    return _page("audit.html", "Journal d'audit", "audit")


@bp.route("/rapports")
def reports_page():
    """Rapport mensuel de conformité, consultable et imprimable (administrateur uniquement)."""
    if g.user["role"] != "admin":
        return error_page(403)
    return _page("reports.html", "Rapport mensuel", "reports")
