"""Pages HTML de l'interface (gabarit commun, tableau de bord et pages à venir)."""
from flask import Blueprint, g, render_template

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
    return _page("dashboard.html", "Tableau de bord", "dashboard")


def _soon(title, active, text):
    return _page("soon.html", title, active, text=text)


@bp.route("/import")
def import_page():
    return _soon("Importer des logs", "import", "L'import de fichiers CSV et JSON arrive à la prochaine étape.")


@bp.route("/recherche")
def search_page():
    return _soon("Recherche des logs", "search", "La recherche avec filtres arrive à une prochaine étape.")


@bp.route("/alertes")
def alerts_page():
    return _soon("Alertes", "alerts", "Le moteur d'alertes arrive à une prochaine étape.")


@bp.route("/regles")
def rules_page():
    return _soon("Règles de sécurité", "rules", "La gestion des règles arrive à une prochaine étape.")


@bp.route("/profil")
def profile_page():
    return _soon("Profil", "profile", "La page de profil arrive à une prochaine étape.")
