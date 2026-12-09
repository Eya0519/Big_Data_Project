"""Authentification : connexion, déconnexion, compte courant et gestion des comptes (admin)."""
import logging
from urllib.parse import urlparse

from flask import Blueprint, g, jsonify, redirect, render_template, request, session
from pymongo.errors import PyMongoError

from ..security import require_role
from ..services import auth as auth_svc
from ..services import blocklist

log = logging.getLogger(__name__)
bp = Blueprint("auth", __name__)


def _safe_next(value):
    """N'autorise qu'une redirection vers une page du site (évite la redirection vers un site externe)."""
    if value and value.startswith("/") and not value.startswith("//") and "\\" not in value \
            and not urlparse(value).netloc:
        return value
    return "/"


def _login_failed(message, status, email, next_url):
    """Réponse d'échec de connexion : JSON pour l'API, page de connexion pour un navigateur."""
    if request.is_json:
        return jsonify(error=message), status
    return render_template("login.html", error=message, email=email, next_url=next_url), status


@bp.route("/login", methods=["GET", "POST"])
def login():
    """Affiche le formulaire (GET) ou ouvre une session (POST : champs email et password).

    Le message d'erreur est identique pour un e-mail inconnu et un mauvais mot de passe.
    Après 5 échecs consécutifs depuis la même IP pour la même adresse, la connexion est
    refusée (429) pendant 15 minutes.
    """
    if request.method == "GET":
        if session.get("uid"):
            return redirect(_safe_next(request.args.get("next")))
        return render_template("login.html", error=None, email="",
                               next_url=_safe_next(request.args.get("next")))

    data = request.get_json(silent=True) or {} if request.is_json else request.form
    email = (data.get("email") or "").strip()
    password = data.get("password") or ""
    next_url = _safe_next(data.get("next") if not request.is_json else request.args.get("next"))
    ip = request.remote_addr

    if auth_svc.is_locked(ip, email):
        auth_svc.audit("login_locked", email, ip)
        return _login_failed("Trop de tentatives. Réessayez dans 15 minutes.", 429, email, next_url)
    try:
        user = auth_svc.verify_credentials(email, password)
    except PyMongoError:
        log.exception("login lookup failed")
        return _login_failed("Service momentanément indisponible.", 503, email, next_url)
    if user is None:
        auth_svc.register_failure(ip, email)
        auth_svc.audit("login_failure", email, ip)
        blocklist.record_login_failure(ip)      # au 5e échec depuis cette IP, elle est bloquée
        return _login_failed("Identifiants invalides.", 401, email, next_url)

    auth_svc.clear_failures(ip, email)
    blocklist.clear_failures(ip)
    session.clear()                      # nouvelle session à chaque connexion
    session["uid"] = str(user["_id"])
    session.permanent = True
    auth_svc.audit("login_success", email, ip, role=user["role"])
    if request.is_json:
        return jsonify(user=auth_svc.public(user))
    return redirect(next_url)


@bp.route("/logout", methods=["POST"])
def logout():
    """Ferme la session (POST uniquement, pour qu'un lien externe ne puisse pas déconnecter)."""
    if g.user is not None:
        auth_svc.audit("logout", g.user["email"], request.remote_addr)
    session.clear()
    if request.is_json or request.accept_mimetypes.best == "application/json":
        return jsonify(message="Déconnecté.")
    return redirect("/login")


@bp.route("/api/v1/me")
def me():
    """Compte actuellement connecté (e-mail et rôle)."""
    return jsonify(auth_svc.public(g.user))


@bp.route("/api/v1/me/password", methods=["POST"])
def change_password():
    """Change le mot de passe du compte connecté (JSON : current_password, new_password).

    Le mot de passe actuel est exigé. Les erreurs répétées sont comptées comme des échecs de
    connexion : après 5 essais, la route répond 429 pendant 15 minutes.
    """
    data = request.get_json(silent=True) or {}
    email, ip = g.user["email"], request.remote_addr
    if auth_svc.is_locked(ip, email):
        auth_svc.audit("login_locked", email, ip)
        return jsonify(error="Trop de tentatives. Réessayez dans 15 minutes."), 429
    try:
        auth_svc.change_password(g.user, data.get("current_password"), data.get("new_password"))
    except ValueError as exc:
        if "actuel est incorrect" in str(exc):
            auth_svc.register_failure(ip, email)
        return jsonify(error=str(exc)), 400
    except PyMongoError:
        log.exception("password change failed")
        return jsonify(error="Service momentanément indisponible."), 503
    auth_svc.clear_failures(ip, email)
    uid = session["uid"]
    session.clear()                      # nouvelle session après un changement de mot de passe
    session["uid"] = uid
    session.permanent = True
    auth_svc.audit("password_changed", email, ip)
    return jsonify(message="Mot de passe modifié.")


@bp.route("/api/v1/me/activity")
def my_activity():
    """Les 10 derniers événements du journal d'audit liés au compte connecté."""
    try:
        return jsonify(events=auth_svc.recent_activity(g.user["email"]))
    except PyMongoError:
        log.exception("activity lookup failed")
        return jsonify(error="Service momentanément indisponible."), 503


@bp.route("/api/v1/users")
@require_role("admin")
def list_users():
    """Liste des comptes. Réservé aux administrateurs."""
    try:
        return jsonify(users=auth_svc.list_users())
    except PyMongoError:
        log.exception("user listing failed")
        return jsonify(error="Service momentanément indisponible."), 503


@bp.route("/api/v1/users", methods=["POST"])
@require_role("admin")
def create_user():
    """Crée un compte (JSON : email, password, role). Réservé aux administrateurs."""
    data = request.get_json(silent=True) or {}
    try:
        user = auth_svc.create_user(data.get("email"), data.get("password"), data.get("role"))
    except ValueError as exc:
        status = 409 if "existe déjà" in str(exc) else 400
        return jsonify(error=str(exc)), status
    except PyMongoError:
        log.exception("user creation failed")
        return jsonify(error="Service momentanément indisponible."), 503
    auth_svc.audit("user_created", g.user["email"], request.remote_addr, target=user["email"],
                   role=user["role"])
    return jsonify(user=auth_svc.public(user)), 201
