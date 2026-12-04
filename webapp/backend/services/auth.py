"""Comptes utilisateurs, mots de passe, verrouillage des connexions et journal d'audit.

Les mots de passe ne sont jamais stockés en clair : seul leur hachage (scrypt, via Werkzeug)
est enregistré dans la collection MongoDB ``users``. Les connexions réussies, échouées et les
déconnexions sont tracées dans la collection ``audit_events`` (exigence de traçabilité RM-04).
"""
import logging
import re
from datetime import datetime, timezone

from bson import ObjectId
from bson.errors import InvalidId
from pymongo.errors import DuplicateKeyError, PyMongoError
from werkzeug.security import check_password_hash, generate_password_hash

from .. import extensions as ext

log = logging.getLogger(__name__)

ROLES = ("admin", "analyst")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
MIN_PASSWORD = 8
MAX_ATTEMPTS = 5          # échecs consécutifs autorisés avant verrouillage
LOCK_SECONDS = 15 * 60    # durée du verrouillage (et de la mémoire des échecs)

# Hachage factice : comparé quand l'e-mail n'existe pas, pour que le temps de réponse
# ne révèle pas si un compte existe.
_DUMMY_HASH = generate_password_hash("mot-de-passe-factice")


def normalize_email(email):
    """Met l'adresse en minuscules et supprime les espaces autour."""
    return (email or "").strip().lower()


def ensure_indexes():
    """Garantit l'unicité de l'e-mail (un seul compte par adresse)."""
    ext.db.users.create_index("email", unique=True)


def public(user):
    """Version d'un compte sans le hachage du mot de passe, prête à être renvoyée par l'API."""
    return {"id": str(user["_id"]), "email": user["email"], "role": user["role"],
            "created_at": user.get("created_at"),
            "credentials_changed_at": user.get("password_changed_at")}


def create_user(email, password, role):
    """Crée un compte. Lève ``ValueError`` (message affichable) si les données sont invalides."""
    email = normalize_email(email)
    if not EMAIL_RE.match(email):
        raise ValueError("Adresse e-mail invalide.")
    if not isinstance(password, str) or len(password) < MIN_PASSWORD:
        raise ValueError(f"Le mot de passe doit contenir au moins {MIN_PASSWORD} caractères.")
    if role not in ROLES:
        raise ValueError("Rôle invalide (admin ou analyst).")
    doc = {"email": email, "password_hash": generate_password_hash(password), "role": role,
           "created_at": datetime.now(timezone.utc).isoformat()}
    try:
        doc["_id"] = ext.db.users.insert_one(doc).inserted_id
    except DuplicateKeyError:
        raise ValueError("Un compte existe déjà avec cette adresse e-mail.")
    return doc


def find_by_id(uid):
    """Retourne le compte correspondant à l'identifiant de session, ou None."""
    try:
        return ext.db.users.find_one({"_id": ObjectId(uid)})
    except (InvalidId, TypeError):
        return None


def verify_credentials(email, password):
    """Retourne le compte si l'e-mail et le mot de passe sont corrects, sinon None."""
    user = ext.db.users.find_one({"email": normalize_email(email)})
    if user is None:
        check_password_hash(_DUMMY_HASH, password or "")  # même durée qu'un vrai test
        return None
    if check_password_hash(user["password_hash"], password or ""):
        return user
    return None


def change_password(user, current, new):
    """Change le mot de passe d'un compte. Lève ``ValueError`` (message affichable) si la demande est invalide."""
    if not check_password_hash(user["password_hash"], current or ""):
        raise ValueError("Le mot de passe actuel est incorrect.")
    if not isinstance(new, str) or len(new) < MIN_PASSWORD:
        raise ValueError(f"Le nouveau mot de passe doit contenir au moins {MIN_PASSWORD} caractères.")
    if new == current:
        raise ValueError("Le nouveau mot de passe doit être différent de l'actuel.")
    ext.db.users.update_one(
        {"_id": user["_id"]},
        {"$set": {"password_hash": generate_password_hash(new),
                  "password_changed_at": datetime.now(timezone.utc).isoformat()}})


def recent_activity(email, limit=10):
    """Derniers événements du journal d'audit concernant cette adresse (connexions, exports, etc.)."""
    cursor = ext.db.audit_events.find({"email": normalize_email(email)}).sort("ts", -1).limit(limit)
    return [{"ts": e["ts"], "event": e["event"], "ip": e.get("ip")} for e in cursor]


def list_users():
    """Liste des comptes (sans mot de passe), du plus ancien au plus récent."""
    return [public(u) for u in ext.db.users.find().sort("created_at", 1)]


def seed_users(cfg):
    """Crée l'administrateur et l'analyste définis dans la configuration, s'ils n'existent pas.

    Un compte existant n'est jamais modifié : changer le mot de passe dans .env n'écrase pas
    celui qui est déjà enregistré.
    """
    ensure_indexes()
    for role, email, password in (("admin", cfg.get("ADMIN_EMAIL"), cfg.get("ADMIN_PASSWORD")),
                                  ("analyst", cfg.get("ANALYST_EMAIL"), cfg.get("ANALYST_PASSWORD"))):
        if not email or not password:
            log.warning("%s account not configured, skipped", role)
            continue
        if ext.db.users.find_one({"email": normalize_email(email)}):
            continue
        try:
            create_user(email, password, role)
            log.info("%s account created", role)
        except ValueError as exc:
            log.warning("%s account not created: %s", role, exc)


# --- Verrouillage après des échecs répétés (compteur dans Redis) --------------------------

def _fail_key(ip, email):
    return f"login_fail:{ip}:{normalize_email(email)}"


def is_locked(ip, email):
    """Vrai si cette IP a atteint la limite d'échecs pour cette adresse. Sans Redis : jamais verrouillé."""
    try:
        return int(ext.rds.get(_fail_key(ip, email)) or 0) >= MAX_ATTEMPTS
    except Exception:
        return False


def register_failure(ip, email):
    """Compte un échec de connexion ; le compteur expire au bout de LOCK_SECONDS."""
    try:
        key = _fail_key(ip, email)
        if ext.rds.incr(key) == 1:
            ext.rds.expire(key, LOCK_SECONDS)
    except Exception:
        log.warning("login failure counter unavailable")


def clear_failures(ip, email):
    """Remet le compteur à zéro après une connexion réussie."""
    try:
        ext.rds.delete(_fail_key(ip, email))
    except Exception:
        pass


# --- Journal d'audit ---------------------------------------------------------------------

def audit(event, email, ip, **extra):
    """Enregistre un événement dans ``audit_events`` sans jamais faire échouer la requête."""
    try:
        ext.db.audit_events.insert_one({
            "ts": datetime.now(timezone.utc).isoformat(), "event": event,
            "email": normalize_email(email), "ip": ip, **extra})
    except PyMongoError:
        log.warning("audit event not recorded: %s", event)
