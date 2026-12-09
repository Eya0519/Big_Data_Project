"""Blocage d'adresses IP : liste des IP refusées par l'application (cas d'usage du scénario C).

Une IP est bloquée de trois façons :

* ``login``  : 5 échecs de connexion (comptes quelconques) depuis la même IP en 15 minutes sur l'application ;
* ``alert``  : le moteur d'alertes crée une alerte « tentatives de connexion répétées » pour cette IP (logs importés) ;
* ``manual`` : un administrateur la bloque depuis la page « IP bloquées ».

Tant qu'une IP est bloquée, toute requête qu'elle envoie reçoit une erreur 403. Le blocage expire seul après
``BLOCK_MINUTES`` (60 par défaut) ; un administrateur peut le lever à tout moment. Pour ne jamais s'enfermer dehors,
les adresses locales (127.x, ::1), celles listées dans ``TRUSTED_IPS`` et, sauf si ``BLOCK_PRIVATE_IPS=true``, les
adresses privées (réseau Docker, réseau local) ne sont jamais bloquées automatiquement. Chaque blocage et chaque
déblocage est tracé dans le journal d'audit et notifié sur les canaux configurés.
"""
import ipaddress
import logging
from datetime import datetime, timedelta, timezone

from pymongo import ASCENDING, DESCENDING
from pymongo.errors import PyMongoError

from .. import extensions as ext
from ..config import Config
from . import auth
from . import notify

log = logging.getLogger(__name__)

SOURCES = {"login": "Échecs de connexion", "alert": "Alerte du moteur", "manual": "Blocage manuel"}
FAIL_WINDOW_SECONDS = 15 * 60
CACHE_SECONDS = 15
AUDIT_THROTTLE_SECONDS = 300
MAX_MINUTES = 365 * 24 * 60
MAX_REASON = 200


class BlockError(ValueError):
    """Requête invalide (la route répond alors 400)."""


def _now():
    return datetime.now(timezone.utc)


def parse_ip(value):
    """Adresse IP normalisée (texte) ; ``BlockError`` si elle n'est pas valide."""
    try:
        return str(ipaddress.ip_address((value or "").strip()))
    except ValueError:
        raise BlockError("« ip » doit être une adresse IP valide (IPv4 ou IPv6).")


def _trusted():
    out = set()
    for part in (Config.TRUSTED_IPS or "").split(","):
        part = part.strip()
        if part:
            try:
                out.add(str(ipaddress.ip_address(part)))
            except ValueError:
                log.warning("TRUSTED_IPS: valeur ignorée")
    return out


def protected_reason(ip, automatic=True):
    """Pourquoi cette IP ne doit pas être bloquée (texte), ou ``None`` si elle peut l'être."""
    addr = ipaddress.ip_address(ip)
    if addr.is_loopback or addr.is_unspecified or addr.is_link_local or addr.is_multicast:
        return "adresse locale"
    if ip in _trusted():
        return "adresse de confiance (TRUSTED_IPS)"
    if automatic and addr.is_private and not Config.BLOCK_PRIVATE_IPS:
        return "adresse privée (réseau local ou Docker)"
    return None


def ensure_indexes():
    ext.db.blocked_ips.create_index([("ip", ASCENDING)], unique=True)
    ext.db.blocked_ips.create_index([("created_at", DESCENDING)])


# --------------------------------------------------------------------------- lecture
def _is_active(doc, now=None):
    if not doc or not doc.get("active"):
        return False
    until = doc.get("expires_at")
    return until is None or until > (now or _now()).isoformat()


def is_blocked(ip):
    """Vrai si cette IP est bloquée. Utilise un petit cache Redis ; en cas de panne, laisse passer (jamais d'enfermement)."""
    if not ip:
        return False
    key = f"blk:{ip}"
    try:
        cached = ext.rds.get(key)
        if cached is not None:
            return cached == "1"
    except Exception:
        pass
    try:
        blocked = _is_active(ext.db.blocked_ips.find_one({"ip": ip}))
    except PyMongoError:
        return False
    try:
        ext.rds.set(key, "1" if blocked else "0", ex=CACHE_SECONDS)
    except Exception:
        pass
    return blocked


def note_blocked_request(ip, path):
    """Compte une requête refusée ; ne journalise qu'une fois toutes les 5 minutes par IP (évite d'inonder l'audit)."""
    try:
        ext.db.blocked_ips.update_one({"ip": ip}, {"$inc": {"hits": 1}, "$set": {"last_hit": _now().isoformat()}})
        if ext.rds.set(f"blk:audit:{ip}", "1", nx=True, ex=AUDIT_THROTTLE_SECONDS):
            auth.audit("request_blocked", None, ip, path=path[:120])
    except Exception:
        log.warning("blocked request not recorded")


def serialize(doc, now=None):
    return {"ip": doc["ip"], "reason": doc.get("reason") or "", "source": doc.get("source"),
            "source_label": SOURCES.get(doc.get("source"), doc.get("source")), "active": _is_active(doc, now),
            "created_at": doc.get("created_at"), "created_by": doc.get("created_by"),
            "expires_at": doc.get("expires_at"), "hits": doc.get("hits", 0), "last_hit": doc.get("last_hit"),
            "released_at": doc.get("released_at"), "released_by": doc.get("released_by")}


def list_blocks(active_only=False, limit=200):
    """Liste des IP (actives d'abord, puis les plus récentes) et compteurs pour la page d'administration."""
    now = _now()
    docs = [serialize(d, now) for d in ext.db.blocked_ips.find().sort("created_at", -1).limit(1000)]
    active = [d for d in docs if d["active"]]
    rows = active if active_only else active + [d for d in docs if not d["active"]]
    return {"blocked": rows[:limit], "active": len(active), "total": len(docs),
            "auto": sum(1 for d in active if d["source"] != "manual"),
            "threshold": Config.BLOCK_THRESHOLD, "default_minutes": Config.BLOCK_MINUTES}


def active_count():
    return sum(1 for d in ext.db.blocked_ips.find({"active": True}) if _is_active(d))


# --------------------------------------------------------------------------- écriture
def block(ip, reason, source, by=None, minutes=None, requester_ip=None):
    """Bloque une IP. Renvoie ``(entrée, créée)`` ; ``créée`` est faux si elle était déjà bloquée.

    ``minutes`` vaut ``BLOCK_MINUTES`` par défaut ; 0 pour un blocage manuel sans fin. Lève ``BlockError`` si l'IP est
    protégée (adresse locale, de confiance, ou la vôtre pour un blocage manuel).
    """
    ip = parse_ip(ip)
    if source not in SOURCES:
        raise BlockError("Source de blocage inconnue.")
    why = protected_reason(ip, automatic=source != "manual")
    if why:
        raise BlockError(f"Cette adresse ne peut pas être bloquée : {why}.")
    if source == "manual" and requester_ip and ip == requester_ip:
        raise BlockError("Vous ne pouvez pas bloquer votre propre adresse IP.")
    if minutes is None:
        minutes = Config.BLOCK_MINUTES
    if isinstance(minutes, bool) or not isinstance(minutes, int) or not 0 <= minutes <= MAX_MINUTES or (minutes == 0 and source != "manual"):
        raise BlockError(f"« minutes » doit être un entier entre {0 if source == 'manual' else 1} et {MAX_MINUTES}.")
    reason = (reason or "").strip()[:MAX_REASON] or SOURCES[source]
    now = _now()
    existing = ext.db.blocked_ips.find_one({"ip": ip})
    if _is_active(existing, now):
        return serialize(existing, now), False
    doc = {"ip": ip, "reason": reason, "source": source, "active": True, "created_at": now.isoformat(),
           "created_by": by or source, "expires_at": (now + timedelta(minutes=minutes)).isoformat() if minutes else None,
           "hits": 0, "released_at": None, "released_by": None}
    ext.db.blocked_ips.update_one({"ip": ip}, {"$set": doc}, upsert=True)
    _cache(ip, True)
    auth.audit("ip_blocked", by, ip, source=source, reason=reason, minutes=minutes or "illimité")
    _notify(doc, blocked=True)
    return serialize(doc, now), True


def unblock(ip, by):
    """Lève le blocage d'une IP. Renvoie ``False`` si elle n'était pas bloquée."""
    ip = parse_ip(ip)
    now = _now()
    doc = ext.db.blocked_ips.find_one({"ip": ip})
    if not _is_active(doc, now):
        return False
    ext.db.blocked_ips.update_one({"ip": ip}, {"$set": {"active": False, "released_at": now.isoformat(), "released_by": by}})
    clear_failures(ip)
    _cache(ip, False)
    auth.audit("ip_unblocked", by, ip)
    _notify({**doc, "released_by": by}, blocked=False)
    return True


def _cache(ip, blocked):
    try:
        ext.rds.set(f"blk:{ip}", "1" if blocked else "0", ex=CACHE_SECONDS)
    except Exception:
        pass


# --------------------------------------------------------------------------- échecs de connexion
def record_login_failure(ip):
    """Compte un échec de connexion de cette IP ; la bloque au seuil. Renvoie l'entrée créée, sinon ``None``."""
    try:
        parse_ip(ip)
        key = f"blk:fail:{ip}"
        count = ext.rds.incr(key)
        if count == 1:
            ext.rds.expire(key, FAIL_WINDOW_SECONDS)
        if count >= Config.BLOCK_THRESHOLD:
            entry, created = block(ip, f"{count} échecs de connexion en {FAIL_WINDOW_SECONDS // 60} min", "login")
            return entry if created else None
    except (BlockError, ValueError):
        return None
    except Exception:
        log.warning("login failure counter unavailable")
    return None


def clear_failures(ip):
    try:
        ext.rds.delete(f"blk:fail:{ip}")
    except Exception:
        pass


def block_from_alert(alert):
    """Bloque l'IP d'une alerte « tentatives répétées » (appelé par le moteur d'alertes). Ne lève jamais."""
    ip = alert.get("ip")
    if not ip:
        return None
    try:
        entry, created = block(ip, f"{alert.get('count', '?')} échecs de connexion détectés dans les logs", "alert")
        return entry if created else None
    except BlockError:
        return None
    except Exception:
        log.warning("alert block failed")
        return None


# --------------------------------------------------------------------------- notifications
def _notify(doc, blocked):
    """Prévient Discord et le webhook générique (jamais bloquant, erreurs journalisées)."""
    try:
        if notify.configured():
            notify.send(notify.block_payload(doc, blocked))
        if notify.generic_configured():
            notify.send_generic(notify.block_generic(doc, blocked))
    except notify.NotifyError as exc:
        log.warning("block notification not sent: %s", exc)
    except Exception:
        log.warning("block notification failed")
