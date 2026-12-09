"""Notifications externes : envoi des alertes par webhook (HTTP POST d'un message JSON).

Deux canaux, indépendants et facultatifs :

* ``discord`` : un message mis en forme dans un salon Discord (``DISCORD_WEBHOOK_URL``) ;
* ``webhook`` : un JSON simple et stable envoyé à l'adresse de votre choix (``ALERT_WEBHOOK_URL``), signé en
  HMAC-SHA256 si ``ALERT_WEBHOOK_SECRET`` est défini (en-tête ``X-SecureLog-Signature``).

Les adresses sont des secrets : elles se définissent dans le fichier ``.env``, ne sont jamais écrites dans le
code, jamais renvoyées par l'API et jamais journalisées. Sans adresse, le canal est simplement désactivé et le
reste de l'application fonctionne normalement. Les notifications dans l'application (cloche) sont dans ``inbox``.
"""
import hashlib
import hmac
import json
import logging
import urllib.error
import urllib.request
from urllib.parse import urlparse

from ..config import Config

log = logging.getLogger(__name__)

ALLOWED_HOSTS = {"discord.com", "discordapp.com", "ptb.discord.com", "canary.discord.com"}
COLORS = {"critique": 0xDC2626, "elevee": 0xF97316, "moyenne": 0xEAB308, "faible": 0x3B82F6}
LABELS = {"critique": "Critique", "elevee": "Élevée", "moyenne": "Moyenne", "faible": "Faible"}
TIMEOUT_SECONDS = 5


class NotifyError(RuntimeError):
    """Échec d'envoi (message sans donnée sensible, destiné à l'utilisateur ou au journal)."""


def webhook_url():
    return (Config.DISCORD_WEBHOOK_URL or "").strip()


def configured():
    return bool(webhook_url())


def _valid(url):
    parts = urlparse(url)
    return parts.scheme == "https" and parts.hostname in ALLOWED_HOSTS and parts.path.startswith("/api/webhooks/")


def dumps(payload):
    """JSON compact et trié : le même texte sert à l'envoi et à la signature."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _post(url, payload, headers=None):
    """Envoie le JSON au webhook (séparé pour pouvoir être remplacé dans les tests)."""
    req = urllib.request.Request(url, data=dumps(payload).encode("utf-8"), method="POST",
                                 headers={"Content-Type": "application/json", "User-Agent": "SecureLog/1.0", **(headers or {})})
    with urllib.request.urlopen(req, timeout=TIMEOUT_SECONDS) as resp:    # noqa: S310 (adresse fixée par l'administrateur)
        return resp.status


def _deliver(name, url, payload, headers=None):
    try:
        if headers:
            _post(url, payload, headers)
        else:
            _post(url, payload)
    except urllib.error.HTTPError as exc:
        raise NotifyError(f"{name} a refusé le message (code {exc.code}).") from None
    except Exception as exc:
        raise NotifyError(f"{name} injoignable ({type(exc).__name__}).") from None


def send(payload):
    url = webhook_url()
    if not url:
        raise NotifyError("Aucun webhook Discord configuré (variable DISCORD_WEBHOOK_URL).")
    if not _valid(url):
        raise NotifyError("L'adresse du webhook Discord n'est pas valide (https://discord.com/api/webhooks/…).")
    payload = {**payload, "allowed_mentions": {"parse": []}}          # aucun @everyone / @rôle possible
    _deliver("Discord", url, payload)


# --------------------------------------------------------------------------- webhook générique
def generic_url():
    return (Config.ALERT_WEBHOOK_URL or "").strip()


def generic_configured():
    return bool(generic_url())


def _valid_generic(url):
    parts = urlparse(url)
    return parts.scheme in ("http", "https") and bool(parts.hostname)


def signature(body, secret):
    return "sha256=" + hmac.new(secret.encode("utf-8"), body.encode("utf-8"), hashlib.sha256).hexdigest()


def send_generic(payload):
    url = generic_url()
    if not url:
        raise NotifyError("Aucun webhook générique configuré (variable ALERT_WEBHOOK_URL).")
    if not _valid_generic(url):
        raise NotifyError("L'adresse du webhook générique n'est pas valide (http:// ou https://).")
    secret = Config.ALERT_WEBHOOK_SECRET
    headers = {"X-SecureLog-Signature": signature(dumps(payload), secret)} if secret else None
    _deliver("Le webhook", url, payload, headers)


def generic_payload(alert, rule_label, reminder=False):
    """JSON envoyé au webhook générique : champs simples, stables, sans mise en forme."""
    return {"event": "alert.reminder" if reminder else "alert.created", "rule": alert.get("rule"), "rule_label": rule_label,
            "severity": alert["severity"], "ip": alert.get("ip"), "country": alert.get("country"),
            "count": alert.get("count"), "users": alert.get("users") or [], "description": alert.get("description"),
            "first_seen": alert.get("first_seen"), "last_seen": alert.get("last_seen")}


def _clip(text, n):
    text = str(text or "–")
    return text if len(text) <= n else text[: n - 1] + "…"


def alert_payload(alert, rule_label, reminder=False):
    """Message Discord (un « embed » coloré selon la gravité) décrivant une alerte."""
    fields = [{"name": "Gravité", "value": LABELS.get(alert["severity"], alert["severity"]), "inline": True},
              {"name": "Adresse IP", "value": _clip(alert.get("ip"), 60), "inline": True},
              {"name": "Événements", "value": str(alert.get("count", "–")), "inline": True}]
    if alert.get("country"):
        fields.append({"name": "Pays", "value": _clip(alert["country"], 60), "inline": True})
    if alert.get("users"):
        fields.append({"name": "Comptes visés", "value": _clip(", ".join(alert["users"]), 200), "inline": True})
    title = ("Rappel : " if reminder else "Nouvelle alerte : ") + _clip(rule_label, 200)
    return {"username": "SecureLog", "embeds": [{
        "title": title, "description": _clip(alert.get("description"), 1000),
        "color": COLORS.get(alert["severity"], 0x6B7280), "fields": fields,
        "footer": {"text": "SecureLog · à traiter dans la page Alertes"}}]}


def send_alert(alert, rule_label, reminder=False):
    send(alert_payload(alert, rule_label, reminder))


def send_alert_generic(alert, rule_label, reminder=False):
    send_generic(generic_payload(alert, rule_label, reminder))


def block_payload(entry, blocked=True):
    """Message Discord annonçant le blocage (ou le déblocage) d'une adresse IP."""
    title = "Adresse IP bloquée" if blocked else "Adresse IP débloquée"
    fields = [{"name": "Adresse IP", "value": _clip(entry.get("ip"), 60), "inline": True},
              {"name": "Origine", "value": _clip(entry.get("source") if blocked else entry.get("released_by"), 60), "inline": True}]
    if blocked:
        fields.append({"name": "Fin du blocage", "value": _clip(entry.get("expires_at") or "illimité", 60), "inline": True})
    return {"username": "SecureLog", "embeds": [{
        "title": title, "description": _clip(entry.get("reason") if blocked else "Le blocage a été levé par un administrateur.", 500),
        "color": 0xDC2626 if blocked else 0x16A34A, "fields": fields,
        "footer": {"text": "SecureLog · page IP bloquées"}}]}


def block_generic(entry, blocked=True):
    """JSON du webhook générique pour un blocage ou un déblocage d'IP."""
    return {"event": "ip.blocked" if blocked else "ip.unblocked", "ip": entry.get("ip"), "source": entry.get("source"),
            "reason": entry.get("reason"), "expires_at": entry.get("expires_at"), "by": entry.get("created_by") if blocked else entry.get("released_by")}


def send_test():
    send({"username": "SecureLog", "embeds": [{
        "title": "Message de test", "color": 0x3B82F6,
        "description": "Les notifications SecureLog arrivent bien dans ce salon."}]})


def send_test_generic():
    send_generic({"event": "test", "message": "Les notifications SecureLog arrivent bien à cette adresse."})


# Canaux externes : nom, test de configuration, envoi d'une alerte, champs d'état mémorisés sur l'alerte.
CHANNELS = {
    "discord": {"configured": configured, "send": send_alert, "test": send_test,
                "at": "notified_at", "count": "notified_count"},
    "webhook": {"configured": generic_configured, "send": send_alert_generic, "test": send_test_generic,
                "at": "hook_at", "count": "hook_count"},
}
