"""Intégration de Kibana : retrouve le tableau de bord à afficher dans l'application.

Kibana crée l'identifiant d'un tableau de bord au hasard. Plutôt que de demander de le copier
dans la configuration, l'application interroge l'API de Kibana (réseau Docker) et retient le
premier tableau de bord dont le titre contient ``KIBANA_DASHBOARD_TITLE``. Le résultat est
gardé quelques secondes en mémoire pour ne pas solliciter Kibana à chaque page affichée.
"""
import json
import logging
import time
from urllib.parse import quote, urlencode
from urllib.request import Request, urlopen

log = logging.getLogger(__name__)
_cache = {"at": float("-inf"), "value": None}
TTL = 30            # secondes
# Période affichée par défaut : 5 ans (les logs importés peuvent être anciens), actualisée toutes les 10 secondes.
# Le sélecteur de temps de Kibana reste affiché pour changer la période (show-time-filter).
TIME_RANGE = "(refreshInterval:(pause:!f,value:10000),time:(from:now-5y,to:now))"


def find_dashboard_id(config):
    """Identifiant du tableau de bord Kibana à afficher, ou None (introuvable ou Kibana arrêté)."""
    now = time.monotonic()
    if now - _cache["at"] < TTL:
        return _cache["value"]
    value = None
    try:
        query = urlencode({"type": "dashboard", "search_fields": "title", "per_page": 20,
                           "search": config["KIBANA_DASHBOARD_TITLE"] + "*"})
        with urlopen(Request(f"{config['KIBANA_URL']}/api/saved_objects/_find?{query}",
                             headers={"kbn-xsrf": "true"}), timeout=2) as resp:
            objects = json.load(resp).get("saved_objects", [])
        wanted = config["KIBANA_DASHBOARD_TITLE"].lower()
        for obj in objects:
            if wanted in obj.get("attributes", {}).get("title", "").lower():
                value = obj["id"]
                break
    except Exception as exc:
        log.warning("kibana lookup failed: %s", type(exc).__name__)
    _cache.update(at=now, value=value)
    return value


def embed_url(config):
    """Adresse à placer dans l'iframe, ou None si aucun tableau de bord n'existe encore."""
    dash = find_dashboard_id(config)
    if dash is None:
        return None
    return (f"{config['KIBANA_PUBLIC_URL']}/app/dashboards#/view/{quote(dash)}"
            f"?embed=true&show-time-filter=true&_g={quote(TIME_RANGE)}")


def open_url(config):
    """Adresse pour ouvrir Kibana dans un nouvel onglet (tableau de bord si connu, sinon accueil)."""
    dash = find_dashboard_id(config)
    base = config["KIBANA_PUBLIC_URL"]
    return f"{base}/app/dashboards#/view/{quote(dash)}" if dash else f"{base}/app/dashboards"
