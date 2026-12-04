"""Configuration de l'application.

Toutes les valeurs viennent de variables d'environnement (définies dans docker-compose.yml
et dans le fichier .env), avec une valeur par défaut adaptée au réseau Docker du projet.
Aucun mot de passe n'est écrit dans le code.
"""
import os


class Config:
    # Adresses et identifiants des services (fournis par docker-compose.yml)
    ES_HOST = os.environ.get("ES_HOST", "http://elasticsearch:9200")
    MONGO_URI = os.environ.get("MONGO_URI", "mongodb://mongo:27017")
    MONGO_DB = os.environ.get("MONGO_DB", "security_monitor")
    REDIS_HOST = os.environ.get("REDIS_HOST", "redis")
    REDIS_PASSWORD = os.environ.get("REDIS_PASSWORD")

    # Dossier partagé avec Logstash : les fichiers validés y sont déposés (data/csv et data/json)
    UPLOAD_DIR = os.environ.get("UPLOAD_DIR", "/data")
    # Taille maximale d'un import, convertie de Mo en octets (réglage de Flask)
    MAX_CONTENT_LENGTH = int(os.environ.get("MAX_UPLOAD_MB", "100")) * 1024 * 1024

    # Durée de vie (secondes) des recherches mises en cache dans Redis
    SEARCH_CACHE_TTL = int(os.environ.get("SEARCH_CACHE_TTL", "60"))
    # Motif couvrant tous les index mensuels (security_logs-AAAA.MM)
    ES_INDEX = "security_logs*"

    # --- Authentification ---------------------------------------------------------------
    # Clé qui signe le cookie de session : obligatoire, à définir dans .env (jamais dans le code)
    SECRET_KEY = os.environ.get("SECRET_KEY", "")
    SESSION_COOKIE_HTTPONLY = True      # le cookie n'est pas lisible par JavaScript
    SESSION_COOKIE_SAMESITE = "Lax"     # le cookie n'est pas envoyé par les sites tiers (limite le CSRF)
    PERMANENT_SESSION_LIFETIME = int(os.environ.get("SESSION_HOURS", "8")) * 3600
    # Comptes créés au premier démarrage (si absents) : un administrateur et un analyste
    ADMIN_EMAIL = os.environ.get("ADMIN_EMAIL", "")
    ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "")
    ANALYST_EMAIL = os.environ.get("ANALYST_EMAIL", "")
    ANALYST_PASSWORD = os.environ.get("ANALYST_PASSWORD", "")

    # --- Kibana (analyses intégrées au tableau de bord) ---------------------------------
    # Adresse de Kibana vue depuis le conteneur de l'application (réseau Docker)
    KIBANA_URL = os.environ.get("KIBANA_URL", "http://kibana:5601")
    # Adresse de Kibana vue depuis le navigateur (le port est publié sur localhost uniquement)
    KIBANA_PUBLIC_URL = os.environ.get("KIBANA_PUBLIC_URL", "http://localhost:5601")
    # Le tableau de bord Kibana affiché est celui dont le titre contient ce texte
    KIBANA_DASHBOARD_TITLE = os.environ.get("KIBANA_DASHBOARD_TITLE", "SecureLog")
