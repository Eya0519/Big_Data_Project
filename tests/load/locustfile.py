"""Test de charge Locust : 100 utilisateurs concurrents sur les pages et l'API de SecureLog.

Prérequis : la pile Docker démarrée et un compte analyste. Le compte est lu dans les variables d'environnement
LOAD_EMAIL et LOAD_PASSWORD, ou, à défaut, ANALYST_EMAIL et ANALYST_PASSWORD (fichier .env chargé automatiquement).

Charge normale (100 utilisateurs pendant 2 minutes) :
    locust -f tests/load/locustfile.py --host http://localhost:8000 --headless -u 100 -r 10 -t 2m \
           --csv reports/load --html reports/load.html

Test de stress (montée jusqu'à la rupture : 500 utilisateurs, 25 de plus par seconde) :
    locust -f tests/load/locustfile.py --host http://localhost:8000 --headless -u 500 -r 25 -t 5m \
           --csv reports/stress --html reports/stress.html

Interface web (graphiques en direct) : locust -f tests/load/locustfile.py --host http://localhost:8000
"""
import os
import random
from pathlib import Path

from locust import HttpUser, between, task


def _env(name):
    if name in os.environ:
        return os.environ[name]
    env_file = Path(__file__).resolve().parents[2] / ".env"
    if env_file.exists():
        for line in env_file.read_text(encoding="utf-8").splitlines():
            if line.startswith(name + "="):
                return line.split("=", 1)[1].strip().strip("\"'")
    return None


EMAIL = _env("LOAD_EMAIL") or _env("ANALYST_EMAIL")
PASSWORD = _env("LOAD_PASSWORD") or _env("ANALYST_PASSWORD")
QUERIES = ["", "echec", "admin", "intrusion", "firewall", "auth-service"]
LEVELS = ["", "faible", "moyen", "eleve"]


class Analyst(HttpUser):
    """Un analyste qui se connecte puis consulte le tableau de bord, recherche et traite les alertes."""
    wait_time = between(1, 3)

    def on_start(self):
        if not EMAIL or not PASSWORD:
            raise SystemExit("Définissez LOAD_EMAIL et LOAD_PASSWORD (ou ANALYST_EMAIL et ANALYST_PASSWORD dans .env).")
        with self.client.post("/login", json={"email": EMAIL, "password": PASSWORD}, catch_response=True, name="POST /login") as r:
            if r.status_code != 200:
                r.failure(f"connexion refusée ({r.status_code})")

    @task(5)
    def search(self):
        params = {"q": random.choice(QUERIES), "level": random.choice(LEVELS), "size": 50}
        self.client.get("/search", params={k: v for k, v in params.items() if v}, name="GET /search")

    @task(4)
    def stats(self):
        self.client.get("/api/v1/stats", name="GET /api/v1/stats")

    @task(3)
    def dashboard(self):
        self.client.get("/dashboard", name="GET /dashboard")

    @task(3)
    def alerts(self):
        self.client.get("/api/v1/alerts", params={"size": 20}, name="GET /api/v1/alerts")

    @task(2)
    def files(self):
        self.client.get("/api/v1/files", name="GET /api/v1/files")

    @task(2)
    def notifications(self):
        self.client.get("/api/v1/notifications", name="GET /api/v1/notifications")

    @task(1)
    def health(self):
        self.client.get("/health", name="GET /health")
