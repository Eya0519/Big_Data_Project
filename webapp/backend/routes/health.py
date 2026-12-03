"""Routes de base : page d'accueil et contrôle d'état des services (/health)."""
import time

from flask import Blueprint, jsonify, redirect

from .. import extensions as ext

bp = Blueprint("health", __name__)

# Un test de connexion par service ; chacun renvoie True si le service répond.
CHECKS = {
    "elasticsearch": lambda: ext.es.ping(),
    "mongodb": lambda: ext.mongo_client.admin.command("ping")["ok"] == 1.0,
    "redis": lambda: ext.rds.ping(),
}


@bp.route("/")
def home():
    """Racine du site : renvoie vers le tableau de bord (qui demande une connexion si besoin)."""
    return redirect("/dashboard")


@bp.route("/health")
def health():
    """Teste chaque service et renvoie son état et sa latence.

    Réponse : 200 « healthy » si tous les services répondent, 503 « degraded » sinon.
    Cette route est aussi utilisée par le health check Docker de l'application.
    """
    services = {}
    for name, fn in CHECKS.items():
        start = time.perf_counter()
        error = None
        try:
            up = bool(fn())
        except Exception as exc:
            up, error = False, type(exc).__name__
        entry = {"status": "up" if up else "down",
                 "latency_ms": round((time.perf_counter() - start) * 1000, 1)}
        if error:
            entry["error"] = error
        services[name] = entry
    healthy = all(s["status"] == "up" for s in services.values())
    return jsonify(status="healthy" if healthy else "degraded", services=services), \
        (200 if healthy else 503)
