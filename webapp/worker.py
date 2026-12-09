"""Worker d'alertes : lance l'analyse des règles à intervalle régulier, indépendamment de l'application web.

Démarré par le service ``alert-worker`` de docker-compose (même image que l'application). Il utilise les mêmes
règles et le même verrou Redis que le bouton « Analyser maintenant » : deux analyses ne se chevauchent jamais.
Un échec (Elasticsearch indisponible, par exemple) est journalisé et n'arrête pas le worker.
"""
import logging
import signal
import threading
import time

from backend import create_app
from backend.config import Config
from backend.services import alerts

log = logging.getLogger("alert-worker")
stop = threading.Event()


def run_once():
    """Une analyse ; renvoie le résumé, ou ``None`` si une autre analyse était déjà en cours ou a échoué."""
    try:
        summary = alerts.analyze()
    except Exception as exc:
        log.exception("analysis failed")
        alerts.record_worker_run(error=type(exc).__name__)
        return None
    if summary is None:
        log.info("analysis already running elsewhere, skipped")
        return None
    alerts.record_worker_run(summary)
    log.info("analysis done: %s", summary)
    return summary


def main():
    app = create_app()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    log.info("worker started, interval %ss", Config.ALERT_INTERVAL_SECONDS)
    while not stop.is_set():
        started = time.monotonic()
        with app.app_context():
            run_once()
        stop.wait(max(1.0, Config.ALERT_INTERVAL_SECONDS - (time.monotonic() - started)))
    log.info("worker stopped")


if __name__ == "__main__":
    main()
