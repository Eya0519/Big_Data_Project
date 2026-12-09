"""Streaming : ingestion d'événements dans Kafka, état du flux, métriques et WebSocket « logs en direct »."""
import json
import logging
import uuid

from flask import Blueprint, g, jsonify, request
from flask_sock import Sock

from ..services import stream as svc

log = logging.getLogger(__name__)
bp = Blueprint("stream", __name__, url_prefix="/api/v1")
sock = Sock()
UNAVAILABLE = "Kafka est indisponible : démarrez le service (docker compose up -d kafka)."


@bp.route("/ingest", methods=["POST"])
def ingest():
    """Publie un ou plusieurs événements dans Kafka (pipeline Logstash « kafka » -> Elasticsearch).

    Corps JSON : un événement, ou ``{"events": [...]}`` (500 au plus). Champs : ip_source, type_evenement, resultat,
    niveau, service, description (obligatoires) ; timestamp, utilisateur, ressource (facultatifs). Limité à
    ``INGEST_PER_MINUTE`` événements par minute et par compte."""
    try:
        events = svc.validate_batch(request.get_json(silent=True))
    except svc.IngestError as exc:
        return jsonify(error=str(exc)), 400
    if not svc.check_rate(g.user["email"], len(events)):
        return jsonify(error="Trop d'événements envoyés : réessayez dans une minute."), 429
    try:
        count = svc.publish(events)
    except svc.StreamError as exc:
        log.warning("ingest failed: %s", exc)
        return jsonify(error=UNAVAILABLE), 503
    return jsonify(published=count, topic=svc.Config.KAFKA_TOPIC), 202


@bp.route("/stream/status")
def status():
    """État du lien avec Kafka et nombre de navigateurs connectés au flux en direct."""
    return jsonify(kafka=svc.kafka_status(), clients=svc.client_count())


@bp.route("/stream/metrics")
def live_metrics():
    """Compteurs en direct : logs/seconde, erreurs/minute, utilisateurs connectés, requêtes actives."""
    return jsonify(svc.metrics())


@sock.route("/ws/live")
def live(ws):
    """WebSocket : reçoit les nouveaux événements et les métriques. Réservé aux comptes connectés (contrôle global)."""
    try:
        consumer = svc.make_consumer()
    except svc.StreamError as exc:
        ws.send(json.dumps({"type": "error", "message": str(exc)}))
        return
    ws.send(json.dumps({"type": "hello", "topic": svc.Config.KAFKA_TOPIC}))
    svc.live_loop(ws, consumer, uuid.uuid4().hex)
