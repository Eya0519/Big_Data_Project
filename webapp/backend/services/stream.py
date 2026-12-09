"""Streaming : publication d'événements dans Kafka et diffusion en direct vers le navigateur (WebSocket).

Chemin d'un événement : ``POST /api/v1/ingest`` (ou le générateur de démonstration) -> topic Kafka
``securelog.events`` -> pipeline Logstash ``kafka`` -> Elasticsearch (index mensuel ``security_logs-AAAA.MM``).
Le même topic est lu directement par la page « Logs en direct » : chaque navigateur connecté ouvre un WebSocket et
reçoit les nouveaux événements dès leur publication, sans interroger Elasticsearch (pas de polling).

Le client Kafka (``kafka-python-ng``) n'est importé qu'au premier usage : l'application démarre et fonctionne
sans Kafka, seules les routes de streaming répondent alors 503.
"""
import ipaddress
import json
import logging
import threading
import time
from datetime import datetime, timezone

from .. import extensions as ext
from ..config import Config

log = logging.getLogger(__name__)

MAX_BATCH = 500
TYPES = ("authentication", "sensitive_access", "firewall", "intrusion_attempt", "audit")
RESULTS = ("succes", "echec")
LEVELS = ("faible", "moyen", "eleve")
TEXT_LIMITS = {"utilisateur": 120, "ressource": 200, "service": 80, "description": 500}
METRICS_CACHE = "stream:metrics"
METRICS_TTL = 2
CLIENTS_KEY = "stream:clients"
CLIENT_TTL = 15
POLL_MS = 500
METRICS_EVERY = 2.0
MAX_BATCH_PUSH = 200

_producer = None
_producer_lock = threading.Lock()
_active = 0
_active_lock = threading.Lock()


class StreamError(RuntimeError):
    """Kafka injoignable ou publication impossible (la route répond alors 503)."""


class IngestError(ValueError):
    """Événement ou lot invalide (la route répond alors 400)."""


# --------------------------------------------------------------------------- requêtes actives
def request_started():
    global _active
    with _active_lock:
        _active += 1


def request_finished():
    global _active
    with _active_lock:
        _active = max(0, _active - 1)


def active_requests():
    return _active


# --------------------------------------------------------------------------- validation
def _now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _timestamp(value):
    if value in (None, ""):
        return _now_iso()
    if not isinstance(value, str):
        raise IngestError("« timestamp » doit être un texte ISO 8601.")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise IngestError("« timestamp » doit être au format ISO 8601 (2026-12-09T10:30:00Z).")
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def validate_event(raw, index=0):
    """Événement normalisé (mêmes champs que les fichiers importés) ; ``IngestError`` si une valeur est invalide."""
    where = f"Événement {index + 1} : "
    if not isinstance(raw, dict):
        raise IngestError(where + "un objet JSON est attendu.")
    try:
        ip = str(ipaddress.ip_address(str(raw.get("ip_source", "")).strip()))
    except ValueError:
        raise IngestError(where + "« ip_source » doit être une adresse IP valide.")
    event = {"timestamp": None, "ip_source": ip}
    try:
        event["timestamp"] = _timestamp(raw.get("timestamp"))
    except IngestError as exc:
        raise IngestError(where + str(exc))
    for name, allowed in (("type_evenement", TYPES), ("resultat", RESULTS), ("niveau", LEVELS)):
        if raw.get(name) not in allowed:
            raise IngestError(where + f"« {name} » doit valoir : {', '.join(allowed)}.")
        event[name] = raw[name]
    for name, limit in TEXT_LIMITS.items():
        value = raw.get(name, "-" if name == "utilisateur" else "")
        if not isinstance(value, str) or (name in ("service", "description") and not value.strip()):
            raise IngestError(where + f"« {name} » doit être un texte non vide.")
        event[name] = value.strip()[:limit] or "-"
    return event


def validate_batch(payload):
    """Accepte un objet ou ``{"events": [...]}`` ; renvoie la liste d'événements validés (500 au plus)."""
    if isinstance(payload, dict) and "events" in payload:
        payload = payload["events"]
    if isinstance(payload, dict):
        payload = [payload]
    if not isinstance(payload, list) or not payload:
        raise IngestError("Corps attendu : un événement, ou {\"events\": [ … ]} (1 à %d événements)." % MAX_BATCH)
    if len(payload) > MAX_BATCH:
        raise IngestError(f"Trop d'événements : {MAX_BATCH} au maximum par requête.")
    return [validate_event(e, i) for i, e in enumerate(payload)]


def check_rate(email, count):
    """Limitation de débit par compte (fenêtre d'une minute, compteur Redis). Renvoie ``False`` si le quota est dépassé."""
    try:
        key = f"ingest:{email}:{int(time.time() // 60)}"
        total = ext.rds.incrby(key, count)
        if total == count:
            ext.rds.expire(key, 120)
        return total <= Config.INGEST_PER_MINUTE
    except Exception:
        return True                                  # sans Redis, on ne bloque pas


# --------------------------------------------------------------------------- Kafka
def _kafka():
    try:
        import kafka
    except ImportError:                              # pragma: no cover
        raise StreamError("Le client Kafka n'est pas installé.")
    return kafka


def get_producer():
    """Producteur Kafka partagé (créé à la demande). ``StreamError`` si le broker est injoignable."""
    global _producer
    with _producer_lock:
        if _producer is None:
            kafka = _kafka()
            try:
                _producer = kafka.KafkaProducer(
                    bootstrap_servers=Config.KAFKA_BOOTSTRAP, acks=1, linger_ms=5, retries=2,
                    request_timeout_ms=5000, max_block_ms=4000,
                    value_serializer=lambda v: json.dumps(v, ensure_ascii=False).encode("utf-8"))
            except Exception as exc:
                raise StreamError(f"Kafka injoignable ({type(exc).__name__}).") from None
        return _producer


def reset_producer():
    global _producer
    with _producer_lock:
        if _producer is not None:
            try:
                _producer.close(timeout=1)
            except Exception:
                pass
        _producer = None


def publish(events):
    """Publie les événements dans le topic ; renvoie leur nombre. ``StreamError`` en cas d'échec."""
    try:
        producer = get_producer()
        for event in events:
            producer.send(Config.KAFKA_TOPIC, event)
        producer.flush(timeout=5)
    except StreamError:
        raise
    except Exception as exc:
        reset_producer()
        raise StreamError(f"Publication impossible ({type(exc).__name__}).") from None
    return len(events)


def kafka_status():
    """État du lien avec Kafka : ``{"up": bool, "topic": ..., "bootstrap": ...}`` (ne lève jamais)."""
    up = False
    try:
        producer = get_producer()
        up = bool(producer.bootstrap_connected())
    except Exception:
        up = False
    return {"up": up, "topic": Config.KAFKA_TOPIC, "bootstrap": Config.KAFKA_BOOTSTRAP}


def make_consumer():
    """Consommateur Kafka sans groupe, positionné à la fin du topic : ne reçoit que les nouveaux événements."""
    kafka = _kafka()
    try:
        consumer = kafka.KafkaConsumer(bootstrap_servers=Config.KAFKA_BOOTSTRAP, group_id=None, enable_auto_commit=False,
                                       auto_offset_reset="latest", consumer_timeout_ms=POLL_MS,
                                       request_timeout_ms=10000, session_timeout_ms=6000, heartbeat_interval_ms=2000,
                                       value_deserializer=lambda b: json.loads(b.decode("utf-8")))
        partitions = consumer.partitions_for_topic(Config.KAFKA_TOPIC)
        if not partitions:
            consumer.close()
            raise StreamError("Le topic Kafka n'existe pas encore : publiez un premier événement.")
        tps = [kafka.TopicPartition(Config.KAFKA_TOPIC, p) for p in sorted(partitions)]
        consumer.assign(tps)
        consumer.seek_to_end(*tps)
        return consumer
    except StreamError:
        raise
    except Exception as exc:
        raise StreamError(f"Kafka injoignable ({type(exc).__name__}).") from None


# --------------------------------------------------------------------------- métriques
def touch_client(client_id):
    try:
        now = time.time()
        ext.rds.zadd(CLIENTS_KEY, {client_id: now})
        ext.rds.zremrangebyscore(CLIENTS_KEY, 0, now - CLIENT_TTL)
    except Exception:
        pass


def drop_client(client_id):
    try:
        ext.rds.zrem(CLIENTS_KEY, client_id)
    except Exception:
        pass


def client_count():
    try:
        return ext.rds.zcount(CLIENTS_KEY, time.time() - CLIENT_TTL, "+inf")
    except Exception:
        return 0


def metrics():
    """Compteurs en direct (logs/seconde, erreurs/minute, utilisateurs connectés, requêtes actives), en cache 2 s."""
    try:
        cached = ext.rds.get(METRICS_CACHE)
        if cached:
            data = json.loads(cached)
            data["clients"], data["active_requests"] = client_count(), active_requests()
            return data
    except Exception:
        pass
    data = {"logs_per_sec": 0.0, "logs_last_min": 0, "errors_last_min": 0, "events_5min": 0, "available": True}
    try:
        res = ext.es.search(index=Config.ES_INDEX, size=0, ignore_unavailable=True, aggs={
            "s10": {"filter": {"range": {"@timestamp": {"gte": "now-10s"}}}},
            "m1": {"filter": {"range": {"@timestamp": {"gte": "now-1m"}}}},
            "e1": {"filter": {"bool": {"filter": [{"range": {"@timestamp": {"gte": "now-1m"}}}, {"term": {"niveau": "eleve"}}]}}},
            "m5": {"filter": {"range": {"@timestamp": {"gte": "now-5m"}}}}})
        a = res.get("aggregations", {})
        data.update(logs_per_sec=round(a["s10"]["doc_count"] / 10, 1), logs_last_min=a["m1"]["doc_count"],
                    errors_last_min=a["e1"]["doc_count"], events_5min=a["m5"]["doc_count"])
    except Exception:
        data["available"] = False
    try:
        ext.rds.set(METRICS_CACHE, json.dumps(data), ex=METRICS_TTL)
    except Exception:
        pass
    data["clients"], data["active_requests"] = client_count(), active_requests()
    return data


# --------------------------------------------------------------------------- diffusion WebSocket
def live_loop(ws, consumer, client_id, clock=time.monotonic):
    """Envoie au navigateur les nouveaux événements (lot) et les métriques (toutes les 2 s) jusqu'à la fermeture.

    ``ws`` expose ``send(texte)`` et ``receive(timeout)`` (flask-sock) ; ``consumer`` expose ``poll`` (kafka-python).
    Le navigateur peut envoyer ``{"type":"ping"}`` ; toute erreur d'envoi (connexion fermée) termine la boucle.
    """
    last_metrics = -METRICS_EVERY
    sent = 0
    try:
        touch_client(client_id)
        while True:
            records = consumer.poll(timeout_ms=POLL_MS, max_records=MAX_BATCH_PUSH)
            events = [m.value for batch in records.values() for m in batch if isinstance(m.value, dict)]
            if events:
                ws.send(json.dumps({"type": "logs", "events": events[-MAX_BATCH_PUSH:]}))
                sent += len(events)
            now = clock()
            if now - last_metrics >= METRICS_EVERY:
                last_metrics = now
                touch_client(client_id)
                ws.send(json.dumps({"type": "metrics", **metrics(), "streamed": sent}))
            incoming = ws.receive(timeout=0)
            if incoming is not None:
                try:
                    if json.loads(incoming).get("type") == "ping":
                        ws.send(json.dumps({"type": "pong"}))
                except (ValueError, AttributeError):
                    pass
    except Exception as exc:                         # connexion fermée par le navigateur ou erreur Kafka
        log.info("live stream ended: %s", type(exc).__name__)
    finally:
        drop_client(client_id)
        try:
            consumer.close()
        except Exception:
            pass
