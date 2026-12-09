"""Streaming Kafka : ingestion, validation, métriques, diffusion WebSocket et générateur. Sans Docker."""
import importlib.util
import json
import os
import random
import types
from datetime import datetime, timezone

import fakeredis
import mongomock
import pytest

from backend import create_app
from backend import extensions as ext
from backend.config import Config
from backend.services import auth
from backend.services import stream as st

ADMIN = ("admin@test.local", "admin-password-1")
ANALYST = ("analyst@test.local", "analyst-password-1")
GOOD = {"ip_source": "93.184.216.34", "type_evenement": "authentication", "resultat": "echec", "niveau": "eleve",
        "service": "auth-service", "description": "Echec d'authentification pour bob", "utilisateur": "bob"}


class FakeProducer:
    def __init__(self):
        self.sent, self.flushed = [], 0

    def send(self, topic, value):
        self.sent.append((topic, value))

    def flush(self, timeout=None):
        self.flushed += 1

    def bootstrap_connected(self):
        return True


@pytest.fixture()
def producer(monkeypatch):
    fake = FakeProducer()
    monkeypatch.setattr(st, "_producer", fake)
    return fake


@pytest.fixture()
def app():
    ext.db = mongomock.MongoClient()["test"]
    ext.rds = fakeredis.FakeRedis(decode_responses=True)
    application = create_app({"TESTING": True, "SECRET_KEY": "cle-de-test"})
    auth.ensure_indexes()
    auth.create_user(*ADMIN, "admin")
    auth.create_user(*ANALYST, "analyst")
    return application


def login(app, account):
    c = app.test_client()
    assert c.post("/login", json={"email": account[0], "password": account[1]}).status_code == 200
    return c


@pytest.fixture()
def analyst(app):
    return login(app, ANALYST)


# ----------------------------------------------------------------------------- validation
def test_valid_event_is_normalised():
    ev = st.validate_event({**GOOD, "ip_source": " 93.184.216.34 ", "timestamp": "2026-12-09T10:30:00+01:00"})
    assert ev["timestamp"] == "2026-12-09T09:30:00.000Z" and ev["ip_source"] == "93.184.216.34"
    assert ev["ressource"] == "-" or ev["ressource"] == ""


def test_missing_timestamp_defaults_to_now():
    ev = st.validate_event(GOOD)
    assert abs(datetime.fromisoformat(ev["timestamp"].replace("Z", "+00:00")) - datetime.now(timezone.utc)).total_seconds() < 5


@pytest.mark.parametrize("change,fragment", [
    ({"ip_source": "pas-une-ip"}, "ip_source"), ({"ip_source": None}, "ip_source"), ({"type_evenement": "autre"}, "type_evenement"),
    ({"resultat": "ok"}, "resultat"), ({"niveau": "critical"}, "niveau"), ({"service": " "}, "service"),
    ({"description": ""}, "description"), ({"timestamp": "hier"}, "ISO 8601"), ({"timestamp": 5}, "timestamp"),
    ({"utilisateur": 12}, "utilisateur"),
])
def test_invalid_events_are_rejected(change, fragment):
    with pytest.raises(st.IngestError) as exc:
        st.validate_event({**GOOD, **change})
    assert fragment in str(exc.value)


def test_long_text_is_truncated():
    assert len(st.validate_event({**GOOD, "description": "x" * 900})["description"]) == 500


@pytest.mark.parametrize("payload", [None, [], {}, "texte", 5, {"events": []}, [1]])
def test_invalid_batches_are_rejected(payload):
    with pytest.raises(st.IngestError):
        st.validate_batch(payload)


def test_batch_formats_and_limit():
    assert len(st.validate_batch(GOOD)) == 1
    assert len(st.validate_batch([GOOD, GOOD])) == 2
    assert len(st.validate_batch({"events": [GOOD] * 3})) == 3
    with pytest.raises(st.IngestError, match="500"):
        st.validate_batch([GOOD] * 501)


# ----------------------------------------------------------------------------- route d'ingestion
def test_ingest_requires_login(app):
    assert app.test_client().post("/api/v1/ingest", json=GOOD).status_code == 401
    assert app.test_client().get("/api/v1/stream/status").status_code == 401


def test_ingest_publishes_to_the_topic(analyst, producer):
    r = analyst.post("/api/v1/ingest", json={"events": [GOOD, {**GOOD, "niveau": "faible", "resultat": "succes"}]})
    assert r.status_code == 202 and r.get_json() == {"published": 2, "topic": Config.KAFKA_TOPIC}
    assert [t for t, _ in producer.sent] == [Config.KAFKA_TOPIC] * 2 and producer.flushed == 1
    assert producer.sent[0][1]["ip_source"] == "93.184.216.34" and "timestamp" in producer.sent[0][1]


def test_ingest_rejects_bad_payloads(analyst, producer):
    r = analyst.post("/api/v1/ingest", json={"events": [GOOD, {**GOOD, "niveau": "x"}]})
    assert r.status_code == 400 and "Événement 2" in r.get_json()["error"] and not producer.sent
    assert analyst.post("/api/v1/ingest", data="pas du json", content_type="text/plain").status_code == 400


def test_ingest_is_rate_limited(analyst, producer, monkeypatch):
    monkeypatch.setattr(Config, "INGEST_PER_MINUTE", 3)
    assert analyst.post("/api/v1/ingest", json=[GOOD, GOOD]).status_code == 202
    r = analyst.post("/api/v1/ingest", json=[GOOD, GOOD])
    assert r.status_code == 429 and len(producer.sent) == 2


def test_ingest_answers_503_when_kafka_is_down(analyst, monkeypatch):
    def boom(events):
        raise st.StreamError("down")
    monkeypatch.setattr(st, "publish", boom)
    r = analyst.post("/api/v1/ingest", json=GOOD)
    assert r.status_code == 503 and "Kafka" in r.get_json()["error"]


def test_publish_resets_the_producer_after_a_failure(monkeypatch):
    class Broken(FakeProducer):
        def flush(self, timeout=None):
            raise OSError("réseau")
    monkeypatch.setattr(st, "_producer", Broken())
    with pytest.raises(st.StreamError):
        st.publish([GOOD])
    assert st._producer is None


def test_status_reports_kafka_and_clients(analyst, producer):
    data = analyst.get("/api/v1/stream/status").get_json()
    assert data["kafka"]["up"] is True and data["kafka"]["topic"] == Config.KAFKA_TOPIC and data["clients"] == 0


# ----------------------------------------------------------------------------- métriques
class FakeES:
    def __init__(self, fail=False):
        self.fail, self.calls = fail, 0

    def search(self, **kw):
        self.calls += 1
        if self.fail:
            raise OSError("es down")
        return {"aggregations": {"s10": {"doc_count": 25}, "m1": {"doc_count": 140}, "e1": {"doc_count": 9}, "m5": {"doc_count": 600}}}


def test_metrics_are_computed_and_cached(app, monkeypatch):
    ext.es = FakeES()
    first = st.metrics()
    assert first["logs_per_sec"] == 2.5 and first["errors_last_min"] == 9 and first["events_5min"] == 600 and first["available"]
    st.metrics()
    assert ext.es.calls == 1                                   # deuxième appel servi par le cache Redis


def test_metrics_survive_an_elasticsearch_outage(app):
    ext.es = FakeES(fail=True)
    assert st.metrics()["available"] is False


def test_metrics_route_and_connected_users(analyst):
    ext.es = FakeES()
    st.touch_client("a")
    st.touch_client("b")
    data = analyst.get("/api/v1/stream/metrics").get_json()
    assert data["clients"] == 2 and data["logs_per_sec"] == 2.5 and "active_requests" in data
    st.drop_client("a")
    assert st.client_count() == 1


def test_active_requests_counter_returns_to_zero(analyst):
    analyst.get("/api/v1/stream/status")
    assert st.active_requests() == 0


# ----------------------------------------------------------------------------- diffusion WebSocket
class Msg:
    def __init__(self, value):
        self.value = value


class FakeConsumer:
    def __init__(self, batches):
        self.batches, self.closed = list(batches), False

    def poll(self, timeout_ms=0, max_records=None):
        return {"tp": [Msg(v) for v in self.batches.pop(0)]} if self.batches else {}

    def close(self):
        self.closed = True


class FakeWS:
    """WebSocket factice : enregistre les envois et se « ferme » après ``limit`` envois."""
    def __init__(self, incoming=(), limit=6):
        self.sent, self.incoming, self.limit = [], list(incoming), limit

    def send(self, text):
        if len(self.sent) >= self.limit:
            raise ConnectionError("fermé")
        self.sent.append(json.loads(text))

    def receive(self, timeout=None):
        return self.incoming.pop(0) if self.incoming else None


def test_live_loop_pushes_events_and_metrics_then_cleans_up(app):
    ext.es = FakeES()
    consumer = FakeConsumer([[GOOD, {**GOOD, "niveau": "faible"}], ["ignoré"], [GOOD]])
    ws = FakeWS(incoming=[json.dumps({"type": "ping"}), "pas du json"], limit=7)
    st.live_loop(ws, consumer, "client-1")
    kinds = [m["type"] for m in ws.sent]
    assert kinds[0] == "logs" and len(ws.sent[0]["events"]) == 2
    assert "metrics" in kinds and "pong" in kinds
    assert next(m for m in ws.sent if m["type"] == "metrics")["logs_per_sec"] == 2.5
    assert consumer.closed and st.client_count() == 0


def test_live_loop_ends_when_the_browser_disconnects(app):
    ext.es = FakeES()
    consumer = FakeConsumer([[GOOD]] * 3)
    st.live_loop(FakeWS(limit=0), consumer, "client-2")
    assert consumer.closed


def test_websocket_route_is_registered_and_protected(app):
    rules = {r.rule for r in app.url_map.iter_rules()}
    assert "/ws/live" in rules
    assert app.test_client().get("/ws/live").status_code == 401


def test_make_consumer_reports_a_missing_topic(monkeypatch):
    class C:
        def __init__(self, **kw):
            pass

        def partitions_for_topic(self, topic):
            return None

        def close(self):
            pass
    monkeypatch.setattr(st, "_kafka", lambda: types.SimpleNamespace(KafkaConsumer=C, TopicPartition=lambda t, p: (t, p)))
    with pytest.raises(st.StreamError, match="topic"):
        st.make_consumer()


def test_make_consumer_assigns_partitions_at_the_end(monkeypatch):
    calls = {}

    class C:
        def __init__(self, **kw):
            calls["group"] = kw["group_id"]

        def partitions_for_topic(self, topic):
            return {1, 0}

        def assign(self, tps):
            calls["assign"] = tps

        def seek_to_end(self, *tps):
            calls["end"] = tps
    monkeypatch.setattr(st, "_kafka", lambda: types.SimpleNamespace(KafkaConsumer=C, TopicPartition=lambda t, p: (t, p)))
    st.make_consumer()
    assert calls["group"] is None and calls["assign"] == [(Config.KAFKA_TOPIC, 0), (Config.KAFKA_TOPIC, 1)] and len(calls["end"]) == 2


# ----------------------------------------------------------------------------- page
def test_live_page_for_every_role(app, analyst):
    for client in (analyst, login(app, ADMIN)):
        html = client.get("/logs-direct").get_data(as_text=True)
        assert 'id="conn"' in html and "js/live.js" in html and 'href="/logs-direct"' in html
    assert app.test_client().get("/logs-direct").status_code == 302


# ----------------------------------------------------------------------------- générateur et pipeline
def load_generator():
    path = os.path.join(os.path.dirname(__file__), "..", "scripts", "stream_generator.py")
    spec = importlib.util.spec_from_file_location("stream_generator", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_generator_events_are_accepted_by_the_ingest_validator():
    gen = load_generator()
    from faker import Faker
    users, ips = gen.world(Faker())
    random.seed(1)
    now = datetime.now(timezone.utc)
    batch = gen.normal_events(now, users, ips, 5) + gen.brute_force(now, "93.184.216.34")
    assert len(batch) >= 11
    for ev in batch:
        st.validate_event(gen.stamp(ev, now))
    attack = gen.brute_force(now, "93.184.216.34", 6)
    assert len(attack) == 6 and all(e["resultat"] == "echec" and e["ip_source"] == "93.184.216.34" for e in attack)


def test_logstash_kafka_pipeline_matches_the_topic():
    root = os.path.join(os.path.dirname(__file__), "..", "logstash")
    conf = open(os.path.join(root, "pipeline", "kafka.conf"), encoding="utf-8").read()
    assert f'topics => ["{Config.KAFKA_TOPIC}"]' in conf and 'bootstrap_servers => "kafka:9092"' in conf
    assert "security_logs-%{+YYYY.MM}" in conf and "kafka_stream" in conf
    assert "kafka.conf" in open(os.path.join(root, "config", "pipelines.yml"), encoding="utf-8").read()
