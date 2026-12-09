"""Blocage automatique d'adresses IP (scénario C : 5 échecs). Sans Docker."""
from datetime import datetime, timedelta, timezone

import fakeredis
import mongomock
import pytest

from backend import create_app
from backend import extensions as ext
from backend.config import Config
from backend.services import alerts as alerts_svc
from backend.services import auth
from backend.services import blocklist as bl
from backend.services import notify

ADMIN = ("admin@test.local", "admin-password-1")
ANALYST = ("analyst@test.local", "analyst-password-1")
PUBLIC = "93.184.216.34"


@pytest.fixture()
def app():
    ext.db = mongomock.MongoClient()["test"]
    ext.rds = fakeredis.FakeRedis(decode_responses=True)
    application = create_app({"TESTING": True, "SECRET_KEY": "cle-de-test"})
    auth.ensure_indexes()
    alerts_svc.ensure_indexes()
    bl.ensure_indexes()
    auth.create_user(*ADMIN, "admin")
    auth.create_user(*ANALYST, "analyst")
    return application


def client(app, ip=None):
    c = app.test_client()
    if ip:
        c.environ_base["REMOTE_ADDR"] = ip
    return c


def login(app, account):
    c = client(app)
    assert c.post("/login", json={"email": account[0], "password": account[1]}).status_code == 200
    return c


@pytest.fixture()
def admin(app):
    return login(app, ADMIN)


def fail(c, n, email="x@test.local"):
    for _ in range(n):
        c.post("/login", json={"email": email, "password": "mauvais-mot-de-passe"})


# ----------------------------------------------------------------------------- blocage à la connexion
def test_ip_is_blocked_after_five_failures_across_accounts(app):
    attacker = client(app, PUBLIC)
    for i in range(4):
        assert attacker.post("/login", json={"email": f"user{i}@test.local", "password": "zzzzzzzzz"}).status_code == 401
    assert not bl.is_blocked(PUBLIC)
    assert attacker.post("/login", json={"email": "user9@test.local", "password": "zzzzzzzzz"}).status_code == 401
    assert bl.is_blocked(PUBLIC)
    r = attacker.get("/api/v1/me")
    assert r.status_code == 403 and "bloquée" in r.get_json()["error"]
    page = attacker.get("/login", headers={"Accept": "text/html"})
    assert page.status_code == 403 and "Adresse IP bloquée" in page.get_data(as_text=True)


def test_other_ips_are_not_affected(app):
    fail(client(app, PUBLIC), 5)
    assert bl.is_blocked(PUBLIC)
    assert client(app, "45.33.32.9").post("/login", json={"email": ADMIN[0], "password": ADMIN[1]}).status_code == 200


def test_success_resets_the_failure_counter(app):
    c = client(app, PUBLIC)
    fail(c, 4)
    assert c.post("/login", json={"email": ADMIN[0], "password": ADMIN[1]}).status_code == 200
    fail(c, 4)
    assert not bl.is_blocked(PUBLIC)


def test_private_and_local_ips_are_never_auto_blocked(app):
    for ip in ("127.0.0.1", "172.20.0.1", "10.0.0.5"):
        fail(client(app, ip), 6)
        assert not bl.is_blocked(ip), ip
    assert client(app, "172.20.0.1").post("/login", json={"email": ADMIN[0], "password": ADMIN[1]}).status_code == 200


def test_private_ips_can_be_blocked_when_enabled(app, monkeypatch):
    monkeypatch.setattr(Config, "BLOCK_PRIVATE_IPS", True)
    fail(client(app, "10.0.0.5"), 5)
    assert bl.is_blocked("10.0.0.5")


def test_trusted_ips_are_never_blocked(app, monkeypatch):
    monkeypatch.setattr(Config, "TRUSTED_IPS", f"{PUBLIC}, bad-value")
    fail(client(app, PUBLIC), 8)
    assert not bl.is_blocked(PUBLIC)


def test_threshold_is_configurable(app, monkeypatch):
    monkeypatch.setattr(Config, "BLOCK_THRESHOLD", 3)
    fail(client(app, PUBLIC), 3)
    assert bl.is_blocked(PUBLIC)


# ----------------------------------------------------------------------------- expiration, audit, déblocage
def test_block_expires_by_itself(app):
    bl.block(PUBLIC, "test", "login", minutes=5)
    assert bl.is_blocked(PUBLIC)
    ext.db.blocked_ips.update_one({"ip": PUBLIC}, {"$set": {"expires_at": (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat()}})
    ext.rds.flushall()
    assert not bl.is_blocked(PUBLIC)


def test_block_and_requests_are_audited_once(app):
    attacker = client(app, PUBLIC)
    fail(attacker, 5)
    for _ in range(4):
        attacker.get("/api/v1/me")
    events = [e["event"] for e in ext.db.audit_events.find({"ip": PUBLIC})]
    assert events.count("ip_blocked") == 1
    assert events.count("request_blocked") == 1                 # limité à une entrée par 5 minutes
    assert ext.db.blocked_ips.find_one({"ip": PUBLIC})["hits"] == 4


def test_fail_open_when_mongo_is_down(app, monkeypatch):
    class Broken:
        def find_one(self, *a, **k):
            from pymongo.errors import PyMongoError
            raise PyMongoError("down")
    monkeypatch.setattr(ext.db, "blocked_ips", Broken(), raising=False)
    assert bl.is_blocked("45.33.32.77") is False


# ----------------------------------------------------------------------------- API administrateur
def test_blocklist_api_is_admin_only(app, admin):
    analyst = login(app, ANALYST)
    anonymous = client(app)
    for method, url in (("get", "/api/v1/blocklist"), ("post", "/api/v1/blocklist"), ("delete", f"/api/v1/blocklist/{PUBLIC}")):
        assert getattr(anonymous, method)(url).status_code == 401
        assert getattr(analyst, method)(url).status_code == 403
    assert analyst.get("/ip-bloquees").status_code == 403
    assert admin.get("/ip-bloquees").status_code == 200
    assert 'href="/ip-bloquees"' in admin.get("/dashboard").get_data(as_text=True)


def test_admin_blocks_and_unblocks_manually(app, admin):
    r = admin.post("/api/v1/blocklist", json={"ip": PUBLIC, "reason": "scan", "minutes": 0})
    assert r.status_code == 201 and r.get_json()["blocked"]["expires_at"] is None
    assert admin.post("/api/v1/blocklist", json={"ip": PUBLIC}).status_code == 200      # déjà bloquée
    listing = admin.get("/api/v1/blocklist").get_json()
    assert listing["active"] == 1 and listing["blocked"][0]["ip"] == PUBLIC and listing["blocked"][0]["reason"] == "scan"
    assert client(app, PUBLIC).get("/api/v1/me").status_code == 403
    assert admin.delete(f"/api/v1/blocklist/{PUBLIC}").status_code == 200
    assert admin.delete(f"/api/v1/blocklist/{PUBLIC}").status_code == 404
    assert client(app, PUBLIC).post("/login", json={"email": ADMIN[0], "password": ADMIN[1]}).status_code == 200
    kinds = [e["event"] for e in ext.db.audit_events.find({"ip": PUBLIC})]
    assert "ip_blocked" in kinds and "ip_unblocked" in kinds
    assert admin.get("/api/v1/blocklist?active=1").get_json()["active"] == 0


@pytest.mark.parametrize("body,fragment", [
    ({"ip": "pas-une-ip"}, "adresse IP valide"), ({}, "adresse IP valide"), ({"ip": PUBLIC, "minutes": -1}, "minutes"),
    ({"ip": PUBLIC, "minutes": "5"}, "minutes"), ({"ip": "127.0.0.1"}, "locale"), ({"ip": "::1"}, "locale"),
])
def test_manual_block_validation(admin, body, fragment):
    r = admin.post("/api/v1/blocklist", json=body)
    assert r.status_code == 400 and fragment in r.get_json()["error"]


def test_admin_cannot_block_own_address(app):
    c = client(app, PUBLIC)
    assert c.post("/login", json={"email": ADMIN[0], "password": ADMIN[1]}).status_code == 200
    r = c.post("/api/v1/blocklist", json={"ip": PUBLIC})
    assert r.status_code == 400 and "propre adresse" in r.get_json()["error"]


def test_non_json_body_rejected(admin):
    assert admin.post("/api/v1/blocklist", data="x", content_type="text/plain").status_code == 400


def test_static_files_stay_reachable_for_error_pages(app):
    bl.block(PUBLIC, "t", "manual", by="a")
    assert client(app, PUBLIC).get("/static/css/app.css").status_code == 200


# ----------------------------------------------------------------------------- moteur d'alertes et notifications
def alert(ip, count=7):
    return {"ip": ip, "country": "Brazil", "count": count, "first_seen": "2026-12-01T10:00:00+00:00", "last_seen": "2026-12-01T10:03:00+00:00",
            "users": ["a@x.test"], "severity": "critique", "description": "test", "fingerprint": f"failed_logins:{ip}:1"}


def run_rule(found, params=None):
    alerts_svc.ensure_rules()
    rule = ext.db.rules.find_one({"key": "failed_logins"})
    if params:
        ext.db.rules.update_one({"key": "failed_logins"}, {"$set": {"params": {**rule["params"], **params}}})
        rule = ext.db.rules.find_one({"key": "failed_logins"})
    budgets = {n: {"left": 10, "failed": False} for n in notify.CHANNELS}
    return alerts_svc._save(rule, found, budgets, {})


def test_new_failed_logins_alert_blocks_the_ip(app):
    run_rule([alert(PUBLIC)])
    entry = ext.db.blocked_ips.find_one({"ip": PUBLIC})
    assert entry["source"] == "alert" and entry["active"]
    assert "7 échecs" in entry["reason"]


def test_existing_alert_does_not_reblock_after_manual_unblock(app, admin):
    run_rule([alert(PUBLIC)])
    admin.delete(f"/api/v1/blocklist/{PUBLIC}")
    run_rule([alert(PUBLIC, 9)])                      # même alerte, qui grossit : pas de nouveau blocage
    assert not bl.is_blocked(PUBLIC)


def test_auto_block_can_be_disabled_on_the_rule(app, admin):
    r = admin.put("/api/v1/rules/failed_logins", json={"params": {"auto_block": False}})
    assert r.status_code == 200, r.get_data(as_text=True)
    ext.rds.flushall()
    run_rule([alert("45.33.32.61")])
    assert not bl.is_blocked("45.33.32.61")
    assert admin.put("/api/v1/rules/failed_logins", json={"params": {"auto_block": "oui"}}).status_code == 400


def test_alert_for_private_ip_is_not_blocked(app):
    run_rule([alert("192.168.1.20")])
    assert ext.db.blocked_ips.find_one({"ip": "192.168.1.20"}) is None


def test_block_is_notified_on_discord_and_webhook(app, monkeypatch):
    sent = []
    monkeypatch.setattr(notify, "_post", lambda url, payload, headers=None: sent.append((url, payload)))
    monkeypatch.setattr(Config, "DISCORD_WEBHOOK_URL", "https://discord.com/api/webhooks/1/abc")
    monkeypatch.setattr(Config, "ALERT_WEBHOOK_URL", "https://hooks.example.test/in")
    bl.block(PUBLIC, "brute force", "alert")
    assert len(sent) == 2
    discord = [p for u, p in sent if "discord" in u][0]
    generic = [p for u, p in sent if "example" in u][0]
    assert discord["embeds"][0]["title"] == "Adresse IP bloquée" and generic["event"] == "ip.blocked" and generic["ip"] == PUBLIC
    sent.clear()
    bl.unblock(PUBLIC, "admin@test.local")
    assert any(p.get("event") == "ip.unblocked" for _, p in sent)


def test_notification_failure_never_breaks_blocking(app, monkeypatch):
    def boom(*a, **k):
        raise OSError("réseau")
    monkeypatch.setattr(notify, "_post", boom)
    monkeypatch.setattr(Config, "DISCORD_WEBHOOK_URL", "https://discord.com/api/webhooks/1/abc")
    bl.block(PUBLIC, "x", "alert")
    assert bl.is_blocked(PUBLIC)
