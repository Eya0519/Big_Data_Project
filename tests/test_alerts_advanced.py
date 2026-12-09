"""Module G : notifications Discord, sourdine, délai de rappel, essai à blanc d'une règle, délai moyen de résolution, worker.

Sans Docker : bases en mémoire, Elasticsearch et Discord simulés (aucun message réel n'est envoyé)."""
import json
import urllib.error
from datetime import datetime, timedelta, timezone

import fakeredis
import mongomock
import pytest

import worker
from backend import create_app
from backend import extensions as ext
from backend.config import Config
from backend.services import alerts as svc
from backend.services import auth, notify

ADMIN = ("admin@test.local", "admin-password-1")
ANALYST = ("analyst@test.local", "analyst-password-1")
T0 = datetime(2026, 11, 14, 11, 0, 0, tzinfo=timezone.utc)
HOOK = "https://discord.com/api/webhooks/123456/secret-token-value"


def ev(ip, seconds, user="alice", result="echec", country=None, description=None):
    return {"ip": ip, "ts": T0 + timedelta(seconds=seconds), "user": user, "result": result,
            "country": country, "description": description}


@pytest.fixture()
def app():
    ext.db = mongomock.MongoClient()["test"]
    ext.rds = fakeredis.FakeRedis(decode_responses=True)
    application = create_app({"TESTING": True, "SECRET_KEY": "cle-de-test"})
    auth.ensure_indexes()
    svc.ensure_indexes()
    auth.create_user(*ADMIN, "admin")
    auth.create_user(*ANALYST, "analyst")
    return application


def login(app, account):
    c = app.test_client()
    assert c.post("/login", json={"email": account[0], "password": account[1]}).status_code == 200
    return c


@pytest.fixture()
def admin(app):
    return login(app, ADMIN)


@pytest.fixture()
def analyst(app):
    return login(app, ANALYST)


@pytest.fixture()
def events(monkeypatch):
    """Événements modifiables par les tests : ``events["failed"]`` etc."""
    data = {"failed": [ev("1.1.1.1", i * 20) for i in range(6)],
            "foreign": [ev("6.6.6.6", 0, result="succes", country="Russia")],
            "intrusion": [ev("9.9.9.9", 0, description="Injection SQL")]}
    monkeypatch.setattr(svc, "fetch_failed", lambda: data["failed"])
    monkeypatch.setattr(svc, "fetch_foreign", lambda authorized: data["foreign"])
    monkeypatch.setattr(svc, "fetch_intrusions", lambda: data["intrusion"])
    return data


@pytest.fixture()
def discord(monkeypatch):
    """Webhook configuré ; les messages « envoyés » sont recueillis dans la liste renvoyée."""
    sent = []
    monkeypatch.setattr(Config, "DISCORD_WEBHOOK_URL", HOOK)
    monkeypatch.setattr(notify, "_post", lambda url, payload: sent.append((url, payload)) or 204)
    return sent


def run():
    return svc.analyze()


# ----------------------------------------------------------------------------- notify
def test_payload_is_clipped_and_cannot_mention_anyone(discord):
    alert = {"severity": "critique", "ip": "1.1.1.1", "count": 7, "country": "Russia", "users": ["a"], "description": "x" * 5000}
    notify.send_alert(alert, "Règle", reminder=True)
    url, payload = discord[0]
    embed = payload["embeds"][0]
    assert url == HOOK and payload["allowed_mentions"] == {"parse": []}
    assert embed["title"].startswith("Rappel") and len(embed["description"]) <= 1000 and embed["color"] == notify.COLORS["critique"]


def test_send_refuses_missing_or_foreign_webhook(monkeypatch):
    monkeypatch.setattr(Config, "DISCORD_WEBHOOK_URL", "")
    with pytest.raises(notify.NotifyError, match="Aucun webhook"):
        notify.send_test()
    for bad in ("http://discord.com/api/webhooks/1/x", "https://evil.example/api/webhooks/1/x",
                "https://discord.com.evil.example/api/webhooks/1/x", "https://discord.com/other/1/x"):
        monkeypatch.setattr(Config, "DISCORD_WEBHOOK_URL", bad)
        with pytest.raises(notify.NotifyError, match="pas valide"):
            notify.send_test()


def test_send_errors_never_reveal_the_webhook(monkeypatch):
    monkeypatch.setattr(Config, "DISCORD_WEBHOOK_URL", HOOK)

    def refuse(url, payload):
        raise urllib.error.HTTPError(url, 404, "Not Found", {}, None)

    monkeypatch.setattr(notify, "_post", refuse)
    with pytest.raises(notify.NotifyError) as exc:
        notify.send_test()
    assert "404" in str(exc.value) and "secret-token-value" not in str(exc.value)

    def down(url, payload):
        raise OSError(f"cannot reach {url}")

    monkeypatch.setattr(notify, "_post", down)
    with pytest.raises(notify.NotifyError) as exc:
        notify.send_test()
    assert "secret-token-value" not in str(exc.value)


# ----------------------------------------------------------------------------- notifications des alertes
def test_new_alerts_are_notified_once(app, events, discord):
    first = run()
    assert sum(r["notified"] for r in first.values()) == 3 and len(discord) == 3
    titles = {p["embeds"][0]["title"] for _, p in discord}
    assert all(t.startswith("Nouvelle alerte") for t in titles)
    second = run()
    assert all(r["notified"] == 0 for r in second.values()) and len(discord) == 3


def test_no_webhook_means_no_notification_and_no_error(app, events, monkeypatch):
    monkeypatch.setattr(Config, "DISCORD_WEBHOOK_URL", "")
    result = run()
    assert all(r["notified"] == 0 for r in result.values()) and ext.db.alerts.count_documents({}) == 3
    assert ext.db.alerts.count_documents({"notified_at": {"$exists": True}}) == 0


def test_silenced_rule_creates_alerts_without_notifying_then_notifies_after(app, admin, events, discord):
    assert admin.post("/api/v1/rules/failed_logins/silence", json={"minutes": 60}).status_code == 200
    result = run()
    assert result["failed_logins"] == {"detected": 1, "new": 1, "notified": 0, "in_app": 0}
    assert result["intrusion_attempt"]["notified"] == 1                       # les autres règles notifient
    assert ext.db.alerts.count_documents({"rule": "failed_logins"}) == 1
    assert admin.delete("/api/v1/rules/failed_logins/silence").status_code == 200
    assert run()["failed_logins"]["notified"] == 1                            # rattrapage : jamais notifiée avant


def test_expired_silence_is_ignored(app, admin, events, discord):
    svc.ensure_rules()
    past = (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat()
    ext.db.rules.update_one({"key": "failed_logins"}, {"$set": {"silenced_until": past}})
    assert run()["failed_logins"]["notified"] == 1
    rule = [r for r in admin.get("/api/v1/rules").get_json()["rules"] if r["key"] == "failed_logins"][0]
    assert rule["silenced"] is False and rule["silenced_until"] is None


def test_growing_alert_is_reminded_only_after_cooldown(app, events, discord):
    run()
    events["failed"] += [ev("1.1.1.1", 200 + i) for i in range(3)]          # 9 échecs au lieu de 6
    run()
    assert len(discord) == 3                                                  # délai de 60 min pas écoulé
    old = (datetime.now(timezone.utc) - timedelta(minutes=61)).isoformat()
    ext.db.alerts.update_one({"rule": "failed_logins"}, {"$set": {"notified_at": old}})
    result = run()
    assert result["failed_logins"]["notified"] == 1 and len(discord) == 4
    assert discord[-1][1]["embeds"][0]["title"].startswith("Rappel")
    assert ext.db.alerts.find_one({"rule": "failed_logins"})["notified_count"] == 9
    run()
    assert len(discord) == 4                                                  # plus de croissance : rien de nouveau


def test_zero_cooldown_reminds_at_every_growth(app, admin, events, discord):
    assert admin.put("/api/v1/rules/failed_logins", json={"cooldown_minutes": 0}).status_code == 200
    run()
    events["failed"].append(ev("1.1.1.1", 150))
    assert run()["failed_logins"]["notified"] == 1


def test_resolved_alert_is_not_notified(app, admin, events, discord):
    for key in ("failed_logins", "intrusion_attempt"):
        assert admin.post(f"/api/v1/rules/{key}/silence", json={"minutes": 60}).status_code == 200
    run()                                                                      # alertes créées en silence
    ext.db.alerts.update_many({"rule": "failed_logins"}, {"$set": {"status": "resolue"}})
    for key in ("failed_logins", "intrusion_attempt"):
        admin.delete(f"/api/v1/rules/{key}/silence")
    result = run()
    assert result["failed_logins"]["notified"] == 0 and result["failed_logins"]["in_app"] == 0
    assert result["intrusion_attempt"]["notified"] == 1 and result["intrusion_attempt"]["in_app"] == 1


def test_discord_failure_is_retried_at_next_analysis(app, events, monkeypatch):
    monkeypatch.setattr(Config, "DISCORD_WEBHOOK_URL", HOOK)
    calls = []

    def down(url, payload):
        calls.append(1)
        raise OSError("down")

    monkeypatch.setattr(notify, "_post", down)
    result = run()
    assert all(r["notified"] == 0 for r in result.values()) and len(calls) == 1      # on n'insiste pas dans la même analyse
    assert ext.db.alerts.count_documents({}) == 3 and ext.db.alerts.count_documents({"notified_at": {"$exists": True}}) == 0
    sent = []
    monkeypatch.setattr(notify, "_post", lambda url, payload: sent.append(1) or 204)
    assert sum(r["notified"] for r in run().values()) == 3 and len(sent) == 3


def test_notifications_per_analysis_are_capped(app, events, discord):
    events["intrusion"] = [ev(f"9.9.9.{i}", i, description="Scan") for i in range(1, 15)]
    first = run()
    assert sum(r["notified"] for r in first.values()) == svc.MAX_NOTIFICATIONS_PER_RUN
    total = len(discord)
    while True:
        more = sum(r["notified"] for r in run().values())
        if not more:
            break
    assert len(discord) == 14 + 2 and total == 10                              # 14 intrusions + 2 autres alertes


# ----------------------------------------------------------------------------- API : sourdine, délai, essai à blanc
def test_new_endpoints_require_the_right_role(app, analyst):
    c = app.test_client()
    for method, url in (("post", "/api/v1/rules/failed_logins/test"), ("post", "/api/v1/rules/failed_logins/silence"),
                        ("delete", "/api/v1/rules/failed_logins/silence"), ("post", "/api/v1/notifications/test")):
        assert getattr(c, method)(url).status_code == 401, url
        assert getattr(analyst, method)(url, json={}).status_code == 403, url


def test_silence_validation_audit_and_unknown_rule(admin):
    for body in ({}, {"minutes": 0}, {"minutes": 10081}, {"minutes": "60"}, {"minutes": True}, {"minutes": 1.5}):
        assert admin.post("/api/v1/rules/failed_logins/silence", json=body).status_code == 400, body
    assert admin.post("/api/v1/rules/failed_logins/silence", data="x", content_type="text/plain").status_code == 400
    assert admin.post("/api/v1/rules/nope/silence", json={"minutes": 5}).status_code == 404
    assert admin.delete("/api/v1/rules/nope/silence").status_code == 404
    rule = admin.post("/api/v1/rules/failed_logins/silence", json={"minutes": 90}).get_json()
    assert rule["silenced"] is True and "silenced_by" not in rule
    until = datetime.fromisoformat(rule["silenced_until"])
    assert timedelta(minutes=89) < until - datetime.now(timezone.utc) < timedelta(minutes=91)
    assert admin.delete("/api/v1/rules/failed_logins/silence").get_json()["silenced"] is False
    actions = {e["event"] for e in ext.db.audit_events.find()}
    assert {"rule_silenced", "rule_unsilenced"} <= actions


def test_cooldown_setting_is_validated_and_listed(admin):
    assert admin.get("/api/v1/rules").get_json()["rules"][0]["cooldown_minutes"] == 60
    for bad in (-1, 1441, "10", True, 2.5):
        assert admin.put("/api/v1/rules/failed_logins", json={"cooldown_minutes": bad}).status_code == 400, bad
    assert admin.put("/api/v1/rules/failed_logins", json={"cooldown_minutes": 15}).get_json()["cooldown_minutes"] == 15


def test_existing_rule_without_cooldown_gets_the_default(admin):
    svc.ensure_rules()
    ext.db.rules.update_one({"key": "failed_logins"}, {"$unset": {"cooldown_minutes": ""}})
    assert admin.get("/api/v1/rules").get_json()["rules"][0]["cooldown_minutes"] == svc.DEFAULT_COOLDOWN


def test_dry_run_counts_without_creating_or_notifying(admin, events, discord):
    result = admin.post("/api/v1/rules/failed_logins/test", json={}).get_json()
    assert result["detected"] == 1 and result["would_create"] == 1 and result["already_known"] == 0
    assert result["samples"][0]["ip"] == "1.1.1.1"
    assert ext.db.alerts.count_documents({}) == 0 and discord == []
    run()
    again = admin.post("/api/v1/rules/failed_logins/test", json={}).get_json()
    assert again["already_known"] == 1 and again["would_create"] == 0


def test_dry_run_uses_proposed_parameters_not_saved_ones(admin, events):
    events["failed"] = [ev("2.2.2.2", i * 10) for i in range(3)]               # 3 échecs : sous le seuil de 5
    assert admin.post("/api/v1/rules/failed_logins/test", json={}).get_json()["detected"] == 0
    proposed = admin.post("/api/v1/rules/failed_logins/test", json={"params": {"threshold": 3}}).get_json()
    assert proposed["detected"] == 1 and proposed["params"]["threshold"] == 3
    saved = [r for r in admin.get("/api/v1/rules").get_json()["rules"] if r["key"] == "failed_logins"][0]
    assert saved["params"]["threshold"] == 5                                    # rien n'a été enregistré


def test_dry_run_works_on_a_disabled_rule_and_validates(admin, events):
    admin.put("/api/v1/rules/failed_logins", json={"enabled": False})
    assert admin.post("/api/v1/rules/failed_logins/test", json={}).get_json()["detected"] == 1
    assert admin.post("/api/v1/rules/failed_logins/test", json={"params": {"threshold": 1}}).status_code == 400
    assert admin.post("/api/v1/rules/failed_logins/test", json={"params": []}).status_code == 400
    assert admin.post("/api/v1/rules/nope/test", json={}).status_code == 404


def test_notification_test_endpoint(admin, monkeypatch):
    monkeypatch.setattr(Config, "DISCORD_WEBHOOK_URL", "")
    assert admin.post("/api/v1/notifications/test").status_code == 400
    sent = []
    monkeypatch.setattr(Config, "DISCORD_WEBHOOK_URL", HOOK)
    monkeypatch.setattr(notify, "_post", lambda url, payload: sent.append(payload) or 204)
    assert admin.post("/api/v1/notifications/test").get_json() == {"sent": True, "channels": ["discord"]} and len(sent) == 1

    def down(url, payload):
        raise OSError(url)

    monkeypatch.setattr(notify, "_post", down)
    response = admin.post("/api/v1/notifications/test")
    assert response.status_code == 502 and "secret-token-value" not in response.get_data(as_text=True)


def test_webhook_is_never_returned_by_the_api(admin, events, discord):
    run()
    for url in ("/api/v1/rules", "/api/v1/alerts", "/api/v1/alerts/summary"):
        assert "secret-token-value" not in admin.get(url).get_data(as_text=True), url
    assert admin.get("/api/v1/alerts/summary").get_json()["discord_configured"] is True


# ----------------------------------------------------------------------------- délai moyen de résolution, worker
def test_mttr_is_the_average_time_to_resolution(admin):
    assert admin.get("/api/v1/alerts/summary").get_json()["mttr_minutes"] is None
    base = datetime(2026, 11, 14, 10, 0, tzinfo=timezone.utc)
    for i, minutes in enumerate((10, 30)):
        ext.db.alerts.insert_one({"fingerprint": f"f{i}", "status": "resolue", "severity": "elevee",
                                  "created_at": base.isoformat(), "handled_at": (base + timedelta(minutes=minutes)).isoformat()})
    ext.db.alerts.insert_one({"fingerprint": "open", "status": "nouvelle", "severity": "elevee", "created_at": base.isoformat()})
    ext.db.alerts.insert_one({"fingerprint": "bad", "status": "resolue", "severity": "elevee",
                              "created_at": base.isoformat(), "handled_at": (base - timedelta(minutes=5)).isoformat()})
    assert admin.get("/api/v1/alerts/summary").get_json()["mttr_minutes"] == 20.0


def test_mttr_after_a_real_resolution(admin, events):
    run()
    alert = admin.get("/api/v1/alerts").get_json()["alerts"][0]
    admin.patch(f"/api/v1/alerts/{alert['id']}", json={"status": "resolue"})
    assert admin.get("/api/v1/alerts/summary").get_json()["mttr_minutes"] == 0.0


def test_worker_run_records_its_heartbeat(admin, events, discord):
    assert admin.get("/api/v1/alerts/summary").get_json()["worker"] is None
    summary = worker.run_once()
    assert summary["failed_logins"]["new"] == 1
    state = admin.get("/api/v1/alerts/summary").get_json()["worker"]
    assert state["ok"] is True and state["new"] == 3 and state["notified"] == 3 and state["error"] is None


def test_worker_survives_a_failing_analysis(admin, monkeypatch):
    def boom():
        raise RuntimeError("elasticsearch down")

    monkeypatch.setattr(svc, "analyze", boom)
    assert worker.run_once() is None
    state = admin.get("/api/v1/alerts/summary").get_json()["worker"]
    assert state["ok"] is False and state["error"] == "RuntimeError"


def test_worker_skips_when_an_analysis_is_running(admin, events):
    ext.rds.set(svc.LOCK_KEY, "1")
    assert worker.run_once() is None
    assert ext.db.alerts.count_documents({}) == 0
    assert admin.get("/api/v1/alerts/summary").get_json()["worker"] is None      # pas de faux « passage réussi »


def test_worker_state_is_json_in_redis(admin, events):
    worker.run_once()
    assert json.loads(ext.rds.get(svc.WORKER_KEY))["interval"] == Config.ALERT_INTERVAL_SECONDS


# ----------------------------------------------------------------------------- pages
def test_rules_page_shows_discord_test_to_admin_only(admin, analyst):
    assert 'id="discord-test"' in admin.get("/regles").get_data(as_text=True)
    assert 'id="discord-test"' not in analyst.get("/regles").get_data(as_text=True)


def test_alerts_page_shows_mttr_and_automatic_analysis_line(analyst):
    html = analyst.get("/alertes").get_data(as_text=True)
    assert 'id="k-mttr"' in html and 'id="auto"' in html
