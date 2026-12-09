"""Notifications dans l'application (cloche) et webhook générique. Sans Docker, rien n'est réellement envoyé."""
import hashlib
import hmac
import json
from datetime import datetime, timedelta, timezone

import pytest

from backend import extensions as ext
from backend.config import Config
from backend.services import alerts as svc
from backend.services import inbox, notify
from test_alerts_advanced import ADMIN, ANALYST, HOOK, admin, analyst, app, discord, ev, events, run  # noqa: F401

GENERIC = "https://hooks.example.test/securelog"


@pytest.fixture()
def generic(monkeypatch):
    """Webhook générique configuré ; les envois sont recueillis comme (url, payload, en-têtes)."""
    sent = []
    monkeypatch.setattr(Config, "ALERT_WEBHOOK_URL", GENERIC)
    monkeypatch.setattr(Config, "ALERT_WEBHOOK_SECRET", "")
    monkeypatch.setattr(notify, "_post", lambda url, payload, headers=None: sent.append((url, payload, headers)) or 200)
    return sent


# ----------------------------------------------------------------------------- API de la cloche
def test_notification_routes_require_login(app):
    c = app.test_client()
    for method, url in (("get", "/api/v1/notifications"), ("post", "/api/v1/notifications/read-all"),
                        ("post", "/api/v1/notifications/abc/read")):
        assert getattr(c, method)(url).status_code == 401, url


def test_each_new_alert_creates_one_notification(admin, events):
    result = run()
    assert sum(r["in_app"] for r in result.values()) == 3
    data = admin.get("/api/v1/notifications").get_json()
    assert data["unread"] == 3 and len(data["notifications"]) == 3
    first = data["notifications"][0]
    assert first["title"].startswith("Nouvelle alerte : ") and first["read"] is False and first["reminder"] is False
    assert {"id", "alert_id", "message", "severity", "ip", "count", "created_at"} <= set(first)
    run()
    assert admin.get("/api/v1/notifications").get_json()["unread"] == 3        # pas de doublon à l'analyse suivante


def test_read_state_is_per_account(admin, analyst, events):
    run()
    note = admin.get("/api/v1/notifications").get_json()["notifications"][0]
    assert admin.post(f"/api/v1/notifications/{note['id']}/read").get_json() == {"unread": 2}
    assert admin.get("/api/v1/notifications?unread=1").get_json()["unread"] == 2
    assert analyst.get("/api/v1/notifications").get_json()["unread"] == 3        # l'analyste ne voit pas le « lu » de l'admin
    mine = [n for n in admin.get("/api/v1/notifications").get_json()["notifications"] if n["id"] == note["id"]][0]
    assert mine["read"] is True
    assert admin.post(f"/api/v1/notifications/{note['id']}/read").get_json() == {"unread": 2}   # idempotent


def test_unread_filter_and_read_all(admin, events):
    run()
    assert len(admin.get("/api/v1/notifications?unread=1").get_json()["notifications"]) == 3
    assert admin.post("/api/v1/notifications/read-all").get_json() == {"marked": 3, "unread": 0}
    data = admin.get("/api/v1/notifications?unread=1").get_json()
    assert data["notifications"] == [] and data["unread"] == 0
    assert len(admin.get("/api/v1/notifications").get_json()["notifications"]) == 3      # toujours consultables
    assert admin.post("/api/v1/notifications/read-all").get_json()["marked"] == 0


def test_notification_ids_and_limit_are_validated(admin, events):
    run()
    assert admin.post("/api/v1/notifications/not-an-id/read").status_code == 400
    assert admin.post("/api/v1/notifications/" + "0" * 24 + "/read").status_code == 404
    for bad in ("0", "101", "abc", "-1", "2.5"):
        assert admin.get(f"/api/v1/notifications?limit={bad}").status_code == 400, bad
    assert len(admin.get("/api/v1/notifications?limit=2").get_json()["notifications"]) == 2


def test_notifications_are_newest_first(admin):
    for i in range(3):
        inbox.create(f"a{i}", {"severity": "elevee", "description": f"d{i}"}, f"Règle {i}")
    titles = [n["title"] for n in admin.get("/api/v1/notifications").get_json()["notifications"]]
    assert titles == ["Nouvelle alerte : Règle 2", "Nouvelle alerte : Règle 1", "Nouvelle alerte : Règle 0"]


def test_muted_and_resolved_alerts_make_no_notification(admin, events):
    admin.post("/api/v1/rules/failed_logins/silence", json={"minutes": 60})
    result = run()
    assert result["failed_logins"]["in_app"] == 0 and result["intrusion_attempt"]["in_app"] == 1
    admin.delete("/api/v1/rules/failed_logins/silence")
    ext.db.alerts.update_many({"rule": "failed_logins"}, {"$set": {"status": "resolue"}})
    assert run()["failed_logins"]["in_app"] == 0


def test_growing_alert_makes_a_reminder_after_cooldown(admin, events):
    run()
    events["failed"] += [ev("1.1.1.1", 200 + i) for i in range(3)]
    assert run()["failed_logins"]["in_app"] == 0                                 # délai de 60 min pas écoulé
    old = (datetime.now(timezone.utc) - timedelta(minutes=61)).isoformat()
    ext.db.alerts.update_one({"rule": "failed_logins"}, {"$set": {"inapp_at": old}})
    assert run()["failed_logins"]["in_app"] == 1
    top = admin.get("/api/v1/notifications?limit=1").get_json()["notifications"][0]
    assert top["title"].startswith("Rappel : ") and top["reminder"] is True


def test_notifications_work_without_any_external_channel(admin, events, monkeypatch):
    monkeypatch.setattr(Config, "DISCORD_WEBHOOK_URL", "")
    monkeypatch.setattr(Config, "ALERT_WEBHOOK_URL", "")
    result = run()
    assert all(r["notified"] == 0 for r in result.values()) and sum(r["in_app"] for r in result.values()) == 3


# ----------------------------------------------------------------------------- alertes « d'avant »
def test_alerts_from_before_the_feature_do_not_flood_the_bell(admin, events):
    old = (datetime.now(timezone.utc) - timedelta(days=2)).isoformat()
    ext.db.alerts.insert_one({"fingerprint": "intrusion_attempt:9.9.9.9", "status": "nouvelle", "severity": "elevee", "ip": "9.9.9.9",
                              "count": 1, "created_at": old, "notified_at": old, "notified_count": 1, "rule": "intrusion_attempt"})
    result = run()
    assert result["intrusion_attempt"]["in_app"] == 0                               # alerte d'avant : marquée, pas notifiée
    assert admin.get("/api/v1/notifications").get_json()["unread"] == 2             # seules les deux alertes du jour
    assert "inapp_at" in ext.db.alerts.find_one({"fingerprint": "intrusion_attempt:9.9.9.9"})
    events["intrusion"] = [ev("9.9.9.9", 0, description="Injection SQL"), ev("9.9.9.9", 5), ev("9.9.9.9", 9)]
    ext.db.alerts.update_one({"fingerprint": "intrusion_attempt:9.9.9.9"}, {"$set": {"inapp_at": old}})
    assert run()["intrusion_attempt"]["in_app"] == 1                                # grossie + délai écoulé : rappel normal


def test_enabling_an_external_channel_later_does_not_send_the_backlog(admin, events, monkeypatch):
    monkeypatch.setattr(Config, "DISCORD_WEBHOOK_URL", "")
    run()                                                                         # 3 alertes, aucun canal externe
    sent = []
    monkeypatch.setattr(Config, "DISCORD_WEBHOOK_URL", HOOK)
    monkeypatch.setattr(notify, "_post", lambda url, payload, headers=None: sent.append(payload) or 204)
    result = run()
    assert all(r["notified"] == 0 for r in result.values()) and sent == []        # l'historique n'est pas renvoyé
    events["intrusion"] = [ev("9.9.9.9", 0, description="Injection SQL"), ev("7.7.7.7", 1, description="XSS")]
    assert run()["intrusion_attempt"]["notified"] == 1 and len(sent) == 1         # une nouvelle alerte, elle, part


# ----------------------------------------------------------------------------- webhook générique
def test_generic_webhook_receives_a_stable_json(admin, events, generic):
    result = run()
    assert sum(r["notified"] for r in result.values()) == 3 and len(generic) == 3
    url, payload, headers = [g for g in generic if g[1]["rule"] == "failed_logins"][0]
    assert url == GENERIC and headers is None
    assert payload["event"] == "alert.created" and payload["severity"] == "elevee" and payload["ip"] == "1.1.1.1"
    assert set(payload) == {"event", "rule", "rule_label", "severity", "ip", "country", "count", "users", "description",
                            "first_seen", "last_seen"}


def test_generic_webhook_is_signed_when_a_secret_is_set(admin, events, generic, monkeypatch):
    monkeypatch.setattr(Config, "ALERT_WEBHOOK_SECRET", "s3cret")
    run()
    _, payload, headers = generic[0]
    expected = "sha256=" + hmac.new(b"s3cret", notify.dumps(payload).encode(), hashlib.sha256).hexdigest()
    assert headers == {"X-SecureLog-Signature": expected}
    assert json.loads(notify.dumps(payload)) == payload                             # le texte signé est celui qui est envoyé


def test_channels_are_independent(admin, events, discord, monkeypatch):
    monkeypatch.setattr(Config, "ALERT_WEBHOOK_URL", GENERIC)
    hooks = []

    def post(url, payload, headers=None):
        if url == GENERIC:
            raise OSError("webhook down")
        hooks.append(payload)
        return 204

    monkeypatch.setattr(notify, "_post", post)
    result = run()
    assert sum(r["notified"] for r in result.values()) == 3                       # Discord a bien reçu ses 3 messages
    assert ext.db.alerts.count_documents({"hook_at": {"$exists": True}}) == 0       # le webhook sera retenté
    assert ext.db.alerts.count_documents({"notified_at": {"$exists": True}}) == 3
    monkeypatch.setattr(notify, "_post", lambda url, payload, headers=None: hooks.append((url, payload)) or 200)
    again = run()
    assert sum(r["notified"] for r in again.values()) == 3                         # le webhook rattrape, Discord n'est pas doublé
    assert sum(1 for h in hooks if isinstance(h, tuple)) == 3 and len([h for h in hooks if not isinstance(h, tuple)]) == 3


def test_invalid_generic_url_is_refused(monkeypatch):
    for bad in ("ftp://x.example/a", "javascript:alert(1)", "not a url", "https:///nohost"):
        monkeypatch.setattr(Config, "ALERT_WEBHOOK_URL", bad)
        with pytest.raises(notify.NotifyError, match="pas valide"):
            notify.send_test_generic()


def test_test_endpoint_covers_every_configured_channel(admin, generic, monkeypatch):
    monkeypatch.setattr(Config, "DISCORD_WEBHOOK_URL", HOOK)
    assert admin.post("/api/v1/notifications/test").get_json() == {"sent": True, "channels": ["discord", "webhook"]}
    assert [g[0] for g in generic] == [HOOK, GENERIC] and generic[1][1]["event"] == "test"

    def post(url, payload, headers=None):
        if url == GENERIC:
            raise OSError(url)
        return 204

    monkeypatch.setattr(notify, "_post", post)
    response = admin.post("/api/v1/notifications/test")
    body = response.get_json()
    assert response.status_code == 502 and body["failed"] == ["webhook"] and body["sent"] == ["discord"]
    assert "hooks.example.test" not in response.get_data(as_text=True)


def test_test_endpoint_without_any_channel(admin, monkeypatch):
    monkeypatch.setattr(Config, "DISCORD_WEBHOOK_URL", "")
    monkeypatch.setattr(Config, "ALERT_WEBHOOK_URL", "")
    assert admin.post("/api/v1/notifications/test").status_code == 400


def test_generic_webhook_secrets_never_leave_the_server(admin, events, generic, monkeypatch):
    monkeypatch.setattr(Config, "ALERT_WEBHOOK_SECRET", "s3cret-value")
    run()
    for url in ("/api/v1/rules", "/api/v1/alerts", "/api/v1/alerts/summary", "/api/v1/notifications", "/regles", "/alertes"):
        body = admin.get(url).get_data(as_text=True)
        assert "s3cret-value" not in body and "hooks.example.test" not in body, url
    assert admin.get("/api/v1/alerts/summary").get_json()["webhook_configured"] is True


# ----------------------------------------------------------------------------- pages
@pytest.mark.parametrize("path", ["/dashboard", "/alertes", "/regles", "/historique", "/recherche", "/profil"])
def test_every_page_has_the_bell(analyst, path):
    html = analyst.get(path).get_data(as_text=True)
    assert 'id="bell-btn"' in html and "js/notifications.js" in html


def test_bell_script_is_served_and_uses_text_nodes_only(analyst):
    js = analyst.get("/static/js/notifications.js").get_data(as_text=True)
    assert "innerHTML" not in js and "/api/v1/notifications" in js


def test_worker_heartbeat_counts_in_app_notifications(admin, events):
    from worker import run_once
    run_once()
    assert admin.get("/api/v1/alerts/summary").get_json()["worker"]["in_app"] == 3
