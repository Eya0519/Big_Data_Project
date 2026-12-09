"""Moteur d'alertes, règles et pages associées. Sans Docker : bases en mémoire, Elasticsearch simulé."""
from datetime import datetime, timedelta, timezone

import fakeredis
import mongomock
import pytest

from backend import create_app
from backend import extensions as ext
from backend.services import alerts as svc
from backend.services import auth

ADMIN = ("admin@test.local", "admin-password-1")
ANALYST = ("analyst@test.local", "analyst-password-1")
T0 = datetime(2026, 11, 14, 11, 0, 0, tzinfo=timezone.utc)


def ev(ip, seconds, user="alice", result="echec", country=None, description=None):
    return {"ip": ip, "ts": T0 + timedelta(seconds=seconds), "user": user, "result": result,
            "country": country, "description": description}


# ----------------------------------------------------------------------------- détection pure
def test_failed_logins_threshold_and_window():
    burst = [ev("1.1.1.1", i * 30) for i in range(6)]                  # 6 échecs en 2 min 30
    found = svc.detect_failed_logins(burst, threshold=5, window_minutes=5)
    assert len(found) == 1 and found[0]["count"] == 6 and found[0]["severity"] == "elevee"
    assert found[0]["ip"] == "1.1.1.1" and found[0]["users"] == ["alice"]


def test_failed_logins_slow_attempts_are_not_flagged():
    slow = [ev("1.1.1.1", i * 120) for i in range(10)]                 # 1 échec toutes les 2 min : 3 par fenêtre de 5 min
    assert svc.detect_failed_logins(slow, threshold=5, window_minutes=5) == []


def test_failed_logins_double_threshold_is_critical():
    burst = [ev("2.2.2.2", i * 10) for i in range(12)]
    assert svc.detect_failed_logins(burst, 5, 5)[0]["severity"] == "critique"


def test_failed_logins_separate_bursts_make_separate_alerts():
    first = [ev("3.3.3.3", i * 20) for i in range(6)]
    second = [ev("3.3.3.3", 3600 + i * 20) for i in range(6)]          # une heure plus tard
    found = svc.detect_failed_logins(first + second, 5, 5)
    assert len(found) == 2 and len({a["fingerprint"] for a in found}) == 2


def test_failed_logins_counts_each_ip_separately():
    mixed = [ev("4.4.4.4", i * 10) for i in range(3)] + [ev("5.5.5.5", i * 10) for i in range(3)]
    assert svc.detect_failed_logins(mixed, 5, 5) == []                 # 3 + 3, jamais 5 depuis la même IP


def test_unauthorized_country_severity_depends_on_success():
    events = [ev("6.6.6.6", 0, result="echec", country="Russia"), ev("6.6.6.6", 5, result="echec", country="Russia"),
              ev("7.7.7.7", 0, result="succes", country="China"), ev("8.8.8.8", 0, country="france")]
    found = {a["ip"]: a for a in svc.detect_unauthorized_country(events, ["Tunisia", "France"])}
    assert set(found) == {"6.6.6.6", "7.7.7.7"}                        # « france » (casse différente) est autorisé
    assert found["6.6.6.6"]["severity"] == "moyenne" and found["6.6.6.6"]["count"] == 2
    assert found["7.7.7.7"]["severity"] == "elevee"


def test_intrusions_grouped_by_ip():
    events = [ev("9.9.9.9", i, description="Injection SQL") for i in range(3)] + [ev("10.0.0.1", 0, description="XSS")]
    found = {a["ip"]: a for a in svc.detect_intrusions(events)}
    assert found["9.9.9.9"]["severity"] == "critique" and found["9.9.9.9"]["count"] == 3
    assert found["10.0.0.1"]["severity"] == "elevee" and "XSS" in found["10.0.0.1"]["description"]


# ----------------------------------------------------------------------------- API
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
def fake_events(monkeypatch):
    failed = [ev("1.1.1.1", i * 20) for i in range(6)]
    foreign = [ev("6.6.6.6", 0, result="succes", country="Russia")]
    intrusion = [ev("9.9.9.9", 0, description="Injection SQL")]
    monkeypatch.setattr(svc, "fetch_failed", lambda: failed)
    monkeypatch.setattr(svc, "fetch_foreign", lambda authorized: foreign)
    monkeypatch.setattr(svc, "fetch_intrusions", lambda: intrusion)


def test_api_requires_login(app):
    c = app.test_client()
    for method, url in (("get", "/api/v1/alerts"), ("get", "/api/v1/alerts/summary"), ("post", "/api/v1/alerts/analyze"),
                        ("get", "/api/v1/rules"), ("put", "/api/v1/rules/failed_logins"), ("patch", "/api/v1/alerts/abc")):
        assert getattr(c, method)(url).status_code == 401, url


def test_analyze_creates_alerts_without_duplicates(admin, fake_events):
    first = admin.post("/api/v1/alerts/analyze").get_json()
    assert first["rules"]["failed_logins"] == {"detected": 1, "new": 1, "notified": 0, "in_app": 1}
    assert first["summary"]["total"] == 3
    second = admin.post("/api/v1/alerts/analyze").get_json()
    assert all(r["new"] == 0 for r in second["rules"].values()) and second["summary"]["total"] == 3


def test_rerun_keeps_status(admin, fake_events):
    admin.post("/api/v1/alerts/analyze")
    alert = admin.get("/api/v1/alerts?severity=elevee").get_json()["alerts"][0]
    assert admin.patch(f"/api/v1/alerts/{alert['id']}", json={"status": "en_cours"}).status_code == 200
    admin.post("/api/v1/alerts/analyze")
    again = [a for a in admin.get("/api/v1/alerts").get_json()["alerts"] if a["id"] == alert["id"]][0]
    assert again["status"] == "en_cours" and again["handled_by"] == ADMIN[0]


def test_disabled_rule_is_not_run(admin, fake_events):
    assert admin.put("/api/v1/rules/failed_logins", json={"enabled": False}).status_code == 200
    result = admin.post("/api/v1/alerts/analyze").get_json()["rules"]
    assert "failed_logins" not in result and "intrusion_attempt" in result


def test_list_filters_and_summary(analyst, admin, fake_events):
    admin.post("/api/v1/alerts/analyze")
    assert analyst.get("/api/v1/alerts?severity=elevee").get_json()["total"] == 3
    assert analyst.get("/api/v1/alerts?severity=critique").get_json()["total"] == 0
    assert analyst.get("/api/v1/alerts?status=resolue").get_json()["total"] == 0
    s = analyst.get("/api/v1/alerts/summary").get_json()
    assert s["total"] == 3 and s["by_status"]["nouvelle"] == 3 and set(s["by_severity"]) == set(svc.SEVERITIES)


def test_list_filters_by_ip(admin, fake_events):
    admin.post("/api/v1/alerts/analyze")
    found = admin.get("/api/v1/alerts?ip=1.1.1.1").get_json()
    assert found["total"] == 1 and found["alerts"][0]["ip"] == "1.1.1.1"
    assert admin.get("/api/v1/alerts?ip=8.8.4.4").get_json()["total"] == 0
    assert admin.get("/api/v1/alerts?ip=pas-une-ip").status_code == 400


def test_list_rejects_bad_parameters(admin):
    for url in ("/api/v1/alerts?severity=enorme", "/api/v1/alerts?status=x", "/api/v1/alerts?page=0",
                "/api/v1/alerts?size=500", "/api/v1/alerts?page=a"):
        assert admin.get(url).status_code == 400, url


def test_status_change_validation_and_audit(analyst, admin, fake_events):
    admin.post("/api/v1/alerts/analyze")
    alert_id = admin.get("/api/v1/alerts").get_json()["alerts"][0]["id"]
    assert analyst.patch(f"/api/v1/alerts/{alert_id}", json={"status": "resolue"}).get_json()["status"] == "resolue"
    assert analyst.patch(f"/api/v1/alerts/{alert_id}", json={"status": "n-importe-quoi"}).status_code == 400
    assert analyst.patch(f"/api/v1/alerts/{alert_id}", data="pas du json").status_code == 400
    assert analyst.patch("/api/v1/alerts/pas-un-id", json={"status": "resolue"}).status_code == 400
    assert analyst.patch("/api/v1/alerts/" + "a" * 24, json={"status": "resolue"}).status_code == 404
    entry = ext.db.audit_events.find_one({"event": "alert_status_changed"})
    assert entry["email"] == ANALYST[0] and entry["status"] == "resolue"


def test_concurrent_analysis_returns_409(admin, fake_events):
    ext.rds.set(svc.LOCK_KEY, "1")
    assert admin.post("/api/v1/alerts/analyze").status_code == 409


def test_analysis_failure_returns_503(admin, monkeypatch):
    def boom():
        raise RuntimeError("elasticsearch arrêté")
    monkeypatch.setattr(svc, "fetch_failed", boom)
    assert admin.post("/api/v1/alerts/analyze").status_code == 503
    assert not ext.rds.exists(svc.LOCK_KEY)                  # le verrou est bien libéré malgré l'erreur


def test_analysis_is_audited(admin, fake_events):
    admin.post("/api/v1/alerts/analyze")
    assert ext.db.audit_events.find_one({"event": "alerts_analyzed"})["email"] == ADMIN[0]


# ----------------------------------------------------------------------------- règles
def test_rules_listed_with_defaults_and_descriptions(analyst):
    rules = analyst.get("/api/v1/rules").get_json()["rules"]
    assert [r["key"] for r in rules] == ["failed_logins", "unauthorized_country", "intrusion_attempt"]
    first = rules[0]
    assert first["params"] == {"threshold": 5, "window_minutes": 5, "auto_block": True} and "5 échecs" in first["description"]
    assert "Tunisia, France" in rules[1]["description"]


def test_only_admin_can_edit_rules(analyst, admin):
    assert analyst.put("/api/v1/rules/failed_logins", json={"enabled": False}).status_code == 403
    r = admin.put("/api/v1/rules/failed_logins", json={"params": {"threshold": 8, "window_minutes": 2}, "enabled": True})
    assert r.status_code == 200 and r.get_json()["params"] == {"threshold": 8, "window_minutes": 2, "auto_block": True}
    assert ext.db.audit_events.find_one({"event": "rule_updated"})["email"] == ADMIN[0]


@pytest.mark.parametrize("key, body", [
    ("failed_logins", {"params": {"threshold": 1}}), ("failed_logins", {"params": {"threshold": 101}}),
    ("failed_logins", {"params": {"threshold": "5"}}), ("failed_logins", {"params": {"threshold": True}}),
    ("failed_logins", {"params": {"window_minutes": 0}}), ("failed_logins", {"enabled": "oui"}),
    ("failed_logins", {}), ("failed_logins", {"params": "x"}),
    ("unauthorized_country", {"params": {"authorized_countries": []}}),
    ("unauthorized_country", {"params": {"authorized_countries": "France"}}),
    ("unauthorized_country", {"params": {"authorized_countries": [""]}})])
def test_invalid_rule_values_are_refused(admin, key, body):
    assert admin.put(f"/api/v1/rules/{key}", json=body).status_code == 400


def test_countries_are_cleaned_and_unknown_rule_404(admin):
    r = admin.put("/api/v1/rules/unauthorized_country", json={"params": {"authorized_countries": [" France ", "Tunisia", "France"]}})
    assert r.get_json()["params"]["authorized_countries"] == ["France", "Tunisia"]
    assert admin.put("/api/v1/rules/inconnue", json={"enabled": True}).status_code == 404
    assert admin.put("/api/v1/rules/failed_logins", json=["pas", "un", "objet"]).status_code == 400


def test_existing_rule_is_not_overwritten_by_defaults(admin):
    admin.put("/api/v1/rules/failed_logins", json={"params": {"threshold": 9}})
    svc.ensure_rules()
    assert ext.db.rules.find_one({"key": "failed_logins"})["params"]["threshold"] == 9


# ----------------------------------------------------------------------------- pages
@pytest.mark.parametrize("path", ["/alertes", "/regles"])
def test_pages_render(admin, analyst, path):
    for client in (admin, analyst):
        html = client.get(path).get_data(as_text=True)
        assert "SECURE<span>LOG</span>" in html


def test_rules_page_is_read_only_for_analyst(admin, analyst):
    assert 'data-admin="true"' in admin.get("/regles").get_data(as_text=True)
    html = analyst.get("/regles").get_data(as_text=True)
    assert 'data-admin="false"' in html and "Lecture seule" in html


def test_alerts_page_has_analyze_button(analyst):
    html = analyst.get("/alertes").get_data(as_text=True)
    assert "Analyser maintenant" in html and "/static/js/alerts.js" in html
