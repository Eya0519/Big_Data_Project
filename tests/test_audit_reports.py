"""Journal d'audit (consultation, filtres, export) et rapport mensuel de conformité. Sans Docker."""
import csv
import io
from datetime import date, datetime, timedelta, timezone

import fakeredis
import mongomock
import pytest

from backend import create_app
from backend import extensions as ext
from backend.services import alerts as alerts_svc
from backend.services import audit as audit_svc
from backend.services import auth
from backend.services import reports as rep

ADMIN = ("admin@test.local", "admin-password-1")
ANALYST = ("analyst@test.local", "analyst-password-1")
MONTH = "2026-11"


@pytest.fixture()
def app():
    ext.db = mongomock.MongoClient()["test"]
    ext.rds = fakeredis.FakeRedis(decode_responses=True)
    application = create_app({"TESTING": True, "SECRET_KEY": "cle-de-test"})
    auth.ensure_indexes()
    alerts_svc.ensure_indexes()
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


def put(event, email, ip, ts, **extra):
    ext.db.audit_events.insert_one({"ts": ts, "event": event, "email": email, "ip": ip, **extra})


# ----------------------------------------------------------------------------- journal d'audit
def test_audit_requires_the_administrator(app, analyst):
    c = app.test_client()
    for url in ("/api/v1/audit", "/api/v1/audit/export.csv", "/api/v1/reports/monthly", "/api/v1/reports/monthly.csv"):
        assert c.get(url).status_code == 401, url
        assert analyst.get(url).status_code == 403, url


def test_audit_pages_are_admin_only(admin, analyst):
    for path in ("/audit", "/rapports"):
        assert admin.get(path).status_code == 200
        assert analyst.get(path).status_code == 403
    assert 'href="/audit"' in admin.get("/dashboard").get_data(as_text=True)
    assert 'href="/audit"' not in analyst.get("/dashboard").get_data(as_text=True)


def test_audit_lists_newest_first_with_labels_and_details(admin):
    put("login_failure", "a@x.test", "1.1.1.1", "2026-11-02T10:00:00+00:00")
    put("rule_updated", "admin@test.local", "2.2.2.2", "2026-11-03T10:00:00+00:00", rule="failed_logins", params={"threshold": 3})
    data = admin.get("/api/v1/audit").get_json()
    first = [e for e in data["events"] if e["event"] == "rule_updated"][0]
    assert data["events"][0]["ts"] >= data["events"][-1]["ts"]
    assert first["label"] == "Modification d'une règle" and first["details"] == {"rule": "failed_logins", "params": {"threshold": 3}}
    assert "_id" not in first and "password" not in str(data["events"]).lower()
    assert any(t["key"] == "export_csv" for t in data["event_types"])


def test_audit_filters(admin):
    put("login_failure", "alice@x.test", "1.1.1.1", "2026-11-02T10:00:00+00:00")
    put("login_failure", "bob@x.test", "1.1.1.1", "2026-11-10T10:00:00+00:00")
    put("login_success", "alice@x.test", "3.3.3.3", "2026-11-30T23:59:59+00:00")

    def n(qs):
        return admin.get("/api/v1/audit?" + qs).get_json()["total"]
    assert n("event=login_failure") == 2 and n("email=alice") == 2 and n("ip=3.3.3.3") == 1
    assert n("from=2026-11-10&to=2026-11-10") == 1 and n("from=2026-11-30&to=2026-11-30") == 1   # jour entier, bornes incluses
    assert n("from=2026-11-03&to=2026-11-29") == 1 and n("event=login_failure&email=bob") == 1
    assert n("email=a.l") == 0                                                                      # pas d'expression régulière libre


@pytest.mark.parametrize("qs", ["event=nope", "ip=999.1.1.1", "from=hier", "to=2026-13-01", "from=2026-11-05&to=2026-11-01",
                                "page=0", "size=0", "size=101", "size=abc", "email=" + "x" * 130])
def test_audit_rejects_bad_parameters(admin, qs):
    assert admin.get("/api/v1/audit?" + qs).status_code == 400


def test_audit_pagination(admin):
    for i in range(7):
        put("logout", "a@x.test", "1.1.1.1", f"2026-11-0{i + 1}T10:00:00+00:00")
    page2 = admin.get("/api/v1/audit?event=logout&size=3&page=2").get_json()
    assert page2["total"] == 7 and page2["pages"] == 3 and len(page2["events"]) == 3
    assert admin.get("/api/v1/audit?event=logout&size=3&page=3").get_json()["events"][0]["ts"].startswith("2026-11-01")


def test_audit_export_is_csv_filtered_audited_and_formula_safe(admin):
    put("login_failure", "=cmd@x.test", "1.1.1.1", "2026-11-02T10:00:00+00:00")
    put("login_success", "ok@x.test", "1.1.1.2", "2026-11-03T10:00:00+00:00")
    response = admin.get("/api/v1/audit/export.csv?event=login_failure")
    assert response.mimetype == "text/csv" and "attachment" in response.headers["Content-Disposition"]
    rows = list(csv.reader(io.StringIO(response.get_data(as_text=True).lstrip("﻿"))))
    assert rows[0][:3] == ["Date (UTC)", "Événement", "Compte"] and len(rows) == 2
    assert rows[1][2] == "'=cmd@x.test"                                                       # formule neutralisée
    entry = ext.db.audit_events.find_one({"event": "audit_exported"})
    assert entry["email"] == ADMIN[0] and entry["filters"] == {"event": "login_failure"} and entry["rows"] == 1
    assert admin.get("/api/v1/audit/export.csv?ip=nope").status_code == 400


def test_importing_a_file_is_audited(admin, tmp_path, monkeypatch):
    monkeypatch.setitem(admin.application.config, "UPLOAD_DIR", str(tmp_path))
    data = b"timestamp,ip_source,utilisateur,type_evenement,resultat,niveau,ressource,service,description\n" \
           b"2026-11-02T10:00:00Z,1.1.1.1,alice,authentication,echec,eleve,/login,webapp,Echec\n"
    response = admin.post("/upload", data={"file": (io.BytesIO(data), "logs.csv")}, content_type="multipart/form-data")
    assert response.status_code == 201, response.get_data(as_text=True)
    entry = ext.db.audit_events.find_one({"event": "file_imported"})
    assert entry["email"] == ADMIN[0] and entry["file"] == "logs.csv" and entry["format"] == "csv"


# ----------------------------------------------------------------------------- rapport mensuel
def test_period_bounds_and_validation():
    today = date(2026, 12, 9)
    assert rep.period("2026-11", today) == ("2026-11", "2026-11-01", "2026-12-01")
    assert rep.period("2026-12", today) == ("2026-12", "2026-12-01", "2027-01-01")
    assert rep.period(None, today)[0] == "2026-12" and rep.period("2025-12", today)[2] == "2026-01-01"
    for bad in ("2027-01", "2026-13", "2026-1", "26-11", "novembre", "1999-12", "2026-11-01", 5):
        with pytest.raises(rep.ReportError):
            rep.period(bad, today)


FAKE_EVENTS = {"events": 1000, "auth_total": 200, "auth_success": 150, "auth_failed": 50,
               "top_ips": [{"key": "1.1.1.1", "count": 30}], "countries": [{"key": "Russia", "count": 20}],
               "foreign_auth": 12, "intrusions": 4, "levels": {"eleve": 100, "faible": 900}}


@pytest.fixture()
def seeded(app, monkeypatch):
    seen = {}

    def fake(start, end, authorized):
        seen.update(start=start, end=end, authorized=authorized)
        return FAKE_EVENTS

    monkeypatch.setattr(rep, "events_part", fake)
    alerts_svc.ensure_rules()
    base = datetime(2026, 11, 10, 10, 0, tzinfo=timezone.utc)
    docs = [("critique", "nouvelle", None), ("critique", "resolue", 30), ("elevee", "resolue", 90), ("elevee", "en_cours", None)]
    for i, (sev, status, minutes) in enumerate(docs):
        doc = {"fingerprint": f"f{i}", "severity": sev, "status": status, "rule": "failed_logins", "created_at": base.isoformat()}
        if minutes:
            doc["handled_at"] = (base + timedelta(minutes=minutes)).isoformat()
        ext.db.alerts.insert_one(doc)
    ext.db.alerts.insert_one({"fingerprint": "other-month", "severity": "faible", "status": "nouvelle", "rule": "x",
                              "created_at": datetime(2026, 10, 31, 23, 59, tzinfo=timezone.utc).isoformat()})
    ext.db.file_metadata.insert_one({"status": "indexed", "uploaded_at": datetime(2026, 11, 5, 9), "rows_indexed": 90, "rows_errors": 10})
    ext.db.file_metadata.insert_one({"status": "failed", "uploaded_at": datetime(2026, 11, 6, 9), "rows_indexed": 0, "rows_errors": 5})
    ext.db.file_metadata.insert_one({"status": "indexed", "uploaded_at": datetime(2026, 12, 1, 0, 0), "rows_indexed": 999, "rows_errors": 0})
    put("login_success", "a@x.test", "1.1.1.1", "2026-11-02T10:00:00+00:00")
    put("login_success", "b@x.test", "1.1.1.1", "2026-11-03T10:00:00+00:00")
    put("login_success", "a@x.test", "1.1.1.1", "2026-11-04T10:00:00+00:00")
    put("login_failure", "a@x.test", "1.1.1.1", "2026-11-05T10:00:00+00:00")
    put("login_failure", "a@x.test", "1.1.1.1", "2026-12-01T00:00:00+00:00")               # hors période
    return seen


def test_report_content(admin, seeded):
    r = admin.get(f"/api/v1/reports/monthly?month={MONTH}").get_json()
    assert r["month"] == MONTH and r["from"] == "2026-11-01" and r["to"] == "2026-12-01"
    assert seeded["start"] == "2026-11-01" and seeded["end"] == "2026-12-01" and seeded["authorized"] == ["Tunisia", "France"]
    assert r["auth"] == {"total": 200, "success": 150, "failed": 50, "success_rate": 75.0, "foreign": 12}
    a = r["alerts"]
    assert a["created"] == 4 and a["resolved"] == 2 and a["resolution_rate"] == 50.0                  # l'alerte d'octobre est exclue
    assert a["by_severity"]["critique"] == 2 and a["by_severity"]["elevee"] == 2 and a["by_status"]["en_cours"] == 1
    assert a["mttr_minutes"] == 60.0 and a["open_critical_now"] == 1
    assert r["imports"] == {"files": 2, "rows_indexed": 90, "rows_errors": 15, "by_status": {"indexed": 1, "failed": 1}}
    assert r["audit"]["by_event"]["login_success"] == 3 and r["audit"]["by_event"]["login_failure"] == 1
    assert r["audit"]["active_accounts"] == 2


def test_report_checks_say_what_was_found(admin, seeded):
    checks = {c["label"]: c for c in admin.get(f"/api/v1/reports/monthly?month={MONTH}").get_json()["checks"]}
    assert checks["Journal d'audit actif"]["ok"] is True
    assert checks["Aucune alerte critique laissée ouverte"]["ok"] is False
    assert checks["Connexions depuis des pays non autorisés"]["ok"] is False and "12" in checks["Connexions depuis des pays non autorisés"]["detail"]
    assert checks["Alertes traitées"]["ok"] is True


def test_empty_month_gives_zeroes_and_no_division_error(admin, monkeypatch):
    empty = {**FAKE_EVENTS, "events": 0, "auth_total": 0, "auth_success": 0, "auth_failed": 0, "top_ips": [], "countries": [],
             "foreign_auth": 0, "intrusions": 0, "levels": {}}
    monkeypatch.setattr(rep, "events_part", lambda *a: empty)
    r = admin.get("/api/v1/reports/monthly?month=2026-01").get_json()
    assert r["auth"]["success_rate"] is None and r["alerts"]["resolution_rate"] is None and r["alerts"]["mttr_minutes"] is None
    assert admin.get("/api/v1/reports/monthly.csv?month=2026-01").status_code == 200


def test_report_defaults_to_current_month_and_validates(admin, monkeypatch):
    monkeypatch.setattr(rep, "events_part", lambda *a: FAKE_EVENTS)
    assert admin.get("/api/v1/reports/monthly").get_json()["month"] == datetime.now(timezone.utc).strftime("%Y-%m")
    for bad in ("2999-01", "abc", "2026-13"):
        assert admin.get(f"/api/v1/reports/monthly?month={bad}").status_code == 400, bad


def test_report_csv_and_audit(admin, seeded):
    response = admin.get(f"/api/v1/reports/monthly.csv?month={MONTH}")
    assert response.mimetype == "text/csv" and f"securelog-rapport-{MONTH}.csv" in response.headers["Content-Disposition"]
    rows = list(csv.reader(io.StringIO(response.get_data(as_text=True).lstrip("﻿"))))
    assert rows[0] == ["Rubrique", "Indicateur", "Valeur"]
    assert ["Authentifications", "Taux de réussite (%)", "75.0"] in rows and ["Alertes", "Créées", "4"] in rows
    entry = ext.db.audit_events.find_one({"event": "report_generated", "format": "csv"})
    assert entry["email"] == ADMIN[0] and entry["month"] == MONTH


def test_report_failure_returns_503(admin, monkeypatch):
    def boom(*a):
        raise RuntimeError("elasticsearch down")

    monkeypatch.setattr(rep, "events_part", boom)
    assert admin.get("/api/v1/reports/monthly?month=2026-11").status_code == 503


def test_events_part_reads_the_aggregations(monkeypatch):
    class FakeES:
        def search(self, **kw):
            self.kw = kw

            def b(*pairs):
                return {"buckets": [{"key": k, "doc_count": n} for k, n in pairs]}

            return {"hits": {"total": {"value": 42}}, "aggregations": {
                "auth": {"doc_count": 10, "by_result": b(("succes", 7), ("echec", 3))},
                "failed": {"doc_count": 3, "ips": b(("1.1.1.1", 3)), "countries": b(("Russia", 2))},
                "foreign": {"doc_count": 2}, "intrusions": {"doc_count": 1}, "levels": b(("eleve", 5))}}

    es = FakeES()
    ext.es = es
    out = rep.events_part("2026-11-01", "2026-12-01", ["Tunisia"])
    assert out["events"] == 42 and out["auth_success"] == 7 and out["auth_failed"] == 3 and out["foreign_auth"] == 2
    assert out["top_ips"] == [{"key": "1.1.1.1", "count": 3}] and out["levels"] == {"eleve": 5}
    assert es.kw["query"]["bool"]["filter"][0]["range"]["@timestamp"] == {"gte": "2026-11-01", "lt": "2026-12-01", "format": "yyyy-MM-dd"}


def test_report_page_has_month_picker_and_print(admin):
    html = admin.get("/rapports").get_data(as_text=True)
    assert 'id="month"' in html and 'id="print"' in html and "monthly.csv" in html


def test_dashboard_shows_the_success_rate_card(analyst):
    assert 'id="k-rate"' in analyst.get("/dashboard").get_data(as_text=True)
