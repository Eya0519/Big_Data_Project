"""Page de recherche, export CSV et liste des filtres. Elasticsearch est remplacé par des données simulées."""
import fakeredis
import mongomock
import pytest

from backend import create_app
from backend import extensions as ext
from backend.services import auth
from backend.services import export as export_svc
from backend.services import search as search_svc

ANALYST = ("analyst@test.local", "analyst-password-1")


def event(i, **over):
    base = {"id": f"id{i:08d}", "timestamp": f"2026-11-14T11:{i % 60:02d}:00", "ip_source": "41.226.10.4",
            "utilisateur": "alice", "type_evenement": "authentication", "resultat": "echec", "niveau": "eleve",
            "ressource": "/login", "service": "webapp", "description": "Échec de connexion", "pays": "Tunisia",
            "source_file": "ok.csv"}
    return {**base, **over}


@pytest.fixture()
def client():
    ext.db = mongomock.MongoClient()["test"]
    ext.rds = fakeredis.FakeRedis(decode_responses=True)
    app = create_app({"TESTING": True, "SECRET_KEY": "cle-de-test"})
    auth.ensure_indexes()
    auth.create_user(*ANALYST, "analyst")
    c = app.test_client()
    assert c.post("/login", json={"email": ANALYST[0], "password": ANALYST[1]}).status_code == 200
    return c


def fake_search(rows):
    """run_search simulé : renvoie les lignes demandées selon page et size."""
    def run(p):
        start = (p["page"] - 1) * p["size"]
        return {"total": len(rows), "page": p["page"], "size": p["size"], "pages": 1, "took_ms": 1,
                "results": rows[start:start + p["size"]]}
    return run


def test_search_page_renders_filters_and_table(client):
    html = client.get("/recherche").get_data(as_text=True)
    for needle in ('id="form"', 'id="period"', 'id="level"', 'id="ip"', "Exporter (CSV)", 'id="detail"', "/static/js/search.js"):
        assert needle in html


def test_export_requires_login():
    ext.db = mongomock.MongoClient()["test"]
    ext.rds = fakeredis.FakeRedis(decode_responses=True)
    anonymous = create_app({"TESTING": True, "SECRET_KEY": "cle-de-test"}).test_client()
    assert anonymous.get("/api/v1/export.csv").status_code == 401
    assert anonymous.get("/api/v1/facets").status_code == 401


def test_export_csv_content_and_headers(client, monkeypatch):
    rows = [event(1), event(2, description="=HYPERLINK(\"http://evil\")", utilisateur="-admin")]
    monkeypatch.setattr(search_svc, "run_search", fake_search(rows))
    response = client.get("/api/v1/export.csv?level=eleve")
    assert response.status_code == 200
    assert response.mimetype == "text/csv"
    assert 'attachment; filename="securelog-export-' in response.headers["Content-Disposition"]
    text = response.get_data(as_text=True)
    assert text.startswith("﻿Date et heure,Adresse IP,Utilisateur")
    assert "Échec de connexion" in text
    assert "'=HYPERLINK" in text and "'-admin" in text       # formules neutralisées
    assert len(text.strip().splitlines()) == 3                # en-tête + 2 lignes


def test_export_is_audited_with_filters(client, monkeypatch):
    monkeypatch.setattr(search_svc, "run_search", fake_search([event(1)]))
    client.get("/api/v1/export.csv?level=eleve&page=3&size=10")
    entry = ext.db.audit_events.find_one({"event": "export_csv"})
    assert entry["email"] == ANALYST[0] and entry["rows"] == 1
    assert entry["filters"]["level"] == "eleve" and "page" not in entry["filters"]


def test_export_reads_several_chunks(client, monkeypatch):
    monkeypatch.setattr(export_svc, "CHUNK", 3)
    monkeypatch.setattr(search_svc, "run_search", fake_search([event(i) for i in range(8)]))
    lines = client.get("/api/v1/export.csv").get_data(as_text=True).strip().splitlines()
    assert len(lines) == 9                                    # en-tête + 8 événements


def test_export_rejects_invalid_filter(client):
    response = client.get("/api/v1/export.csv?ip=pas-une-ip")
    assert response.status_code == 400 and "error" in response.get_json()


def test_export_unavailable_returns_503(client, monkeypatch):
    def boom(p):
        raise RuntimeError("elasticsearch arrêté")
    monkeypatch.setattr(search_svc, "run_search", boom)
    assert client.get("/api/v1/export.csv").status_code == 503


def test_safe_cell():
    assert export_svc.safe_cell("=1+1") == "'=1+1"
    assert export_svc.safe_cell("@x") == "'@x"
    assert export_svc.safe_cell("normal") == "normal"
    assert export_svc.safe_cell(None) == ""


def test_facets_lists_values(client):
    class FakeES:
        def search(self, **kw):
            return {"aggregations": {"types": {"buckets": [{"key": "authentication"}, {"key": "firewall"}]},
                                     "services": {"buckets": [{"key": "webapp"}]}}}
    ext.es = FakeES()
    assert client.get("/api/v1/facets").get_json() == {"types": ["authentication", "firewall"], "services": ["webapp"]}
