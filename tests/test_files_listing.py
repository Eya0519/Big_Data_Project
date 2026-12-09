"""Liste des imports : filtres de statut et de date, tri, pagination. Sans Docker (MongoDB simulé)."""
from datetime import datetime

import fakeredis
import mongomock
import pytest

from backend import create_app
from backend import extensions as ext
from backend.services import auth

ANALYST = ("analyst@test.local", "analyst-password-1")


def add(name, status, day, size=1000, rows=10):
    ext.db.file_metadata.insert_one({
        "original_name": name, "stored_name": "s_" + name, "format": "csv", "size_bytes": size,
        "uploaded_at": datetime(2026, 11, day, 9, 0), "status": status,
        "rows_expected": rows, "rows_indexed": rows if status == "indexed" else 0, "rows_errors": 0})


@pytest.fixture()
def client():
    ext.db = mongomock.MongoClient()["test"]
    ext.rds = fakeredis.FakeRedis(decode_responses=True)
    ext.es = None                       # statut non final : l'actualisation échoue sans casser la liste
    app = create_app({"TESTING": True, "SECRET_KEY": "cle-de-test"})
    auth.ensure_indexes()
    auth.create_user(*ANALYST, "analyst")
    c = app.test_client()
    assert c.post("/login", json={"email": ANALYST[0], "password": ANALYST[1]}).status_code == 200
    add("a.csv", "indexed", 10, size=300, rows=5)
    add("b.csv", "indexed", 12, size=100, rows=50)
    add("c.csv", "failed", 14, size=200, rows=7)
    add("d.csv", "indexed", 16, size=400, rows=20)
    return c


def names(response):
    return [f["original_name"] for f in response.get_json()["files"]]


def test_default_order_is_newest_first_with_totals(client):
    body = client.get("/api/v1/files").get_json()
    assert [f["original_name"] for f in body["files"]] == ["d.csv", "c.csv", "b.csv", "a.csv"]
    assert (body["total"], body["page"], body["pages"]) == (4, 1, 1)


def test_filter_by_status(client):
    assert names(client.get("/api/v1/files?status=failed")) == ["c.csv"]
    assert client.get("/api/v1/files?status=failed").get_json()["total"] == 1


def test_filter_by_period_includes_both_days(client):
    assert names(client.get("/api/v1/files?from=2026-11-12&to=2026-11-14&order=asc")) == ["b.csv", "c.csv"]


@pytest.mark.parametrize("sort,order,expected", [
    ("name", "asc", ["a.csv", "b.csv", "c.csv", "d.csv"]),
    ("size", "desc", ["d.csv", "a.csv", "c.csv", "b.csv"]),
    ("rows", "desc", ["b.csv", "d.csv", "a.csv", "c.csv"]),
    ("date", "asc", ["a.csv", "b.csv", "c.csv", "d.csv"]),
])
def test_sorting(client, sort, order, expected):
    assert names(client.get(f"/api/v1/files?sort={sort}&order={order}")) == expected


def test_pagination_cuts_the_list_and_counts_pages(client):
    first = client.get("/api/v1/files?size=3&page=1").get_json()
    second = client.get("/api/v1/files?size=3&page=2").get_json()
    assert [f["original_name"] for f in first["files"]] == ["d.csv", "c.csv", "b.csv"]
    assert [f["original_name"] for f in second["files"]] == ["a.csv"]
    assert first["pages"] == 2 and first["total"] == 4


@pytest.mark.parametrize("query", ["status=nope", "sort=colonne", "order=up", "page=0", "size=0", "size=101",
                                   "page=x", "from=hier", "to=2026-13-40"])
def test_invalid_parameters_are_refused(client, query):
    response = client.get("/api/v1/files?" + query)
    assert response.status_code == 400 and response.get_json()["error"]


def test_import_page_has_filters_sort_and_pager(client):
    html = client.get("/import").get_data(as_text=True)
    for needle in ('id="f-status"', 'id="f-from"', 'id="f-to"', 'data-sort="name"', 'data-sort="rows"', 'id="h-next"'):
        assert needle in html
