"""Historique des recherches : chaque compte voit les siennes, l'administrateur voit tout. Sans Docker."""
import fakeredis
import mongomock
import pytest

from backend import create_app
from backend import extensions as ext
from backend.services import auth
from backend.services import search as search_svc

ADMIN = ("admin@test.local", "admin-password-1")
ANALYST = ("analyst@test.local", "analyst-password-1")
OTHER = ("autre@test.local", "autre-password-1")


def fake_run(p):
    return {"total": 7, "page": p["page"], "size": p["size"], "pages": 1, "took_ms": 1, "results": []}


@pytest.fixture()
def app(monkeypatch):
    ext.db = mongomock.MongoClient()["test"]
    ext.rds = fakeredis.FakeRedis(decode_responses=True)
    monkeypatch.setattr(search_svc, "run_search", fake_run)
    application = create_app({"TESTING": True, "SECRET_KEY": "cle-de-test"})
    auth.ensure_indexes()
    for account, role in ((ADMIN, "admin"), (ANALYST, "analyst"), (OTHER, "analyst")):
        auth.create_user(*account, role)
    return application


def session(app, account):
    c = app.test_client()
    assert c.post("/login", json={"email": account[0], "password": account[1]}).status_code == 200
    return c


def test_history_requires_login(app):
    assert app.test_client().get("/api/v1/searches").status_code == 401
    assert app.test_client().get("/historique").status_code == 302


def test_a_search_is_recorded_with_its_account(app):
    c = session(app, ANALYST)
    assert c.get("/search?q=alice&ip=41.226.10.0/24").status_code == 200
    saved = ext.db.search_history.find_one()
    assert saved["user"] == ANALYST[0] and saved["total"] == 7
    assert saved["params"]["q"] == "alice" and saved["params"]["ip"] == "41.226.10.0/24"


def test_turning_pages_does_not_add_history_entries(app):
    c = session(app, ANALYST)
    c.get("/search?q=alice&page=1")
    c.get("/search?q=alice&page=2")
    assert ext.db.search_history.count_documents({}) == 1


def test_an_analyst_only_sees_their_own_searches(app):
    mine, theirs = session(app, ANALYST), session(app, OTHER)
    mine.get("/search?q=mienne")
    theirs.get("/search?q=autre")
    items = mine.get("/api/v1/searches").get_json()["searches"]
    assert [i["params"]["q"] for i in items] == ["mienne"]
    assert items[0]["user"] == ANALYST[0]


def test_an_administrator_sees_every_account(app):
    session(app, ANALYST).get("/search?q=mienne")
    session(app, OTHER).get("/search?q=autre")
    items = session(app, ADMIN).get("/api/v1/searches").get_json()["searches"]
    assert {i["user"] for i in items} == {ANALYST[0], OTHER[0]}


def test_history_is_newest_first_and_limited(app):
    c = session(app, ANALYST)
    for word in ("un", "deux", "trois"):
        c.get(f"/search?q={word}")
    items = c.get("/api/v1/searches?limit=2").get_json()["searches"]
    assert [i["params"]["q"] for i in items] == ["trois", "deux"]


@pytest.mark.parametrize("value", ["0", "101", "abc", "-5"])
def test_history_limit_is_validated(app, value):
    response = session(app, ANALYST).get("/api/v1/searches?limit=" + value)
    assert response.status_code == 400 and "limit" in response.get_json()["error"]


def test_history_page_renders_with_its_script_and_menu_entry(app):
    html = session(app, ANALYST).get("/historique").get_data(as_text=True)
    assert "Historique des recherches" in html and "/static/js/history.js" in html
    assert 'href="/historique" class="active"' in html
