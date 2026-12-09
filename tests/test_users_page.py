"""Page Utilisateurs : réservée à l'administrateur, qui y liste et crée des comptes. Sans Docker."""
import fakeredis
import mongomock
import pytest

from backend import create_app
from backend import extensions as ext
from backend.services import auth

ADMIN = ("admin@test.local", "admin-password-1")
ANALYST = ("analyst@test.local", "analyst-password-1")


@pytest.fixture()
def app():
    ext.db = mongomock.MongoClient()["test"]
    ext.rds = fakeredis.FakeRedis(decode_responses=True)
    application = create_app({"TESTING": True, "SECRET_KEY": "cle-de-test"})
    auth.ensure_indexes()
    auth.create_user(*ADMIN, "admin")
    auth.create_user(*ANALYST, "analyst")
    return application


def session(app, account):
    c = app.test_client()
    assert c.post("/login", json={"email": account[0], "password": account[1]}).status_code == 200
    return c


def test_users_page_requires_login(app):
    assert app.test_client().get("/utilisateurs").status_code == 302


def test_users_page_is_refused_to_an_analyst(app):
    assert session(app, ANALYST).get("/utilisateurs").status_code == 403


def test_users_page_renders_for_the_administrator(app):
    response = session(app, ADMIN).get("/utilisateurs")
    html = response.get_data(as_text=True)
    assert response.status_code == 200
    for needle in ('id="form"', 'id="email"', 'type="password"', 'autocomplete="new-password"', "/static/js/users.js"):
        assert needle in html


def test_menu_entry_is_shown_to_the_administrator_only(app):
    assert 'href="/utilisateurs"' in session(app, ADMIN).get("/dashboard").get_data(as_text=True)
    assert 'href="/utilisateurs"' not in session(app, ANALYST).get("/dashboard").get_data(as_text=True)


def test_the_page_flow_creates_an_account_without_exposing_the_password(app):
    admin = session(app, ADMIN)
    created = admin.post("/api/v1/users", json={"email": "Nouvelle@Test.local", "password": "mot-de-passe-9", "role": "analyst"})
    assert created.status_code == 201 and "mot-de-passe-9" not in created.get_data(as_text=True)
    listed = admin.get("/api/v1/users").get_json()["users"]
    assert "nouvelle@test.local" in [u["email"] for u in listed]
    assert "password" not in str(listed).lower().replace("credentials_changed_at", "")
    assert session(app, ("nouvelle@test.local", "mot-de-passe-9")).get("/api/v1/me").status_code == 200


def test_duplicate_and_invalid_accounts_are_refused(app):
    admin = session(app, ADMIN)
    assert admin.post("/api/v1/users", json={"email": ADMIN[0], "password": "mot-de-passe-9", "role": "admin"}).status_code == 409
    assert admin.post("/api/v1/users", json={"email": "x@test.local", "password": "court", "role": "admin"}).status_code == 400
    assert admin.post("/api/v1/users", json={"email": "x@test.local", "password": "mot-de-passe-9", "role": "root"}).status_code == 400


def test_dashboard_loads_chartjs_from_the_application_itself(app):
    c = session(app, ANALYST)
    html = c.get("/dashboard").get_data(as_text=True)
    assert "/static/vendor/chart.umd.min.js" in html and "cdn" not in html.lower().replace("cdnjs", "")
    assert c.get("/static/vendor/chart.umd.min.js").status_code == 200
