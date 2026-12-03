"""Tests des pages HTML : accès, rôle affiché, navigation. Sans Docker (bases en mémoire)."""
import fakeredis
import mongomock
import pytest

from backend import create_app
from backend import extensions as ext
from backend.services import auth

ADMIN = ("admin@test.local", "admin-password-1")
ANALYST = ("analyst@test.local", "analyst-password-1")
PAGES = ["/dashboard", "/import", "/recherche", "/alertes", "/regles", "/profil"]


@pytest.fixture()
def client():
    ext.db = mongomock.MongoClient()["test"]
    ext.rds = fakeredis.FakeRedis(decode_responses=True)
    app = create_app({"TESTING": True, "SECRET_KEY": "cle-de-test"})
    auth.ensure_indexes()
    auth.create_user(*ADMIN, "admin")
    auth.create_user(*ANALYST, "analyst")
    return app.test_client()


def sign_in(client, account):
    assert client.post("/login", json={"email": account[0], "password": account[1]}).status_code == 200


@pytest.mark.parametrize("path", PAGES)
def test_pages_redirect_to_login_when_signed_out(client, path):
    response = client.get(path)
    assert response.status_code == 302
    assert response.headers["Location"].startswith("/login?next=")


def test_root_leads_to_dashboard(client):
    assert client.get("/").headers["Location"] == "/dashboard"


@pytest.mark.parametrize("path", PAGES)
def test_pages_render_for_both_roles(client, path):
    for account in (ADMIN, ANALYST):
        sign_in(client, account)
        response = client.get(path)
        assert response.status_code == 200
        html = response.get_data(as_text=True)
        assert "SECURE<span>LOG</span>" in html and "Se déconnecter" in html


def test_role_badge_shows_the_role(client):
    sign_in(client, ADMIN)
    assert "Administrateur" in client.get("/dashboard").get_data(as_text=True)
    client.post("/logout", json={})
    sign_in(client, ANALYST)
    assert "Analyste" in client.get("/dashboard").get_data(as_text=True)


def test_active_menu_item_follows_the_page(client):
    sign_in(client, ADMIN)
    html = client.get("/import").get_data(as_text=True)
    assert 'href="/import" class="active"' in html
    assert 'href="/dashboard" class=""' in html


def test_static_files_are_public(client):
    assert client.get("/static/css/app.css").status_code == 200
    assert client.get("/static/js/dashboard.js").status_code == 200


def test_logout_form_closes_session(client):
    sign_in(client, ADMIN)
    response = client.post("/logout")
    assert response.status_code in (200, 302)
    assert client.get("/dashboard").status_code == 302
