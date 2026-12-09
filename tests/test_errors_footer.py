"""Pied de page, page 404 personnalisée et page 403 : les pages restent lisibles, l'API reste en JSON."""
import fakeredis
import mongomock
import pytest

from backend import create_app
from backend import extensions as ext
from backend.services import auth

ADMIN = ("admin@test.local", "admin-password-1")
ANALYST = ("analyst@test.local", "analyst-password-1")
PAGES = ["/dashboard", "/import", "/recherche", "/historique", "/alertes", "/regles", "/profil"]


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
def test_every_page_has_the_footer(client, path):
    sign_in(client, ANALYST)
    html = client.get(path).get_data(as_text=True)
    assert 'class="footer"' in html and "Mini-projet Big Data" in html and 'href="/apidocs"' in html


def test_unknown_page_shows_the_custom_404_page(client):
    sign_in(client, ANALYST)
    response = client.get("/cette-page-n-existe-pas")
    html = response.get_data(as_text=True)
    assert response.status_code == 404
    assert "Page introuvable" in html and "Retour au tableau de bord" in html and 'class="footer"' in html
    assert "Traceback" not in html and "werkzeug" not in html.lower()      # aucun détail technique


def test_unknown_api_route_stays_json(client):
    sign_in(client, ANALYST)
    response = client.get("/api/v1/route-inconnue")
    assert response.status_code == 404
    assert response.get_json() == {"error": "L'adresse demandée n'existe pas ou a été déplacée."}


def test_unknown_page_is_not_revealed_to_signed_out_visitors(client):
    response = client.get("/cette-page-n-existe-pas")
    assert response.status_code == 302 and response.headers["Location"].startswith("/login")


def test_forbidden_page_for_analyst_is_readable_not_raw(client):
    sign_in(client, ANALYST)
    response = client.get("/utilisateurs")
    html = response.get_data(as_text=True)
    assert response.status_code == 403
    assert "Accès refusé" in html and "SECURE<span>LOG</span>" in html


def test_error_pages_load_the_stylesheet(client):
    sign_in(client, ANALYST)
    assert "/static/css/app.css" in client.get("/introuvable").get_data(as_text=True)
