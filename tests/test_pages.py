"""Tests des pages HTML : accès, rôle affiché, navigation. Sans Docker (bases en mémoire)."""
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


def test_import_page_has_type_selector_and_file_filter(client):
    sign_in(client, ANALYST)
    html = client.get("/import").get_data(as_text=True)
    assert '<option value="csv">CSV</option>' in html and '<option value="json">JSON</option>' in html
    assert 'accept=".csv"' in html                       # filtre initial du sélecteur de fichiers
    assert "Importer les logs" in html and "/static/js/import.js" in html


# --- Kibana intégré -------------------------------------------------------------------------

def test_kibana_dashboard_found_by_title(monkeypatch):
    import io
    import json
    from backend.services import kibana
    kibana._cache.update(at=float("-inf"), value=None)
    body = json.dumps({"saved_objects": [
        {"id": "autre", "attributes": {"title": "Autre"}},
        {"id": "abc-123", "attributes": {"title": "SecureLog – Vue d'ensemble"}}]}).encode()
    monkeypatch.setattr(kibana, "urlopen", lambda *a, **k: io.BytesIO(body))
    cfg = {"KIBANA_URL": "http://kibana:5601", "KIBANA_PUBLIC_URL": "http://localhost:5601",
           "KIBANA_DASHBOARD_TITLE": "SecureLog"}
    assert kibana.find_dashboard_id(cfg) == "abc-123"
    url = kibana.embed_url(cfg)
    assert url.startswith("http://localhost:5601/app/dashboards#/view/abc-123?embed=true")
    assert "show-time-filter=true" in url                       # le sélecteur de temps reste visible
    assert "now-5y" in url and "refreshInterval" in url         # période large et actualisation automatique


def test_kibana_missing_shows_message_not_error(client, monkeypatch):
    from backend.services import kibana
    kibana._cache.update(at=float("-inf"), value=None)

    def boom(*a, **k):
        raise OSError("kibana arrêté")
    monkeypatch.setattr(kibana, "urlopen", boom)
    sign_in(client, ANALYST)
    for path in ("/dashboard", "/analyses"):
        response = client.get(path)
        assert response.status_code == 200
        assert "pas encore disponible" in response.get_data(as_text=True)


def test_kibana_iframe_shown_when_dashboard_exists(client, monkeypatch):
    from backend.services import kibana
    kibana._cache.update(at=10**12, value="abc-123")      # résultat déjà en mémoire
    monkeypatch.setattr(kibana.time, "monotonic", lambda: 10**12)
    sign_in(client, ANALYST)
    html = client.get("/analyses").get_data(as_text=True)
    assert '<iframe class="kibana"' in html and "abc-123" in html
