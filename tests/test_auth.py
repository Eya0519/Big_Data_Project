"""Tests de l'authentification et du contrôle des rôles.

Ils n'ont pas besoin de Docker : MongoDB et Redis sont remplacés par des versions en mémoire
(mongomock et fakeredis) injectées dans l'application.
"""
import fakeredis
import mongomock
import pytest

from backend import create_app
from backend import extensions as ext
from backend.services import auth

ADMIN = ("admin@test.local", "admin-password-1")
ANALYST = ("analyst@test.local", "analyst-password-1")


@pytest.fixture()
def client():
    """Application de test avec deux comptes (admin et analyste) et des bases en mémoire."""
    ext.db = mongomock.MongoClient()["test"]
    ext.rds = fakeredis.FakeRedis(decode_responses=True)
    app = create_app({"TESTING": True, "SECRET_KEY": "cle-de-test"})
    auth.ensure_indexes()
    auth.create_user(*ADMIN, "admin")
    auth.create_user(*ANALYST, "analyst")
    return app.test_client()


def login(client, account, **kwargs):
    return client.post("/login", json={"email": account[0], "password": account[1]}, **kwargs)


# --- Mots de passe et comptes -------------------------------------------------------------

def test_password_is_stored_hashed(client):
    stored = ext.db.users.find_one({"email": ADMIN[0]})
    assert stored["password_hash"] != ADMIN[1]
    assert ADMIN[1] not in str(stored)


def test_create_user_validation(client):
    with pytest.raises(ValueError, match="e-mail"):
        auth.create_user("pas-un-email", "motdepasse1", "analyst")
    with pytest.raises(ValueError, match="au moins"):
        auth.create_user("a@b.co", "court", "analyst")
    with pytest.raises(ValueError, match="Rôle"):
        auth.create_user("a@b.co", "motdepasse1", "root")
    with pytest.raises(ValueError, match="existe déjà"):
        auth.create_user(ADMIN[0].upper(), "motdepasse1", "analyst")  # e-mail normalisé en minuscules


def test_seed_does_not_overwrite_existing_account(client):
    cfg = {"ADMIN_EMAIL": ADMIN[0], "ADMIN_PASSWORD": "un-autre-mot-de-passe",
           "ANALYST_EMAIL": "", "ANALYST_PASSWORD": ""}
    auth.seed_users(cfg)
    assert login(client, ADMIN).status_code == 200            # l'ancien mot de passe fonctionne encore
    assert ext.db.users.count_documents({"email": ADMIN[0]}) == 1


# --- Accès sans connexion -----------------------------------------------------------------

@pytest.mark.parametrize("path", ["/api/v1/stats", "/api/v1/logs", "/api/v1/files", "/api/v1/me", "/search"])
def test_api_requires_login(client, path):
    response = client.get(path)
    assert response.status_code == 401
    assert response.get_json()["error"] == "Authentification requise."


def test_upload_requires_login(client):
    assert client.post("/upload").status_code == 401


@pytest.mark.parametrize("path", ["/health", "/login", "/apidocs", "/openapi.yaml"])
def test_public_routes_need_no_login(client, path):
    assert client.get(path).status_code in (200, 503)  # /health renvoie 503 sans services


# --- Connexion ----------------------------------------------------------------------------

def test_login_success_opens_session(client):
    response = login(client, ADMIN)
    assert response.status_code == 200
    assert response.get_json()["user"]["role"] == "admin"
    assert "password" not in str(response.get_json())
    me = client.get("/api/v1/me")
    assert me.status_code == 200 and me.get_json()["email"] == ADMIN[0]


def test_login_wrong_password_and_unknown_email_give_same_message(client):
    bad = client.post("/login", json={"email": ADMIN[0], "password": "mauvais-mot-de-passe"})
    unknown = client.post("/login", json={"email": "inconnu@test.local", "password": "mauvais-mot-de-passe"})
    assert bad.status_code == unknown.status_code == 401
    assert bad.get_json() == unknown.get_json()


def test_login_form_shows_error_in_html(client):
    response = client.post("/login", data={"email": ADMIN[0], "password": "mauvais"})
    assert response.status_code == 401
    assert "Identifiants invalides." in response.get_data(as_text=True)


def test_login_form_success_redirects(client):
    response = client.post("/login", data={"email": ADMIN[0], "password": ADMIN[1], "next": "/api/v1/me"})
    assert response.status_code == 302 and response.headers["Location"] == "/api/v1/me"


@pytest.mark.parametrize("target", ["https://evil.example", "//evil.example", "/\\evil.example"])
def test_login_redirect_stays_on_site(client, target):
    response = client.post("/login", data={"email": ADMIN[0], "password": ADMIN[1], "next": target})
    assert response.headers["Location"] == "/"


def test_account_locks_after_five_failures(client):
    for _ in range(auth.MAX_ATTEMPTS):
        assert client.post("/login", json={"email": ADMIN[0], "password": "mauvais-mot-de-passe"}).status_code == 401
    assert login(client, ADMIN).status_code == 429             # même le bon mot de passe est refusé


def test_logout_ends_session(client):
    login(client, ADMIN)
    assert client.post("/logout", json={}).status_code == 200
    assert client.get("/api/v1/me").status_code == 401


def test_deleted_account_loses_access(client):
    login(client, ANALYST)
    ext.db.users.delete_one({"email": ANALYST[0]})
    assert client.get("/api/v1/me").status_code == 401


# --- Rôles --------------------------------------------------------------------------------

def test_analyst_cannot_use_admin_routes(client):
    login(client, ANALYST)
    assert client.get("/api/v1/users").status_code == 403
    response = client.post("/api/v1/users", json={"email": "n@t.local", "password": "motdepasse1", "role": "analyst"})
    assert response.status_code == 403


def test_admin_lists_and_creates_users(client):
    login(client, ADMIN)
    listing = client.get("/api/v1/users").get_json()["users"]
    assert {u["email"] for u in listing} == {ADMIN[0], ANALYST[0]}
    assert all("password" not in u for u in listing)
    created = client.post("/api/v1/users", json={"email": "Nouveau@Test.local", "password": "motdepasse1", "role": "analyst"})
    assert created.status_code == 201 and created.get_json()["user"]["email"] == "nouveau@test.local"
    duplicate = client.post("/api/v1/users", json={"email": "nouveau@test.local", "password": "motdepasse1", "role": "analyst"})
    assert duplicate.status_code == 409
    invalid = client.post("/api/v1/users", json={"email": "x@t.local", "password": "court", "role": "analyst"})
    assert invalid.status_code == 400


# --- Journal d'audit ----------------------------------------------------------------------

def test_login_events_are_audited(client):
    client.post("/login", json={"email": ADMIN[0], "password": "mauvais-mot-de-passe"})
    login(client, ADMIN)
    client.post("/logout", json={})
    events = [e["event"] for e in ext.db.audit_events.find().sort("ts", 1)]
    assert events == ["login_failure", "login_success", "logout"]
    assert "password" not in str(list(ext.db.audit_events.find()))


def test_missing_secret_key_refuses_to_start():
    with pytest.raises(RuntimeError, match="SECRET_KEY"):
        create_app({"TESTING": True, "SECRET_KEY": ""})
