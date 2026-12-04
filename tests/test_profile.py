"""Tests de la page Profil : changement de mot de passe, activité récente, comptes. Sans Docker."""
import fakeredis
import mongomock
import pytest

from backend import create_app
from backend import extensions as ext
from backend.services import auth

ADMIN = ("admin@test.local", "admin-password-1")
ANALYST = ("analyst@test.local", "analyst-password-1")
NEW = "nouveau-mot-de-passe-9"


@pytest.fixture()
def client():
    ext.db = mongomock.MongoClient()["test"]
    ext.rds = fakeredis.FakeRedis(decode_responses=True)
    app = create_app({"TESTING": True, "SECRET_KEY": "cle-de-test"})
    auth.ensure_indexes()
    auth.create_user(*ADMIN, "admin")
    auth.create_user(*ANALYST, "analyst")
    return app.test_client()


def login(client, account, password=None):
    return client.post("/login", json={"email": account[0], "password": password or account[1]})


def change(client, current, new):
    return client.post("/api/v1/me/password", json={"current_password": current, "new_password": new})


def test_profile_routes_require_login(client):
    assert client.post("/api/v1/me/password", json={}).status_code == 401
    assert client.get("/api/v1/me/activity").status_code == 401


def test_change_password_replaces_the_old_one(client):
    login(client, ANALYST)
    assert change(client, ANALYST[1], NEW).status_code == 200
    assert client.get("/api/v1/me").status_code == 200            # la session reste ouverte
    client.post("/logout", json={})
    assert login(client, ANALYST).status_code == 401              # l'ancien ne fonctionne plus
    assert login(client, ANALYST, NEW).status_code == 200
    stored = ext.db.users.find_one({"email": ANALYST[0]})
    assert NEW not in str(stored) and stored["password_hash"] != NEW   # toujours haché
    assert stored["password_changed_at"]


def test_change_password_refuses_bad_requests(client):
    login(client, ANALYST)
    wrong = change(client, "mauvais-mot-de-passe", NEW)
    assert wrong.status_code == 400 and "actuel" in wrong.get_json()["error"]
    short = change(client, ANALYST[1], "court")
    assert short.status_code == 400 and "au moins" in short.get_json()["error"]
    same = change(client, ANALYST[1], ANALYST[1])
    assert same.status_code == 400 and "différent" in same.get_json()["error"]
    assert client.post("/api/v1/me/password", json={}).status_code == 400
    client.post("/logout", json={})
    assert login(client, ANALYST).status_code == 200              # rien n'a changé


def test_wrong_current_password_is_limited_after_five_tries(client):
    login(client, ANALYST)
    for _ in range(auth.MAX_ATTEMPTS):
        assert change(client, "mauvais-mot-de-passe", NEW).status_code == 400
    blocked = change(client, ANALYST[1], NEW)                     # même le bon mot de passe est refusé
    assert blocked.status_code == 429
    assert login(client, ANALYST, "x" * 9).status_code == 429     # le verrouillage vaut aussi pour la connexion


def test_password_change_is_audited(client):
    login(client, ANALYST)
    change(client, ANALYST[1], NEW)
    events = [e["event"] for e in ext.db.audit_events.find({"email": ANALYST[0]})]
    assert "password_changed" in events
    assert NEW not in str(list(ext.db.audit_events.find()))       # jamais de mot de passe dans le journal


def test_activity_lists_only_own_events_newest_first(client):
    login(client, ADMIN)
    client.post("/logout", json={})
    login(client, ANALYST, "mauvais-mot-de-passe")                # échec visible dans l'activité de l'analyste
    login(client, ANALYST)
    events = client.get("/api/v1/me/activity").get_json()["events"]
    names = [e["event"] for e in events]
    assert names[:2] == ["login_success", "login_failure"]
    assert all(set(e) == {"ts", "event", "ip"} for e in events)   # pas d'autres champs
    ext.db.audit_events.insert_many([{"ts": f"2026-01-01T00:00:{i:02d}+00:00", "event": "export_csv",
                                      "email": ANALYST[0], "ip": "1.1.1.1"} for i in range(30)])
    assert len(client.get("/api/v1/me/activity").get_json()["events"]) == 10


def test_activity_does_not_show_other_accounts(client):
    login(client, ADMIN)
    client.post("/logout", json={})
    login(client, ANALYST)
    seen = client.get("/api/v1/me/activity").get_json()["events"]
    assert all(e["event"] != "login_success" or e["ip"] is not None for e in seen)
    assert len(seen) == 1                                         # seulement la connexion de l'analyste


def test_profile_page_shows_account_role_and_rights(client):
    login(client, ANALYST)
    html = client.get("/profil").get_data(as_text=True)
    assert ANALYST[0] in html and "Analyste" in html and "Changer le mot de passe" in html
    assert "réservés à l'administrateur" in html and "Modifier les règles de détection" not in html
    client.post("/logout", json={})
    login(client, ADMIN)
    html = client.get("/profil").get_data(as_text=True)
    assert ADMIN[0] in html and "Administrateur" in html and "Modifier les règles de détection" in html
    assert 'type="password"' in html and "value=" not in html.split('id="pw-cur"')[1].split(">")[0]  # champs vides


def test_users_api_stays_admin_only(client):
    login(client, ANALYST)
    assert client.get("/api/v1/users").status_code == 403
    client.post("/logout", json={})
    login(client, ADMIN)
    users = client.get("/api/v1/users").get_json()["users"]
    assert {u["email"] for u in users} == {ADMIN[0], ANALYST[0]}
    assert all("password" not in str(u) for u in users)
