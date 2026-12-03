"""Integration tests: they call the running API, so the Docker stack must be up.

The API requires a login. The tests sign in with the accounts defined in the .env file
(ADMIN_EMAIL / ADMIN_PASSWORD and ANALYST_EMAIL / ANALYST_PASSWORD), or with the same variables
taken from the environment.
"""
import os
import time
import uuid
from pathlib import Path

import pytest
import requests

BASE = "http://localhost:8000"
ES = "http://localhost:9200"
HEADER = "timestamp,ip_source,utilisateur,type_evenement,resultat,niveau,ressource,service,description"
ACCOUNT_VARS = ("ADMIN_EMAIL", "ADMIN_PASSWORD", "ANALYST_EMAIL", "ANALYST_PASSWORD")

pytestmark = pytest.mark.integration


def _load_accounts():
    """Reads the account variables from the project's .env file, then from the environment."""
    values = {}
    env_file = Path(__file__).resolve().parent.parent / ".env"
    if env_file.exists():
        for line in env_file.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                key, value = line.split("=", 1)
                values[key.strip()] = value.strip().strip("\"'")
    values.update({k: os.environ[k] for k in ACCOUNT_VARS if k in os.environ})
    return values


ACCOUNTS = _load_accounts()


def sign_in(email, password):
    """Returns (session, response) : the session keeps the login cookie for the next requests."""
    session = requests.Session()
    response = session.post(f"{BASE}/login", json={"email": email, "password": password}, timeout=10)
    return session, response


def session_for(role):
    """A signed-in session for 'ADMIN' or 'ANALYST' ; the test is skipped if the account is not configured."""
    email, password = ACCOUNTS.get(f"{role}_EMAIL"), ACCOUNTS.get(f"{role}_PASSWORD")
    if not email or not password:
        pytest.skip(f"{role}_EMAIL / {role}_PASSWORD are not defined in .env")
    session, response = sign_in(email, password)
    assert response.status_code == 200, f"{role} login failed with status {response.status_code}"
    return session


@pytest.fixture(scope="module", autouse=True)
def stack_running():
    try:
        requests.get(f"{BASE}/health", timeout=3)
    except requests.RequestException:
        pytest.skip("The Docker stack is not running (docker compose up -d).")


@pytest.fixture(scope="module")
def api():
    """Session signed in as the administrator."""
    return session_for("ADMIN")


def make_csv(marker, count):
    rows = [f"2026-11-17T10:00:{i:02d},185.220.101.5,admin,authentication,echec,eleve,"
            f"/login,auth-service,{marker} {i}" for i in range(count)]
    return ("\n".join([HEADER, *rows]) + "\n").encode()


# --- Public route ---------------------------------------------------------------------------

def test_health_reports_the_three_services():
    r = requests.get(f"{BASE}/health", timeout=5)
    assert r.status_code == 200
    assert set(r.json()["services"]) == {"elasticsearch", "mongodb", "redis"}


# --- Authentication and roles ---------------------------------------------------------------

@pytest.mark.parametrize("path", ["/api/v1/stats", "/api/v1/logs", "/api/v1/files", "/api/v1/me", "/search"])
def test_api_requires_a_login(path):
    r = requests.get(f"{BASE}{path}", timeout=5)
    assert r.status_code == 401
    assert "error" in r.json()


def test_upload_requires_a_login():
    assert requests.post(f"{BASE}/upload", timeout=5).status_code == 401


def test_wrong_password_is_refused():
    # a random address, so that no real account is ever locked by this test
    _, r = sign_in(f"nobody-{uuid.uuid4().hex[:8]}@example.com", "not-the-password")
    assert r.status_code == 401
    assert r.json()["error"] == "Identifiants invalides."


def test_me_returns_the_signed_in_account(api):
    r = api.get(f"{BASE}/api/v1/me", timeout=5)
    assert r.status_code == 200
    assert r.json()["email"] == ACCOUNTS["ADMIN_EMAIL"].lower()
    assert r.json()["role"] == "admin"


def test_admin_can_list_the_accounts(api):
    r = api.get(f"{BASE}/api/v1/users", timeout=5)
    assert r.status_code == 200
    assert ACCOUNTS["ADMIN_EMAIL"].lower() in [u["email"] for u in r.json()["users"]]
    assert "password" not in r.text


def test_analyst_can_search_but_not_manage_accounts():
    analyst = session_for("ANALYST")
    assert analyst.get(f"{BASE}/search", params={"size": 1}, timeout=10).status_code == 200
    assert analyst.get(f"{BASE}/api/v1/users", timeout=5).status_code == 403


def test_logout_closes_the_session():
    session = session_for("ADMIN")
    assert session.get(f"{BASE}/api/v1/me", timeout=5).status_code == 200
    assert session.post(f"{BASE}/logout", json={}, timeout=5).status_code == 200
    assert session.get(f"{BASE}/api/v1/me", timeout=5).status_code == 401


# --- Import and search (signed in as the administrator) -------------------------------------

@pytest.mark.parametrize("filename, content, status", [
    ("note.txt", b"hello", 415),
    ("bad.csv", b"a,b,c\n1,2,3\n", 422),
    ("bad.json", b'[{"timestamp": "2026-11-14T11:00:00"}]', 422),
])
def test_invalid_files_are_rejected(api, filename, content, status):
    r = api.post(f"{BASE}/upload", files={"file": (filename, content)}, timeout=10)
    assert r.status_code == status
    assert "error" in r.json()


def test_upload_without_file_is_a_bad_request(api):
    assert api.post(f"{BASE}/upload", timeout=5).status_code == 400


def test_invalid_search_parameter_is_a_bad_request(api):
    assert api.get(f"{BASE}/search", params={"ip": "999.1.1.1"}, timeout=5).status_code == 400


def test_unknown_log_is_not_found(api):
    assert api.get(f"{BASE}/api/v1/logs/doesnotexist123", timeout=5).status_code == 404


def test_upload_is_indexed_then_searchable(api):
    marker = "pytest" + uuid.uuid4().hex[:8]
    count = 5

    r = api.post(f"{BASE}/upload", timeout=10,
                 files={"file": ("pytest_upload.csv", make_csv(marker, count), "text/csv")})
    assert r.status_code == 201
    file_info = r.json()["file"]
    assert file_info["rows_expected"] == count
    stored_name = file_info["stored_name"]

    try:
        # wait (60 s at most) until the file is indexed ; "failed" is recomputed on every call,
        # so only a final state ends the wait early
        deadline, status = time.time() + 60, "pending"
        while time.time() < deadline:
            doc = api.get(f"{BASE}/api/v1/files/{file_info['id']}", timeout=5).json()
            status = doc["status"]
            if status in ("indexed", "partial"):
                break
            time.sleep(2)
        assert status == "indexed", f"file ended with status {status}"
        assert doc["rows_indexed"] == count and doc["rows_errors"] == 0

        # the events are found by a search on the unique marker
        found = api.get(f"{BASE}/search", params={"q": marker}, timeout=10).json()
        assert found["total"] == count

        # and one event can be read in detail
        event_id = found["results"][0]["id"]
        detail = api.get(f"{BASE}/api/v1/logs/{event_id}", timeout=5)
        assert detail.status_code == 200
        assert detail.json()["event"]["source_file"] == stored_name
    finally:
        # clean-up: remove the test events (the stored file and its metadata remain)
        try:
            requests.post(f"{ES}/security_logs*/_delete_by_query", params={"refresh": "true"},
                          json={"query": {"term": {"source_file": stored_name}}}, timeout=10)
        except requests.RequestException:
            pass
