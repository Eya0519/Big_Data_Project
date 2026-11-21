"""Integration tests: they call the running API, so the Docker stack must be up."""
import time
import uuid

import pytest
import requests

BASE = "http://localhost:8000"
ES = "http://localhost:9200"
HEADER = "timestamp,ip_source,utilisateur,type_evenement,resultat,niveau,ressource,service,description"

pytestmark = pytest.mark.integration


@pytest.fixture(scope="module", autouse=True)
def stack_running():
    try:
        requests.get(f"{BASE}/health", timeout=3)
    except requests.RequestException:
        pytest.skip("The Docker stack is not running (docker compose up -d).")


def make_csv(marker, count):
    rows = [f"2026-11-17T10:00:{i:02d},185.220.101.5,admin,authentication,echec,eleve,"
            f"/login,auth-service,{marker} {i}" for i in range(count)]
    return ("\n".join([HEADER, *rows]) + "\n").encode()


def test_health_reports_the_three_services():
    r = requests.get(f"{BASE}/health", timeout=5)
    assert r.status_code == 200
    assert set(r.json()["services"]) == {"elasticsearch", "mongodb", "redis"}


@pytest.mark.parametrize("filename, content, status", [
    ("note.txt", b"hello", 415),
    ("bad.csv", b"a,b,c\n1,2,3\n", 422),
    ("bad.json", b'[{"timestamp": "2026-11-14T11:00:00"}]', 422),
])
def test_invalid_files_are_rejected(filename, content, status):
    r = requests.post(f"{BASE}/upload", files={"file": (filename, content)}, timeout=10)
    assert r.status_code == status
    assert "error" in r.json()


def test_upload_without_file_is_a_bad_request():
    assert requests.post(f"{BASE}/upload", timeout=5).status_code == 400


def test_invalid_search_parameter_is_a_bad_request():
    assert requests.get(f"{BASE}/search", params={"ip": "999.1.1.1"}, timeout=5).status_code == 400


def test_unknown_log_is_not_found():
    assert requests.get(f"{BASE}/api/v1/logs/doesnotexist123", timeout=5).status_code == 404


def test_upload_is_indexed_then_searchable():
    marker = "pytest" + uuid.uuid4().hex[:8]
    count = 5

    r = requests.post(f"{BASE}/upload", timeout=10,
                      files={"file": ("pytest_upload.csv", make_csv(marker, count), "text/csv")})
    assert r.status_code == 201
    file_info = r.json()["file"]
    assert file_info["rows_expected"] == count
    stored_name = file_info["stored_name"]

    try:
        # wait (60 s at most) until the file is indexed
        deadline, status = time.time() + 60, "pending"
        while time.time() < deadline:
            doc = requests.get(f"{BASE}/api/v1/files/{file_info['id']}", timeout=5).json()
            status = doc["status"]
            if status in ("indexed", "partial", "failed"):
                break
            time.sleep(2)
        assert status == "indexed", f"file ended with status {status}"
        assert doc["rows_indexed"] == count and doc["rows_errors"] == 0

        # the events are found by a search on the unique marker
        found = requests.get(f"{BASE}/search", params={"q": marker}, timeout=10).json()
        assert found["total"] == count

        # and one event can be read in detail
        event_id = found["results"][0]["id"]
        detail = requests.get(f"{BASE}/api/v1/logs/{event_id}", timeout=5)
        assert detail.status_code == 200
        assert detail.json()["event"]["source_file"] == stored_name
    finally:
        # clean-up: remove the test events (the stored file and its metadata remain)
        try:
            requests.post(f"{ES}/security_logs*/_delete_by_query", params={"refresh": "true"},
                          json={"query": {"term": {"source_file": stored_name}}}, timeout=10)
        except requests.RequestException:
            pass
