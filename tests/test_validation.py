"""Unit tests of the upload validation (no Docker needed)."""
import json

import pytest

from backend.services import validation as v

HEADER = ",".join(v.CSV_COLUMNS)
GOOD_ROW = "2026-11-14T10:00:00,185.220.101.5,admin,authentication,echec,eleve,/login,auth-service,test"
GOOD_EVENT = {"timestamp": "2026-11-14T11:00:00", "ip_source": "8.8.8.8",
              "type_evenement": "firewall", "resultat": "succes"}


def csv_bytes(*rows, header=HEADER):
    return "\n".join([header, *rows]).encode()


def ndjson(*objects):
    return "\n".join(json.dumps(o) for o in objects).encode()


# ---------- CSV ----------
def test_valid_csv_counts_rows_and_builds_preview():
    result = v.validate_csv(csv_bytes(GOOD_ROW, GOOD_ROW))
    assert result["rows"] == 2
    assert result["preview"][0]["ip_source"] == "185.220.101.5"


def test_preview_is_limited_to_ten_rows():
    result = v.validate_csv(csv_bytes(*[GOOD_ROW] * 25))
    assert result["rows"] == 25
    assert len(result["preview"]) == 10


def test_csv_wrong_header_is_rejected():
    with pytest.raises(v.ValidationError) as exc:
        v.validate_csv(csv_bytes("1,2,3", header="a,b,c"))
    assert "En-tête" in exc.value.message
    assert len(exc.value.details) == 2          # expected and received header


@pytest.mark.parametrize("row, expected", [
    ("2026-11-14T10:00:00,999.1.1.1,a,b,c,d,e,f,g", "adresse IP invalide"),
    ("not-a-date,1.2.3.4,a,b,c,d,e,f,g", "timestamp invalide"),
    ("2026-11-14T10:00:00,1.2.3.4,alice", "3 colonnes au lieu de 9"),
])
def test_csv_bad_row_reports_its_line_number(row, expected):
    with pytest.raises(v.ValidationError) as exc:
        v.validate_csv(csv_bytes(row))
    assert any("Ligne 2" in d and expected in d for d in exc.value.details)


def test_csv_reports_at_most_ten_errors():
    with pytest.raises(v.ValidationError) as exc:
        v.validate_csv(csv_bytes(*["x"] * 15))
    assert "15 erreur" in exc.value.message
    assert len(exc.value.details) == 10


def test_empty_file_is_rejected():
    with pytest.raises(v.ValidationError) as exc:
        v.validate_csv(b"")
    assert "vide" in exc.value.message


def test_non_utf8_file_is_rejected():
    with pytest.raises(v.ValidationError) as exc:
        v.validate_csv(b"\xff\xfe\x00")
    assert "UTF-8" in exc.value.message


# ---------- JSON ----------
def test_valid_ndjson():
    result = v.validate_json(ndjson(GOOD_EVENT, GOOD_EVENT))
    assert result["rows"] == 2


def test_json_array_is_rejected_with_ndjson_hint():
    with pytest.raises(v.ValidationError) as exc:
        v.validate_json(b'[{"timestamp": "2026-11-14T11:00:00"}]')
    assert "Tableau JSON" in exc.value.message
    assert "NDJSON" in exc.value.details[0]


def test_json_invalid_syntax_reports_the_line():
    raw = ndjson(GOOD_EVENT) + b"\n{not json"
    with pytest.raises(v.ValidationError) as exc:
        v.validate_json(raw)
    assert any("Ligne 2" in d and "JSON invalide" in d for d in exc.value.details)


def test_json_missing_fields_are_listed():
    with pytest.raises(v.ValidationError) as exc:
        v.validate_json(ndjson({"timestamp": "2026-11-14T11:00:00", "ip_source": "8.8.8.8"}))
    detail = exc.value.details[0]
    assert "champs manquants" in detail and "type_evenement" in detail and "resultat" in detail


def test_json_line_that_is_not_an_object_is_rejected():
    with pytest.raises(v.ValidationError) as exc:
        v.validate_json(b'"just a string"')
    assert "pas un objet" in exc.value.details[0]


def test_validate_dispatches_on_the_format():
    assert v.validate("csv", csv_bytes(GOOD_ROW))["rows"] == 1
    assert v.validate("json", ndjson(GOOD_EVENT))["rows"] == 1
