"""Unit tests of the search parameter parsing and query building (no Docker needed)."""
import pytest

from backend.services import search as s


def test_defaults():
    assert s.parse_params({}) == {"page": 1, "size": 50, "sort": "timestamp", "order": "desc"}


def test_filters_are_trimmed_and_kept():
    p = s.parse_params({"q": " test ", "user": "admin", "level": "eleve", "type": ""})
    assert p["q"] == "test" and p["user"] == "admin" and p["level"] == "eleve"
    assert "type" not in p                      # empty filters are dropped


@pytest.mark.parametrize("ip", ["185.220.101.5", "41.226.10.0/24"])
def test_valid_ip_and_cidr_are_accepted(ip):
    assert s.parse_params({"ip": ip})["ip"] == ip


@pytest.mark.parametrize("args", [
    {"ip": "999.1.1.1"},
    {"from": "hier"},
    {"to": "31/12/2026"},
    {"page": "abc"},
    {"page": "0"},
    {"size": "500"},
    {"size": "0"},
    {"page": "201", "size": "50"},              # beyond the 10,000 results window
    {"sort": "foo"},
    {"order": "up"},
])
def test_invalid_parameters_raise_a_search_error(args):
    with pytest.raises(s.SearchError):
        s.parse_params(args)


def test_date_only_end_of_period_includes_the_whole_day():
    p = s.parse_params({"from": "2026-11-01", "to": "2026-11-30"})
    assert p["from"] == "2026-11-01"
    assert p["to"] == "2026-11-30T23:59:59.999"


def test_empty_search_matches_everything():
    assert s.build_query(s.parse_params({})) == {"match_all": {}}


def test_query_combines_text_and_filters():
    q = s.build_query(s.parse_params(
        {"q": "x", "ip": "1.2.3.4", "result": "echec", "from": "2026-11-01"}))
    filters = q["bool"]["filter"]
    assert {"term": {"ip_source": "1.2.3.4"}} in filters
    assert {"term": {"resultat": "echec"}} in filters
    assert {"range": {"@timestamp": {"gte": "2026-11-01"}}} in filters
    assert q["bool"]["must"][0]["simple_query_string"]["query"] == "x"


def test_cache_key_depends_on_the_parameters_not_on_their_order():
    a = {"q": "x", "page": 1}
    b = {"page": 1, "q": "x"}
    assert s._cache_key(a) == s._cache_key(b)
    assert s._cache_key(a) != s._cache_key({"q": "y", "page": 1})
