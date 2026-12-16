import pytest

from app.core.regex_safety import MAX_REGEX_LENGTH, is_safe_regex, regex_safety_error, safe_compile

UNSAFE_PATTERNS = [
    "(a+)+$",
    "(a*)*b",
    "(a|aa)+$",
    "([a-z]+)*",
    "(a{1,5})+",
    "(?:x+y)+",
    "(a)\\1",
    "(?P<x>a)(?P=x)",
    "(a+){2,}",
]


@pytest.mark.parametrize("pattern", UNSAFE_PATTERNS)
def test_unsafe_patterns_are_rejected(pattern):
    assert regex_safety_error(pattern) is not None
    assert is_safe_regex(pattern) is False
    assert safe_compile(pattern) is None


@pytest.mark.parametrize("pattern", [
    "(?i)\\bunion\\s+(?:all\\s+)?select\\b",
    r"\\d{1,3}(\\.\\d{1,3}){3}",
    "(?:foo|bar)+",
    "abc[+*]?",
    "backup\\.exe$",
    "(?i)select.+from",
    "^/etc/passwd$",
])
def test_ordinary_patterns_stay_allowed(pattern):
    assert regex_safety_error(pattern) is None, pattern
    assert safe_compile(pattern) is not None


def test_length_limit_and_broken_pattern():
    assert regex_safety_error("a" * (MAX_REGEX_LENGTH + 1)) is not None
    assert is_safe_regex("a" * MAX_REGEX_LENGTH) is True
    assert regex_safety_error("(unclosed") is not None
    assert safe_compile("a[b") is None


def _ids_payload(pattern):
    return {
        "name": "redos-probe",
        "category": "custom",
        "severity": "medium",
        "protocol": "http",
        "pattern_type": "regex",
        "pattern": pattern,
    }


def test_ids_rule_api_rejects_redos_pattern(client, analyst_headers):
    r = client.post("/api/v1/detection/ids-rules", json=_ids_payload("(a+)+$"), headers=analyst_headers)
    assert r.status_code == 422, r.text
    body = r.text
    assert "ReDoS" in body
    r2 = client.post("/api/v1/detection/ids-rules", json=_ids_payload("CUSTOM-SAFE-[0-9]+"), headers=analyst_headers)
    assert r2.status_code == 201, r2.text


def test_ids_rule_import_rejects_redos_rule_but_keeps_good_ones(client, analyst_headers):
    good = _ids_payload("CUSTOM-IMPORT-OK")
    bad = _ids_payload("([a-z]+)*$")
    r = client.post(
        "/api/v1/detection/ids-rules/import",
        headers=analyst_headers,
        json={"rules": [good, bad], "dry_run": True},
    )
    assert r.status_code == 200, r.text
    data = r.json()
    assert data["total"] == 2
    assert data["created"] == 1
    assert data["failed"] == 1
    assert data["errors"][0]["index"] == 1
    assert "ReDoS" in str(data["errors"][0])
