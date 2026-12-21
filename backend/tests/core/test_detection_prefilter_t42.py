"""t42: normalized scope predicates and per-flow memo must match _scope_ok.

The legacy predicate is retained in the module as the oracle.  These are
pure tests: no database, skips or reduced assertions.
"""
from __future__ import annotations

import copy
import random
from dataclasses import replace
from types import SimpleNamespace

import pytest

from app.domains.detection import ids_engine


def _normalized(m, scope):
    n = ids_engine._normalize_scope_filter(m)
    if n is None:
        return True
    return ids_engine._normalized_scope_ok(n, scope, ids_engine._scope_presence_mask(scope))


def _same(m, scope):
    actual = _normalized(m, scope)
    expected = ids_engine._scope_ok(m, scope)
    assert actual is expected, (m, scope, actual, expected)
    return actual


# (match filter, positive scope, mutated negative scope) exercising every
# scope field, including bidirectional app/file substring semantics.
FIELD_CASES = [
    ({"app_protocol": ["HTTP/1.1"]}, {"app_protocol": {"http"}}, {"app_protocol": {"ftp"}}),
    ({"app_protocol": ["http"]}, {"app_protocol": {"https", "http/1.1"}}, {"app_protocol": {"dns"}}),
    ({"methods": ["get", "post"]}, {"methods": {"POST"}}, {"methods": {"PUT"}}),
    ({"path": "Admin/Login"}, {"path": "/api/admin/login?x=1"}, {"path": "/api/user"}),
    ({"host": "Example.COM"}, {"host": "api.example.com"}, {"host": "evil.invalid"}),
    ({"status_codes": ["200", 404, None, True, "junk"]}, {"status_codes": {404}}, {"status_codes": {500}}),
    ({"status_codes": ["200", 404, None, True, "junk"]}, {"status_codes": {200}}, {"status_codes": set()}),
    ({"content_types": ["APPLICATION/JSON"]}, {"content_types": {"application/json; charset=utf-8"}}, {"content_types": {"text/html"}}),
    ({"content_types": ["text/html"]}, {"content_types": {"text/html; charset=UTF-8"}}, {"content_types": {"Text/HTML"}}),
    ({"user_agents": ["SQLMap"]}, {"user_agents": ["sqlmap/1.7"]}, {"user_agents": ["curl/8"]}),
    ({"headers": {"X-Trace": "ABC", "x-empty": "", "X-Star": "*"}},
     {"headers": {"x-trace": "prefix-abc-suffix", "x-empty": "anything", "x-star": ""}},
     {"headers": {"x-trace": "prefix-xyz"}}),
    ({"headers": {"X-Star": "*"}}, {"headers": {"x-star": "anything"}}, {"headers": {"other": "anything"}}),
    ({"dst_ports": ["80", 443, None, True, "bad"]}, {"dst_ports": {443}}, {"dst_ports": {81}}),
    ({"dst_ports": ["80", 443, None, True, "bad"]}, {"dst_ports": {80}}, {"dst_ports": set()}),
    ({"src_ports": ["12345", None]}, {"src_ports": {12345}}, {"src_ports": {12346}}),
    ({"dns_qtypes": ["aaaa", "A", None]}, {"dns_qtypes": {"AAAA"}}, {"dns_qtypes": {"TXT"}}),
    ({"dns_qtypes": ["TXT"]}, {"dns_qtypes": {"TXT", "MX"}}, {"dns_qtypes": {"AAAA"}}),
    ({"file_types": ["exe", "PDF"]}, {"file_types": {"application/pdf"}}, {"file_types": {"text/plain"}}),
    ({"file_types": ["exe", "PDF"]}, {"file_types": {"exe.bin"}}, {"file_types": {"plain"}}),
    ({"flow_direction": "OUTBOUND"}, {"flow_direction": "OutBound"}, {"flow_direction": "inbound"}),
]


@pytest.mark.parametrize("m,positive,negative", FIELD_CASES)
def test_each_scope_field_matches_legacy_positive_and_negative(m, positive, negative):
    assert _same(m, positive) is True
    assert _same(m, negative) is False


def test_headers_non_dict_wildcards_and_empty_filter_variants():
    assert _same({"headers": ["X-A", "1"]}, {"headers": {"x-a": "1"}}) is False
    assert _same({"headers": {}}, {"headers": {}}) is True
    assert _same({"headers": {"X-A": "1"}}, {"headers": {}}) is False
    assert _same({"headers": {"Empty": "", "Star": "*"}}, {"headers": {"empty": "x"}}) is False
    assert _same({"status_codes": ["bad", None, True]}, {}) is True
    assert _same({"dst_ports": ["bad", None, True], "src_ports": ["bad"]}, {}) is True
    assert _same({"unknown_rule_option": ["ignored"], "case_sensitive": True}, {}) is True
    assert ids_engine._normalize_scope_filter({}) is None


def _combined_match_and_scope():
    m = {
        "app_protocol": ["HTTP/1.1"], "methods": ["get", "post"], "path": "Admin",
        "host": "example.com", "status_codes": ["200", "404"],
        "content_types": ["application/json"], "user_agents": ["sqlmap"],
        "headers": {"X-Trace": "abc", "X-Any": "*"},
        "dst_ports": ["443"], "src_ports": ["12345"], "dns_qtypes": ["aaaa"],
        "file_types": ["pdf"], "flow_direction": "outbound",
    }
    scope = {
        "app_protocol": {"http"}, "methods": {"POST"}, "path": "/admin/login",
        "host": "api.example.com", "status_codes": {404},
        "content_types": {"application/json; charset=utf-8"}, "user_agents": ["sqlmap/1.7"],
        "headers": {"x-trace": "prefix-abc", "x-any": "yes"},
        "dst_ports": {443}, "src_ports": {12345}, "dns_qtypes": {"AAAA"},
        "file_types": {"application/pdf"}, "flow_direction": "OutBound",
    }
    return m, scope


def test_combined_filter_and_every_missing_scope_field_matches_legacy():
    m, full = _combined_match_and_scope()
    assert _same(m, full) is True
    assert _same(m, {}) is False
    for key in ids_engine._SCOPE_PRESENCE_FIELDS:
        reduced = copy.deepcopy(full)
        del reduced[key]
        assert _same(m, reduced) is False, key
    # A field present but empty follows the original truthiness rules: codes
    # and ports become unconstrained when all their entries are invalid.
    for key in ("status_codes", "dst_ports", "src_ports"):
        relaxed_m = {key: ["bad", None, True]}
        assert _same(relaxed_m, {}) is True
        assert _same(relaxed_m, {key: set()}) is True
    empty = {k: (set() if k in {"app_protocol", "methods", "status_codes", "content_types", "dst_ports", "src_ports", "dns_qtypes", "file_types"} else [] if k == "user_agents" else {} if k == "headers" else "" if k in {"path", "host"} else None) for k in ids_engine._SCOPE_PRESENCE_FIELDS}
    assert _same(m, empty) is False


def test_normalized_objects_are_canonical_and_batch_local():
    first = [
        {"methods": ["get", "POST"], "path": "Example.COM", "user_agents": ["SQLMap", "sqlmap"]},
        {"path": "example.com", "user_agents": ["sqlmap"], "methods": ["POST", "get"]},
    ]
    a = ids_engine.prepare_scan_rules([SimpleNamespace(sid=str(i), enabled=True, protocol="generic", pattern_type="contains", pattern="token", match=m) for i, m in enumerate(first)])
    assert a[0].scope_filter is a[1].scope_filter
    b = ids_engine.prepare_scan_rules([SimpleNamespace(sid="other", enabled=True, protocol="generic", pattern_type="contains", pattern="token", match=first[0])])
    assert b[0].scope_filter == a[0].scope_filter
    assert b[0].scope_filter is not a[0].scope_filter


def _scan(rules, scope, text="token"):
    ctx = ids_engine.ScanContext(parts=[ids_engine.Part("generic.payload", "both", text)], scope=scope)
    return ids_engine.scan_prepared_rules(rules, ctx)


def _result_key(items):
    return [(m.rule.sid, m.field, m.side, m.matched_value) for m in items]


@pytest.mark.parametrize("ptype,pattern,cs", [("contains", "token", False), ("contains", "TOKEN", True), ("exact", "token", False), ("prefix", "tok", False), ("suffix", "ken", False), ("regex", "to(k)en", False)])
def test_scan_matches_legacy_projection_across_all_filter_fields(ptype, pattern, cs):
    m, scope = _combined_match_and_scope()
    m = dict(m)
    m["case_sensitive"] = cs
    rule = SimpleNamespace(sid="normal", enabled=True, protocol="generic", pattern_type=ptype, pattern=pattern, match=m, is_builtin=True)
    prepared = ids_engine.prepare_scan_rules([rule])
    assert prepared[0].scope_filter is not None
    legacy = [replace(prepared[0], scope_filter=None)]
    text = "TOKEN" if cs else "token"
    actual = _result_key(_scan(prepared, scope, text))
    expected = _result_key(_scan(legacy, scope, text))
    assert actual == expected == [("normal", "generic.payload", "both", text)]
    for key in ("headers", "user_agents", "file_types", "dst_ports", "flow_direction"):
        bad = copy.deepcopy(scope)
        del bad[key]
        assert _result_key(_scan(prepared, bad, text)) == _result_key(_scan(legacy, bad, text)) == []


def test_memo_is_per_scan_and_sees_mutated_scope_and_one_call_per_equivalent_filter():
    rules = [SimpleNamespace(sid=str(i), enabled=True, protocol="generic", pattern_type="contains", pattern="token",
                             match={"user_agents": ["SQLMAP"] if i % 2 else ["sqlmap"], "headers": {"X-A": "XYZ"}}) for i in range(40)]
    prepared = ids_engine.prepare_scan_rules(rules)
    assert len({id(p.scope_filter) for p in prepared}) == 1
    scope = {"user_agents": ["sqlmap/1.7"], "headers": {"x-a": "prefix-xyz"}}
    assert len(_scan(prepared, scope)) == 40
    assert len(_scan(prepared, {"user_agents": ["curl/8"], "headers": {"x-a": "prefix-xyz"}})) == 0
    assert len(_scan(prepared, scope)) == 40
    # The same ScanContext is reusable; the memo belongs to the scan call.
    ctx = ids_engine.ScanContext(parts=[ids_engine.Part("generic.payload", "both", "token")], scope=scope)
    assert len(ids_engine.scan_prepared_rules(prepared, ctx)) == 40
    ctx.scope["user_agents"] = ["curl/8"]
    assert ids_engine.scan_prepared_rules(prepared, ctx) == []
    ctx.scope["user_agents"] = ["sqlmap"]
    assert len(ids_engine.scan_prepared_rules(prepared, ctx)) == 40


def test_one_predicate_evaluation_per_distinct_filter_per_flow(monkeypatch):
    rules = []
    for i in range(50):
        m = {"methods": ["get", "post"], "path": "Admin"} if i < 25 else {"methods": ["get"], "path": "Admin"}
        rules.append(SimpleNamespace(sid=str(i), enabled=True, protocol="generic", pattern_type="contains", pattern="token", match=m))
    prepared = ids_engine.prepare_scan_rules(rules)
    assert len({id(p.scope_filter) for p in prepared}) == 2
    original = ids_engine._normalized_scope_ok
    calls = []

    def counted(n, scope, presence):
        calls.append(id(n))
        return original(n, scope, presence)

    monkeypatch.setattr(ids_engine, "_normalized_scope_ok", counted)
    ctx = ids_engine.ScanContext(parts=[ids_engine.Part("generic.payload", "both", "token")], scope={"methods": {"POST"}, "path": "/admin"})
    assert len(ids_engine.scan_prepared_rules(prepared, ctx)) == 25
    assert len(calls) == 2 and len(set(calls)) == 2
    calls.clear()
    assert len(ids_engine.scan_prepared_rules(prepared, ctx)) == 25
    assert len(calls) == 2  # a fresh flow memo, never cached on rules/context
    calls.clear()
    ctx.scope = {}
    assert ids_engine.scan_prepared_rules(prepared, ctx) == []
    assert len(calls) == 2  # presence mask fast-rejects inside each cached predicate


def test_deterministic_random_scope_truth_tables_match_legacy_oracle():
    rng = random.Random(420042)
    base_m, base_scope = _combined_match_and_scope()
    # Each entry is (filter values, valid scope values).  Scope values keep the
    # shapes produced by _new_scope; filters deliberately include conversions.
    alternatives = {
        "app_protocol": ((["http/2"], ["HTTP"], "http/1.1", ""), ({"http/2", "ftp"}, set(), {"HTTP"}, None)),
        "methods": ((["GET", "delete"], ["patch"], {"GET"}, ""), ({"GET"}, set(), {"PATCH"}, None)),
        "path": (("login", ["/ADMIN/users"], "/admin", ""), ("/ADMIN/users", "/admin", "", None)),
        "host": (("EXAMPLE.com", ["api.example.com"], "example.com", ""), ("api.example.com", "example.com", "", None)),
        "status_codes": ((["200"], [404], {"200", 500}, set()), ({"200"}, set(), {500}, {404})),
        "content_types": ((["JSON"], ["text/html"], {"application/json"}, set()), ({"application/json"}, set(), {"Text/HTML"}, {"text/html"})),
        "user_agents": ((["sqlmap"], ["Mozilla"], ["sqlmap/1.7"], []), (["sqlmap/1.7"], [], ["Mozilla"], ["SQLMAP"])),
        "headers": (({"x-trace": ["abc"]}, {"X-ANY": "*"}, {"x-trace": "abc", "x-any": ""}, {"other": "x"}), ({"x-trace": "abc", "x-any": ""}, {"other": "x"}, {"X-TRACE": "prefix-abc"}, {})),
        "dst_ports": ((["443"], [80], {"443"}, set()), ({"443"}, set(), {80}, {"443"})),
        "src_ports": ((["12345"], [53], {"12345"}, set()), ({"12345"}, set(), {53}, {"12345"})),
        "dns_qtypes": ((["AAAA"], ["mx"], {"aaaa"}, set()), ({"aaaa"}, set(), {"MX"}, {"AAAA"})),
        "file_types": ((["PDF"], ["html"], {"application/pdf"}, set()), ({"application/pdf"}, set(), {"exe.bin"}, {"text/html"})),
        "flow_direction": (("outbound", "inbound", "OUTBOUND", ""), ("outbound", "OUTBOUND", "inbound", None)),
    }
    fields = ids_engine._SCOPE_PRESENCE_FIELDS
    for _ in range(400):
        scope = copy.deepcopy(base_scope)
        for key in fields:
            roll = rng.random()
            if roll < 0.18:
                scope.pop(key, None)
            elif roll < 0.64:
                scope[key] = copy.deepcopy(rng.choice(alternatives[key][1]))
        m = {}
        for key in fields:
            if rng.random() < 0.38:
                m[key] = copy.deepcopy(rng.choice(alternatives[key][0]))
        if rng.random() < 0.05:
            m["headers"] = ["not", "a", "dict"]
        if rng.random() < 0.08:
            m["unknown_key"] = True
        _same(m, scope)
    # Explicitly include every degenerate scope.
    for scope in ({}, {k: None for k in fields}, {k: "" for k in fields}, {k: [] for k in fields}, {k: {} for k in fields}):
        _same(base_m, scope)
        for key in fields:
            _same({key: alternatives[key][0][0]}, scope)
