"""r15 IDS fast bucket prefilter correctness (pure unit, no database)."""
from __future__ import annotations

from types import SimpleNamespace

from app.domains.detection import ids_engine


def _rule(sid: str, pattern: str, *, ptype: str = "contains", match: dict | None = None,
          protocol: str = "http"):
    return SimpleNamespace(
        id=None, sid=sid, name=sid, description="d", protocol=protocol,
        pattern_type=ptype, pattern=pattern, match=match or {},
        severity="low", confidence=60.0, alert_type="t", category="c",
        enabled=True, is_builtin=False, tags=[],
        mitre_tactic=None, mitre_technique=None, kill_chain_phase=None,
    )


def _flow(http=None):
    return SimpleNamespace(
        id=7, flow_key="k", src_ip="10.0.0.1", src_port=12345,
        dst_ip="10.0.0.2", dst_port=80, protocol="TCP", app_protocol="HTTP",
        direction="outbound", http=http or {}, meta={"tls": {"sni": "api.example.com"}},
        payload="",
    )


def _scan(rules, flow):
    prepared = ids_engine.prepare_scan_rules(rules)
    ctx = ids_engine.build_context(flow=flow)
    return [
        (m.rule.sid, m.field, m.side, m.matched_value)
        for m in ids_engine.scan_prepared_rules(prepared, ctx)
    ]


def test_fast_contains_preserves_duplicate_rules_order_and_overlap():
    rules = [
        _rule("A", "abc"),
        _rule("B", "bcd"),
        _rule("C", "abc"),
        _rule("D", "zzz"),
        _rule("E", "abcd"),
    ]
    flow = _flow({"method": "GET", "uri": "/abcd", "host": "x.example"})
    got = _scan(rules, flow)
    sids = [item[0] for item in got]
    assert sids == ["A", "B", "C", "E"]
    for sid in ("A", "B", "C", "E"):
        row = next(item for item in got if item[0] == sid)
        assert row[1] == "http.uri" and row[2] == "request"
        assert "abcd" in row[3]


def test_fast_contains_scope_filter_and_bucket_order():
    rules = [
        _rule("GET1", "shared", match={"methods": ["GET"]}),
        _rule("POST1", "shared", match={"methods": ["POST"]}),
        _rule("GET2", "shared", match={"methods": ["GET"]}),
        _rule("CS", "SHARED", match={"methods": ["GET"], "case_sensitive": True}),
    ]
    flow = _flow({"method": "GET", "uri": "/shared"})
    got = _scan(rules, flow)
    assert [item[0] for item in got] == ["GET1", "GET2"]


def test_fast_contains_case_sensitive_bucket_keeps_exact_text():
    rules = [
        _rule("LOWER", "shared"),
        _rule("UPPER", "SHARED", match={"case_sensitive": True}),
    ]
    flow = _flow({"method": "GET", "uri": "/shared"})
    got = _scan(rules, flow)
    # case-insensitive matches; case-sensitive bucket compares raw lower text
    assert [item[0] for item in got] == ["LOWER"]
    flow2 = _flow({"method": "GET", "uri": "/XSHAREDY"})
    assert [item[0] for item in _scan(rules, flow2)] == ["LOWER", "UPPER"]


def test_fast_prefilter_does_not_match_across_part_boundaries():
    rules = [_rule("CROSS", "b\nc")]
    # Two separate parts whose concatenation with a newline would contain b\nc.
    flow = _flow({"method": "GET", "uri": "/ab", "host": "cd.example"})
    assert _scan(rules, flow) == []


def test_slow_literal_and_regex_rules_keep_original_order():
    rules = [
        _rule("EXACT", "/exact", ptype="exact"),
        _rule("PREFIX", "/pre", ptype="prefix"),
        _rule("SUFFIX", ".php", ptype="suffix"),
        _rule("REGEX", r"/re[0-9]+x", ptype="regex"),
        _rule("FAST", "needle"),
    ]
    flow = _flow({"method": "GET", "uri": "/re123x"})
    got = _scan(rules, flow)
    # Only regex and contains fast results on the URI; order follows rule list.
    assert [item[0] for item in got] == ["REGEX"]


def test_manual_prepared_rules_fast_path_equivalent_to_scan_rules():
    rules = [_rule(f"S{i}", pat) for i, pat in enumerate(
        ["alpha", "beta", "gamma", "alpha", "delta", "beta", "epsilon"]
    )]
    flow = _flow({"method": "GET", "uri": "/x/alpha/beta?gamma"})
    prepared = ids_engine.prepare_scan_rules(rules)
    ctx = ids_engine.build_context(flow=flow)
    got = [(m.rule.sid, m.field, m.matched_value)
           for m in ids_engine.scan_prepared_rules(prepared, ctx)]
    assert [sid for sid, _, _ in got] == ["S0", "S1", "S2", "S3", "S5"]
    # Repeated scans on the same prepared list (cached fast plans) stay identical.
    again = [(m.rule.sid, m.field, m.matched_value)
             for m in ids_engine.scan_prepared_rules(prepared, ctx)]
    assert again == got
