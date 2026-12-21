"""t12: batch-prepared IDS matcher must preserve the legacy matcher semantics."""
from types import SimpleNamespace

from app.domains.detection import ids_engine


def rule(sid, protocol, ptype, pattern, *, match=None, enabled=True, builtin=False):
    return SimpleNamespace(
        sid=sid, protocol=protocol, pattern_type=ptype, pattern=pattern,
        match=match or {}, enabled=enabled, is_builtin=builtin,
    )


def legacy_reference(rules, ctx):
    """Original per-rule/per-part loop, kept here only as the oracle."""
    out = []
    for r in rules:
        if not getattr(r, "enabled", True) or r.protocol not in ids_engine._PROTO_PREFIXES:
            continue
        m = getattr(r, "match", None) or {}
        if not isinstance(m, dict):
            m = {}
        if m and not ids_engine._scope_ok(m, ctx.scope or {}):
            continue
        direction = str(m.get("direction") or "both").lower()
        key = direction if direction in ("request", "response") else None
        for part in ctx.parts:
            if not part.field.startswith(ids_engine._PROTO_PREFIXES[r.protocol]):
                continue
            if key is not None and part.side not in ("both", key):
                continue
            hit = ids_engine.match_part(r, part)
            if hit is not None:
                out.append((r.sid, part.field, part.side, hit))
                break
    return out


def results(rules, ctx):
    return [(m.rule.sid, m.field, m.side, m.matched_value) for m in ids_engine.scan_rules(rules, ctx)]


def make_ctx(method="GET"):
    scope = ids_engine._new_scope()
    scope["methods"] = {method}
    return ids_engine.ScanContext(scope=scope, parts=[
        ids_engine.Part("http.request.path", "request", "/Api/Admin/Login.php?next=1"),
        ids_engine.Part("http.response.body", "response", "prefix:token=123456789 suffix"),
        ids_engine.Part("dns.qname", "request", "a.bad-domain.test"),
        ids_engine.Part("tls.sni", "request", "evil.example.test"),
        ids_engine.Part("http.request.empty", "request", ""),
    ])


def test_prepared_matcher_matches_legacy_oracle_for_all_pattern_types_and_scopes():
    rules = [
        rule("contains", "http", "contains", "admin/login"),
        rule("exact", "http", "exact", "  /api/admin/login.php?next=1  "),
        rule("prefix", "http", "prefix", "/api/"),
        rule("suffix", "http", "suffix", ".php?next=1"),
        rule("regex", "http", "regex", r"token=\d{6,}", match={"case_sensitive": True}),
        rule("response", "http", "contains", "token=123", match={"direction": "response", "methods": ["GET"]}),
        rule("wrong-method", "http", "contains", "/api/", match={"methods": ["POST"]}),
        rule("disabled", "http", "contains", "/api/", enabled=False),
        rule("dns", "dns", "suffix", ".bad-domain.test"),
        rule("tls", "tls", "prefix", "evil."),
        rule("regex-bad", "http", "regex", "(unclosed"),
        rule("regex-redos", "http", "regex", r"(a+)+$"),
    ]
    for method in ("GET", "POST"):
        ctx = make_ctx(method)
        assert results(rules, ctx) == legacy_reference(rules, ctx)
    assert [x[0] for x in results(rules, make_ctx("GET"))] == [
        "contains", "exact", "prefix", "suffix", "regex", "response", "dns", "tls"
    ]


def test_prepared_scanner_never_retains_rule_lists_between_calls():
    initial = [rule("old", "http", "contains", "/api/")]
    ctx = make_ctx("GET")
    assert [x[0] for x in results(initial, ctx)] == ["old"]
    changed = [rule("new", "http", "contains", "/api/")]
    assert [x[0] for x in results(changed, ctx)] == ["new"]
    assert [x[0] for x in results(initial, ctx)] == ["old"]
