"""r15 application-signature scan index preserves legacy matching/results."""
from __future__ import annotations

import random
from types import SimpleNamespace

from app.domains.detection import app_engine


def _rule(app_id: str, match: dict, confidence: float = 80.0, name: str | None = None):
    return SimpleNamespace(
        app_id=app_id, name=name or app_id, category="web", protocol="http",
        severity="low", confidence=confidence, tags=["t"], enabled=True, match=match,
    )


def _context(flow):
    return app_engine.build_context(flow=flow)


def _naive(rules, ctx):
    matches = []
    for rule in rules:
        evidence = app_engine._match_prepared(rule, ctx)
        if evidence is None:
            continue
        matches.append(app_engine.AppMatch(
            app_id=rule.app_id, name=rule.name, category=rule.category,
            protocol=rule.protocol, severity=rule.severity,
            confidence=rule.confidence, tags=list(rule.tags),
            evidence=evidence, score=rule.score,
        ))
    matches.sort(key=lambda m: (-m.score, -m.confidence, m.app_id))
    return matches


def test_indexed_scan_matches_naive_evaluation_on_random_rules():
    rng = random.Random(20261221)
    hosts = ["login.example.com", "cdn.example.com", "api.foo.org", "other.test"]
    for _trial in range(40):
        rules = []
        for i in range(30):
            kind = rng.choice(["exact", "suffix", "contains", "ja3", "port", "proto", "multi"])
            match: dict = {}
            if kind == "exact":
                match["http_hosts"] = [rng.choice(hosts + ["missing.example"])]
            elif kind == "suffix":
                match["http_host_suffixes"] = [rng.choice(["example.com", "foo.org", "ample.com", "test"])]
            elif kind == "contains":
                match["http_user_agent_contains"] = [rng.choice(["curl", "bench", "agent"])]
            elif kind == "ja3":
                match["tls_ja3"] = [rng.choice(["abc:def", "xyz:123"])]
            elif kind == "port":
                match["dst_ports"] = [rng.choice([80, 443, 8080])]
            elif kind == "proto":
                match["protocols"] = rng.choice([["http"], ["tls"], ["dns"], ["http", "tls"]])
            else:
                match = {
                    "protocols": [rng.choice(["http", "tls"])],
                    "http_hosts": [rng.choice(hosts)],
                    "http_user_agent_contains": ["bench"],
                }
            if rng.random() < 0.25:
                match["protocols"] = [rng.choice(["http", "tls", "dns"])]
            if rng.random() < 0.2 and kind != "port":
                match["dst_ports"] = [rng.choice([80, 443, 8080])]
            rules.append(_rule(f"app-{i}", match))
        flow = SimpleNamespace(
            app_protocol=rng.choice(["HTTP", "TLS", "DNS"]),
            dst_port=rng.choice([80, 443, 8080]),
            http={
                "host": rng.choice(hosts + ["evil-example.com"]),
                "user_agent": rng.choice(["curl/8", "Mozilla bench", "plain"]),
                "server": rng.choice(["nginx", "bench-server"]),
            },
            meta={
                "tls": {"sni": rng.choice(hosts + ["bad-example.com"]),
                        "ja3": rng.choice(["abc:def", "other"])},
                "dns": {"qnames": hosts},
            },
        )
        prepared = app_engine.prepare_scan_rules(rules)
        ctx = _context(flow)
        got = [m.to_dict() for m in app_engine.scan_prepared_rules(prepared, ctx)]
        expected = [m.to_dict() for m in _naive(prepared, ctx)]
        assert got == expected


def test_index_suffix_respects_label_boundary_and_ports():
    rules = [
        _rule("suffix", {"http_host_suffixes": ["example.com"]}),
        _rule("not-suffix", {"http_host_suffixes": ["ample.com"]}),
        _rule("port", {"protocols": ["http"], "dst_ports": [8080]}),
        _rule("proto-only", {"protocols": ["http"]}),
    ]
    flow = SimpleNamespace(
        app_protocol="HTTP", dst_port=80,
        http={"host": "evil-example.com", "user_agent": "curl"},
        meta={},
    )
    prepared = app_engine.prepare_scan_rules(rules)
    ctx = _context(flow)
    got = [m.app_id for m in app_engine.scan_prepared_rules(prepared, ctx)]
    assert got == ["proto-only"]
    expected = [m.app_id for m in _naive(prepared, ctx)]
    assert got == expected
    # true subdomain matches; port 8080 rule matches too
    flow.http["host"] = "a.b.example.com"
    flow.dst_port = 8080
    ctx = _context(flow)
    got = [m.app_id for m in app_engine.scan_prepared_rules(prepared, ctx)]
    assert got == ["suffix", "port", "proto-only"] or set(got) == {"suffix", "port", "proto-only"}
    assert [m.app_id for m in _naive(prepared, ctx)] == got


def test_index_preserves_stable_order_for_equal_sort_keys():
    rules = [
        _rule("same", {"http_hosts": ["a.example"]}, name="first"),
        _rule("same", {"http_hosts": ["a.example"]}, name="second"),
    ]
    flow = SimpleNamespace(app_protocol="HTTP", dst_port=80, http={"host": "a.example"}, meta={})
    prepared = app_engine.prepare_scan_rules(rules)
    ctx = _context(flow)
    got = [m.name for m in app_engine.scan_prepared_rules(prepared, ctx)]
    assert got == ["first", "second"]
