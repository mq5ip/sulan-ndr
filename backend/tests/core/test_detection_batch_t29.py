"""t29: batch-scoped prepared matchers and atomic application annotation persistence."""
from __future__ import annotations

import random
from types import SimpleNamespace

import pytest
from sqlalchemy import func, select, update

from app.core import SessionLocal, utcnow
from app.core.events import EventBus
from app.domains.detection import app_engine, orchestrator, service
from app.models.signature import AppSignature
from app.models.traffic import Flow


def _legacy_app_oracle(rules, ctx):
    """Independent original path: per-rule _match_rule and manual result shaping."""
    out = []
    for rule in rules:
        try:
            if not app_engine._get(rule, "enabled", True):
                continue
            match = app_engine._get(rule, "match")
            if not isinstance(match, dict):
                continue
            evidence = app_engine._match_rule(rule, ctx)
            if evidence is None:
                continue
            raw_conf = app_engine._get(rule, "confidence", 80.0)
            try:
                confidence = float(raw_conf) if raw_conf is not None else 0.0
            except (TypeError, ValueError):
                confidence = 0.0
            tags = [t for t in (app_engine._get(rule, "tags") or []) if isinstance(t, str)]
            item = app_engine.AppMatch(
                app_id=str(app_engine._get(rule, "app_id", "")),
                name=str(app_engine._get(rule, "name", "") or ""),
                category=str(app_engine._get(rule, "category", "generic") or "generic"),
                protocol=str(app_engine._get(rule, "protocol", "any") or "any"),
                severity=str(app_engine._get(rule, "severity", "medium") or "medium"),
                confidence=confidence, tags=tags, evidence=evidence,
                score=app_engine._specificity(match),
            )
            out.append(item)
        except Exception:
            continue
    out.sort(key=lambda m: (-m.score, -m.confidence, m.app_id))
    return [m.to_dict() for m in out]


def _scan_current(rules, ctx):
    return [m.to_dict() for m in app_engine.scan_prepared_rules(app_engine.prepare_scan_rules(rules), ctx)]


def test_prepared_app_differential_curated_edge_conditions():
    ctx = app_engine.AppContext(
        protocols={"http", "tls"}, http_hosts={"api.example.test", "cdn.example.test"},
        user_agents={"t29-agent/1.0"}, servers={"t29-edge"}, tls_snis={"sni.example.test"},
        ja3_fingerprints={"abc:123", "plain."}, dns_names={"dot.example.test"}, dst_ports={443, 8443},
    )
    rules = [
        SimpleNamespace(app_id="z-ja3", match={"tls_ja3": [" ABC:123 "]}, confidence="88.5", tags=["tls", 7, "x"]),
        SimpleNamespace(app_id="a-ja3-dot", match={"tls_ja3": ["PLAIN."]}, confidence=None, tags=None),
        SimpleNamespace(app_id="exact", match={"protocols": ["HTTP"], "http_hosts": ["API.EXAMPLE.TEST:80"]}, enabled=True),
        SimpleNamespace(app_id="suffix", match={"tls_sni_suffixes": ["example.test", "myexample.test"]}, confidence="bad"),
        SimpleNamespace(app_id="contains", match={"http_user_agent_contains": ["AGENT/1.0", "zzz"], "http_server_contains": ["EDGE"]}, confidence=True),
        SimpleNamespace(app_id="ports", match={"dst_ports": [443, True, 0, "x", 8443]}, confidence=0),
        SimpleNamespace(app_id="ports-only", match={"dst_ports": [443]}, enabled=1),
        SimpleNamespace(app_id="protocol-only", match={"protocols": ["tls"]}, enabled="yes"),
        SimpleNamespace(app_id="disabled", match={"protocols": ["http"]}, enabled=0),
        SimpleNamespace(app_id="unknown", match={"protocols": ["http"], "bogus": ["x"]}),
        SimpleNamespace(app_id="empty-values", match={"protocols": ["http"], "http_hosts": []}, enabled=True),
        SimpleNamespace(app_id="empty-host", match={"protocols": ["http"], "http_hosts": [" . ", 42]}, enabled=True),
        SimpleNamespace(app_id="mixed", match={"http_hosts": ["api.example.test"], "dns_domains": ["DOT.EXAMPLE.TEST."], "dst_ports": ["443"]}),
    ]
    actual = _scan_current(rules, ctx)
    expected = _legacy_app_oracle(rules, ctx)
    assert actual == expected
    ids = {m["app_id"] for m in actual}
    assert {"z-ja3", "a-ja3-dot", "exact", "suffix", "contains", "protocol-only", "mixed", "empty-values"} <= ids
    # An empty optional field is skipped (protocol still matches). dst_ports is
    # auxiliary only and an unknown/normalization-empty condition cannot match.
    assert not ({"ports", "ports-only", "disabled", "unknown", "empty-host"} & ids)


def test_prepared_app_differential_deterministic_rule_and_context_fuzz():
    rng = random.Random(290029)
    host_pool = ["api.example.test", "cdn.example.test", "example.test", "bad-example.test", "dot.example.test"]
    suffix_pool = ["example.test", "api.example.test", "ample.test", ".example.test"]
    exact_keys = ["http_hosts", "tls_sni", "dns_domains", "tls_ja3"]
    suffix_keys = ["http_host_suffixes", "tls_sni_suffixes", "dns_suffixes"]
    contains_keys = ["http_user_agent_contains", "http_server_contains"]
    all_keys = exact_keys + suffix_keys + contains_keys + ["protocols", "dst_ports", "unknown"]

    def values_for(key):
        roll = rng.randrange(12)
        if roll == 0:
            return []
        if roll == 1:
            return rng.choice([None, 123, True, {"x": 1}, ["nested"]])
        if key in exact_keys:
            pool = host_pool + [" API.EXAMPLE.TEST:80 ", "[cdn.example.test]:443", "plain.", "ABC:123", None]
            if key == "tls_ja3":
                pool = [" ABC:123 ", "plain.", "foo.bar", None, "T29-AGENT/1.0"]
        elif key in suffix_keys:
            pool = suffix_pool + ["API.EXAMPLE.TEST:80", " CDN.EXAMPLE.TEST. ", None]
        elif key in contains_keys:
            pool = ["T29-AGENT/1.0", " agent/1.0 ", "t29-EDGE", "no-match", None, "x"]
        elif key == "dst_ports":
            pool = [443, "8443", True, 0, -1, 70000, "bad", None]
        elif key == "protocols":
            pool = ["http", "TLS", " tcp ", None, "unknown"]
        else:
            pool = ["x", 1, None]
        return [rng.choice(pool) for _ in range(rng.randint(1, 4))]

    rules = []
    for i in range(220):
        match = {}
        for key in rng.sample(all_keys, rng.randint(0, 5)):
            match[key] = values_for(key)
        if rng.randrange(30) == 0:
            match = rng.choice([None, [], "bad"])
        obj = {
            "app_id": rng.choice(["app-%03d" % i, "tie", "", None]),
            "name": rng.choice(["name-%d" % i, "", None]),
            "category": rng.choice(["generic", "web", "", None]),
            "protocol": rng.choice(["http", "TLS", "any", "", None]),
            "severity": rng.choice(["medium", "high", "", None]),
            "confidence": rng.choice([80.0, "92.5", "bad", None, True, 0]),
            "tags": rng.choice([[], ["web", 7, "t29"], ["web", "web"], None, "xy"]),
            "enabled": rng.choice([True, False, 1, 0, None, "yes"]),
            "match": match,
        }
        # Mix ORM-like attribute objects and plain dict rules.
        rules.append(obj if i % 2 else SimpleNamespace(**obj))

    contexts = [
        app_engine.AppContext(protocols={"http", "tls"}, http_hosts={"api.example.test", "cdn.example.test"}, user_agents={"t29-agent/1.0"}, servers={"t29-edge"}, tls_snis={"sni.example.test"}, ja3_fingerprints={"abc:123", "plain.", "foo.bar"}, dns_names={"dot.example.test"}, dst_ports={443, 8443}),
        app_engine.AppContext(protocols={"http"}, http_hosts={"example.test"}, user_agents={"x"}, servers={"x"}, dst_ports={443}),
        app_engine.AppContext(protocols=set(), http_hosts=set(), user_agents=set(), servers=set(), tls_snis=set(), ja3_fingerprints=set(), dns_names=set(), dst_ports=set()),
    ]
    for _ in range(30):
        contexts.append(app_engine.AppContext(
            protocols=set(rng.sample(["http", "tls", "dns", "tcp"], rng.randint(0, 3))),
            http_hosts=set(rng.sample(["api.example.test", "cdn.example.test", "example.test", "bad-example.test"], rng.randint(0, 3))),
            user_agents=set(rng.sample(["t29-agent/1.0", "x", "other"], rng.randint(0, 2))),
            servers=set(rng.sample(["t29-edge", "x", "nginx"], rng.randint(0, 2))),
            tls_snis=set(rng.sample(["sni.example.test", "api.example.test"], rng.randint(0, 2))),
            ja3_fingerprints=set(rng.sample(["abc:123", "plain.", "foo.bar"], rng.randint(0, 2))),
            dns_names=set(rng.sample(["dot.example.test", "example.test"], rng.randint(0, 2))),
            dst_ports=set(rng.sample([443, 8443, 80, 53], rng.randint(0, 3))),
        ))
    hits = 0
    compared = 0
    for ctx in contexts:
        actual = _scan_current(rules, ctx)
        assert actual == _legacy_app_oracle(rules, ctx)
        hits += len(actual)
        compared += len(rules)
    assert compared == 220 * len(contexts)
    assert hits >= 80, "fuzz must exercise positive and sorted matches"


def test_event_bus_max_batch_environment_and_explicit_override(monkeypatch):
    # EventBus() reads the deployment setting at construction, not at import.
    monkeypatch.setenv("NDR_EVENT_MAX_BATCH", "512")
    bus = EventBus(maxsize=2048)
    try:
        assert bus.stats()["max_batch"] == 512
    finally:
        bus.shutdown()
    monkeypatch.setenv("NDR_EVENT_MAX_BATCH", "17")
    explicit = EventBus(maxsize=64, max_batch=9)
    try:
        assert explicit.stats()["max_batch"] == 9
    finally:
        explicit.shutdown()
    monkeypatch.setenv("NDR_EVENT_MAX_BATCH", "  ")
    defaulted = EventBus(maxsize=64)
    try:
        assert defaulted.stats()["max_batch"] == 256
    finally:
        defaulted.shutdown()
    for bad in ["0", "-1", "many", "1.5"]:
        monkeypatch.setenv("NDR_EVENT_MAX_BATCH", bad)
        with pytest.raises(ValueError, match="NDR_EVENT_MAX_BATCH must be a positive integer"):
            EventBus(maxsize=64)
