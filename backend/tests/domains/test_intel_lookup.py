"""Threat intel provider + lookup tests: CRUD, masking, mocked adapters, cache, degrade."""
from __future__ import annotations

import pytest
from sqlalchemy import select

from app.domains.intel import providers as providers_mod
from app.models import AuditLog, Ioc, IntelCache, IntelQuery


@pytest.fixture(autouse=True)
def _reset_limits():
    providers_mod.reset_rate_limits()
    yield
    providers_mod.reset_rate_limits()


def _add_provider(client, admin_headers, **body):
    payload = {"name": "tb-main", "provider": "threatbook", "api_key": "secret-key-123"}
    payload.update(body)
    return client.post("/api/v1/intel/providers", json=payload, headers=admin_headers)


def test_provider_crud_masking_and_permissions(client, admin_headers, analyst_headers, viewer_headers):
    # permissions
    assert _add_provider(client, analyst_headers).status_code == 403
    assert _add_provider(client, viewer_headers).status_code == 403
    assert client.post("/api/v1/intel/providers", json={"name": "x", "provider": "threatbook"}).status_code == 401

    # validation
    assert client.post("/api/v1/intel/providers", json={"name": "no-key", "provider": "threatbook"},
                       headers=admin_headers).status_code == 422
    assert client.post("/api/v1/intel/providers", json={"name": "gen", "provider": "generic"},
                       headers=admin_headers).status_code == 422
    assert _add_provider(client, admin_headers, provider="bogus", api_key="k").status_code == 422
    assert _add_provider(client, admin_headers, timeout_seconds=0).status_code == 422
    assert _add_provider(client, admin_headers, timeout_seconds=31).status_code == 422
    assert _add_provider(client, admin_headers, rate_limit_per_minute=0).status_code == 422
    assert _add_provider(client, admin_headers, cache_ttl_seconds=86401).status_code == 422

    r = _add_provider(client, admin_headers, base_url="https://tb.example.test",
                      timeout_seconds=5, rate_limit_per_minute=60, cache_ttl_seconds=600,
                      config={"note": "primary"})
    assert r.status_code == 201, r.text
    d = r.json()
    assert d["name"] == "tb-main" and d["provider"] == "threatbook" and d["enabled"] is True
    assert d["api_key"] == "***" and d["has_api_key"] is True
    assert "secret-key-123" not in r.text
    assert d["base_url"] == "https://tb.example.test"
    assert d["timeout_seconds"] == 5 and d["rate_limit_per_minute"] == 60 and d["cache_ttl_seconds"] == 600
    assert d["config"] == {"note": "primary"}
    pid = d["id"]

    # duplicate name
    r_dup = _add_provider(client, admin_headers)
    assert r_dup.status_code == 409, r_dup.text

    # list & get: never leaks key
    lst = client.get("/api/v1/intel/providers", headers=viewer_headers)
    assert lst.status_code == 200
    assert lst.json()["total"] == 1 and lst.json()["items"][0]["api_key"] == "***"
    g = client.get(f"/api/v1/intel/providers/{pid}", headers=viewer_headers)
    assert g.status_code == 200 and g.json()["has_api_key"] is True
    assert client.get("/api/v1/intel/providers/9999", headers=viewer_headers).status_code == 404

    # patch: api_key "***" keeps, omitted keeps, "" clears; masked config header secrets restored
    p1 = client.patch(f"/api/v1/intel/providers/{pid}", json={"api_key": "***", "timeout_seconds": 8},
                      headers=admin_headers)
    assert p1.status_code == 200, p1.text
    assert p1.json()["has_api_key"] is True and p1.json()["timeout_seconds"] == 8
    p2 = client.patch(f"/api/v1/intel/providers/{pid}", json={"enabled": False}, headers=admin_headers)
    assert p2.json()["enabled"] is False and p2.json()["has_api_key"] is True
    p3 = client.patch(f"/api/v1/intel/providers/{pid}", json={"api_key": ""}, headers=admin_headers)
    assert p3.status_code == 200 and p3.json()["has_api_key"] is False and p3.json()["api_key"] is None
    # generic provider with masked secret header
    rg = _add_provider(client, admin_headers, name="gen-1", provider="generic", api_key="gen-secret",
                       base_url="https://gen.example.test",
                       config={"headers": {"Authorization": "hdr-secret"}, "url_template": "/q/{indicator}"})
    assert rg.status_code == 201, rg.text
    gd = rg.json()
    assert gd["config"]["headers"]["Authorization"] == "***"
    assert "hdr-secret" not in rg.text and "gen-secret" not in rg.text
    pg = client.patch(f"/api/v1/intel/providers/{gd['id']}",
                      json={"config": {"headers": {"Authorization": "***"}, "url_template": "/q/{indicator}"}},
                      headers=admin_headers)
    assert pg.status_code == 200, pg.text
    # patch with viewer/analyst forbidden
    assert client.patch(f"/api/v1/intel/providers/{pid}", json={"enabled": True}, headers=analyst_headers).status_code == 403
    # delete provider
    d1 = client.delete(f"/api/v1/intel/providers/{pid}", headers=admin_headers)
    assert d1.status_code == 204
    assert client.get(f"/api/v1/intel/providers/{pid}", headers=viewer_headers).status_code == 404
    assert client.delete(f"/api/v1/intel/providers/{pid}", headers=admin_headers).status_code == 404
    # generic validations: base_url or url_template required; bad timeout type
    assert _add_provider(client, admin_headers, name="gen-2", provider="generic", api_key="k").status_code == 422


def _mock_threatbook(monkeypatch, calls):
    def fake(method, url, *, headers=None, params=None, json_body=None, form_body=None, timeout=10.0):
        calls.append({"method": method, "url": url, "params": params, "headers": headers, "timeout": timeout})
        return 200, {
            "response_code": 0,
            "data": {"1.2.3.4": {
                "severity": "malicious", "confidence_level": "high", "is_malicious": True,
                "threat_score": 90, "intelligences": [{"name": "C2"}],
                "judgments": ["malicious c2"], "update_time": "2026-05-01 10:00:00",
            }},
        }
    monkeypatch.setattr(providers_mod, "http_request", fake)


def test_lookup_with_mocked_threatbook_and_cache(client, admin_headers, analyst_headers, viewer_headers,
                                                  monkeypatch, db_session):
    calls = []
    _mock_threatbook(monkeypatch, calls)
    r = _add_provider(client, admin_headers, cache_ttl_seconds=3600)
    assert r.status_code == 201, r.text
    pid = r.json()["id"]

    # lookup
    lr = client.post("/api/v1/intel/lookup", json={"indicator": "1.2.3.4"}, headers=analyst_headers)
    assert lr.status_code == 200, lr.text
    d = lr.json()
    assert d["indicator"] == "1.2.3.4" and d["indicator_type"] == "ip"
    assert d["verdict"] == "malicious" and d["score"] == 90.0
    assert d["degraded"] is False
    assert d["local"]["matched"] is False and d["local"]["ioc_id"] is None
    src = d["sources"]
    assert len(src) == 1 and src[0]["provider"] == "tb-main" and src[0]["cached"] is False
    assert src[0]["verdict"] == "malicious" and src[0]["score"] == 90.0
    assert src[0]["threat_type"] == "C2" and src[0]["error"] is None
    assert src[0]["tags"] and "C2" in src[0]["tags"]
    assert "malicious c2" in (src[0]["description"] or "")
    assert isinstance(d["query_id"], int) and d["duration_ms"] >= 0
    assert len(calls) == 1
    assert calls[0]["method"] == "GET"
    assert calls[0]["params"]["apikey"] == "secret-key-123" and calls[0]["params"]["resource"] == "1.2.3.4"
    assert "api.threatbook" in calls[0]["url"] or "threatbook" in calls[0]["url"]
    assert calls[0]["url"].endswith("/v3/scene/ip_reputation")

    qrow = db_session.get(IntelQuery, d["query_id"])
    assert qrow is not None and qrow.status == "success" and qrow.provider == "tb-main"
    assert qrow.indicator == "1.2.3.4" and qrow.indicator_type == "ip" and qrow.error is None
    # audit trail
    audits = db_session.scalars(select(AuditLog).where(AuditLog.action == "intel.lookup")).all()
    assert len(audits) == 1 and audits[0].resource_type == "intel_query"

    # cache hit: no second HTTP call
    lr2 = client.post("/api/v1/intel/lookup", json={"indicator": "1.2.3.4", "indicator_type": "ip"},
                      headers=analyst_headers)
    assert lr2.status_code == 200, lr2.text
    d2 = lr2.json()
    assert len(calls) == 1
    assert d2["verdict"] == "malicious" and d2["score"] == 90.0 and d2["degraded"] is False
    assert d2["sources"][0]["cached"] is True
    q2 = db_session.get(IntelQuery, d2["query_id"])
    assert q2.status == "cached"
    cache_rows = db_session.scalars(select(IntelCache)).all()
    assert len(cache_rows) == 1 and cache_rows[0].verdict == "malicious" and cache_rows[0].score == 90.0

    # local IOC hit + remote: local entry prepended, hit_count incremented
    cr = client.post("/api/v1/intel/iocs", json={"ioc_type": "ip", "value": "1.2.3.4", "threat_type": "c2",
                                                  "threat_level": "malicious", "confidence": 70},
                     headers=analyst_headers)
    assert cr.status_code == 201
    lr3 = client.post("/api/v1/intel/lookup", json={"indicator": "1.2.3.4"}, headers=analyst_headers)
    d3 = lr3.json()
    assert d3["local"]["matched"] is True and d3["local"]["ioc_id"] == cr.json()["id"]
    assert [s["provider"] for s in d3["sources"]] == ["local", "tb-main"]
    assert d3["verdict"] == "malicious" and d3["score"] == 90.0
    ioc_row = db_session.get(Ioc, cr.json()["id"])
    db_session.refresh(ioc_row)
    assert ioc_row.hit_count == 1 and ioc_row.last_hit_at is not None

    # queries listing
    ql = client.get("/api/v1/intel/queries", headers=viewer_headers)
    assert ql.status_code == 200
    body = ql.json()
    assert body["total"] == 3 and body["items"][0]["id"] == d3["query_id"]
    assert client.get("/api/v1/intel/queries?status=cached", headers=viewer_headers).json()["total"] == 2  # 2nd + 3rd lookups served from cache
    assert client.get("/api/v1/intel/queries?provider=tb-main", headers=viewer_headers).json()["total"] == 3
    assert client.get("/api/v1/intel/queries?indicator=1.2.3.4", headers=viewer_headers).json()["total"] == 3
    assert client.get("/api/v1/intel/queries?provider=local", headers=viewer_headers).json()["total"] == 0
    assert client.get("/api/v1/intel/queries").status_code == 401
    # viewer cannot lookup
    assert client.post("/api/v1/intel/lookup", json={"indicator": "1.2.3.4"}, headers=viewer_headers).status_code == 403

    # delete provider removes cache rows
    dr = client.delete(f"/api/v1/intel/providers/{pid}", headers=admin_headers)
    assert dr.status_code == 204
    db_session.expire_all()
    assert db_session.scalars(select(IntelCache)).all() == []


def test_lookup_degraded_when_all_providers_fail(client, admin_headers, analyst_headers, monkeypatch, db_session):
    def failing(method, url, *, headers=None, params=None, json_body=None, form_body=None, timeout=10.0):
        raise ConnectionError("network unreachable")
    monkeypatch.setattr(providers_mod, "http_request", failing)
    r = _add_provider(client, admin_headers, cache_ttl_seconds=0)
    assert r.status_code == 201, r.text

    # no local IOC: still 200, degraded
    lr = client.post("/api/v1/intel/lookup", json={"indicator": "9.9.9.9"}, headers=analyst_headers)
    assert lr.status_code == 200, lr.text
    d = lr.json()
    assert d["verdict"] == "unknown" and d["score"] is None
    assert d["degraded"] is True
    assert d["sources"][0]["provider"] == "tb-main" and d["sources"][0]["error"]
    assert d["sources"][0]["verdict"] == "unknown"
    assert isinstance(d["notes"], list) and d["notes"]
    q = db_session.get(IntelQuery, d["query_id"])
    assert q.status == "failed" and q.error

    # with local IOC the local verdict wins while still degraded
    client.post("/api/v1/intel/iocs", json={"ioc_type": "ip", "value": "9.9.9.9", "threat_type": "c2",
                                             "threat_level": "malicious", "confidence": 88}, headers=analyst_headers)
    lr2 = client.post("/api/v1/intel/lookup", json={"indicator": "9.9.9.9"}, headers=analyst_headers)
    d2 = lr2.json()
    assert d2["verdict"] == "malicious" and d2["degraded"] is True
    assert d2["local"]["matched"] is True and d2["sources"][0]["provider"] == "local"


def test_lookup_local_only_without_providers(client, analyst_headers, db_session):
    # empty lookup with no providers -> 200 empty, not degraded
    r = client.post("/api/v1/intel/lookup", json={"indicator": "8.8.8.8"}, headers=analyst_headers)
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["verdict"] == "unknown" and d["score"] is None and d["degraded"] is False
    assert d["sources"] == []
    q = db_session.get(IntelQuery, d["query_id"])
    assert q.status == "empty" and q.provider == "local"

    # local-only hit
    client.post("/api/v1/intel/iocs", json={"ioc_type": "domain", "value": "bad.example.com",
                                             "threat_type": "phishing", "threat_level": "suspicious",
                                             "confidence": 66}, headers=analyst_headers)
    r2 = client.post("/api/v1/intel/lookup", json={"indicator": "SUB.Bad.Example.com"}, headers=analyst_headers)
    assert r2.status_code == 200, r2.text
    d2 = r2.json()
    assert d2["indicator"] == "sub.bad.example.com" and d2["indicator_type"] == "domain"
    assert d2["local"]["matched"] is True
    assert d2["verdict"] == "suspicious" and d2["score"] == 66.0
    assert d2["sources"][0]["provider"] == "local" and d2["degraded"] is False
    q2 = db_session.get(IntelQuery, d2["query_id"])
    assert q2.status == "success" and q2.provider == "local"

    # invalid lookups
    for body in ({"indicator": ""}, {"indicator": "   "}, {"indicator": "not a valid indicator"},
                 {"indicator": "1.2.3.4", "indicator_type": "bogus"}, {"indicator": "zzz", "indicator_type": "ip"}):
        rr = client.post("/api/v1/intel/lookup", json=body, headers=analyst_headers)
        assert rr.status_code == 422, (body, rr.text)
    assert client.post("/api/v1/intel/lookup", json={}, headers=analyst_headers).status_code == 422


def test_generic_provider_adapter(client, admin_headers, analyst_headers, monkeypatch, db_session):
    def fake(method, url, *, headers=None, params=None, json_body=None, form_body=None, timeout=10.0):
        assert url == "https://ti.example.test/api/query"
        assert params == {"indicator": "evil.example.com", "indicator_type": "domain"}
        assert headers.get("X-API-Key") == "gen-key"
        return 200, {"result": {"verdict": "malicious", "score": 77, "type": "c2", "tags": ["botnet", "c2"]}}
    monkeypatch.setattr(providers_mod, "http_request", fake)
    r = _add_provider(client, admin_headers, name="generic-ti", provider="generic", api_key="gen-key",
                      base_url="https://ti.example.test",
                      config={"url_template": "/api/query", "method": "GET",
                              "json_paths": {"verdict": "result.verdict", "score": "result.score",
                                             "threat_type": "result.type", "tags": "result.tags"}})
    assert r.status_code == 201, r.text
    lr = client.post("/api/v1/intel/lookup", json={"indicator": "EVIL.example.com."}, headers=analyst_headers)
    assert lr.status_code == 200, lr.text
    d = lr.json()
    assert d["verdict"] == "malicious" and d["score"] == 77.0
    assert d["sources"][0]["threat_type"] == "c2" and d["sources"][0]["tags"] == ["botnet", "c2"]

    # provider test endpoint with the same mock (harmless indicator 8.8.8.8)
    def fake2(method, url, *, headers=None, params=None, json_body=None, form_body=None, timeout=10.0):
        if params and params.get("indicator") == "8.8.8.8":
            return 200, {"result": {"verdict": "benign", "score": 0}}
        return 500, {"error": "boom"}
    monkeypatch.setattr(providers_mod, "http_request", fake2)
    pid = r.json()["id"]
    t = client.post(f"/api/v1/intel/providers/{pid}/test", headers=admin_headers)
    assert t.status_code == 200, t.text
    td = t.json()
    assert td["ok"] is True and td["status"] == "ok" and td["checked_at"].endswith("Z")
    g = client.get(f"/api/v1/intel/providers/{pid}", headers=admin_headers).json()
    assert g["last_status"] == "ok" and g["last_checked_at"] is not None and g["last_error"] is None


def test_provider_test_failure_and_disabled(client, admin_headers, monkeypatch, db_session):
    def failing(method, url, *, headers=None, params=None, json_body=None, form_body=None, timeout=10.0):
        return 503, {"error": "down"}
    monkeypatch.setattr(providers_mod, "http_request", failing)
    r = _add_provider(client, admin_headers, name="tb-fail")
    pid = r.json()["id"]
    t = client.post(f"/api/v1/intel/providers/{pid}/test", headers=admin_headers)
    assert t.status_code == 200, t.text
    td = t.json()
    assert td["ok"] is False and td["status"] == "failed" and td["message"]
    g = client.get(f"/api/v1/intel/providers/{pid}", headers=admin_headers).json()
    assert g["last_status"] == "failed" and g["last_error"]
    # disabled provider -> status disabled
    client.patch(f"/api/v1/intel/providers/{pid}", json={"enabled": False}, headers=admin_headers)
    t2 = client.post(f"/api/v1/intel/providers/{pid}/test", headers=admin_headers)
    assert t2.json()["ok"] is False and t2.json()["status"] == "disabled"
    # viewer cannot trigger test
    assert client.post(f"/api/v1/intel/providers/{pid}/test").status_code == 401


def test_multiple_providers_aggregation_and_cache_cleanup(client, admin_headers, analyst_headers, monkeypatch, db_session):
    def fake(method, url, *, headers=None, params=None, json_body=None, form_body=None, timeout=10.0):
        if "tb.example.test" in url:
            return 200, {"response_code": 0, "data": {"5.6.7.8": {"severity": "suspicious", "threat_score": 55,
                                                                 "judgments": ["suspicious host"]}}}
        if "gen.example.test" in url:
            return 200, {"verdict": "malicious", "score": 81, "type": "malware"}
        raise AssertionError(url)
    monkeypatch.setattr(providers_mod, "http_request", fake)
    r1 = _add_provider(client, admin_headers, name="tb-1", base_url="https://tb.example.test", cache_ttl_seconds=0)
    r2 = _add_provider(client, admin_headers, name="gen-1", provider="generic", api_key="k",
                       base_url="https://gen.example.test", cache_ttl_seconds=0)
    assert r1.status_code == 201 and r2.status_code == 201, (r1.text, r2.text)
    lr = client.post("/api/v1/intel/lookup", json={"indicator": "5.6.7.8"}, headers=analyst_headers)
    assert lr.status_code == 200, lr.text
    d = lr.json()
    assert d["verdict"] == "malicious" and d["score"] == 81.0
    by = {s["provider"]: s for s in d["sources"]}
    assert by["tb-1"]["verdict"] == "suspicious" and by["tb-1"]["score"] == 55.0
    assert by["gen-1"]["verdict"] == "malicious" and by["gen-1"]["score"] == 81.0
    q = db_session.get(IntelQuery, d["query_id"])
    assert q.provider == "multi" and q.status == "success"

    # cleanup job removes expired cache and old queries
    from datetime import timedelta
    from app.core import utcnow
    from app.domains.intel.lookup import cleanup_cache_job
    past = utcnow() - timedelta(hours=1)
    db_session.add(IntelCache(provider="p", indicator="1.1.1.1", indicator_type="ip", verdict="malicious",
                              score=1.0, fetched_at=past, expires_at=past))
    db_session.add(IntelCache(provider="p", indicator="2.2.2.2", indicator_type="ip", verdict="malicious",
                              score=1.0, fetched_at=past, expires_at=utcnow() + timedelta(hours=1)))
    old_q = db_session.get(IntelQuery, d["query_id"])
    old_q.created_at = utcnow() - timedelta(days=200)
    db_session.commit()
    res = cleanup_cache_job()
    assert res["removed_cache"] >= 1
    assert res["removed_queries"] >= 1
    db_session.expire_all()
    left = db_session.scalars(select(IntelCache)).all()
    assert [c.indicator for c in left] == ["2.2.2.2"]
    assert db_session.get(IntelQuery, d["query_id"]) is None
