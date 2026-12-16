"""Realtime dashboard mode (window=realtime) and GET /dashboards/realtime-status tests.

Covers:
- window=realtime contract on all six dashboard endpoints (60s fixed window, 5s buckets,
  realtime/refresh_after_ms meta, auth/RBAC, custom window unaffected);
- realtime window filtering (flows start_time, alerts first_seen, incidents first_seen,
  attack chains by chain/incident last_seen or updated_at);
- cache bypass / isolation for realtime requests (fresh data immediately visible);
- /dashboards/realtime-status shape, empty-DB zero values, live snapshot math,
  degraded paths (health exception, websocket unavailable, query errors, DB unavailable);
- repeated calls (30x) are stable / non-flaky.
"""
from __future__ import annotations

import uuid
from datetime import timedelta

import pytest

from app.core.time import parse_datetime, to_iso, utcnow
from app.models.alert import Alert
from app.models.distributed import ProbeNode
from app.models.incident import AttackChain, Incident
from app.models.traffic import Flow

API = "/api/v1/dashboards"
ENDPOINTS = ("overview", "traffic", "threats", "topology", "geo", "attack-chains")
TRAFFIC_STATUS_KEYS = {
    "flows",
    "bytes",
    "packets",
    "bytes_per_second",
    "packets_per_second",
    "flows_per_minute",
}
THREAT_STATUS_KEYS = {
    "alerts_new",
    "alerts_critical_new",
    "alerts_high_new",
    "alerts_open_critical",
    "incidents_active",
    "incidents_new",
}
CAPTURE_KEYS = {
    "status",
    "ready",
    "degraded_reasons",
    "active_task",
    "interface",
    "last_packet_at",
    "recent_packets",
    "receiving",
    "live_tasks",
}


@pytest.fixture(autouse=True)
def _clear_dashboard_cache():
    from app.domains.dashboards import service as dash_service

    dash_service.clear_cache()
    yield
    dash_service.clear_cache()


def _mk_flow(db, src_ip, dst_ip, **kw):
    now = utcnow()
    kw.setdefault("flow_key", uuid.uuid4().hex)
    kw.setdefault("src_port", 50000)
    kw.setdefault("dst_port", 443)
    kw.setdefault("protocol", "TCP")
    kw.setdefault("app_protocol", "TLS")
    kw.setdefault("direction", "outbound")
    kw.setdefault("packets_total", 10)
    kw.setdefault("bytes_total", 1000)
    kw.setdefault("start_time", now - timedelta(seconds=10))
    kw.setdefault("end_time", kw["start_time"] + timedelta(seconds=3))
    row = Flow(src_ip=src_ip, dst_ip=dst_ip, **kw)
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


def _mk_alert(db, **kw):
    now = utcnow()
    kw.setdefault("title", "realtime alert")
    kw.setdefault("severity", "medium")
    kw.setdefault("status", "new")
    kw.setdefault("source", "ids")
    kw.setdefault("engine", "signature")
    kw.setdefault("alert_type", "scan")
    kw.setdefault("first_seen", now - timedelta(seconds=10))
    kw.setdefault("last_seen", kw["first_seen"])
    kw["alert_uid"] = "AL-" + uuid.uuid4().hex[:10].upper()
    row = Alert(**kw)
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


def _mk_incident(db, **kw):
    now = utcnow()
    kw.setdefault("title", "realtime incident")
    kw.setdefault("severity", "high")
    kw.setdefault("status", "open")
    kw.setdefault("first_seen", now - timedelta(seconds=20))
    kw.setdefault("last_seen", now - timedelta(seconds=5))
    kw["incident_uid"] = kw.get("incident_uid") or ("INC-" + uuid.uuid4().hex[:10].upper())
    row = Incident(**kw)
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


def _ready_health(**overrides):
    data = {
        "status": "ready",
        "ready": True,
        "degraded_reasons": [],
        "active_task": {"id": 7, "status": "running", "interface": "eth0"},
        "interface": "eth0",
        "last_packet_at": to_iso(utcnow()),
        "recent_packets": 42,
        "receiving": True,
        "live_tasks": [{"id": 7, "status": "running"}],
    }
    data.update(overrides)
    return data


def _patch_live(monkeypatch):
    from app.domains.capture import service as capture_service
    import app.core as core

    monkeypatch.setattr(capture_service, "capture_health", lambda db: _ready_health())
    monkeypatch.setattr(core, "websocket_runtime_info", lambda: {"available": True, "status": "ok"})


# ---------------------------------------------------------------------------
# Endpoint contract / RBAC
# ---------------------------------------------------------------------------
def test_realtime_endpoints_contract_and_auth(client, viewer_headers):
    # realtime-status requires auth and is readable by viewer
    assert client.get(f"{API}/realtime-status").status_code == 401
    r = client.get(f"{API}/realtime-status", headers=viewer_headers)
    assert r.status_code == 200, r.text

    for ep in ENDPOINTS:
        assert client.get(f"{API}/{ep}", params={"window": "realtime"}).status_code == 401
        resp = client.get(f"{API}/{ep}", params={"window": "realtime"}, headers=viewer_headers)
        assert resp.status_code == 200, (ep, resp.text)
        body = resp.json()
        assert body["window"] == "realtime", ep
        assert body["realtime"] is True, ep
        assert body["refresh_after_ms"] == 3000, ep
        start = parse_datetime(body["start"], "start")
        end = parse_datetime(body["end"], "end")
        assert (end - start).total_seconds() == 60.0, ep
        assert end <= utcnow() + timedelta(seconds=5)
        assert "generated_at" in body

    # Non-realtime windows keep additive meta fields with realtime=False / no refresh hint.
    for ep in ("overview", "traffic", "attack-chains"):
        resp = client.get(f"{API}/{ep}", params={"window": "24h"}, headers=viewer_headers)
        assert resp.status_code == 200
        body = resp.json()
        assert body["window"] == "24h"
        assert body["realtime"] is False
        assert body["refresh_after_ms"] is None


def test_realtime_window_validation(client, viewer_headers):
    now = utcnow()
    start = to_iso(now - timedelta(minutes=5))
    end = to_iso(now)

    for ep in ENDPOINTS:
        for params in (
            {"window": "realtime", "start": start, "end": end},
            {"window": "realtime", "start": start},
            {"window": "realtime", "end": end},
        ):
            r = client.get(f"{API}/{ep}", params=params, headers=viewer_headers)
            assert r.status_code == 422, (ep, params, r.text)
            err = r.json()["error"]
            assert err["code"] == "VALIDATION_ERROR"
            assert err["details"]["field"] == "window"
            assert err["details"]["reason"] == "realtime_fixed_window"

    # Custom window still works and is not treated as realtime.
    r = client.get(
        f"{API}/overview", params={"start": start, "end": end}, headers=viewer_headers
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["window"] == "custom"
    assert body["realtime"] is False
    assert body["refresh_after_ms"] is None


def test_default_window_is_realtime_and_explicit_compatibility(client, viewer_headers):
    """t77: omitted window defaults to realtime; explicit window/start/end keep old behavior."""
    now = utcnow()
    start = to_iso(now - timedelta(minutes=5))
    end = to_iso(now)

    # 1) No window and no start/end -> realtime (last 60s, 5s buckets) on all six endpoints.
    for ep in ENDPOINTS:
        resp = client.get(f"{API}/{ep}", headers=viewer_headers)
        assert resp.status_code == 200, (ep, resp.text)
        body = resp.json()
        assert body["window"] == "realtime", ep
        assert body["realtime"] is True, ep
        assert body["refresh_after_ms"] == 3000, ep
        span = (
            parse_datetime(body["end"], "end") - parse_datetime(body["start"], "start")
        ).total_seconds()
        assert span == 60.0, ep

    # 2) Explicit window=24h stays 24h with non-realtime meta on all six endpoints.
    for ep in ENDPOINTS:
        resp = client.get(f"{API}/{ep}", params={"window": "24h"}, headers=viewer_headers)
        assert resp.status_code == 200, (ep, resp.text)
        body = resp.json()
        assert body["window"] == "24h", ep
        assert body["realtime"] is False, ep
        assert body["refresh_after_ms"] is None, ep
        span = (
            parse_datetime(body["end"], "end") - parse_datetime(body["start"], "start")
        ).total_seconds()
        assert span == 86400.0, ep

    # 3) Explicit start/end without window remains custom (must NOT 422 realtime_fixed_window).
    for ep in ENDPOINTS:
        resp = client.get(
            f"{API}/{ep}", params={"start": start, "end": end}, headers=viewer_headers
        )
        assert resp.status_code == 200, (ep, resp.text)
        body = resp.json()
        assert body["window"] == "custom", ep
        assert body["realtime"] is False, ep
        assert body["refresh_after_ms"] is None, ep
        span = (
            parse_datetime(body["end"], "end") - parse_datetime(body["start"], "start")
        ).total_seconds()
        assert span == 300.0, ep

    # 4) Only end without window keeps the legacy 24h fallback span (custom window).
    for ep in ENDPOINTS:
        resp = client.get(f"{API}/{ep}", params={"end": end}, headers=viewer_headers)
        assert resp.status_code == 200, (ep, resp.text)
        body = resp.json()
        assert body["window"] == "custom", ep
        assert body["realtime"] is False, ep
        assert body["refresh_after_ms"] is None, ep
        span = (
            parse_datetime(body["end"], "end") - parse_datetime(body["start"], "start")
        ).total_seconds()
        assert span == 86400.0, ep

    # 5) Explicit window=realtime together with start/end still fails validation.
    for ep in ENDPOINTS:
        resp = client.get(
            f"{API}/{ep}",
            params={"window": "realtime", "start": start, "end": end},
            headers=viewer_headers,
        )
        assert resp.status_code == 422, (ep, resp.text)
        err = resp.json()["error"]
        assert err["code"] == "VALIDATION_ERROR", ep
        assert err["details"]["field"] == "window", ep
        assert err["details"]["reason"] == "realtime_fixed_window", ep


# ---------------------------------------------------------------------------
# 60 second window filtering on the six endpoints
# ---------------------------------------------------------------------------
def test_realtime_sixty_second_window_and_buckets(client, db_session, viewer_headers):
    now = utcnow()
    # inside the 60s window
    _mk_flow(db_session, "10.9.0.1", "203.0.113.9", bytes_total=100, packets_total=2,
             start_time=now - timedelta(seconds=8))
    _mk_flow(db_session, "10.9.0.2", "198.51.100.7", dst_port=80, protocol="TCP",
             app_protocol="HTTP", bytes_total=500, packets_total=58,
             start_time=now - timedelta(seconds=52))
    # outside the 60s window (61s and older)
    _mk_flow(db_session, "10.9.0.3", "203.0.113.9", bytes_total=9999, packets_total=99,
             start_time=now - timedelta(seconds=61))
    _mk_flow(db_session, "10.9.0.3", "203.0.113.9", bytes_total=8888, packets_total=88,
             start_time=now - timedelta(hours=2))

    _mk_alert(db_session, severity="critical", first_seen=now - timedelta(seconds=6),
              last_seen=now - timedelta(seconds=6), src_ip="10.9.0.1", dst_ip="203.0.113.9")
    _mk_alert(db_session, severity="high", status="acknowledged",
              first_seen=now - timedelta(seconds=40), last_seen=now - timedelta(seconds=30),
              src_ip="10.9.0.2", dst_ip="198.51.100.7")
    _mk_alert(db_session, severity="critical", first_seen=now - timedelta(seconds=61),
              last_seen=now - timedelta(seconds=61))
    _mk_alert(db_session, severity="low", first_seen=now - timedelta(hours=2),
              last_seen=now - timedelta(hours=2))

    inc = _mk_incident(db_session, status="open", severity="high",
                       first_seen=now - timedelta(seconds=25),
                       last_seen=now - timedelta(seconds=5))
    _mk_incident(db_session, status="closed", severity="low",
                 first_seen=now - timedelta(seconds=61),
                 last_seen=now - timedelta(seconds=61))

    o = client.get(f"{API}/overview", params={"window": "realtime"}, headers=viewer_headers).json()
    assert o["kpi"]["alerts_total"] == 2
    assert o["kpi"]["alerts_critical"] == 1 and o["kpi"]["alerts_high"] == 1
    assert o["kpi"]["alerts_open"] == 2
    assert o["kpi"]["flows_total"] == 2
    assert o["kpi"]["bytes_total"] == 600 and o["kpi"]["packets_total"] == 60
    assert o["kpi"]["incidents_new"] == 1 and o["kpi"]["incidents_active"] == 1
    assert len(o["trends"]) == 12
    assert sum(b["alerts"] for b in o["trends"]) == 2
    assert sum(b["incidents"] for b in o["trends"]) == 1
    assert [a["id"] for a in o["recent_alerts"]] == [a["id"] for a in o["recent_alerts"]]
    assert all(parse_datetime(a["first_seen"], "first_seen") >= now - timedelta(seconds=60)
               for a in o["recent_alerts"])
    assert all(i["id"] != inc.id or i["last_seen"].endswith("Z") for i in o["recent_incidents"])
    assert len(o["recent_incidents"]) == 1

    t = client.get(f"{API}/traffic", params={"window": "realtime"}, headers=viewer_headers).json()
    assert t["kpi"]["flows"] == 2 and t["kpi"]["bytes"] == 600 and t["kpi"]["packets"] == 60
    assert len(t["timeline"]) == 12
    assert sum(b["flows"] for b in t["timeline"]) == 2
    assert sum(b["bytes"] for b in t["timeline"]) == 600
    assert sum(b["packets"] for b in t["timeline"]) == 60

    th = client.get(f"{API}/threats", params={"window": "realtime"}, headers=viewer_headers).json()
    assert th["kpi"]["alerts_total"] == 2
    assert th["kpi"]["alerts_critical"] == 1 and th["kpi"]["alerts_high"] == 1
    assert len(th["timeline"]) == 12
    assert sum(b["count"] for b in th["timeline"]) == 2
    assert sum(b["critical"] for b in th["timeline"]) == 1
    assert sum(b["high"] for b in th["timeline"]) == 1

    topo = client.get(f"{API}/topology", params={"window": "realtime"}, headers=viewer_headers).json()
    assert topo["window"] == "realtime" and topo["realtime"] is True
    assert len(topo["edges"]) == 2
    edge_bytes = sum(e["bytes"] for e in topo["edges"])
    assert edge_bytes == 600
    assert all(e["src_ip"] if "src_ip" in e else True for e in topo["edges"])

    g = client.get(f"{API}/geo", params={"window": "realtime"}, headers=viewer_headers).json()
    assert g["window"] == "realtime" and g["realtime"] is True
    assert g["start"].endswith("Z") and g["end"].endswith("Z")


def test_realtime_attack_chains_use_incident_last_seen_and_updated(client, db_session, viewer_headers):
    now = utcnow()
    old = now - timedelta(hours=2)
    recent = now - timedelta(seconds=10)

    inc_a = _mk_incident(db_session, incident_uid="INC-RT-A", first_seen=old, last_seen=recent,
                         updated_at=old)
    inc_b = _mk_incident(db_session, incident_uid="INC-RT-B", first_seen=old, last_seen=old,
                         updated_at=old)
    inc_c = _mk_incident(db_session, incident_uid="INC-RT-C", first_seen=old, last_seen=old,
                         updated_at=old)

    db_session.add_all([
        AttackChain(chain_uid="CHAIN-RT-A", incident_id=inc_a.id, title="A", generated_at=old,
                    updated_at=old, phases=["recon"], confidence=0.8),
        AttackChain(chain_uid="CHAIN-RT-B", incident_id=inc_b.id, title="B", generated_at=old,
                    updated_at=recent, phases=["execution"], confidence=0.7),
        AttackChain(chain_uid="CHAIN-RT-C", incident_id=inc_c.id, title="C", generated_at=old,
                    updated_at=old, phases=["impact"], confidence=0.6),
    ])
    db_session.commit()

    r = client.get(f"{API}/attack-chains", params={"window": "realtime"}, headers=viewer_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["window"] == "realtime"
    assert body["total"] == 2
    uids = {c["chain_uid"] for c in body["chains"]}
    assert uids == {"CHAIN-RT-A", "CHAIN-RT-B"}

    # Non-realtime windows still filter on chain.generated_at only; all chains are 2h old.
    for w in ("1h",):
        old_body = client.get(
            f"{API}/attack-chains", params={"window": w}, headers=viewer_headers
        ).json()
        assert old_body["total"] == 0, w
    for w in ("6h", "24h"):
        day_body = client.get(
            f"{API}/attack-chains", params={"window": w}, headers=viewer_headers
        ).json()
        assert day_body["total"] == 3, w


# ---------------------------------------------------------------------------
# Cache behavior
# ---------------------------------------------------------------------------
def test_realtime_cache_bypass_and_isolation(client, db_session, viewer_headers):
    from app.domains.dashboards import service as dash_service

    # 1) Direct _cached contract: non-realtime caches; realtime bypasses and does not populate.
    calls = []

    def builder():
        calls.append(1)
        return {"n": len(calls)}

    dash_service.clear_cache()
    assert dash_service._cached(db_session, "probe", {"p": 1}, builder) == {"n": 1}
    assert dash_service._cached(db_session, "probe", {"p": 1}, builder) == {"n": 1}
    assert len(calls) == 1, "non-realtime should be served from TTL cache"

    assert dash_service._cached(db_session, "probe", {"p": 1}, builder, realtime=True) == {"n": 2}
    assert dash_service._cached(db_session, "probe", {"p": 1}, builder, realtime=True) == {"n": 3}
    assert len(calls) == 3, "realtime must invoke the builder on every call"

    dash_service.clear_cache()
    assert dash_service._cached(db_session, "probe", {"p": 2}, builder, realtime=True) == {"n": 4}
    assert dash_service._CACHE == {}, "realtime responses must not populate the cache"

    # 2) HTTP level: realtime overview never caches its response.
    dash_service.clear_cache()
    r1 = client.get(f"{API}/overview", params={"window": "realtime"}, headers=viewer_headers)
    assert r1.status_code == 200
    assert dash_service._CACHE == {}, "realtime overview must bypass cache population"

    # 3) Fresh data is reflected immediately on realtime calls (even inside cache TTL).
    now = utcnow()
    _mk_alert(db_session, severity="critical", first_seen=now - timedelta(seconds=5))
    o1 = client.get(f"{API}/overview", params={"window": "realtime"}, headers=viewer_headers).json()
    assert o1["kpi"]["alerts_total"] == 1
    _mk_alert(db_session, severity="high", first_seen=now - timedelta(seconds=3))
    o2 = client.get(f"{API}/overview", params={"window": "realtime"}, headers=viewer_headers).json()
    assert o2["kpi"]["alerts_total"] == 2
    _mk_flow(db_session, "10.8.0.1", "203.0.113.5", bytes_total=321,
             start_time=utcnow() - timedelta(seconds=2))
    t3 = client.get(f"{API}/traffic", params={"window": "realtime"}, headers=viewer_headers).json()
    assert t3["kpi"]["flows"] == 1 and t3["kpi"]["bytes"] == 321

    # 4) Warming the non-realtime cache does not affect realtime results.
    warm = client.get(f"{API}/overview", params={"window": "24h"}, headers=viewer_headers)
    assert warm.status_code == 200 and warm.json()["realtime"] is False
    o3 = client.get(f"{API}/overview", params={"window": "realtime"}, headers=viewer_headers).json()
    assert o3["realtime"] is True and o3["window"] == "realtime"
    assert o3["kpi"]["alerts_total"] == 2


# ---------------------------------------------------------------------------
# realtime-status
# ---------------------------------------------------------------------------
def test_realtime_status_empty_fields_and_rbac(client, viewer_headers):
    r = client.get(f"{API}/realtime-status", headers=viewer_headers)
    assert r.status_code == 200, r.text
    body = r.json()

    required = {
        "generated_at",
        "refresh_after_ms",
        "status",
        "degraded_reasons",
        "capture",
        "websocket",
        "probes",
        "traffic",
        "threats",
        "latest_alert_at",
        "latest_flow_at",
    }
    assert required <= set(body.keys())
    assert body["generated_at"].endswith("Z")
    assert parse_datetime(body["generated_at"], "generated_at") is not None
    assert body["refresh_after_ms"] == 3000
    assert body["status"] in ("live", "degraded")
    assert isinstance(body["degraded_reasons"], list)
    assert all(isinstance(x, str) and x for x in body["degraded_reasons"])
    assert CAPTURE_KEYS == set(body["capture"].keys())
    assert body["capture"]["ready"] is False
    assert body["capture"]["status"] == "degraded"
    assert body["capture"]["active_task"] is None
    assert body["capture"]["live_tasks"] == []
    assert body["capture"]["recent_packets"] == 0
    assert body["capture"]["receiving"] is False
    assert set(body["websocket"].keys()) == {"available", "connections"}
    assert isinstance(body["websocket"]["available"], bool)
    assert isinstance(body["websocket"]["connections"], int)
    assert body["probes"] == {"online": 0, "total": 0}
    assert set(body["traffic"].keys()) == TRAFFIC_STATUS_KEYS
    assert body["traffic"] == {
        "flows": 0,
        "bytes": 0,
        "packets": 0,
        "bytes_per_second": 0.0,
        "packets_per_second": 0.0,
        "flows_per_minute": 0.0,
    }
    assert set(body["threats"].keys()) == THREAT_STATUS_KEYS
    assert all(v == 0 for v in body["threats"].values())
    assert body["latest_alert_at"] is None and body["latest_flow_at"] is None
    # Empty DB: status mirrors the real health/protocol availability without inventing live.
    expected_live = bool(body["capture"]["ready"]) and bool(body["websocket"]["available"])
    assert body["status"] == ("live" if expected_live else "degraded")


def test_realtime_status_live_snapshot_with_data(client, db_session, viewer_headers, monkeypatch):
    now = utcnow()
    # Flows: 2 inside window (100+500 bytes, 2+58 packets), older traffic ignored.
    f1 = _mk_flow(db_session, "10.7.0.1", "203.0.113.9", bytes_total=100, packets_total=2,
                  start_time=now - timedelta(seconds=5))
    _mk_flow(db_session, "10.7.0.2", "198.51.100.7", dst_port=80, app_protocol="HTTP",
             bytes_total=500, packets_total=58, start_time=now - timedelta(seconds=30))
    _mk_flow(db_session, "10.7.0.3", "203.0.113.9", bytes_total=9999, packets_total=99,
             start_time=now - timedelta(seconds=120))

    # Alerts: 3 created in the last 60s; a critical one from 2h ago still counts as open.
    a_crit_new = _mk_alert(db_session, severity="critical", status="new",
                           first_seen=now - timedelta(seconds=10),
                           last_seen=now - timedelta(seconds=10))
    _mk_alert(db_session, severity="high", status="acknowledged",
              first_seen=now - timedelta(seconds=25), last_seen=now - timedelta(seconds=20))
    a_latest = _mk_alert(db_session, severity="high", status="resolved",
                         first_seen=now - timedelta(seconds=4),
                         last_seen=now - timedelta(seconds=4))
    _mk_alert(db_session, severity="medium", status="new",
              first_seen=now - timedelta(seconds=120), last_seen=now - timedelta(seconds=120))
    _mk_alert(db_session, severity="critical", status="new",
              first_seen=now - timedelta(hours=2), last_seen=now - timedelta(hours=2))

    # Incidents: one open created in window; one closed; one still active from long ago.
    _mk_incident(db_session, status="open", first_seen=now - timedelta(seconds=20),
                 last_seen=now - timedelta(seconds=5))
    _mk_incident(db_session, status="closed", first_seen=now - timedelta(seconds=120),
                 last_seen=now - timedelta(seconds=120))
    _mk_incident(db_session, status="investigating", first_seen=now - timedelta(hours=3),
                 last_seen=now - timedelta(hours=2))

    # Probes: online enabled + offline enabled count; disabled ignored.
    db_session.add_all([
        ProbeNode(node_id="node-online", name="probe-online", enabled=True, status="online",
                  secret_hash="x" * 16),
        ProbeNode(node_id="node-offline", name="probe-offline", enabled=True, status="offline",
                  secret_hash="y" * 16),
        ProbeNode(node_id="node-disabled", name="probe-disabled", enabled=False, status="online",
                  secret_hash="z" * 16),
    ])
    db_session.commit()

    _patch_live(monkeypatch)
    r = client.get(f"{API}/realtime-status", headers=viewer_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["status"] == "live"
    assert body["degraded_reasons"] == []
    assert body["capture"] == {
        "status": "ready",
        "ready": True,
        "degraded_reasons": [],
        "active_task": {"id": 7, "status": "running", "interface": "eth0"},
        "interface": "eth0",
        "last_packet_at": body["capture"]["last_packet_at"],
        "recent_packets": 42,
        "receiving": True,
        "live_tasks": [{"id": 7, "status": "running"}],
    }
    assert body["capture"]["last_packet_at"] is not None
    assert body["websocket"]["available"] is True
    assert isinstance(body["websocket"]["connections"], int)
    assert body["probes"] == {"online": 1, "total": 2}
    assert body["traffic"] == {
        "flows": 2,
        "bytes": 600,
        "packets": 60,
        "bytes_per_second": 10.0,
        "packets_per_second": 1.0,
        "flows_per_minute": 2.0,
    }
    assert body["threats"] == {
        "alerts_new": 3,
        "alerts_critical_new": 1,
        "alerts_high_new": 2,
        "alerts_open_critical": 2,
        "incidents_active": 2,
        "incidents_new": 1,
    }
    assert body["latest_alert_at"].endswith("Z")
    assert body["latest_flow_at"].endswith("Z")
    latest_alert = parse_datetime(body["latest_alert_at"], "latest_alert_at")
    latest_flow = parse_datetime(body["latest_flow_at"], "latest_flow_at")
    assert abs((latest_alert - a_latest.first_seen.replace(tzinfo=latest_alert.tzinfo)).total_seconds()) < 1.0
    assert abs((latest_flow - f1.start_time.replace(tzinfo=latest_flow.tzinfo)).total_seconds()) < 1.0
    assert body["generated_at"].endswith("Z")


def test_realtime_status_degraded_paths(client, db_session, viewer_headers, monkeypatch):
    from app.domains.capture import service as capture_service
    from app.domains.dashboards import service as dash_service
    import app.core as core

    now = utcnow()
    _mk_flow(db_session, "10.6.0.1", "203.0.113.9", bytes_total=250, packets_total=3,
             start_time=now - timedelta(seconds=5))
    _mk_alert(db_session, severity="critical", first_seen=now - timedelta(seconds=5))

    # 1) capture_health raises -> structured degraded 200, never 500.
    def broken_health(db):
        raise RuntimeError("health probe failed")

    monkeypatch.setattr(capture_service, "capture_health", broken_health)
    monkeypatch.setattr(core, "websocket_runtime_info", lambda: {"available": True})
    r = client.get(f"{API}/realtime-status", headers=viewer_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["status"] == "degraded"
    assert "health_error" in body["degraded_reasons"]
    assert body["capture"]["status"] == "degraded"
    assert body["capture"]["ready"] is False
    assert "health_error" in body["capture"]["degraded_reasons"]
    # Traffic/threats still computed from the DB even when health fails.
    assert body["traffic"]["flows"] == 1 and body["traffic"]["bytes"] == 250
    assert body["threats"]["alerts_new"] == 1

    # 2) capture ready + websocket available -> live again.
    monkeypatch.setattr(capture_service, "capture_health", lambda db: _ready_health())
    body = client.get(f"{API}/realtime-status", headers=viewer_headers).json()
    assert body["status"] == "live"
    assert body["degraded_reasons"] == []

    # 3) websocket protocol unavailable -> degraded with reason, capture still ready.
    monkeypatch.setattr(core, "websocket_runtime_info", lambda: {"available": False, "status": "unavailable"})
    body = client.get(f"{API}/realtime-status", headers=viewer_headers).json()
    assert body["status"] == "degraded"
    assert "websocket_unavailable" in body["degraded_reasons"]
    assert body["websocket"]["available"] is False
    assert body["capture"]["ready"] is True

    # 4) traffic aggregation failure -> degraded, zeros (no fabricated values).
    monkeypatch.setattr(core, "websocket_runtime_info", lambda: {"available": True})

    def broken_traffic(db, start_dt, end_dt):
        raise RuntimeError("traffic query failed")

    monkeypatch.setattr(dash_service, "_realtime_traffic_stats", broken_traffic)
    body = client.get(f"{API}/realtime-status", headers=viewer_headers).json()
    assert body["status"] == "degraded"
    assert "traffic_query_error" in body["degraded_reasons"]
    assert body["traffic"]["flows"] == 0 and body["traffic"]["bytes"] == 0
    assert body["traffic"]["bytes_per_second"] == 0.0
    assert body["threats"]["alerts_new"] == 1
    monkeypatch.undo()
    _patch_live(monkeypatch)

    # 5) threats aggregation failure -> degraded, zero threat counters.
    def broken_threats(db, start_dt, end_dt):
        raise RuntimeError("threat query failed")

    monkeypatch.setattr(dash_service, "_realtime_threat_stats", broken_threats)
    body = client.get(f"{API}/realtime-status", headers=viewer_headers).json()
    assert body["status"] == "degraded"
    assert "threats_query_error" in body["degraded_reasons"]
    assert all(v == 0 for v in body["threats"].values())
    assert body["latest_alert_at"] is None
    assert body["traffic"]["flows"] == 1
    monkeypatch.undo()
    _patch_live(monkeypatch)

    # 6) probe count failure -> degraded with database_error reason; other sections intact.
    def broken_probes(db):
        raise RuntimeError("probe query failed")

    monkeypatch.setattr(dash_service, "_probe_counts", broken_probes)
    body = client.get(f"{API}/realtime-status", headers=viewer_headers).json()
    assert body["status"] == "degraded"
    assert "database_error" in body["degraded_reasons"]
    assert body["probes"] == {"online": 0, "total": 0}
    assert body["traffic"]["flows"] == 1
    monkeypatch.undo()
    _patch_live(monkeypatch)

    # 7) database unavailable -> degraded structured 200 with zero metrics (no exceptions).
    monkeypatch.setattr(dash_service, "_db_available", lambda db: False)
    r = client.get(f"{API}/realtime-status", headers=viewer_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["status"] == "degraded"
    assert "database_error" in body["degraded_reasons"]
    assert body["probes"] == {"online": 0, "total": 0}
    assert body["traffic"]["flows"] == 0 and body["traffic"]["bytes"] == 0
    assert all(v == 0 for v in body["threats"].values())
    assert body["latest_alert_at"] is None and body["latest_flow_at"] is None
    monkeypatch.undo()
    _patch_live(monkeypatch)


def test_realtime_status_and_overview_repeated_30_times_stable(
    client, db_session, viewer_headers, monkeypatch
):
    now = utcnow()
    _mk_flow(db_session, "10.5.0.1", "203.0.113.9", bytes_total=600, packets_total=6,
             start_time=now - timedelta(seconds=2))
    _mk_flow(db_session, "10.5.0.2", "198.51.100.7", dst_port=80, app_protocol="HTTP",
             bytes_total=400, packets_total=4, start_time=now - timedelta(seconds=20))
    _mk_alert(db_session, severity="critical", first_seen=now - timedelta(seconds=2))
    _mk_alert(db_session, severity="high", first_seen=now - timedelta(seconds=15))
    _patch_live(monkeypatch)

    previous_generated = None
    for i in range(30):
        r = client.get(f"{API}/realtime-status", headers=viewer_headers)
        assert r.status_code == 200, (i, r.text)
        body = r.json()
        assert body["status"] == "live", (i, body)
        assert body["refresh_after_ms"] == 3000
        assert body["traffic"]["flows"] == 2
        assert body["traffic"]["bytes"] == 1000
        assert body["traffic"]["bytes_per_second"] == round(1000 / 60.0, 2)
        assert body["traffic"]["flows_per_minute"] == 2.0
        assert body["threats"]["alerts_new"] == 2
        assert body["threats"]["alerts_critical_new"] == 1
        assert body["threats"]["alerts_high_new"] == 1
        generated = parse_datetime(body["generated_at"], "generated_at")
        if previous_generated is not None:
            assert generated >= previous_generated
        previous_generated = generated

    # Overview window=realtime is equally stable across repeated calls (cache bypass + fresh window).
    for i in range(30):
        r = client.get(f"{API}/overview", params={"window": "realtime"}, headers=viewer_headers)
        assert r.status_code == 200, (i, r.text)
        body = r.json()
        assert body["window"] == "realtime" and body["realtime"] is True
        assert body["refresh_after_ms"] == 3000
        assert len(body["trends"]) == 12
        assert body["kpi"]["flows_total"] == 2
        assert body["kpi"]["bytes_total"] == 1000
        assert body["kpi"]["alerts_total"] == 2
        assert body["kpi"]["alerts_critical"] == 1
        assert body["realtime"] is True
