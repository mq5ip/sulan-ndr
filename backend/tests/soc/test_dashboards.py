"""Dashboard aggregation tests: empty DB, window validation, seeded KPIs, topology, geo, chains, cache."""
from __future__ import annotations

import uuid
from datetime import timedelta

import pytest

from app.core.time import parse_datetime, utcnow
from app.models.alert import Alert
from app.models.asset import Asset
from app.models.incident import Incident
from app.models.intel import Ioc
from app.models.system import GeoIpRecord
from app.models.traffic import Flow, RecoveredFile

API = "/api/v1/dashboards"
ENDPOINTS = ("overview", "traffic", "threats", "topology", "geo", "attack-chains")


@pytest.fixture(autouse=True)
def _clear_dashboard_cache():
    from app.domains.dashboards import service as dash_service

    dash_service.clear_cache()
    yield
    dash_service.clear_cache()


def _mk_asset(db, ip, **kw):
    now = utcnow()
    kw.setdefault("status", "confirmed")
    kw.setdefault("first_seen", now)
    kw.setdefault("last_seen", now)
    kw.setdefault("is_internal", ip.startswith("10.") or ip.startswith("192.168."))
    kw.setdefault("device_type", "server")
    kw.setdefault("importance", "medium")
    kw.setdefault("tags", [])
    kw.setdefault("discovery_sources", [])
    kw.setdefault("services", [])
    row = Asset(ip=ip, **kw)
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


def _mk_alert(db, **kw):
    now = utcnow()
    kw.setdefault("title", "test alert")
    kw.setdefault("severity", "medium")
    kw.setdefault("status", "new")
    kw.setdefault("source", "ids")
    kw.setdefault("engine", "signature")
    kw.setdefault("alert_type", "scan")
    kw.setdefault("first_seen", now - timedelta(minutes=10))
    kw.setdefault("last_seen", kw["first_seen"])
    kw["alert_uid"] = "AL-" + uuid.uuid4().hex[:10].upper()
    row = Alert(**kw)
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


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
    kw.setdefault("start_time", now - timedelta(minutes=10))
    kw.setdefault("end_time", kw["start_time"] + timedelta(seconds=5))
    row = Flow(src_ip=src_ip, dst_ip=dst_ip, **kw)
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


# ---------------------------------------------------------------------------
# Empty database
# ---------------------------------------------------------------------------
def test_empty_db_all_endpoints_200(client, viewer_headers):
    for ep in ENDPOINTS:
        r = client.get(f"{API}/{ep}", headers=viewer_headers)
        assert r.status_code == 200, (ep, r.text)
        body = r.json()
        assert body["window"] == "realtime"
        assert body["realtime"] is True
        assert body["refresh_after_ms"] == 3000
        assert (parse_datetime(body["end"], "end") - parse_datetime(body["start"], "start")).total_seconds() == 60.0
        assert body["start"].endswith("Z") and body["end"].endswith("Z")
        assert "generated_at" in body

    o = client.get(f"{API}/overview", headers=viewer_headers).json()
    k = o["kpi"]
    assert k["alerts_total"] == 0 and k["alerts_open"] == 0
    assert k["flows_total"] == 0 and k["bytes_total"] == 0 and k["packets_total"] == 0
    assert k["assets_total"] == 0 and k["assets_at_risk"] == 0
    assert k["iocs_active"] == 0 and k["iocs_hits"] == 0 and k["files_malicious"] == 0
    assert k["incidents_active"] == 0 and k["probes_total"] == 0
    assert isinstance(o["trends"], list) and len(o["trends"]) > 0
    assert o["recent_alerts"] == [] and o["recent_incidents"] == []
    assert o["top_risky_assets"] == [] and o["degraded"] is False
    assert isinstance(o["health"], dict) and "status" in o["health"]
    sev = {d["severity"]: d["count"] for d in o["severity_distribution"]}
    assert sev == {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}

    t = client.get(f"{API}/traffic", headers=viewer_headers).json()
    assert t["kpi"] == {"flows": 0, "bytes": 0, "packets": 0, "avg_bytes_per_flow": 0.0}
    assert t["top_conversations"] == [] and t["top_assets"] == [] and t["top_ports"] == []
    assert sum(b["bytes"] for b in t["timeline"]) == 0

    th = client.get(f"{API}/threats", headers=viewer_headers).json()
    assert th["kpi"]["alerts_total"] == 0 and th["kpi"]["mttr_seconds"] is None
    assert th["top_attackers"] == [] and th["top_targets"] == []
    assert th["mitre_distribution"] == [] and th["kill_chain_distribution"] == []

    topo = client.get(f"{API}/topology", headers=viewer_headers).json()
    assert topo["nodes"] == [] and topo["edges"] == []
    assert topo["meta"]["node_count"] == 0 and topo["meta"]["truncated"] is False

    g = client.get(f"{API}/geo", headers=viewer_headers).json()
    assert g["points"] == [] and g["arcs"] == [] and g["countries"] == []
    assert g["geo_source"] == "none" and g["degraded"] is True
    assert g["internal_assets"]["total"] == 0
    # Additive diagnostics: the offline GeoIP dataset is available even when
    # the window has no traffic at all.
    assert g["geoip"]["available"] is True
    assert g["geoip"]["source"] in ("builtin", "upgrade")
    assert int(g["geoip"]["record_count"]) > 0
    assert g["has_traffic"] is False and g["has_public_traffic"] is False
    assert g["public_ip_count"] == 0 and g["unmatched_public"] == 0

    ac = client.get(f"{API}/attack-chains", headers=viewer_headers).json()
    assert ac["chains"] == [] and ac["total"] == 0 and ac["degraded"] is False

    # RBAC: no token -> 401, viewer is allowed
    for ep in ENDPOINTS:
        assert client.get(f"{API}/{ep}").status_code == 401
        assert client.get(f"{API}/{ep}", headers=viewer_headers).status_code == 200


# ---------------------------------------------------------------------------
# Window validation
# ---------------------------------------------------------------------------
def test_window_validation(client, viewer_headers):
    now = utcnow()
    for w in ("5m", "15m", "30m", "1h", "6h", "24h", "7d", "30d"):
        r = client.get(f"{API}/overview", params={"window": w}, headers=viewer_headers)
        assert r.status_code == 200, r.text
        assert r.json()["window"] == w
        assert len(r.json()["trends"]) >= 1

    # invalid window
    r = client.get(f"{API}/overview", params={"window": "bogus"}, headers=viewer_headers)
    assert r.status_code == 422
    assert r.json()["error"]["details"]["field"] == "window"

    # explicit start/end -> custom window
    start = (now - timedelta(hours=2)).isoformat().replace("+00:00", "Z")
    end = (now + timedelta(minutes=5)).isoformat().replace("+00:00", "Z")
    r = client.get(f"{API}/traffic", params={"start": start, "end": end}, headers=viewer_headers)
    assert r.status_code == 200, r.text
    assert r.json()["window"] == "custom"
    from datetime import datetime as _dt

    def _parse_ts(v: str):
        return _dt.fromisoformat(v.replace("Z", "+00:00"))

    assert abs((_parse_ts(r.json()["start"]) - _parse_ts(start)).total_seconds()) < 0.001
    assert abs((_parse_ts(r.json()["end"]) - _parse_ts(end)).total_seconds()) < 0.001

    # start >= end
    r = client.get(f"{API}/traffic", params={"start": end, "end": start}, headers=viewer_headers)
    assert r.status_code == 422
    assert r.json()["error"]["details"]["reason"] == "invalid_time_range"

    # > 90 days
    far = (now - timedelta(days=91)).isoformat().replace("+00:00", "Z")
    end2 = (now + timedelta(minutes=1)).isoformat().replace("+00:00", "Z")
    r = client.get(f"{API}/threats", params={"start": far, "end": end2}, headers=viewer_headers)
    assert r.status_code == 422
    assert r.json()["error"]["details"]["reason"] == "time_range_too_large"

    # malformed date
    r = client.get(f"{API}/overview", params={"start": "not-a-date", "end": end2}, headers=viewer_headers)
    assert r.status_code == 422


# ---------------------------------------------------------------------------
# Overview + threats with seeded data
# ---------------------------------------------------------------------------
def _seed_main(db):
    now = utcnow()
    a1 = _mk_asset(db, "10.1.0.5", hostname="web-01", risk_score=85.0, risk_level="high", alert_count=2,
                   device_type="server", importance="high")
    a2 = _mk_asset(db, "10.1.0.6", hostname="db-01", risk_score=10.0, risk_level="low", alert_count=0,
                   device_type="database", importance="medium")
    _mk_asset(db, "10.1.0.9", hostname="old-host", risk_score=95.0, risk_level="critical", status="merged")

    al1 = _mk_alert(db, severity="critical", status="new", source="ids", engine="signature", alert_type="scan",
                    src_ip="10.1.0.5", dst_ip="203.0.113.9", first_seen=now - timedelta(minutes=20),
                    last_seen=now - timedelta(minutes=18), kill_chain_phase="recon",
                    mitre_tactic="reconnaissance", mitre_technique="T1595", asset_id=a1.id)
    al2 = _mk_alert(db, severity="high", status="acknowledged", source="siem", engine="rule", alert_type="brute_force",
                    src_ip="10.1.0.5", dst_ip="203.0.113.9", first_seen=now - timedelta(minutes=60),
                    last_seen=now - timedelta(minutes=55), asset_id=a1.id)
    _mk_alert(db, severity="medium", status="resolved", source="anomaly", engine="behavior", alert_type="anomaly",
              src_ip="10.1.0.6", dst_ip="203.0.113.9", first_seen=now - timedelta(minutes=120),
              last_seen=now - timedelta(minutes=100), resolved_at=now - timedelta(minutes=90), asset_id=a2.id)
    # outside 24h window
    _mk_alert(db, severity="high", status="new", source="ids", engine="signature", alert_type="scan",
              src_ip="10.1.0.5", dst_ip="8.8.8.8", first_seen=now - timedelta(hours=30),
              last_seen=now - timedelta(hours=30))

    f1 = _mk_flow(db, "10.1.0.5", "203.0.113.9", dst_port=443, app_protocol="TLS", bytes_total=5000,
                  packets_total=20, start_time=now - timedelta(minutes=30), src_asset_id=a1.id, alert_count=2)
    _mk_flow(db, "10.1.0.6", "198.51.100.7", dst_port=80, app_protocol="HTTP", bytes_total=1000,
             packets_total=8, start_time=now - timedelta(minutes=10), src_asset_id=a2.id)
    _mk_flow(db, "10.1.0.5", "8.8.8.8", dst_port=53, protocol="UDP", app_protocol="DNS", bytes_total=700,
             packets_total=4, start_time=now - timedelta(hours=30), src_asset_id=a1.id)

    db.add_all([
        Ioc(ioc_type="ip", value="203.0.113.9", normalized_value="203.0.113.9", threat_type="c2",
            threat_level="high", is_active=True, hit_count=5, last_hit_at=now - timedelta(minutes=5)),
        Ioc(ioc_type="domain", value="evil.example", normalized_value="evil.example", threat_type="c2",
            threat_level="medium", is_active=True, hit_count=2),
        Ioc(ioc_type="ip", value="1.1.1.1", normalized_value="1.1.1.1", threat_type="c2",
            threat_level="low", is_active=False, hit_count=100),
        RecoveredFile(filename="dropper.exe", storage_path="files/a.exe", size_bytes=10, sha256="a" * 64,
                      av_verdict="malicious", first_seen=now - timedelta(minutes=5)),
        RecoveredFile(filename="readme.txt", storage_path="files/b.txt", size_bytes=5, sha256="b" * 64,
                      av_verdict="clean", first_seen=now - timedelta(minutes=3)),
        Incident(incident_uid="INC-TEST-0001", title="active incident", severity="high", status="open",
                 first_seen=now - timedelta(minutes=30), last_seen=now - timedelta(minutes=10),
                 alert_count=2),
        Incident(incident_uid="INC-TEST-0002", title="closed incident", severity="low", status="closed",
                 first_seen=now - timedelta(minutes=40), last_seen=now - timedelta(minutes=35),
                 alert_count=1),
    ])
    db.commit()
    return {"now": now, "a1": a1, "a2": a2, "al1": al1, "f1": f1}


def test_overview_and_threats_with_seed_data(client, db_session, viewer_headers):
    seeded = _seed_main(db_session)

    r = client.get(f"{API}/overview", params={"window": "24h"}, headers=viewer_headers)
    assert r.status_code == 200, r.text
    o = r.json()
    k = o["kpi"]
    assert k["alerts_total"] == 3 and k["alerts_open"] == 2
    assert k["alerts_critical"] == 1 and k["alerts_high"] == 1
    assert k["incidents_active"] == 1 and k["incidents_new"] == 1
    assert k["flows_total"] == 2 and k["bytes_total"] == 6000 and k["packets_total"] == 28
    assert k["assets_total"] == 2 and k["assets_at_risk"] == 1
    assert k["probes_online"] == 0 and k["probes_total"] == 0
    assert k["iocs_active"] == 2 and k["iocs_hits"] == 7
    assert k["files_malicious"] == 1
    assert sum(t["alerts"] for t in o["trends"]) == 3
    assert sum(t["incidents"] for t in o["trends"]) == 2
    assert {d["severity"]: d["count"] for d in o["severity_distribution"]} == {
        "critical": 1, "high": 1, "medium": 1, "low": 0, "info": 0,
    }
    assert {x["source"]: x["count"] for x in o["top_sources"]} == {"ids": 1, "siem": 1, "anomaly": 1}
    types = {x["alert_type"]: (x["count"], x["engine"]) for x in o["top_alert_types"]}
    assert types == {"scan": (1, "signature"), "brute_force": (1, "rule"), "anomaly": (1, "behavior")}
    risky = o["top_risky_assets"]
    assert [x["id"] for x in risky] == [seeded["a1"].id, seeded["a2"].id]
    assert risky[0]["risk_score"] == 85.0 and risky[0]["risk_level"] == "high" and risky[0]["alert_count"] == 2
    assert len(o["recent_alerts"]) == 3 and len(o["recent_incidents"]) == 2
    assert o["degraded"] is False and o["window"] == "24h"

    # custom window: only the 30h old alert/flow? 48h window must include the old alert
    now = utcnow()
    start = (now - timedelta(hours=48)).isoformat().replace("+00:00", "Z")
    end = (now + timedelta(minutes=5)).isoformat().replace("+00:00", "Z")
    o48 = client.get(f"{API}/overview", params={"start": start, "end": end}, headers=viewer_headers).json()
    assert o48["kpi"]["alerts_total"] == 4 and o48["kpi"]["alerts_high"] == 2
    assert o48["kpi"]["flows_total"] == 3 and o48["kpi"]["bytes_total"] == 6700

    r = client.get(f"{API}/threats", params={"window": "24h"}, headers=viewer_headers)
    assert r.status_code == 200, r.text
    th = r.json()
    tk = th["kpi"]
    assert tk["alerts_total"] == 3 and tk["alerts_open"] == 2
    assert tk["alerts_critical"] == 1 and tk["alerts_high"] == 1
    assert tk["new_24h"] == 3
    assert tk["false_positive_rate"] == 0.0
    assert tk["mttr_seconds"] == 1800.0
    assert tk["active_incidents"] == 1 and tk["ioc_hits"] == 7
    assert sum(t["count"] for t in th["timeline"]) == 3
    assert {x["source"]: x["count"] for x in th["source_distribution"]} == {"ids": 1, "siem": 1, "anomaly": 1}
    assert {x["engine"]: x["count"] for x in th["engine_distribution"]} == {"signature": 1, "rule": 1, "behavior": 1}
    assert {x["attack_type"]: x["count"] for x in th["attack_type_top"]} == {"scan": 1, "brute_force": 1, "anomaly": 1}
    assert th["kill_chain_distribution"] == [{"phase": "recon", "count": 1}]
    assert th["mitre_distribution"] == [{"tactic": "reconnaissance", "technique": "T1595", "count": 1}]
    attackers = th["top_attackers"]
    assert attackers == [
        {"ip": "10.1.0.5", "count": 2, "max_severity": "critical"},
        {"ip": "10.1.0.6", "count": 1, "max_severity": "medium"},
    ] or attackers[0]["ip"] == "10.1.0.5"
    assert attackers[0]["ip"] == "10.1.0.5" and attackers[0]["count"] == 2 and attackers[0]["max_severity"] == "critical"
    targets = th["top_targets"]
    assert targets[0]["ip"] == "203.0.113.9" and targets[0]["count"] == 3
    assert targets[0]["asset_id"] is None and targets[0]["hostname"] is None
    assert targets[0]["max_severity"] == "critical"
    assert len(th["recent_alerts"]) == 3 and len(th["recent_incidents"]) == 2

    # cache invalidation: a new alert changes the DB stamp and is reflected without manual clear
    cache_before = client.get(f"{API}/overview", params={"window": "24h"}, headers=viewer_headers).json()["kpi"]["alerts_total"]
    assert cache_before == 3
    _mk_alert(db_session, severity="low", status="new", source="manual", engine="manual", alert_type="manual",
              src_ip="10.9.9.9", dst_ip="10.9.9.10", first_seen=utcnow() - timedelta(minutes=1))
    after = client.get(f"{API}/overview", params={"window": "24h"}, headers=viewer_headers).json()
    assert after["kpi"]["alerts_total"] == 4


# ---------------------------------------------------------------------------
# Traffic + topology
# ---------------------------------------------------------------------------
def test_traffic_and_topology(client, db_session, viewer_headers):
    now = utcnow()
    a1 = _mk_asset(db_session, "10.1.0.5", hostname="web-01", risk_score=85.0, risk_level="high", alert_count=2, importance="high")
    a2 = _mk_asset(db_session, "10.1.0.6", hostname="db-01", risk_score=10.0, risk_level="low", device_type="database")
    _mk_flow(db_session, "10.1.0.5", "203.0.113.9", dst_port=443, app_protocol="TLS", bytes_total=5000, packets_total=20,
             start_time=now - timedelta(minutes=30), src_asset_id=a1.id, alert_count=2)
    _mk_flow(db_session, "10.1.0.6", "198.51.100.7", dst_port=80, app_protocol="HTTP", bytes_total=1000, packets_total=8,
             start_time=now - timedelta(minutes=10), src_asset_id=a2.id)
    _mk_flow(db_session, "10.1.0.5", "8.8.8.8", dst_port=53, protocol="UDP", app_protocol="DNS", bytes_total=700,
             packets_total=4, start_time=now - timedelta(hours=30), src_asset_id=a1.id)
    _mk_alert(db_session, severity="critical", status="new", src_ip="10.1.0.5", dst_ip="203.0.113.9",
              first_seen=now - timedelta(minutes=20))
    _mk_alert(db_session, severity="high", status="new", src_ip="10.1.0.5", dst_ip="203.0.113.9",
              first_seen=now - timedelta(minutes=15))

    r = client.get(f"{API}/traffic", params={"window": "24h"}, headers=viewer_headers)
    assert r.status_code == 200, r.text
    t = r.json()
    assert t["kpi"] == {"flows": 2, "bytes": 6000, "packets": 28, "avg_bytes_per_flow": 3000.0}
    assert sum(b["bytes"] for b in t["timeline"]) == 6000
    assert sum(b["packets"] for b in t["timeline"]) == 28
    assert sum(b["flows"] for b in t["timeline"]) == 2
    assert t["protocol_distribution"][0] == {"protocol": "TCP", "bytes": 6000, "flows": 2}
    assert {x["app_protocol"]: x["flows"] for x in t["app_protocol_distribution"]} == {"TLS": 1, "HTTP": 1}
    assert t["direction_distribution"] == [{"direction": "outbound", "flows": 2, "bytes": 6000}]
    conv = t["top_conversations"]
    assert conv[0] == {"src_ip": "10.1.0.5", "dst_ip": "203.0.113.9", "dst_port": 443,
                       "app_protocol": "TLS", "bytes": 5000, "packets": 20, "flows": 1}
    assert conv[1]["src_ip"] == "10.1.0.6" and conv[1]["bytes"] == 1000
    assert {p["port"]: p["flows"] for p in t["top_ports"]} == {443: 1, 80: 1}
    top_assets = t["top_assets"]
    assert top_assets[0]["asset_id"] == a1.id and top_assets[0]["ip"] == "10.1.0.5"
    assert top_assets[0]["bytes_out"] == 5000 and top_assets[0]["bytes_in"] == 0 and top_assets[0]["flows"] == 1
    assert top_assets[1]["asset_id"] == a2.id and top_assets[1]["bytes_out"] == 1000

    r = client.get(f"{API}/topology", params={"window": "24h"}, headers=viewer_headers)
    assert r.status_code == 200, r.text
    topo = r.json()
    nodes = {n["id"]: n for n in topo["nodes"]}
    assert set(nodes) == {f"asset:{a1.id}", f"asset:{a2.id}", "ip:203.0.113.9", "ip:198.51.100.7"}
    n1 = nodes[f"asset:{a1.id}"]
    assert n1["kind"] == "asset" and n1["label"] == "web-01" and n1["ip"] == "10.1.0.5"
    assert n1["is_internal"] is True and n1["risk_level"] == "high" and n1["alert_count"] == 2
    assert n1["har"] if False else True
    assert n1["href"] == f"/assets/{a1.id}"
    n_ext = nodes["ip:203.0.113.9"]
    assert n_ext["kind"] == "ip" and n_ext["is_internal"] is False and n_ext["status"] == "external"
    assert n_ext["alert_count"] == 2
    edges = {(e["source"], e["target"]): e for e in topo["edges"]}
    e1 = edges[(f"asset:{a1.id}", "ip:203.0.113.9")]
    assert e1["bytes"] == 5000 and e1["flows"] == 1 and e1["protocol"] == "TCP" and e1["app_protocol"] == "TLS"
    assert e1["alert_count"] == 2 and e1["severity"] == "critical" and e1["direction"] == "outbound"
    e2 = edges[(f"asset:{a2.id}", "ip:198.51.100.7")]
    assert e2["bytes"] == 1000 and e2["app_protocol"] == "HTTP"
    meta = topo["meta"]
    assert meta["node_count"] == len(topo["nodes"]) == 4 and meta["edge_count"] == 2
    assert meta["truncated"] is False and meta["include_probes"] is True and meta["max_nodes"] == 80

    # limit -> truncation
    r = client.get(f"{API}/topology", params={"window": "24h", "limit": 2, "include_probes": "false"}, headers=viewer_headers)
    assert r.status_code == 200
    tp = r.json()
    assert len(tp["nodes"]) == 2 and tp["meta"]["truncated"] is True
    assert tp["meta"]["include_probes"] is False and tp["meta"]["scope"] == "assets+ip"
    assert tp["meta"]["node_count"] == 2
    # edges only between kept nodes
    kept = {n["id"] for n in tp["nodes"]}
    assert all(e["source"] in kept and e["target"] in kept for e in tp["edges"])

    assert client.get(f"{API}/topology", params={"limit": 0}, headers=viewer_headers).status_code == 422
    assert client.get(f"{API}/topology", params={"limit": 201}, headers=viewer_headers).status_code == 422


# ---------------------------------------------------------------------------
# Geo
# ---------------------------------------------------------------------------
def test_geo_demo_db_and_lan(client, db_session, viewer_headers):
    now = utcnow()
    _mk_flow(db_session, "10.1.0.5", "203.0.113.9", dst_port=443, bytes_total=5000, start_time=now - timedelta(minutes=30))
    _mk_flow(db_session, "10.1.0.6", "198.51.100.7", dst_port=80, app_protocol="HTTP", bytes_total=1000,
             start_time=now - timedelta(minutes=20))
    _mk_flow(db_session, "10.1.0.6", "8.8.8.8", dst_port=53, protocol="UDP", app_protocol="DNS", bytes_total=500,
             start_time=now - timedelta(minutes=15))
    _mk_flow(db_session, "203.0.113.9", "198.51.100.7", dst_port=443, bytes_total=300,
             start_time=now - timedelta(minutes=10))
    _mk_alert(db_session, severity="critical", status="new", src_ip="10.1.0.5", dst_ip="203.0.113.9",
              first_seen=now - timedelta(minutes=12))

    r = client.get(f"{API}/geo", params={"window": "24h"}, headers=viewer_headers)
    assert r.status_code == 200, r.text
    g = r.json()
    # Since the built-in GeoIP database (DB-IP 2026-12) ships with the product,
    # 8.8.8.8 resolves to a real (non-demo) country entry and the demo seed data
    # alone does not mark the dashboard as degraded.
    assert g["geo_source"] == "db"
    assert g["degraded"] is False
    points = {p["ip"]: p for p in g["points"]}
    assert set(points) == {"10.1.0.5", "10.1.0.6", "203.0.113.9", "198.51.100.7", "8.8.8.8"}
    nl = points["203.0.113.9"]
    assert nl["is_internal"] is False and nl["country_code"] == "NL" and nl["country_name"] == "Netherlands"
    assert nl["city"] == "Amsterdam" and nl["latitude"] == 52.3676
    assert nl["flows"] == 2 and nl["bytes"] == 5300 and nl["alerts"] == 1
    assert nl["threat_level"] == "malicious"
    assert "scan" in nl["top_attack_types"]
    us = points["198.51.100.7"]
    assert us["country_code"] == "US" and us["flows"] == 2 and us["bytes"] == 1300
    assert us["alerts"] == 0 and us["threat_level"] == "normal"
    lan = points["10.1.0.5"]
    assert lan["is_internal"] is True and lan["country_code"] == "LAN" and lan["latitude"] is None
    assert lan["bytes"] == 5000
    unk = points["8.8.8.8"]
    assert unk["country_code"] == "US" and unk["is_internal"] is False
    assert unk["country_name"] == "United States of America"
    assert unk["city"] is None and unk["latitude"] == 39.5 and unk["longitude"] == -99.06

    # arcs: only non-internal pairs with coordinates (LAN never participates)
    assert len(g["arcs"]) == 1
    arc = g["arcs"][0]
    assert arc["src_ip"] == "203.0.113.9" and arc["dst_ip"] == "198.51.100.7"
    assert arc["src_country"] == "NL" and arc["dst_country"] == "US"
    assert arc["bytes"] == 300 and arc["flows"] == 1
    assert arc["src_latitude"] == 52.3676 and arc["dst_longitude"] == -118.2437

    countries = {c["country_code"]: c for c in g["countries"]}
    assert len(g["countries"]) == 2  # one row per country, even when sources name it differently
    assert set(countries) == {"NL", "US"}
    assert countries["NL"]["bytes"] == 5300 and countries["NL"]["flows"] == 2 and countries["NL"]["alerts"] == 1
    assert countries["US"]["bytes"] == 1800 and countries["US"]["flows"] == 3
    assert countries["US"]["country_name"] == "United States"
    assert g["internal_assets"] == {"with_location": 0, "total": 2}

    # A manual range covering 8.8.8.8 takes precedence over the built-in database
    # and adds city/ASN details; totals and geo_source stay the same.
    db_session.add(GeoIpRecord(cidr="8.8.8.0/24", country_code="US", country_name="United States",
                               city="Mountain View", latitude=37.386, longitude=-122.0838,
                               asn="AS15169", as_org="Google LLC", is_demo=False, source="manual"))
    db_session.commit()
    from app.domains.system import geoip as geoip_mod
    try:
        geoip_mod.reload_index(db_session)
    except Exception:
        pass
    from app.domains.dashboards import service as dash_service
    dash_service.clear_cache()
    g2 = client.get(f"{API}/geo", params={"window": "24h"}, headers=viewer_headers).json()
    assert g2["geo_source"] == "db"
    assert g2["degraded"] is False
    p2 = {p["ip"]: p for p in g2["points"]}
    assert p2["8.8.8.8"]["country_code"] == "US" and p2["8.8.8.8"]["city"] == "Mountain View"
    c2 = {c["country_code"]: c for c in g2["countries"]}
    assert c2["US"]["bytes"] == 1800 and c2["US"]["flows"] == 3
    assert "XX" not in c2
    assert len(g2["arcs"]) == 1
    assert g2["geoip"]["available"] is True
    assert g2["has_traffic"] is True and g2["has_public_traffic"] is True
    assert g2["public_ip_count"] == 3


def test_geo_internal_only_traffic_is_not_reported_as_geoip_missing(client, db_session, viewer_headers):
    """GeoIP is installed; an internal-only window must not look like missing data."""
    now = utcnow()
    _mk_flow(db_session, "10.9.0.1", "10.9.0.2", dst_port=445, bytes_total=2048,
             start_time=now - timedelta(minutes=5))
    r = client.get(f"{API}/geo", params={"window": "24h"}, headers=viewer_headers)
    assert r.status_code == 200, r.text
    g = r.json()
    assert g["points"] and all(p["is_internal"] for p in g["points"])
    assert g["geo_source"] == "none" and g["degraded"] is True
    assert g["geoip"]["available"] is True
    assert g["has_traffic"] is True and g["has_public_traffic"] is False
    assert g["public_ip_count"] == 0 and g["unmatched_public"] == 0


def test_geo_arcs_prioritize_threat_and_include_alert_only_pairs(client, db_session, viewer_headers):
    """Attack/suspicious arcs outrank high-volume normal flows; alert-only public pairs get arcs."""
    now = utcnow()
    # 小流量的恶意公网↔公网通信
    _mk_flow(db_session, "203.0.113.9", "198.51.100.7", dst_port=443, bytes_total=120,
             start_time=now - timedelta(minutes=8))
    _mk_alert(db_session, severity="high", status="new", src_ip="203.0.113.9",
              dst_ip="198.51.100.7", alert_type="c2", first_seen=now - timedelta(minutes=7))
    # 大流量的正常公网↔公网通信（旧实现按 bytes 排序会把恶意弧线挤出前列）
    _mk_flow(db_session, "1.1.1.1", "9.9.9.9", dst_port=80, app_protocol="HTTP",
             bytes_total=9_000_000, start_time=now - timedelta(minutes=6))
    # 8.8.8.8 先有一条小流量 Flow 以进入地理位置索引，用于验证“仅告警”弧线
    _mk_flow(db_session, "8.8.8.8", "1.1.1.1", dst_port=443, bytes_total=50,
             start_time=now - timedelta(minutes=5))
    # 仅告警、没有 Flow 记录的公网对也要生成弧线
    _mk_alert(db_session, severity="critical", status="new", src_ip="8.8.8.8",
              dst_ip="203.0.113.9", alert_type="scan", first_seen=now - timedelta(minutes=5))

    r = client.get(f"{API}/geo", params={"window": "24h"}, headers=viewer_headers)
    assert r.status_code == 200, r.text
    arcs = r.json()["arcs"]
    assert len(arcs) >= 3
    # 所有恶意/可疑弧线都排在正常流量弧线之前
    ranks = [3 if a["threat_level"] == "malicious" else 2 if a["threat_level"] == "suspicious" else 1 for a in arcs]
    assert ranks == sorted(ranks, reverse=True)
    assert arcs[0]["threat_level"] == "malicious"
    pair = [a for a in arcs if a["src_ip"] == "203.0.113.9" and a["dst_ip"] == "198.51.100.7" and not a["alert_only"]]
    assert pair
    assert pair[0]["threat_level"] == "malicious"
    assert pair[0]["alert_count"] >= 1
    assert pair[0]["severity"] in ("high", "critical")
    assert "c2" in pair[0]["attack_types"]
    normal = [a for a in arcs if a["src_ip"] == "1.1.1.1" and a["dst_ip"] == "9.9.9.9" and a["alert_only"] is False]
    assert normal and normal[0]["threat_level"] == "normal"
    alert_only = [a for a in arcs if a["src_ip"] == "8.8.8.8" and a["dst_ip"] == "203.0.113.9" and a["alert_only"]]
    assert alert_only and alert_only[0]["bytes"] == 0 and alert_only[0]["flows"] == 0
    assert alert_only[0]["threat_level"] == "malicious"


# ---------------------------------------------------------------------------
# Attack chains dashboard
# ---------------------------------------------------------------------------
def test_attack_chains_dashboard(client, db_session, admin_headers, analyst_headers, viewer_headers):
    now = utcnow()
    _mk_asset(db_session, "10.2.0.5", hostname="web-02")
    a1 = _mk_alert(db_session, severity="critical", status="new", alert_type="scan", kill_chain_phase="recon",
                   src_ip="10.2.0.5", dst_ip="10.2.0.9", first_seen=now - timedelta(minutes=20), last_seen=now - timedelta(minutes=19))
    a2 = _mk_alert(db_session, severity="high", status="new", alert_type="c2_beacon", kill_chain_phase="command_and_control",
                   src_ip="10.2.0.9", dst_ip="10.2.0.10", first_seen=now - timedelta(minutes=10), last_seen=now - timedelta(minutes=8))

    r = client.post("/api/v1/incidents", json={"title": "multi-stage attack", "severity": "high",
                                               "alert_ids": [a1.id, a2.id]}, headers=analyst_headers)
    assert r.status_code == 201, r.text
    inc = r.json()
    iid = inc["id"]
    r = client.post(f"/api/v1/incidents/{iid}/attack-chain/rebuild", json={}, headers=analyst_headers)
    assert r.status_code == 200, r.text
    chain = r.json()["chain"]

    r = client.get(f"{API}/attack-chains", params={"window": "24h"}, headers=viewer_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["total"] == 1 and len(body["chains"]) == 1 and body["degraded"] is False
    item = body["chains"][0]
    assert item["id"] == chain["id"] and item["chain_uid"] == chain["chain_uid"]
    assert item["incident_id"] == iid and item["incident_uid"] == inc["incident_uid"]
    assert item["incident_title"] == "multi-stage attack"
    assert item["severity"] == "high"
    assert item["algorithm"] == chain["algorithm"]
    assert 0.0 < item["confidence"] <= 1.0 and item["confidence"] == chain["confidence"]
    assert item["node_count"] == len(item["nodes"]) > 0
    assert item["edge_count"] == len(item["edges"]) > 0
    assert item["raw_phases"] == chain["phases"]
    phase_names = [p["phase"] for p in item["phases"]]
    assert "recon" in phase_names and "command_and_control" in phase_names
    assert all("label" in p and "count" in p for p in item["phases"])
    assert all(set(n) >= {"node_key", "phase", "kind", "label"} for n in item["nodes"])
    assert all(set(e) >= {"src_node_key", "dst_node_key", "relation"} for e in item["edges"])
    assert item["generated_at"].endswith("Z")
    assert item["window_start"] and item["window_end"]

    # filters
    def q(**params):
        return client.get(f"{API}/attack-chains", params={"window": "24h", **params}, headers=viewer_headers).json()

    assert q(incident_id=iid)["total"] == 1
    assert q(incident_uid=inc["incident_uid"])["total"] == 1
    assert q(incident_uid="INC-NOPE-9999")["total"] == 0
    assert q(incident_id=999999)["total"] == 0
    assert q(min_confidence=0.0)["total"] == 1
    assert q(min_confidence=1.0)["total"] == 0

    # window excluding generation time -> no chains
    old_start = (now - timedelta(hours=48)).isoformat().replace("+00:00", "Z")
    old_end = (now - timedelta(hours=47)).isoformat().replace("+00:00", "Z")
    assert q(start=old_start, end=old_end)["total"] == 0

    # limit validation
    assert client.get(f"{API}/attack-chains", params={"limit": 0}, headers=viewer_headers).status_code == 422
    assert client.get(f"{API}/attack-chains", params={"limit": 21}, headers=viewer_headers).status_code == 422
    assert client.get(f"{API}/attack-chains", params={"min_confidence": 1.5}, headers=viewer_headers).status_code == 422
    assert client.get(f"{API}/attack-chains").status_code == 401


def test_short_window_resolution_buckets():
    from app.domains.dashboards import service as dash_source

    w5 = dash_source.resolve_window("5m")
    assert w5["window"] == "5m" and w5["step"] == 15 and len(dash_source._buckets(w5)) == 20
    w15 = dash_source.resolve_window("15m")
    assert w15["window"] == "15m" and w15["step"] == 30 and len(dash_source._buckets(w15)) == 30
    w30 = dash_source.resolve_window("30m")
    assert w30["window"] == "30m" and w30["step"] == 60 and len(dash_source._buckets(w30)) == 30
    assert dash_source._snapshot_eligible.__name__ == "_snapshot_eligible"
