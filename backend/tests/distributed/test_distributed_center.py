"""API tests for the distributed center: nodes, commands, batches, stats, watchdog."""
from __future__ import annotations

import hashlib
import json
import uuid
from datetime import timedelta

import pytest

from app.core import to_iso, utcnow
from app.core.scheduler import scheduler
from app.domains.distributed import service
from app.models.distributed import (
    IngestBatch,
    ProbeCommand,
    ProbeEnrollmentToken,
    ProbeNode,
    ProbeSyncState,
)
from app.models.traffic import Flow

P = "/api/v1/distributed"
PROBE = "/api/v1/probe"


def _token(client, admin_headers, **kw):
    payload = {"max_uses": 20}
    payload.update(kw)
    r = client.post(f"{P}/enrollment-tokens", json=payload, headers=admin_headers)
    assert r.status_code == 201, r.text
    return r.json()["token"]


def _enroll(client, token, name, **kw):
    r = client.post(f"{PROBE}/enroll", json={"name": name, **kw}, headers={"X-Enrollment-Token": token})
    assert r.status_code == 201, r.text
    return r.json()


def _ph(node):
    return {"X-Probe-Id": node["node_id"], "X-Probe-Secret": node["node_secret"]}


def _signed(records, *, batch_id=None, seq=1):
    body = {
        "batch_id": batch_id or f"c-{uuid.uuid4().hex[:14]}",
        "records": records,
        "seq_start": seq,
        "seq_end": seq,
    }
    body["checksum_sha256"] = service.compute_batch_checksum(body)
    return body


def _flow_record(**over):
    now = utcnow()
    rec = {
        "flow_key": "TCP:192.0.2.10:40000-198.51.100.20:8080",
        "src_ip": "192.0.2.10", "src_port": 40000,
        "dst_ip": "198.51.100.20", "dst_port": 8080,
        "src_mac": "aa:bb:cc:dd:ee:11", "dst_mac": "aa:bb:cc:dd:ee:22",
        "protocol": "TCP", "app_protocol": "HTTP", "direction": "outbound",
        "start_time": to_iso(now), "end_time": to_iso(now + timedelta(seconds=1)),
        "packets_fwd": 4, "packets_rev": 3, "bytes_fwd": 400, "bytes_rev": 300,
        "packets_total": 7, "bytes_total": 700, "tcp_state": "closed", "risk_score": 5.0,
    }
    rec.update(over)
    return rec


# ---------------------------------------------------------------------------
# nodes listing / detail / update / delete
# ---------------------------------------------------------------------------
def test_nodes_listing_filters_and_detail(client, admin_headers, viewer_headers, analyst_headers):
    t1 = _token(client, admin_headers, group_name="site-a")
    t2 = _token(client, admin_headers, group_name="site-b")
    a = _enroll(client, t1, "probe-alpha", hostname="host-a", platform="linux")
    b = _enroll(client, t2, "probe-beta", hostname="host-b", platform="windows")
    t3 = _token(client, admin_headers, group_name="site-a")
    c = _enroll(client, t3, "probe-gamma", hostname="host-c", platform="linux")
    # rename one via PATCH to have a distinct name for q filtering
    r = client.patch(f"{P}/nodes/{c['node_id']}", json={"name": "probe-delta", "group_name": "group-x", "description": "demoted"}, headers=admin_headers)
    assert r.status_code == 200, r.text

    # read requires viewer+, writes admin
    assert client.get(f"{P}/nodes").status_code == 401
    assert client.get(f"{P}/nodes", headers=viewer_headers).status_code == 200
    assert client.get(f"{P}/nodes", headers=analyst_headers).status_code == 200

    listing = client.get(f"{P}/nodes", headers=viewer_headers).json()
    assert listing["total"] == 3 and listing["page"] == 1 and listing["page_size"] == 20
    # default sort by name asc
    names = [n["name"] for n in listing["items"]]
    assert names == ["probe-alpha", "probe-beta", "probe-delta"]
    # no secrets in any node payload
    for n in listing["items"]:
        assert "secret_hash" not in n and "node_secret" not in n
    first = next(n for n in listing["items"] if n["node_id"] == a["node_id"])
    for key in ("node_id", "name", "group_name", "status", "enabled", "version", "platform", "hostname",
                "ip_address", "capture_interface", "bpf_filter", "sampling_rate", "center_url",
                "config", "config_version", "last_heartbeat_at", "registered_at", "last_seen",
                "backlog_count", "backlog_bytes", "dropped_count", "sent_count", "cpu_usage",
                "memory_usage", "disk_usage", "capture_packets", "capture_bytes", "clock_offset_ms",
                "tags", "is_demo", "last_error", "created_at", "updated_at"):
        assert key in first, key
    assert first["group_name"] == "site-a" and first["platform"] == "linux" and first["hostname"] == "host-a"

    # filters
    assert client.get(f"{P}/nodes", params={"group_name": "site-a"}, headers=viewer_headers).json()["total"] == 1
    assert client.get(f"{P}/nodes", params={"group_name": "group-x"}, headers=viewer_headers).json()["total"] == 1
    assert client.get(f"{P}/nodes", params={"platform": "windows"}, headers=viewer_headers).json()["total"] == 1
    assert client.get(f"{P}/nodes", params={"q": "beta"}, headers=viewer_headers).json()["total"] == 1
    assert client.get(f"{P}/nodes", params={"q": "host-a"}, headers=viewer_headers).json()["total"] == 1
    assert client.get(f"{P}/nodes", params={"q": a["node_id"]}, headers=viewer_headers).json()["total"] == 1
    assert client.get(f"{P}/nodes", params={"status": "online"}, headers=viewer_headers).json()["total"] == 3
    assert client.get(f"{P}/nodes", params={"status": "offline"}, headers=viewer_headers).json()["total"] == 0
    assert client.get(f"{P}/nodes", params={"enabled": "false"}, headers=viewer_headers).json()["total"] == 0
    assert client.get(f"{P}/nodes", params={"is_demo": "true"}, headers=viewer_headers).json()["total"] == 0

    # sort
    desc = client.get(f"{P}/nodes", params={"sort": "-name"}, headers=viewer_headers).json()
    assert [n["name"] for n in desc["items"]] == ["probe-delta", "probe-beta", "probe-alpha"]
    assert client.get(f"{P}/nodes", params={"sort": "evil"}, headers=viewer_headers).status_code == 422
    # pagination
    page = client.get(f"{P}/nodes", params={"page": 2, "page_size": 2}, headers=viewer_headers).json()
    assert page["total"] == 3 and len(page["items"]) == 1 and page["pages"] == 2

    # detail
    d = client.get(f"{P}/nodes/{a['node_id']}", headers=viewer_headers)
    assert d.status_code == 200
    body = d.json()
    assert body["node_id"] == a["node_id"]
    assert body["sync_states"] == [] and body["recent_commands"] == [] and body["recent_batches"] == []
    assert client.get(f"{P}/nodes/probe-missing", headers=viewer_headers).status_code == 404


def test_node_patch_triggers_config_version_and_commands(client, admin_headers, viewer_headers, analyst_headers, db_session):
    tok = _token(client, admin_headers)
    node = _enroll(client, tok, "probe-patch")
    nid = node["node_id"]
    assert client.patch(f"{P}/nodes/{nid}", json={"description": "x"}, headers=analyst_headers).status_code == 403
    assert client.patch(f"{P}/nodes/{nid}", json={"sampling_rate": 0}, headers=admin_headers).status_code == 422
    assert client.patch(f"{P}/nodes/{nid}", json={"sampling_rate": 1.5}, headers=admin_headers).status_code == 422
    assert client.patch(f"{P}/nodes/{nid}", json={"name": "   "}, headers=admin_headers).status_code == 422
    assert client.patch(f"{P}/nodes/{nid}", json={"tags": "nope"}, headers=admin_headers).status_code == 422

    # description-only update does NOT bump config_version and enqueues nothing
    r = client.patch(f"{P}/nodes/{nid}", json={"description": "edge site", "tags": ["a", "b", "a"]}, headers=admin_headers)
    assert r.status_code == 200
    body = r.json()
    assert body["description"] == "edge site" and body["tags"] == ["a", "b"]
    assert body["config_version"] == 1
    assert db_session.query(ProbeCommand).filter(ProbeCommand.node_id == nid).count() == 0

    # interface/bpf/sampling changes bump config_version and enqueue reload_config with latest config
    r = client.patch(f"{P}/nodes/{nid}", json={"bpf_filter": "tcp port 443", "sampling_rate": 0.25,
                                                "capture_interface": "eth1"}, headers=admin_headers)
    assert r.status_code == 200
    body = r.json()
    assert body["config_version"] == 2 and body["sampling_rate"] == 0.25 and body["capture_interface"] == "eth1"
    cmds = client.get(f"{P}/nodes/{nid}/commands", headers=admin_headers).json()
    reload = [c for c in cmds["items"] if c["command"] == "reload_config"]
    assert len(reload) == 1
    assert reload[0]["status"] == "pending"
    assert reload[0]["payload"]["config_version"] == 2
    assert reload[0]["payload"]["bpf_filter"] == "tcp port 443"

    # config dict merge bumps version too
    r = client.patch(f"{P}/nodes/{nid}", json={"config": {"queue_max_mb": 1024, "custom": "x"}}, headers=admin_headers)
    assert r.status_code == 200 and r.json()["config_version"] == 3
    cfg = client.get(f"{PROBE}/config", headers=_ph(node)).json()
    assert cfg["queue_max_mb"] == 1024 and cfg["config_version"] == 3
    assert cfg["bpf_filter"] == "tcp port 443" and cfg["sampling_rate"] == 0.25
    pending_reload = [c for c in client.get(f"{P}/nodes/{nid}/commands", params={"status": "pending"}, headers=admin_headers).json()["items"]
                      if c["command"] == "reload_config"]
    assert len(pending_reload) == 1 and pending_reload[0]["payload"]["config_version"] == 3

    # identical PATCH does not bump again
    r = client.patch(f"{P}/nodes/{nid}", json={"bpf_filter": "tcp port 443"}, headers=admin_headers)
    assert r.status_code == 200 and r.json()["config_version"] == 3

    # duplicate name -> 409 name_exists
    other = _enroll(client, _token(client, admin_headers), "probe-other")
    r = client.patch(f"{P}/nodes/{nid}", json={"name": "probe-other"}, headers=admin_headers)
    assert r.status_code == 409 and r.json()["error"]["code"] == "CONFLICT"
    assert r.json()["error"]["details"]["reason"] == "name_exists"

    # disable: status disabled, stop_capture enqueued, probe rejected
    r = client.patch(f"{P}/nodes/{nid}", json={"enabled": False}, headers=admin_headers)
    assert r.status_code == 200 and r.json()["status"] == "disabled" and r.json()["enabled"] is False
    cmds = client.get(f"{P}/nodes/{nid}/commands", headers=admin_headers).json()["items"]
    assert any(c["command"] == "stop_capture" and c["status"] == "pending" for c in cmds)
    r = client.post(f"{PROBE}/heartbeat", json={"version": "0.1.0"}, headers=_ph(node))
    assert r.status_code == 403 and r.json()["error"]["details"]["reason"] == "node_disabled"
    d = client.get(f"{P}/nodes/{nid}", headers=viewer_headers).json()
    assert d["status"] == "disabled" and d["enabled"] is False
    assert len(d["recent_commands"]) <= 10

    # re-enable: status online (fresh heartbeat) + reload_config/start_capture enqueued
    r = client.patch(f"{P}/nodes/{nid}", json={"enabled": True}, headers=admin_headers)
    assert r.status_code == 200 and r.json()["status"] == "online"
    cmds = client.get(f"{P}/nodes/{nid}/commands", params={"status": "pending"}, headers=admin_headers).json()["items"]
    names = [c["command"] for c in cmds]
    assert "reload_config" in names and "start_capture" in names

    # stale node re-enable -> offline
    old = utcnow() - timedelta(hours=2)
    row = db_session.get(ProbeNode, other["node_id"])
    row.last_heartbeat_at = old
    db_session.commit()
    client.patch(f"{P}/nodes/{other['node_id']}", json={"enabled": False}, headers=admin_headers)
    db_session.expire_all()
    r = client.patch(f"{P}/nodes/{other['node_id']}", json={"enabled": True}, headers=admin_headers)
    assert r.status_code == 200 and r.json()["status"] == "offline"


def test_delete_node_keeps_ingested_data(client, admin_headers, db_session):
    tok = _token(client, admin_headers)
    node = _enroll(client, tok, "probe-del")
    nid = node["node_id"]
    rec = _flow_record()
    body = _signed([rec], batch_id="del-flow-1", seq=1)
    raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
    r = client.post(f"{PROBE}/ingest/flows", content=raw, headers={**_ph(node), "Content-Type": "application/json"})
    assert r.status_code == 200 and r.json()["applied"] == 1
    assert client.post(f"{P}/nodes/{nid}/commands", json={"command": "ping"}, headers=admin_headers).status_code == 201
    assert db_session.query(ProbeCommand).filter(ProbeCommand.node_id == nid).count() == 1
    assert db_session.query(IngestBatch).filter(IngestBatch.node_id == nid).count() == 1
    assert db_session.query(ProbeSyncState).filter(ProbeSyncState.node_id == nid).count() == 1
    assert db_session.query(Flow).filter(Flow.probe_id == nid).count() == 1

    assert client.delete(f"{P}/nodes/{nid}", headers=admin_headers).status_code == 204
    db_session.expire_all()
    assert db_session.get(ProbeNode, nid) is None
    assert db_session.query(ProbeCommand).filter(ProbeCommand.node_id == nid).count() == 0
    assert db_session.query(IngestBatch).filter(IngestBatch.node_id == nid).count() == 0
    assert db_session.query(ProbeSyncState).filter(ProbeSyncState.node_id == nid).count() == 0
    # ingested data survives with probe_id = node_id
    assert db_session.query(Flow).filter(Flow.probe_id == nid).count() == 1
    flows = client.get("/api/v1/capture/flows", params={"probe_id": nid}, headers=admin_headers)
    assert flows.status_code == 200 and flows.json()["total"] == 1
    # probe credentials no longer accepted
    r = client.post(f"{PROBE}/heartbeat", json={"version": "0.1.0"}, headers=_ph(node))
    assert r.status_code == 401
    assert client.get(f"{P}/nodes/{nid}", headers=admin_headers).status_code == 404
    assert client.delete(f"{P}/nodes/{nid}", headers=admin_headers).status_code == 404


# ---------------------------------------------------------------------------
# commands & batches read APIs
# ---------------------------------------------------------------------------
def test_command_and_batch_listing_filters(client, admin_headers, viewer_headers):
    tok = _token(client, admin_headers)
    a = _enroll(client, tok, "probe-list-a")
    b = _enroll(client, tok, "probe-list-b")
    for i in range(3):
        assert client.post(f"{P}/nodes/{a['node_id']}/commands", json={"command": "ping", "payload": {"i": i}}, headers=admin_headers).status_code == 201
    assert client.post(f"{P}/nodes/{a['node_id']}/commands", json={"command": "sync_now"}, headers=admin_headers).status_code == 201
    assert client.post(f"{P}/nodes/{b['node_id']}/commands", json={"command": "ping"}, headers=admin_headers).status_code == 201

    allc = client.get(f"{P}/commands", headers=viewer_headers).json()
    assert allc["total"] == 5 and allc["page"] == 1
    assert client.get(f"{P}/commands", params={"node_id": a["node_id"]}, headers=viewer_headers).json()["total"] == 4
    assert client.get(f"{P}/commands", params={"node_id": a["node_id"], "command": "sync_now"}, headers=viewer_headers).json()["total"] == 1
    assert client.get(f"{P}/commands", params={"status": "pending"}, headers=viewer_headers).json()["total"] == 5
    assert client.get(f"{P}/commands", params={"status": "success"}, headers=viewer_headers).json()["total"] == 0
    # deliver & ack one for b
    got = client.get(f"{PROBE}/commands", headers=_ph(b)).json()["items"]
    assert len(got) == 1
    assert client.post(f"{PROBE}/commands/{got[0]['id']}/ack", json={"status": "success", "result": {"ok": True}}, headers=_ph(b)).status_code == 200
    assert client.get(f"{P}/commands", params={"status": "success"}, headers=viewer_headers).json()["total"] == 1
    assert client.get(f"{P}/commands", params={"status": "delivered"}, headers=viewer_headers).json()["total"] == 0
    # invalid status filter -> 422
    assert client.get(f"{P}/commands", params={"status": "bogus"}, headers=viewer_headers).status_code == 422
    # sort
    asc = client.get(f"{P}/commands", params={"sort": "issued_at"}, headers=viewer_headers).json()
    ids = [c["id"] for c in asc["items"]]
    assert ids == sorted(ids)
    assert client.get(f"{P}/commands", params={"sort": "evil"}, headers=viewer_headers).status_code == 422

    # node commands only own node
    nc = client.get(f"{P}/nodes/{b['node_id']}/commands", headers=viewer_headers).json()
    assert nc["total"] == 1 and nc["items"][0]["status"] == "success" and nc["items"][0]["result"] == {"ok": True}
    assert client.get(f"{P}/nodes/probe-missing/commands", headers=viewer_headers).status_code == 404

    # batches
    def _ingest(node, rec, batch_id, dt):
        body = _signed([rec], batch_id=batch_id, seq=1)
        raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
        return client.post(f"{PROBE}/ingest/{dt}", content=raw, headers={**_ph(node), "Content-Type": "application/json"})

    r1 = _ingest(a, _flow_record(), "batch-a-1", "flows")
    assert r1.status_code == 200
    r2 = _ingest(b, _flow_record(flow_key="TCP:192.0.2.11:40000-198.51.100.21:8080"), "batch-b-1", "flows")
    assert r2.status_code == 200
    r3 = _ingest(a, _flow_record(flow_key="TCP:192.0.2.12:40000-198.51.100.22:8080"), "batch-a-2", "flows")
    assert r3.status_code == 200
    # duplicate batch (same id) - not stored twice
    r4 = _ingest(a, _flow_record(), "batch-a-1", "flows")
    assert r4.json()["status"] == "duplicate"
    bl = client.get(f"{P}/batches", headers=viewer_headers).json()
    assert bl["total"] == 3
    assert client.get(f"{P}/batches", params={"node_id": a["node_id"]}, headers=viewer_headers).json()["total"] == 2
    assert client.get(f"{P}/batches", params={"data_type": "flows"}, headers=viewer_headers).json()["total"] == 3
    assert client.get(f"{P}/batches", params={"data_type": "dns"}, headers=viewer_headers).json()["total"] == 0
    assert client.get(f"{P}/batches", params={"status": "applied"}, headers=viewer_headers).json()["total"] == 3
    assert client.get(f"{P}/batches", params={"status": "failed"}, headers=viewer_headers).json()["total"] == 0
    assert client.get(f"{P}/batches", params={"node_id": b["node_id"], "status": "applied"}, headers=viewer_headers).json()["total"] == 1
    # time filter on received_at
    future = to_iso(utcnow() + timedelta(hours=1))
    future2 = to_iso(utcnow() + timedelta(hours=2))
    assert client.get(f"{P}/batches", params={"start": future, "end": future2}, headers=viewer_headers).json()["total"] == 0
    past = to_iso(utcnow() - timedelta(hours=1))
    assert client.get(f"{P}/batches", params={"start": past, "end": future}, headers=viewer_headers).json()["total"] == 3
    assert client.get(f"{P}/batches", params={"start": future, "end": past}, headers=viewer_headers).status_code == 422
    # default sort -received_at
    items = bl["items"]
    assert items[0]["received_at"] >= items[-1]["received_at"]
    stored = next(b for b in client.get(f"{P}/batches", params={"node_id": a["node_id"], "data_type": "flows"},
                                         headers=viewer_headers).json()["items"] if b["batch_id"] == "batch-a-1")
    d = client.get(f"{P}/batches/{stored['id']}", headers=viewer_headers).json()
    assert d["batch_id"] == "batch-a-1" and d["record_count"] == 1 and d["status"] == "applied"
    assert d["applied_count"] == 1 and d["failed_count"] == 0


# ---------------------------------------------------------------------------
# watchdog + stats + scheduler
# ---------------------------------------------------------------------------
def test_watchdog_marks_stale_nodes_offline_and_scheduler_job(client, admin_headers, db_session):
    assert scheduler.has_job("distributed.watchdog"), "distributed.watchdog scheduler job must be registered on startup"
    tok = _token(client, admin_headers)
    a = _enroll(client, tok, "probe-wd-a")
    b = _enroll(client, tok, "probe-wd-b")
    row_a = db_session.get(ProbeNode, a["node_id"])
    row_a.last_heartbeat_at = utcnow() - timedelta(minutes=10)
    db_session.commit()
    service.watchdog_tick()
    db_session.expire_all()
    assert db_session.get(ProbeNode, a["node_id"]).status == "offline"
    assert db_session.get(ProbeNode, b["node_id"]).status == "online"
    assert client.get(f"{P}/nodes", params={"status": "offline"}, headers=admin_headers).json()["total"] == 1
    # heartbeat recovers -> online
    assert client.post(f"{PROBE}/heartbeat", json={"version": "0.1.0"}, headers=_ph(a)).status_code == 200
    db_session.expire_all()
    assert db_session.get(ProbeNode, a["node_id"]).status == "online"
    # disabled node stays disabled even with stale heartbeat
    client.patch(f"{P}/nodes/{b['node_id']}", json={"enabled": False}, headers=admin_headers)
    row_b = db_session.get(ProbeNode, b["node_id"])
    row_b.last_heartbeat_at = utcnow() - timedelta(hours=1)
    db_session.commit()
    service.watchdog_tick()
    db_session.expire_all()
    assert db_session.get(ProbeNode, b["node_id"]).status == "disabled"
    scheduler.run_now("distributed.watchdog")
    assert scheduler.has_job("distributed.watchdog")


def test_stats_endpoint_shape_and_counts(client, admin_headers, viewer_headers, db_session):
    from app.domains.capture.demo_pcap import generate_demo_pcap_bytes

    r = client.get(f"{P}/stats", headers=viewer_headers)
    assert r.status_code == 200
    st = r.json()
    assert st["nodes"] == {"total": 0, "online": 0, "offline": 0, "degraded": 0, "disabled": 0, "demo": 0}
    assert st["batches_24h"] == {"total": 0, "applied": 0, "duplicate": 0, "failed": 0, "partial": 0}
    assert st["records_24h"] == {"flows": 0, "dns": 0, "tls": 0, "files": 0, "alerts": 0, "logs": 0}
    assert st["bytes_24h"] == 0 and st["backlog_total"] == 0 and st["dropped_total"] == 0
    assert "last_batch_at" in st

    tok = _token(client, admin_headers)
    a = _enroll(client, tok, "probe-stats-a")
    b = _enroll(client, tok, "probe-stats-b")
    client.patch(f"{P}/nodes/{b['node_id']}", json={"enabled": False}, headers=admin_headers)
    client.post(f"{PROBE}/heartbeat", json={"backlog_count": 3, "backlog_bytes": 1000, "dropped_count": 2}, headers=_ph(a))
    body = _signed([_flow_record()], batch_id="stats-flow-1", seq=1)
    raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
    r = client.post(f"{PROBE}/ingest/flows", content=raw, headers={**_ph(a), "Content-Type": "application/json"})
    assert r.status_code == 200
    pcap_raw = generate_demo_pcap_bytes()
    r = client.post(f"{PROBE}/ingest/pcap", content=pcap_raw, headers={
        **_ph(a), "X-File-Name": "s.pcap", "X-Batch-Id": "stats-pcap-1",
        "X-File-Sha256": hashlib.sha256(pcap_raw).hexdigest(), "Content-Type": "application/octet-stream"})
    assert r.status_code == 201, r.text

    st = client.get(f"{P}/stats", headers=viewer_headers).json()
    assert st["nodes"]["total"] == 2 and st["nodes"]["online"] == 1 and st["nodes"]["disabled"] == 1
    assert st["batches_24h"]["total"] == 2 and st["batches_24h"]["applied"] == 2
    assert st["records_24h"]["flows"] == 1
    assert st["bytes_24h"] >= len(raw) + len(pcap_raw)
    assert st["backlog_total"] == 3 and st["dropped_total"] == 2
    assert st["last_batch_at"]

    # batches older than 24h are excluded from 24h counts
    row = db_session.query(IngestBatch).filter(IngestBatch.batch_id == "stats-flow-1").one()
    row.received_at = utcnow() - timedelta(hours=30)
    db_session.commit()
    st2 = client.get(f"{P}/stats", headers=viewer_headers).json()
    assert st2["batches_24h"]["total"] == 1 and st2["batches_24h"]["applied"] == 1
    # expired commands are cleaned by the watchdog
    r = client.post(f"{P}/nodes/{a['node_id']}/commands", json={"command": "ping"}, headers=admin_headers)
    cid = r.json()["id"]
    row = db_session.get(ProbeCommand, cid)
    row.expires_at = utcnow() - timedelta(seconds=1)
    db_session.commit()
    service.watchdog_tick()
    db_session.expire_all()
    assert db_session.get(ProbeCommand, cid).status in ("expired", "failed", "cancelled", "timeout")
    assert client.get(f"{PROBE}/commands", headers=_ph(a)).json()["items"] == []


def test_stats_grouped_batches_preserve_statuses_bytes_and_24h_cutoff(client, admin_headers, db_session):
    """t21 SQL GROUP BY must match the old per-row counters, including unknown statuses."""
    tok = _token(client, admin_headers)
    node = _enroll(client, tok, "probe-stats-grouped")
    now = utcnow()
    latest = now - timedelta(minutes=2)
    rows = [
        ("grouped-applied", "applied", 100, now - timedelta(minutes=5)),
        ("grouped-duplicate", "duplicate", 20, now - timedelta(minutes=4)),
        ("grouped-received", "received", 3, latest),
        ("grouped-partial", "partial", 7, now - timedelta(minutes=3)),
        ("grouped-failed-old", "applied", 9999, now - timedelta(hours=30)),
    ]
    for batch_id, status, size, when in rows:
        db_session.add(IngestBatch(
            batch_id=batch_id, node_id=node["node_id"], data_type="flows", record_count=1,
            byte_size=size, status=status, received_at=when,
        ))
    db_session.commit()

    stats = service.distributed_stats(db_session)
    assert stats["batches_24h"] == {
        "total": 4, "applied": 1, "duplicate": 1, "failed": 0, "partial": 1,
    }
    assert stats["bytes_24h"] == 130
    assert stats["last_batch_at"] == to_iso(latest)
    assert stats["nodes"]["total"] == 1

    # Empty 24h window still reports the historical latest batch (old fallback contract).
    for row in db_session.query(IngestBatch).all():
        row.received_at = now - timedelta(hours=30)
    db_session.commit()
    empty = service.distributed_stats(db_session)
    assert empty["batches_24h"] == {"total": 0, "applied": 0, "duplicate": 0, "failed": 0, "partial": 0}
    assert empty["bytes_24h"] == 0 and empty["last_batch_at"]
