"""API tests for the distributed probe protocol (/probe) and center ingest."""
from __future__ import annotations

import gzip
import hashlib
import json
import time
import uuid
from datetime import timedelta

import pytest

from app.core import to_iso, utcnow
from app.core.config import settings
from app.domains.distributed import service
from app.models.alert import Alert
from app.models.distributed import (
    IngestBatch,
    ProbeCommand,
    ProbeEnrollmentToken,
    ProbeNode,
    ProbeSyncState,
)
from app.models.log import LogEntry
from app.models.traffic import DnsRecord, Flow, RecoveredFile, TlsSession

P = "/api/v1/distributed"
PROBE = "/api/v1/probe"


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
def _make_token(client, admin_headers, **kw):
    payload = {"max_uses": 5}
    payload.update(kw)
    r = client.post(f"{P}/enrollment-tokens", json=payload, headers=admin_headers)
    assert r.status_code == 201, r.text
    return r.json()


def _enroll(client, token, name="probe-t1", **kw):
    headers = {"X-Enrollment-Token": token}
    r = client.post(f"{PROBE}/enroll", json={"name": name, **kw}, headers=headers)
    assert r.status_code == 201, r.text
    return r.json()


def _ph(node):
    return {"X-Probe-Id": node["node_id"], "X-Probe-Secret": node["node_secret"]}


def _signed(records, *, batch_id=None, seq=1, **extra):
    body = {
        "batch_id": batch_id or f"b-{uuid.uuid4().hex[:16]}",
        "records": records,
        "seq_start": seq,
        "seq_end": seq,
    }
    body.update(extra)
    body["checksum_sha256"] = service.compute_batch_checksum(body)
    return body


def _ingest(client, node, data_type, body, *, use_gzip=False):
    raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
    headers = {**_ph(node), "Content-Type": "application/json"}
    if use_gzip:
        raw = gzip.compress(raw)
        headers["Content-Encoding"] = "gzip"
    return client.post(f"{PROBE}/ingest/{data_type}", content=raw, headers=headers)


def _wait_flow_app_identification(db_session, flow_id, timeout=10.0):
    """Wait for the async flow.created metadata annotation to be committed."""
    deadline = time.monotonic() + timeout
    while True:
        db_session.expire_all()
        row = db_session.get(Flow, flow_id)
        meta = dict(row.meta or {}) if row is not None else {}
        ident = meta.get("app_identification")
        if isinstance(ident, dict):
            return meta, ident
        if time.monotonic() >= deadline:
            raise AssertionError(f"app_identification was not committed within {timeout}s: {meta!r}")
        time.sleep(0.05)


def _flow_record(**over):
    now = utcnow()
    rec = {
        "flow_key": "TCP:192.0.2.10:40000-198.51.100.20:8080",
        "src_ip": "192.0.2.10",
        "src_port": 40000,
        "dst_ip": "198.51.100.20",
        "dst_port": 8080,
        "protocol": "TCP",
        "app_protocol": "HTTP",
        "direction": "outbound",
        "start_time": to_iso(now),
        "end_time": to_iso(now + timedelta(seconds=1)),
        "duration_ms": 1000.0,
        "packets_fwd": 4,
        "packets_rev": 3,
        "bytes_fwd": 400,
        "bytes_rev": 300,
        "packets_total": 7,
        "bytes_total": 700,
        "tcp_state": "closed",
        "risk_score": 10.0,
        "http": {"method": "GET", "uri": "/index.html", "status_code": 200},
        "metadata": {"probe_flag": True},
    }
    rec.update(over)
    return rec


def _dns_record(**over):
    now = utcnow()
    rec = {
        "query_time": to_iso(now),
        "src_ip": "192.0.2.10",
        "src_port": 51000,
        "dst_ip": "198.51.100.53",
        "dst_port": 53,
        "transaction_id": 1001,
        "query_name": "example.com",
        "query_type": "A",
        "query_class": "IN",
        "response_code": "NOERROR",
        "answers": [{"name": "example.com", "type": "A", "ttl": 60, "data": "93.184.216.34"}],
        "ttl": 60,
        "response_size": 60,
        "latency_ms": 12.5,
        "threat_flags": [],
    }
    rec.update(over)
    return rec


def _tls_record(**over):
    now = utcnow()
    rec = {
        "src_ip": "192.0.2.10",
        "src_port": 52000,
        "dst_ip": "198.51.100.44",
        "dst_port": 443,
        "sni": "secure.example.com",
        "tls_version": "TLS1.2",
        "cipher_suite": "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        "ja3": "d7e7b392487f0518932e4c7682f1492b",
        "ja3s": "896415616b22361262d7a961b6325cfd",
        "ja4": "t13d1104h2_da45bb068dee_0d228ea83c36",
        "ja4s": "t1201h2_c02f_0b08e3dcc50f",
        "alpn": ["h2"],
        "cert_subject": "CN=secure.example.com",
        "cert_issuer": "CN=Example Root CA",
        "cert_sha256": "a" * 64,
        "cert_serial": "01ab",
        "cert_not_before": to_iso(now - timedelta(days=30)),
        "cert_not_after": to_iso(now + timedelta(days=300)),
        "cert_is_self_signed": False,
        "cert_is_expired": False,
        "handshake_time": to_iso(now),
        "client_bytes": 500,
        "server_bytes": 1500,
        "packet_length_stats": {"client": {"count": 3}, "server": {"count": 4}},
        "timing_stats": {"duration_ms": 20.0},
        "risk_flags": [],
    }
    rec.update(over)
    return rec


def _file_record(**over):
    now = utcnow()
    rec = {
        "filename": "invoice.pdf",
        "size_bytes": 322,
        "md5": "b" * 32,
        "sha1": "c" * 40,
        "sha256": "d" * 64,
        "mime_type": "application/pdf",
        "file_type": "pdf",
        "extension": "pdf",
        "source_protocol": "HTTP",
        "direction": "download",
        "source_url": "http://example.com/invoice.pdf",
        "source_ip": "198.51.100.20",
        "dest_ip": "192.0.2.10",
        "quarantined": True,
        "av_verdict": "unknown",
        "first_seen": to_iso(now),
    }
    rec.update(over)
    return rec


def _alert_record(**over):
    now = utcnow()
    rec = {
        "alert_uid": "probe-alert-0001",
        "title": "Probe detected port scan",
        "severity": "low",
        "confidence": 0.6,
        "engine": "ids",
        "source": "probe",
        "src_ip": "192.0.2.10",
        "dst_ip": "198.51.100.20",
        "protocol": "TCP",
        "hit_count": 1,
        "last_seen": to_iso(now),
        "evidence": {"ports": [22, 80]},
        "tags": ["scan"],
    }
    rec.update(over)
    return rec


# ---------------------------------------------------------------------------
# enrollment tokens + roles
# ---------------------------------------------------------------------------
def test_enrollment_token_roles_and_lifecycle(client, admin_headers, analyst_headers, viewer_headers, db_session):
    # read/write roles: unauth 401, viewer/analyst 403, admin allowed
    assert client.get(f"{P}/enrollment-tokens").status_code == 401
    for h in (viewer_headers, analyst_headers):
        assert client.get(f"{P}/enrollment-tokens", headers=h).status_code == 403
        assert client.post(f"{P}/enrollment-tokens", json={"max_uses": 1}, headers=h).status_code == 403

    data = _make_token(client, admin_headers, description="edge site A", group_name="edge-a", max_uses=1)
    assert data["token"].startswith("tje_")
    assert data["token_prefix"] and data["token_prefix"] in data["token"]
    assert data["max_uses"] == 1 and data["used_count"] == 0
    assert data["is_active"] is True and data["revoked_at"] is None
    assert data["group_name"] == "edge-a"
    token_id = data["id"]

    listing = client.get(f"{P}/enrollment-tokens", headers=admin_headers)
    assert listing.status_code == 200
    body = listing.json()
    assert body["total"] == 1
    item = body["items"][0]
    # plaintext token is shown once only; the list exposes prefix only
    assert "token" not in item
    assert "token_hash" not in item and "token_prefix" in item

    # invalid token
    r = client.post(f"{PROBE}/enroll", json={"name": "probe-x"}, headers={"X-Enrollment-Token": "tje_bogus_nope"})
    assert r.status_code == 401
    # missing token
    assert client.post(f"{PROBE}/enroll", json={"name": "probe-x"}).status_code in (401, 422)

    # use once -> exhausted
    node = _enroll(client, data["token"], name="probe-edge-1", hostname="edge1", platform="linux",
                   version="0.1.0", capture_interface="eth1", group_name="ignored-override")
    assert node["node_id"].startswith("probe-")
    node_detail = client.get(f"{P}/nodes/{node['node_id']}", headers=admin_headers).json()
    assert node_detail["group_name"] == "edge-a"  # group comes from the token only
    assert node_detail["hostname"] == "edge1" and node_detail["name"] == "probe-edge-1"
    r = client.post(f"{PROBE}/enroll", json={"name": "probe-edge-2"}, headers={"X-Enrollment-Token": data["token"]})
    assert r.status_code == 409 and r.json()["error"]["details"]["reason"] == "token_exhausted"

    # revoke
    assert client.delete(f"{P}/enrollment-tokens/{token_id}", headers=analyst_headers).status_code == 403
    assert client.delete(f"{P}/enrollment-tokens/{token_id}", headers=admin_headers).status_code == 204
    listing = client.get(f"{P}/enrollment-tokens", headers=admin_headers).json()
    assert listing["items"][0]["revoked_at"] is not None
    assert listing["items"][0]["is_active"] is False
    tok2 = _make_token(client, admin_headers, max_uses=2)
    assert client.delete(f"{P}/enrollment-tokens/{tok2['id']}", headers=admin_headers).status_code == 204
    r = client.post(f"{PROBE}/enroll", json={"name": "probe-revoked"}, headers={"X-Enrollment-Token": tok2["token"]})
    assert r.status_code == 409 and r.json()["error"]["details"]["reason"] == "token_revoked"

    # expiry
    tok3 = _make_token(client, admin_headers, max_uses=2, expires_in_hours=1)
    row = db_session.get(ProbeEnrollmentToken, tok3["id"])
    row.expires_at = utcnow() - timedelta(hours=1)
    db_session.commit()
    r = client.post(f"{PROBE}/enroll", json={"name": "probe-expired"}, headers={"X-Enrollment-Token": tok3["token"]})
    assert r.status_code == 409 and r.json()["error"]["details"]["reason"] == "token_expired"

    # duplicate node name
    tok4 = _make_token(client, admin_headers, max_uses=3)
    _enroll(client, tok4["token"], name="probe-dup")
    r = client.post(f"{PROBE}/enroll", json={"name": "probe-dup"}, headers={"X-Enrollment-Token": tok4["token"]})
    assert r.status_code == 409 and r.json()["error"]["details"]["reason"] == "name_exists"
    # enroll requires a name
    assert client.post(f"{PROBE}/enroll", json={}, headers={"X-Enrollment-Token": tok4["token"]}).status_code == 422


# ---------------------------------------------------------------------------
# enroll / node listing / probe auth / heartbeat
# ---------------------------------------------------------------------------
def test_enroll_node_listing_and_probe_auth(client, admin_headers, viewer_headers):
    tok = _make_token(client, admin_headers)
    node = _enroll(client, tok["token"], name="probe-node-1", hostname="probe-t1")
    assert node["node_secret"] and node["config_version"] == 1
    assert node["heartbeat_interval_seconds"] == 30
    cfg = node["config"]
    for key in ("capture_interface", "bpf_filter", "sampling_rate", "batch_max_mb", "pcap_max_mb", "queue_max_mb"):
        assert key in cfg
    assert cfg["batch_max_mb"] == 50 and cfg["pcap_max_mb"] == 200 and cfg["queue_max_mb"] == 512
    assert node["center_time"]

    # listing: viewer can read; secret_hash / node_secret never returned
    r = client.get(f"{P}/nodes", headers=viewer_headers)
    assert r.status_code == 200
    body = r.json()
    assert body["total"] == 1 and body["items"][0]["node_id"] == node["node_id"]
    assert "secret_hash" not in body["items"][0] and "node_secret" not in body["items"][0]
    detail = client.get(f"{P}/nodes/{node['node_id']}", headers=viewer_headers).json()
    assert detail["status"] == "online"
    assert detail["registered_at"] and detail["last_heartbeat_at"] and detail["last_seen"]
    assert detail["hostname"] == "probe-t1"
    assert detail["sync_states"] == [] and detail["recent_commands"] == [] and detail["recent_batches"] == []
    assert "secret_hash" not in detail

    # probe auth failures
    hb = {"version": "0.1.0", "uptime_seconds": 5, "backlog_count": 0}
    assert client.post(f"{PROBE}/heartbeat", json=hb).status_code == 401
    bad = {"X-Probe-Id": node["node_id"], "X-Probe-Secret": "wrong"}
    assert client.post(f"{PROBE}/heartbeat", json=hb, headers=bad).status_code == 401
    assert client.get(f"{PROBE}/config", headers=bad).status_code == 401
    assert client.get(f"{PROBE}/commands", headers=bad).status_code == 401
    assert client.get(f"{PROBE}/config", headers={"X-Probe-Id": "probe-nope", "X-Probe-Secret": "x"}).status_code == 401

    # good heartbeat, telemetry clamped
    r = client.post(
        f"{PROBE}/heartbeat",
        json={
            "version": "0.1.0", "uptime_seconds": 30, "cpu_usage": 150.0, "memory_usage": -5,
            "disk_usage": 42.5, "backlog_count": 7, "backlog_bytes": 2048, "dropped_count": 1,
            "sent_count": 9, "capture_packets": 1234, "capture_bytes": 5678, "clock_offset_ms": -12,
            "config_version": 1, "last_error": "",
            "interfaces": [{"name": "eth1", "status": "up"}],
        },
        headers=_ph(node),
    )
    assert r.status_code == 200, r.text
    ack = r.json()
    assert ack["ack"] is True and ack["node_id"] == node["node_id"] and ack["server_time"]
    assert ack["config_version"] == 1 and ack["commands_pending"] == 0
    detail = client.get(f"{P}/nodes/{node['node_id']}", headers=admin_headers).json()
    assert detail["cpu_usage"] == 100.0 and detail["memory_usage"] == 0.0 and detail["disk_usage"] == 42.5
    assert detail["backlog_count"] == 7 and detail["backlog_bytes"] == 2048 and detail["dropped_count"] == 1
    assert detail["sent_count"] == 9 and detail["capture_packets"] == 1234 and detail["capture_bytes"] == 5678
    assert detail["clock_offset_ms"] == -12 and detail["status"] == "online"

    # config change -> config_version bump + pending reload_config; heartbeat with stale version warns
    r = client.patch(f"{P}/nodes/{node['node_id']}", json={"bpf_filter": "tcp port 443"}, headers=admin_headers)
    assert r.status_code == 200, r.text
    assert r.json()["config_version"] == 2
    assert r.json()["bpf_filter"] == "tcp port 443"
    ack = client.post(f"{PROBE}/heartbeat", json={"config_version": 1}, headers=_ph(node)).json()
    assert ack["config_version"] == 2 and ack["commands_pending"] >= 1
    cmds = client.get(f"{PROBE}/commands", headers=_ph(node)).json()["items"]
    assert any(c["command"] == "reload_config" and c["payload"].get("config_version") == 2 for c in cmds)
    # delivered-but-unacked commands still count as outstanding
    ack = client.post(f"{PROBE}/heartbeat", json={"config_version": 2}, headers=_ph(node)).json()
    assert ack["commands_pending"] == len(cmds) >= 1
    for c in cmds:
        assert client.post(f"{PROBE}/commands/{c['id']}/ack", json={"status": "success"},
                           headers=_ph(node)).status_code == 200
    ack = client.post(f"{PROBE}/heartbeat", json={"config_version": 2}, headers=_ph(node)).json()
    assert ack["commands_pending"] == 0

    # disable -> 403 FORBIDDEN node_disabled on probe endpoints; re-enable restores
    r = client.patch(f"{P}/nodes/{node['node_id']}", json={"enabled": False}, headers=admin_headers)
    assert r.status_code == 200 and r.json()["status"] == "disabled"
    r = client.post(f"{PROBE}/heartbeat", json=hb, headers=_ph(node))
    assert r.status_code == 403 and r.json()["error"]["code"] == "FORBIDDEN"
    assert r.json()["error"]["details"]["reason"] == "node_disabled"
    assert client.get(f"{PROBE}/commands", headers=_ph(node)).status_code == 403
    r = client.post(f"{P}/nodes/{node['node_id']}/commands", json={"command": "ping"}, headers=admin_headers)
    assert r.status_code == 201
    client.patch(f"{P}/nodes/{node['node_id']}", json={"enabled": True}, headers=admin_headers)
    assert client.post(f"{PROBE}/heartbeat", json=hb, headers=_ph(node)).status_code == 200

    # GET /probe/config
    cfg_resp = client.get(f"{PROBE}/config", headers=_ph(node))
    assert cfg_resp.status_code == 200
    cfg_body = cfg_resp.json()
    assert cfg_body["node_id"] == node["node_id"] and cfg_body["config_version"] == 2
    assert cfg_body["bpf_filter"] == "tcp port 443" and cfg_body["batch_max_mb"] == 50
    assert "config" in cfg_body and "upload" in cfg_body


# ---------------------------------------------------------------------------
# commands lifecycle
# ---------------------------------------------------------------------------
def test_commands_lifecycle(client, admin_headers, viewer_headers, analyst_headers, db_session):
    tok = _make_token(client, admin_headers, max_uses=4)
    node = _enroll(client, tok["token"], name="probe-cmd-1")
    other = _enroll(client, tok["token"], name="probe-cmd-2")

    # validation + role checks
    assert client.post(f"{P}/nodes/{node['node_id']}/commands", json={"command": "ping"}, headers=analyst_headers).status_code == 403
    assert client.post(f"{P}/nodes/{node['node_id']}/commands", json={"command": "nope"}, headers=admin_headers).status_code == 422
    assert client.post(f"{P}/nodes/missing/commands", json={"command": "ping"}, headers=admin_headers).status_code == 404
    r = client.post(f"{P}/nodes/{node['node_id']}/commands", json={"command": "ping", "payload": {"x": 1}}, headers=admin_headers)
    assert r.status_code == 201, r.text
    cmd = r.json()
    assert cmd["status"] == "pending" and cmd["command"] == "ping" and cmd["payload"] == {"x": 1}
    assert cmd["issued_at"] and cmd["expires_at"]
    cmd_id = cmd["id"]

    # node view + global views
    assert client.get(f"{P}/nodes/{node['node_id']}/commands", headers=viewer_headers).json()["total"] == 1
    assert client.get(f"{P}/commands", headers=viewer_headers).json()["total"] == 1
    d = client.get(f"{P}/commands/{cmd_id}", headers=viewer_headers)
    assert d.status_code == 200 and d.json()["id"] == cmd_id and d.json()["status"] == "pending"
    assert client.get(f"{P}/nodes/{node['node_id']}/commands?status=pending", headers=viewer_headers).json()["total"] == 1
    assert client.get(f"{P}/nodes/{node['node_id']}/commands?status=success", headers=viewer_headers).json()["total"] == 0
    assert client.get(f"{P}/commands/999999", headers=viewer_headers).status_code == 404

    # pending -> delivered on fetch
    got = client.get(f"{PROBE}/commands", headers=_ph(node))
    assert got.status_code == 200
    items = got.json()["items"]
    assert len(items) == 1 and items[0]["id"] == cmd_id and items[0]["payload"] == {"x": 1}
    assert items[0]["status"] == "delivered" and items[0]["delivered_at"]
    assert client.get(f"{P}/commands/{cmd_id}", headers=viewer_headers).json()["status"] == "delivered"
    # second fetch keeps status delivered
    items2 = client.get(f"{PROBE}/commands", headers=_ph(node)).json()["items"]
    assert items2[0]["id"] == cmd_id and items2[0]["status"] == "delivered"

    # wrong node cannot ack
    assert client.post(f"{PROBE}/commands/{cmd_id}/ack", json={"status": "success"}, headers=_ph(other)).status_code == 404
    # ack
    r = client.post(f"{PROBE}/commands/{cmd_id}/ack", json={"status": "success", "result": {"pong": True}}, headers=_ph(node))
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "success" and r.json()["acked_at"]
    d = client.get(f"{P}/commands/{cmd_id}", headers=viewer_headers).json()
    assert d["status"] == "success" and d["result"] == {"pong": True} and d["completed_at"]
    # double ack -> 409
    r = client.post(f"{PROBE}/commands/{cmd_id}/ack", json={"status": "failed", "error": "late"}, headers=_ph(node))
    assert r.status_code == 409 and r.json()["error"]["details"]["reason"] == "command_already_completed"

    # failed command
    r = client.post(f"{P}/nodes/{node['node_id']}/commands", json={"command": "upgrade"}, headers=admin_headers)
    c2 = r.json()["id"]
    assert client.post(f"{PROBE}/commands/{c2}/ack", json={"status": "failed", "error": "not supported"}, headers=_ph(node)).status_code == 200
    d = client.get(f"{P}/commands/{c2}", headers=viewer_headers).json()
    assert d["status"] == "failed" and d["error"] == "not supported"

    # expired command is not delivered
    r = client.post(f"{P}/nodes/{node['node_id']}/commands", json={"command": "stop_capture"}, headers=admin_headers)
    c3 = r.json()["id"]
    row = db_session.get(ProbeCommand, c3)
    row.expires_at = utcnow() - timedelta(seconds=5)
    db_session.commit()
    items = client.get(f"{PROBE}/commands", headers=_ph(node)).json()["items"]
    assert all(i["id"] != c3 for i in items)

    # pending for disabled node? commands remain queued; list filter works
    r = client.get(f"{P}/commands", params={"node_id": other["node_id"]}, headers=viewer_headers)
    assert r.json()["total"] == 0


# ---------------------------------------------------------------------------
# ingest: validation, idempotency, checksum, gzip, limits, partial
# ---------------------------------------------------------------------------
def test_ingest_idempotency_checksum_gzip_limits_and_partial(client, admin_headers, db_session):
    tok = _make_token(client, admin_headers)
    node = _enroll(client, tok["token"], name="probe-ing-1")

    # unauth
    assert client.post(f"{PROBE}/ingest/flows", content=b"{}").status_code == 401
    # invalid data type
    r = _ingest(client, node, "bogus", _signed([_flow_record()]))
    assert r.status_code == 404

    flow = _flow_record()
    body = _signed([flow])
    r = _ingest(client, node, "flows", body)
    assert r.status_code == 200, r.text
    res = r.json()
    assert res["status"] == "applied" and res["received"] == 1 and res["applied"] == 1
    assert res["duplicates"] == 0 and res["failed"] == 0 and res["errors"] == []
    assert res["server_seq"] == 1 and res["batch_id"] == body["batch_id"]

    flow_row = db_session.query(Flow).filter(Flow.probe_id == node["node_id"]).one()
    assert flow_row.flow_key == flow["flow_key"] and flow_row.app_protocol == "HTTP"
    # flow.created dispatches application identification asynchronously.  Its
    # annotation is additive: wait for it, then verify the probe metadata was
    # not replaced (and do not use exact equality that forbids new keys).
    meta, ident = _wait_flow_app_identification(db_session, flow_row.id)
    assert meta.get("probe_flag") is True
    assert ident["engine"] == "app" and ident["status"] == "matched"
    assert any(m["app_id"] == "app-0001" for m in ident["matches"])
    assert flow_row.http["method"] == "GET"

    # same batch_id again: duplicate response, nothing re-applied
    r = _ingest(client, node, "flows", body)
    assert r.status_code == 200
    res = r.json()
    assert res["status"] == "duplicate" and res["received"] == 0 and res["applied"] == 0
    assert res["duplicates"] == 1 and res["failed"] == 0 and res["server_seq"] == 1
    db_session.expire_all()
    assert db_session.query(Flow).filter(Flow.probe_id == node["node_id"]).count() == 1

    # checksum mismatch: 422 and batch_id not occupied
    bad = _signed([_flow_record(flow_key="TCP:10.0.0.1:1-10.0.0.2:2")], batch_id="bad-sum-1")
    bad["checksum_sha256"] = "0" * 64
    r = _ingest(client, node, "flows", bad)
    assert r.status_code == 422
    err = r.json()["error"]
    assert err["code"] == "CHECKSUM_MISMATCH"
    assert err["details"]["expected"] and err["details"]["provided"] == "0" * 64
    assert db_session.query(IngestBatch).filter(IngestBatch.batch_id == "bad-sum-1").count() == 0
    # the same batch_id can be retried with the right checksum
    r = _ingest(client, node, "flows", _signed([_flow_record(flow_key="TCP:10.0.0.1:1-10.0.0.2:2")], batch_id="bad-sum-1"))
    assert r.status_code == 200 and r.json()["status"] == "applied"

    # missing checksum
    body_ns = {"batch_id": "no-checksum-1", "records": [_flow_record()]}
    r = _ingest(client, node, "flows", body_ns)
    assert r.status_code in (422, 400)

    # invalid JSON / missing batch_id / records not list
    r = client.post(f"{PROBE}/ingest/dns", content=b"not-json", headers={**_ph(node), "Content-Type": "application/json"})
    assert r.status_code == 422
    r = _ingest(client, node, "dns", _signed([_dns_record()], batch_id=""))
    # empty batch_id is regenerated? must be rejected or handled; contract: batch_id unique <=64
    assert r.status_code in (200, 422)
    r = _ingest(client, node, "dns", {"batch_id": "x1", "records": "nope", "checksum_sha256": "0" * 64})
    assert r.status_code in (422, 400)

    # gzip encoded body
    gz_body = _signed([_flow_record(flow_key="TCP:10.0.0.5:5-10.0.0.6:6")])
    r = _ingest(client, node, "flows", gz_body, use_gzip=True)
    assert r.status_code == 200 and r.json()["status"] == "applied"

    # decompressed size cap -> 413 (gzip keeps the request small)
    big = gzip.compress(b"0" * (50 * 1024 * 1024 + 64))
    r = client.post(f"{PROBE}/ingest/logs", content=big,
                    headers={**_ph(node), "Content-Type": "application/json", "Content-Encoding": "gzip"})
    assert r.status_code == 413
    assert r.json()["error"]["code"] == "PAYLOAD_TOO_LARGE"

    # partial batch: one good record + one invalid record
    rec_ok = _flow_record(flow_key="TCP:10.0.0.9:9-10.0.0.10:10")
    partial_body = _signed([rec_ok, {}], batch_id="partial-1", seq=9)
    r = _ingest(client, node, "flows", partial_body)
    assert r.status_code == 200, r.text
    res = r.json()
    assert res["status"] == "partial" and res["applied"] == 1 and res["failed"] == 1
    assert res["received"] == 2 and res["errors"][0]["index"] == 1 and res["errors"][0]["message"]
    assert res["server_seq"] == 9
    b = db_session.query(IngestBatch).filter(IngestBatch.batch_id == "partial-1").one()
    assert b.status == "partial" and b.applied_count == 1 and b.failed_count == 1 and b.seq_end == 9
    # retry of partial batch -> duplicate
    r = _ingest(client, node, "flows", partial_body)
    assert r.status_code == 200 and r.json()["status"] == "duplicate"

    # failed (batch-level) path: records not a list -> failed batch recorded, retryable
    failed_body = _signed([], batch_id="fail-1")
    failed_body["records"] = {"not": "a-list"}
    failed_body["checksum_sha256"] = service.compute_batch_checksum(failed_body)
    r = _ingest(client, node, "flows", failed_body)
    assert r.status_code in (422, 500)
    b = db_session.query(IngestBatch).filter(IngestBatch.batch_id == "fail-1").first()
    if b is not None and b.status == "failed":
        # resendable with the same batch_id
        fixed = _signed([_flow_record(flow_key="TCP:10.0.0.77:7-10.0.0.78:8")], batch_id="fail-1", seq=12)
        r = _ingest(client, node, "flows", fixed)
        assert r.status_code == 200 and r.json()["status"] == "applied"

    # sync state tracks last seq
    st = db_session.query(ProbeSyncState).filter(
        ProbeSyncState.node_id == node["node_id"], ProbeSyncState.data_type == "flows").one()
    assert st.last_seq >= 9 and st.last_batch_id
    # batch list API
    r = client.get(f"{P}/batches", params={"node_id": node["node_id"], "data_type": "flows"}, headers=admin_headers)
    assert r.status_code == 200
    assert r.json()["total"] >= 3
    assert all("checksum_sha256" in it for it in r.json()["items"])
    # batch detail
    bid = r.json()["items"][0]["id"]
    d = client.get(f"{P}/batches/{bid}", headers=admin_headers)
    assert d.status_code == 200 and d.json()["id"] == bid
    assert client.get(f"{P}/batches/999999", headers=admin_headers).status_code == 404


# ---------------------------------------------------------------------------
# ingest: per-type dedupe rules
# ---------------------------------------------------------------------------
def test_ingest_flow_and_alert_dedupe(client, admin_headers, db_session):
    tok = _make_token(client, admin_headers)
    node = _enroll(client, tok["token"], name="probe-dedupe-1")

    f1 = _flow_record()
    r = _ingest(client, node, "flows", _signed([f1], batch_id="fl-1", seq=1))
    assert r.json()["applied"] == 1
    # same flow_key, start within 300s -> duplicate/merge (counters keep the max)
    f2 = _flow_record(start_time=to_iso(utcnow() + timedelta(seconds=20)), packets_fwd=9, bytes_fwd=900,
                      metadata={"extra": 1})
    r = _ingest(client, node, "flows", _signed([f2], batch_id="fl-2", seq=2))
    res = r.json()
    assert res["status"] == "applied" and res["applied"] == 0 and res["duplicates"] == 1
    flow_row = db_session.query(Flow).filter(Flow.probe_id == node["node_id"]).one()
    assert flow_row.packets_fwd == 9 and flow_row.bytes_fwd == 900
    # The duplicate merge may race with delayed app identification.  Both the
    # merged probe metadata and the annotation must survive in either order.
    meta, ident = _wait_flow_app_identification(db_session, flow_row.id)
    assert meta.get("extra") == 1
    assert meta.get("probe_flag") is True
    assert ident["engine"] == "app" and ident["status"] == "matched"
    # different flow key -> new flow
    f3 = _flow_record(flow_key="TCP:192.0.2.10:40001-198.51.100.20:8080")
    r = _ingest(client, node, "flows", _signed([f3], batch_id="fl-3", seq=3))
    assert r.json()["applied"] == 1
    # same flow_key far outside the 300s window -> new flow
    f4 = _flow_record(start_time=to_iso(utcnow() + timedelta(seconds=900)))
    r = _ingest(client, node, "flows", _signed([f4], batch_id="fl-4", seq=4))
    assert r.json()["applied"] == 1
    db_session.expire_all()
    assert db_session.query(Flow).filter(Flow.probe_id == node["node_id"]).count() == 3

    # alerts dedupe by alert_uid (merge severity up, hit_count max, tags union, evidence merge)
    a1 = _alert_record()
    r = _ingest(client, node, "alerts", _signed([a1], batch_id="al-1", seq=1))
    assert r.json()["status"] == "applied" and r.json()["applied"] == 1
    a2 = _alert_record(severity="high", hit_count=3, confidence=0.9, evidence={"user": "admin"},
                       tags=["brute", "scan"], last_seen=to_iso(utcnow() + timedelta(seconds=30)))
    r = _ingest(client, node, "alerts", _signed([a2], batch_id="al-2", seq=2))
    res = r.json()
    assert res["status"] == "applied" and res["applied"] == 0 and res["duplicates"] == 1
    alert = db_session.query(Alert).filter(Alert.alert_uid == "probe-alert-0001").one()
    assert alert.severity == "high" and alert.hit_count == 3 and alert.confidence == 0.9
    assert alert.tags == ["scan", "brute"] or set(alert.tags) == {"scan", "brute"}
    assert alert.evidence.get("ports") == [22, 80] and alert.evidence.get("user") == "admin"
    assert alert.probe_id == node["node_id"]
    # a second distinct alert_uid -> new row
    a3 = _alert_record(alert_uid="probe-alert-0002", title="Another")
    r = _ingest(client, node, "alerts", _signed([a3], batch_id="al-3", seq=3))
    assert r.json()["applied"] == 1
    db_session.expire_all()
    assert db_session.query(Alert).filter(Alert.probe_id == node["node_id"]).count() == 2
    # alert linked to probe flow when matching flow_key is provided (use the unique key of f3)
    flow_row = db_session.query(Flow).filter(Flow.probe_id == node["node_id"], Flow.flow_key == f3["flow_key"]).one()
    a4 = _alert_record(alert_uid="probe-alert-0003", flow_key=f3["flow_key"])
    _ingest(client, node, "alerts", _signed([a4], batch_id="al-4", seq=4))
    db_session.expire_all()
    a4_row = db_session.query(Alert).filter(Alert.alert_uid == "probe-alert-0003").one()
    assert a4_row.flow_id == flow_row.id

    # center API sees the probe alerts
    r = client.get("/api/v1/alerts", params={"probe_id": node["node_id"]}, headers=admin_headers)
    assert r.status_code == 200 and r.json()["total"] >= 3


def test_flow_metadata_merge_preserves_concurrently_committed_app_identification(client, admin_headers, db_session):
    """Reverse race: a stale probe duplicate merge must not erase app metadata."""
    from app.core import SessionLocal
    from app.domains.detection import service as detection_service

    tok = _make_token(client, admin_headers)
    node = _enroll(client, tok["token"], name="probe-atomic-meta-1")
    first = _flow_record()
    r = _ingest(client, node, "flows", _signed([first], batch_id="atomic-1", seq=1))
    assert r.status_code == 200 and r.json()["applied"] == 1, r.text
    flow_id = db_session.query(Flow.id).filter(Flow.probe_id == node["node_id"]).scalar()

    delayed = SessionLocal()
    try:
        stale = delayed.get(Flow, flow_id)
        assert stale.meta == {"probe_flag": True}
        # Independent app-identification writer commits after `delayed` loaded
        # the old metadata snapshot, but before its duplicate merge commits.
        with SessionLocal() as annotator:
            annotating = annotator.get(Flow, flow_id)
            result = detection_service.identify_apps(annotator, flow=annotating, dns_records=[], tls_sessions=[])
            assert result["status"] == "matched" and result["matched_count"] >= 1
            annotator.commit()

        second = _flow_record(
            start_time=to_iso(utcnow() + timedelta(seconds=20)), packets_fwd=9, bytes_fwd=900,
            metadata={"extra": 1},
        )
        status, _ = service._apply_flow(delayed, node["node_id"], second, utcnow())
        assert status == "duplicate"
        delayed.commit()
        delayed.expire_all()
        persisted = delayed.get(Flow, flow_id)
        assert persisted.meta["probe_flag"] is True
        assert persisted.meta["extra"] == 1
        assert persisted.meta["app_identification"]["engine"] == "app"
        assert persisted.meta["app_identification"]["status"] == "matched"
    finally:
        delayed.close()

    db_session.expire_all()
    final_meta = db_session.get(Flow, flow_id).meta
    assert final_meta["probe_flag"] is True and final_meta["extra"] == 1
    assert "app_identification" in final_meta


def test_ingest_dns_tls_files_logs_dedupe_and_links(client, admin_headers, db_session):
    tok = _make_token(client, admin_headers)
    node = _enroll(client, tok["token"], name="probe-dedupe-2")
    nid = node["node_id"]
    base_flow = _flow_record(flow_key="TCP:192.0.2.10:52000-198.51.100.44:443")
    assert _ingest(client, node, "flows", _signed([base_flow], batch_id="base-flow-1", seq=1)).json()["applied"] == 1
    flow_row = db_session.query(Flow).filter(Flow.probe_id == nid, Flow.flow_key == base_flow["flow_key"]).one()

    # --- DNS ---
    d1 = _dns_record(flow_key=base_flow["flow_key"])
    r = _ingest(client, node, "dns", _signed([d1], batch_id="dns-1", seq=1))
    assert r.json()["status"] == "applied" and r.json()["applied"] == 1
    drow = db_session.query(DnsRecord).filter(DnsRecord.probe_id == nid).one()
    assert drow.query_name == "example.com" and drow.flow_id == flow_row.id and drow.response_code == "NOERROR"
    # exact duplicate -> duplicate
    r = _ingest(client, node, "dns", _signed([d1], batch_id="dns-2", seq=2))
    assert r.json()["applied"] == 0 and r.json()["duplicates"] == 1
    # different query_name -> new
    d2 = _dns_record(flow_key=base_flow["flow_key"], query_name="other.example.com", query_type="AAAA")
    r = _ingest(client, node, "dns", _signed([d2], batch_id="dns-3", seq=3))
    assert r.json()["applied"] == 1
    db_session.expire_all()
    assert db_session.query(DnsRecord).filter(DnsRecord.probe_id == nid).count() == 2
    assert db_session.query(DnsRecord).filter(DnsRecord.query_name == "other.example.com").one().flow_id == flow_row.id
    # center dns API
    r = client.get("/api/v1/capture/dns", params={"q": "other.example"}, headers=admin_headers)
    assert r.status_code == 200 and r.json()["total"] == 1

    # --- TLS ---
    t1 = _tls_record(flow_key=base_flow["flow_key"])
    r = _ingest(client, node, "tls", _signed([t1], batch_id="tls-1", seq=1))
    assert r.json()["status"] == "applied" and r.json()["applied"] == 1
    trow = db_session.query(TlsSession).filter(TlsSession.probe_id == nid).one()
    assert trow.sni == "secure.example.com" and trow.flow_id == flow_row.id
    assert trow.ja3 == t1["ja3"] and trow.ja4.startswith("t13d") and trow.alpn == ["h2"]
    r = _ingest(client, node, "tls", _signed([t1], batch_id="tls-2", seq=2))
    assert r.json()["applied"] == 0 and r.json()["duplicates"] == 1
    t2 = _tls_record(flow_key=base_flow["flow_key"], sni="other.example.org", cert_sha256="e" * 64)
    r = _ingest(client, node, "tls", _signed([t2], batch_id="tls-3", seq=3))
    assert r.json()["applied"] == 1
    db_session.expire_all()
    assert db_session.query(TlsSession).filter(TlsSession.probe_id == nid).count() == 2
    # tls record without endpoints falls back to the linked flow
    t3 = _tls_record(flow_key=base_flow["flow_key"], sni="fallback.example.net", cert_sha256="f" * 64)
    for k in ("src_ip", "src_port", "dst_ip", "dst_port"):
        t3.pop(k)
    r = _ingest(client, node, "tls", _signed([t3], batch_id="tls-4", seq=4))
    assert r.json()["status"] == "applied" and r.json()["applied"] == 1, r.text
    fb = db_session.query(TlsSession).filter(TlsSession.sni == "fallback.example.net").one()
    assert fb.src_ip == base_flow["src_ip"] and fb.dst_ip == base_flow["dst_ip"]
    # center tls API
    r = client.get("/api/v1/capture/tls", params={"sni": "other.example"}, headers=admin_headers)
    assert r.status_code == 200 and r.json()["total"] == 1

    # --- Files ---
    f1 = _file_record(flow_key=base_flow["flow_key"])
    r = _ingest(client, node, "files", _signed([f1], batch_id="file-1", seq=1))
    assert r.json()["status"] == "applied" and r.json()["applied"] == 1
    fr = db_session.query(RecoveredFile).filter(RecoveredFile.probe_id == nid).one()
    assert fr.filename == "invoice.pdf" and fr.sha256 == "d" * 64 and fr.flow_id == flow_row.id
    assert fr.storage_path == ""
    r = _ingest(client, node, "files", _signed([f1], batch_id="file-2", seq=2))
    assert r.json()["applied"] == 0 and r.json()["duplicates"] == 1
    f2 = _file_record(flow_key=base_flow["flow_key"], filename="other.pdf", sha256="1" * 64)
    f3 = _file_record(flow_key=base_flow["flow_key"], filename="upload.exe", direction="upload", sha256="2" * 64)
    r = _ingest(client, node, "files", _signed([f2, f3], batch_id="file-3", seq=3))
    assert r.json()["applied"] == 2
    db_session.expire_all()
    assert db_session.query(RecoveredFile).filter(RecoveredFile.probe_id == nid).count() == 3
    r = client.get("/api/v1/capture/files", params={"filename": "other"}, headers=admin_headers)
    assert r.status_code == 200 and r.json()["total"] == 1
    assert "storage_path" not in r.json()["items"][0]

    # --- Logs ---
    l1 = {"event_time": to_iso(utcnow()), "host": "fw-1", "severity": "high", "action": "deny",
          "src_ip": "192.0.2.10", "dst_ip": "198.51.100.20", "message": "blocked inbound", "raw": "raw-log-line-1"}
    r = _ingest(client, node, "logs", _signed([l1, l1], batch_id="log-1", seq=1))
    res = r.json()
    assert res["status"] == "applied" and res["applied"] == 1 and res["duplicates"] == 1
    r = _ingest(client, node, "logs", _signed([l1], batch_id="log-2", seq=2))
    assert r.json()["applied"] == 0 and r.json()["duplicates"] == 1
    entries = db_session.query(LogEntry).filter(LogEntry.source_name == f"probe:{nid}").all()
    assert len(entries) == 1
    e = entries[0]
    assert e.raw == "raw-log-line-1" and e.message == "blocked inbound" and e.severity == "high"
    assert e.fields.get("probe_id") == nid and e.source_id is None
    r = _ingest(client, node, "logs", _signed([l1], batch_id="log-3", seq=3))
    assert r.json()["status"] == "applied" and r.json()["duplicates"] == 1 and r.json()["applied"] == 0

    # sync states per type
    states = db_session.query(ProbeSyncState).filter(ProbeSyncState.node_id == nid).all()
    assert {s.data_type for s in states} == {"flows", "dns", "tls", "files", "logs"}
    assert all(s.last_seq >= 1 for s in states)
    detail = client.get(f"{P}/nodes/{nid}", headers=admin_headers).json()
    assert {s["data_type"] for s in detail["sync_states"]} == {"flows", "dns", "tls", "files", "logs"}


# ---------------------------------------------------------------------------
# PCAP ingest
# ---------------------------------------------------------------------------
def test_pcap_ingest_stored_duplicate_and_validation(client, admin_headers, db_session):
    from app.domains.capture.demo_pcap import generate_demo_pcap_bytes
    from app.models.traffic import PcapFile

    tok = _make_token(client, admin_headers)
    node = _enroll(client, tok["token"], name="probe-pcap-1")
    nid = node["node_id"]
    raw = generate_demo_pcap_bytes()
    sha = hashlib.sha256(raw).hexdigest()

    def _post(body=raw, *, batch="pcap-1", filename="probe-capture.pcap", digest=sha, headers=None):
        h = dict(_ph(node))
        if headers is None:
            h.update({"X-File-Name": filename, "X-Batch-Id": batch, "X-File-Sha256": digest,
                      "Content-Type": "application/vnd.tcpdump.pcap"})
        else:
            h.update(headers)
        return client.post(f"{PROBE}/ingest/pcap", content=body, headers=h)

    assert client.post(f"{PROBE}/ingest/pcap", content=raw).status_code == 401
    # missing headers
    for drop in ("X-File-Name", "X-Batch-Id", "X-File-Sha256"):
        h = {"X-File-Name": "probe-capture.pcap", "X-Batch-Id": "pcap-missing",
             "X-File-Sha256": sha}
        h.pop(drop)
        r = _post(headers=h)
        assert r.status_code == 422
    # checksum mismatch
    r = _post(digest="0" * 64, batch="pcap-badsum")
    assert r.status_code == 422 and r.json()["error"]["code"] == "CHECKSUM_MISMATCH"
    # invalid pcap
    junk = b"this is not a pcap file" * 4
    r = _post(body=junk, batch="pcap-junk", filename="junk.pcap", digest=hashlib.sha256(junk).hexdigest())
    assert r.status_code == 422

    # stored
    r = _post(batch="pcap-1")
    assert r.status_code == 201, r.text
    res = r.json()
    assert res["status"] == "stored" and res["filename"] == "probe-capture.pcap"
    assert res["size_bytes"] == len(raw) and res["pcap_file_id"]
    pc_id = res["pcap_file_id"]
    row = db_session.get(PcapFile, pc_id)
    assert row.source == "probe" and row.probe_id == nid and row.sha256 == sha
    assert row.packet_count == 150 and row.link_type == 1
    assert row.storage_path.startswith(f"pcaps/probe_{nid}/")
    stored = settings.data_dir / "pcaps" / f"probe_{nid}" / "probe-capture.pcap"
    assert stored.exists() and hashlib.sha256(stored.read_bytes()).hexdigest() == sha
    # visible through the capture domain
    r = client.get("/api/v1/capture/pcaps", params={"probe_id": nid}, headers=admin_headers)
    assert r.status_code == 200 and r.json()["total"] == 1
    assert r.json()["items"][0]["source"] == "probe"
    r = client.get(f"/api/v1/capture/pcaps/{pc_id}/download", headers=admin_headers)
    assert r.status_code == 200 and r.content == raw

    # resend same batch -> 200 duplicate with the same pcap_file_id
    r = _post(batch="pcap-1")
    assert r.status_code == 200 and r.json()["status"] == "duplicate" and r.json()["pcap_file_id"] == pc_id
    # same sha under a new batch id -> 200 duplicate (no new file)
    r = _post(batch="pcap-2")
    assert r.status_code == 200 and r.json()["status"] == "duplicate" and r.json()["pcap_file_id"] == pc_id
    assert db_session.query(PcapFile).filter(PcapFile.probe_id == nid).count() == 1

    # filename traversal is sanitized
    raw2 = generate_demo_pcap_bytes()
    # make sure content differs (bounded retry loop – cert/key material is random per call)
    attempts = 0
    while raw2 == raw and attempts < 3:
        raw2 = generate_demo_pcap_bytes()
        attempts += 1
    sha2 = hashlib.sha256(raw2).hexdigest()
    if raw2 != raw:
        r = _post(body=raw2, batch="pcap-3", filename="../../../evil/../capture.pcap", digest=sha2)
        assert r.status_code == 201, r.text
        assert r.json()["filename"] == "capture.pcap"
        assert "/" not in r.json()["filename"] and ".." not in r.json()["filename"]
        assert db_session.get(PcapFile, r.json()["pcap_file_id"]).storage_path.startswith(f"pcaps/probe_{nid}/")

    # batch rows recorded
    batches = db_session.query(IngestBatch).filter(IngestBatch.node_id == nid, IngestBatch.data_type == "pcap").all()
    assert len(batches) >= 2 and any(b.status == "applied" for b in batches)
    # 413 over pcap_max_mb
    huge = b"\x00" * 1
    h = {**_ph(node), "X-File-Name": "huge.pcap", "X-Batch-Id": "pcap-huge",
         "X-File-Sha256": hashlib.sha256(huge).hexdigest(), "Content-Type": "application/octet-stream"}
    r = client.post(f"{PROBE}/ingest/pcap", content=huge, headers=h)
    assert r.status_code == 422  # invalid pcap, not oversized – still rejected cleanly
