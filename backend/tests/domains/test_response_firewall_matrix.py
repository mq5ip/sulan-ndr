"""Firewall vendor verification matrix and local protocol-level loopback tests.

These are loopback protocol stubs, not real firewall hardware. They prove that
our adapters render requests, authenticate, judge responses, roll back and
audit consistently; they never set verified_on_device=True.
"""
from __future__ import annotations

import base64
import json
import socket
import threading
import time
import uuid
import xml.etree.ElementTree as ET
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit

import paramiko
import pytest
from sqlalchemy import select

from app.core import ValidationAppError, update_settings
from app.core import settings as core_settings
from app.core.db import SessionLocal
from app.domains.response import adapters as resp_adapters
from app.domains.response import service as response_service
from app.domains.response.vendors import (
    ALL_ACTIONS, default_mapping, get_preset, verification_matrix,
)
from app.models.auth import AuditLog
from app.models.response import FirewallDevice

API = "/api/v1/response"
NON_REAL = "protocol_level_only"


# ---------------------------------------------------------------------------
# Loopback HTTP protocol stub with per-vendor blacklist/isolation state
# ---------------------------------------------------------------------------
class _ProtocolHandler(BaseHTTPRequestHandler):
    state = set()
    requests = []

    @classmethod
    def _transition(cls, rec):
        path = urlsplit(rec["path"]).path
        method = rec["method"]
        segments = [part for part in path.split("/") if part]
        body = rec.get("json")
        if not isinstance(body, dict):
            body = {}
        if method == "GET" and path.endswith("/status"):
            return 200, {"code": 0, "msg": "ok"}
        if method == "DELETE" and "blacklist" in segments:
            i = segments.index("blacklist")
            dim = segments[i + 1]
            target = unquote("/".join(segments[i + 2:]))
            if (dim, target) in cls.state:
                cls.state.discard((dim, target))
                return 200, {"code": 0, "msg": "unblocked"}
            return 404, {"code": 404, "message": "not found"}
        if method == "POST" and "blacklist" in segments:
            i = segments.index("blacklist")
            dim = segments[i + 1]
            if len(segments) > i + 2 and segments[i + 2] == "remove":
                if body.get("action") != "unblock" or not isinstance(body.get(dim), str):
                    return 400, {"code": 400, "message": "bad remove request"}
                cls.state.discard((dim, body[dim]))
                return 200, {"code": 0, "msg": "unblocked"}
            if len(segments) == i + 2:
                if body.get("action") != "block" or not isinstance(body.get(dim), str):
                    return 400, {"code": 400, "message": "bad block request"}
                cls.state.add((dim, body[dim]))
                return 200, {"code": 0, "msg": "blocked"}
        if method == "POST" and path.endswith("/session/block"):
            if not isinstance(body.get("session"), str):
                return 400, {"code": 400}
            cls.state.add(("session", body["session"]))
            return 200, {"code": 0}
        if method == "POST" and path.endswith("/host/isolate"):
            if not isinstance(body.get("host"), str):
                return 400, {"code": 400}
            cls.state.add(("host", body["host"]))
            return 200, {"code": 0}
        if method == "POST" and path.endswith("/host/restore"):
            cls.state.discard(("host", body.get("host")))
            return 200, {"code": 0}
        # Generic webhook preset: the action and target are in the JSON body.
        if method == "POST" and body.get("action") == "test":
            return 200, {"code": 0, "msg": "ok"}
        if method == "POST":
            action = body.get("action")
            if isinstance(action, str):
                ttype, target = body.get("target_type"), body.get("target")
                if not isinstance(target, str):
                    return 400, {"code": 400, "message": "missing target"}
                if action.startswith("block_"):
                    cls.state.add((ttype, target))
                    return 200, {"code": 0}
                if action.startswith("unblock_"):
                    cls.state.discard((ttype, target))
                    return 200, {"code": 0}
                if action == "isolate_host":
                    cls.state.add(("host", target))
                    return 200, {"code": 0}
                if action == "restore_host":
                    cls.state.discard(("host", target))
                    return 200, {"code": 0}
        return 400, {"code": 400, "message": "unsupported request"}

    def _handle(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        try:
            parsed = json.loads(raw) if raw else None
        except Exception:
            parsed = None
        rec = {
            "method": self.command, "path": self.path,
            "body": raw.decode("utf-8", "replace"), "json": parsed,
            "headers": {k.lower(): v for k, v in self.headers.items()},
        }
        type(self).requests.append(rec)
        code, payload = type(self)._transition(rec)
        data = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = do_PUT = do_DELETE = _handle

    def log_message(self, *args):
        pass


@pytest.fixture()
def http_lab():
    handler = type("LabHTTPHandler", (_ProtocolHandler,), {"state": set(), "requests": []})
    srv = HTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        yield srv, handler
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=3)


@pytest.fixture()
def live_enabled(monkeypatch):
    monkeypatch.setenv("NDR_RESPONSE_LIVE_ENABLED", "true")
    monkeypatch.setattr(core_settings, "response_live_enabled", True)
    db = SessionLocal()
    try:
        update_settings(db, [("response.live_enabled", True)])
        db.commit()
    finally:
        db.close()
    yield


def _audit_rows(resource_id):
    db = SessionLocal()
    try:
        rows = db.scalars(
            select(AuditLog).where(AuditLog.resource_id == str(resource_id)).order_by(AuditLog.id.asc())
        ).all()
        return [(row.action, row.outcome, row.detail or {}) for row in rows]
    finally:
        db.close()


def _direct_device(vendor, adapter_type, base):
    return FirewallDevice(
        name="matrix-" + vendor, vendor=vendor, adapter_type=adapter_type,
        mode="live", is_simulated=False, base_url=base,
        username="api-user", password="api-pass", api_key="api-key",
        verify_tls=True, timeout_seconds=5, field_mapping=default_mapping(vendor),
        command_templates={}, enabled=True,
    )


# Each tuple: (block action, compensation action, target type, target).
# block_session intentionally has no compensation action in the product.
_PAIRS = [
    ("block_ip", "unblock_ip", "ip", "203.0.113.11"),
    ("block_domain", "unblock_domain", "domain", "blocked.example.test"),
    ("block_url", "unblock_url", "url", "https://blocked.example.test/a?x=1"),
    ("block_session", None, "session", "sess-ndr-001"),
    ("isolate_host", "restore_host", "host", "198.51.100.24"),
]


# ---------------------------------------------------------------------------
# Matrix and default preset loopback coverage
# ---------------------------------------------------------------------------
def test_verification_matrix_is_truthful(client, viewer_headers):
    r = client.get(API + "/vendors/verification-matrix", headers=viewer_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["total"] == len(body["items"]) == 11
    assert sum(body["counts"].values()) == 11
    assert body["real_device_verified_count"] == 0
    assert body["counts"]["real_device_verified"] == 0
    assert body["counts"][NON_REAL] == 11
    assert set(body["status_labels"]) >= {"real_device_verified", NON_REAL, "template_only", "unverified"}
    assert body["disclaimer"]
    for item in body["items"]:
        assert item["verification_status"] == NON_REAL
        assert "非真机" in item["status_label"]
        assert item["verified_on_device"] is False
        assert item["evidence_ref"].endswith("::test_default_preset_http_protocol_loops")
        assert item["scope"] and item["docs_url"] is None
        assert item["supported_actions"]


def test_default_preset_http_protocol_loops(http_lab, monkeypatch):
    srv, handler = http_lab
    base = f"http://127.0.0.1:{srv.server_port}"
    monkeypatch.setattr(resp_adapters, "check_outbound_url", lambda *a, **kw: None)
    expected_basic = "Basic " + base64.b64encode(b"api-user:api-pass").decode()
    for vendor in [v["vendor"] for v in verification_matrix()["items"]]:
        preset = get_preset(vendor)
        supported = set(preset["supported_actions"])
        handler.requests.clear()
        handler.state.clear()
        adapter = resp_adapters.build_adapter(
            _direct_device(vendor, preset["adapter_type"], base)
        )
        ping = adapter.test()
        assert ping["ok"] is True, (vendor, ping)
        for block_action, reverse, target_type, target in _PAIRS:
            if block_action not in supported:
                continue
            res = adapter.execute(block_action, target_type, target, {"ttl": 120})
            assert res["ok"] is True, (vendor, block_action, res)
            assert res["status_code"] == 200
            assert len(res["attempts"]) == 1 and res["attempts"][0]["ok"] is True
            assert (target_type, target) in handler.state, (vendor, block_action)
            headers = res["request"]["headers"]
            assert headers["Authorization"] == "***"
            assert headers["X-API-Key"] == "***"
            if reverse is not None:
                out = adapter.execute(reverse, target_type, target, {"ttl": 120})
                assert out["ok"] is True, (vendor, reverse, out)
                assert len(out["attempts"]) == 1
                assert (target_type, target) not in handler.state, (vendor, reverse)
                spec = default_mapping(vendor).get(reverse) if preset["adapter_type"] == "rest" else {}
                if isinstance(spec, dict) and spec.get("method") == "DELETE":
                    # Already-absent blacklist entries are idempotent success for DELETE vendors.
                    again = adapter.execute(reverse, target_type, target, {})
                    assert again["ok"] is True and again["status_code"] == 404, (vendor, reverse, again)
        assert handler.requests, vendor
        for req in handler.requests:
            assert req["headers"]["authorization"] == expected_basic
            assert req["headers"]["x-api-key"] == "api-key"
            if vendor in {"huawei_usg", "sangfor_af", "qianxin", "hillstone", "h3c", "dbappsecurity"}:
                assert req["headers"]["x-ndr-integration"] == "sulan-ndr"
        # block_session has no reverse; clear the in-memory stub before the next vendor.
        handler.state.clear()


# ---------------------------------------------------------------------------
# Service-level live approval -> block -> rollback -> audit for all presets
# ---------------------------------------------------------------------------
def test_live_approval_rollback_audit_all_presets(
    http_lab, client, admin_headers, analyst_headers, live_enabled, monkeypatch
):
    srv, handler = http_lab
    base = f"http://127.0.0.1:{srv.server_port}"
    monkeypatch.setattr(response_service, "_core_validate_outbound_url", lambda *a, **kw: None)
    monkeypatch.setattr(resp_adapters, "check_outbound_url", lambda *a, **kw: None)
    vendors = [item["vendor"] for item in verification_matrix()["items"]]
    for idx, vendor in enumerate(vendors):
        handler.requests.clear()
        handler.state.clear()
        preset = get_preset(vendor)
        r = client.post(API + "/firewalls", headers=admin_headers, json={
            "name": "live-" + vendor + "-" + uuid.uuid4().hex[:5],
            "vendor": vendor, "adapter_type": preset["adapter_type"], "mode": "live",
            "base_url": base, "username": "api-user", "password": "api-pass",
            "api_key": "api-key", "verify_tls": True, "timeout_seconds": 5,
        })
        assert r.status_code == 201, r.text
        device = r.json()
        assert device["is_simulated"] is False

        r = client.post(f"{API}/firewalls/{device['id']}/test", headers=admin_headers)
        assert r.status_code == 200, r.text
        tested = r.json()
        assert tested["ok"] is True and tested["status"] == "ok" and tested["simulated"] is False

        target = f"203.0.113.{idx + 20}"
        r = client.post(API + "/actions", headers=analyst_headers, json={
            "action_type": "block_ip", "target_value": target,
            "firewall_device_id": device["id"], "reason": "local protocol matrix",
        })
        assert r.status_code == 201, r.text
        action = r.json()
        assert action["status"] == "pending_approval"
        assert action["is_simulated"] is False and action["approval_status"] == "pending"
        assert ("ip", target) not in handler.state

        r = client.post(f"{API}/actions/{action['id']}/approve", json={}, headers=admin_headers)
        assert r.status_code == 200, r.text
        done = r.json()
        assert done["status"] == "success", (vendor, done)
        assert done["result"]["executed"] is True and done["result"]["simulated"] is False
        assert len(done["result"]["attempts"]) == 1
        assert done["logs"][-1]["status"] == "success"
        assert len(done["logs"][-1]["response"]["attempts"]) == 1
        assert ("ip", target) in handler.state
        executes = [x for x in _audit_rows(action["id"]) if x[0] == "response.action.execute"]
        assert executes[-1][1] == "success" and executes[-1][2].get("attempts") == 1

        r = client.post(f"{API}/actions/{action['id']}/rollback", headers=admin_headers)
        assert r.status_code == 201, r.text
        comp = r.json()["action"]
        assert comp["action_type"] == "unblock_ip" and comp["rollback_of_id"] == action["id"]
        assert comp["status"] == "pending_approval" and comp["is_simulated"] is False
        assert ("ip", target) in handler.state
        r = client.post(f"{API}/actions/{comp['id']}/approve", json={}, headers=admin_headers)
        assert r.status_code == 200, r.text
        compensated = r.json()
        assert compensated["status"] == "success"
        assert len(compensated["result"]["attempts"]) == 1
        assert ("ip", target) not in handler.state
        orig = client.get(f"{API}/actions/{action['id']}", headers=admin_headers).json()
        assert orig["status"] == "rolled_back"
        actions = [x[0] + ":" + x[1] for x in _audit_rows(action["id"])]
        assert "response.action.rollback:success" in actions
        assert "response.action.rolled_back:success" in actions
        comp_execs = [x for x in _audit_rows(comp["id"]) if x[0] == "response.action.execute"]
        assert comp_execs[-1][1] == "success" and comp_execs[-1][2].get("attempts") == 1
        r = client.post(f"{API}/actions/{action['id']}/rollback", headers=admin_headers)
        assert r.status_code == 409


# ---------------------------------------------------------------------------
# Bounded retries: real call attempts are recorded, business failures are not retried
# ---------------------------------------------------------------------------
class _ScriptedHttp:
    def __init__(self, script):
        self.script = list(script)
        self.calls = []

    def __call__(self, method, url, *, headers=None, json_body=None, data=None, timeout=10.0, verify=True):
        index = len(self.calls)
        self.calls.append({
            "method": method, "url": url, "headers": dict(headers or {}),
            "json": json_body, "data": data, "timeout": timeout, "verify": verify,
        })
        if index >= len(self.script):
            raise AssertionError("unexpected HTTP call beyond scripted responses")
        item = self.script[index]
        if isinstance(item, BaseException):
            raise item
        return resp_adapters.HttpResult(item.status_code, item.text)


def _retry_device(mapping):
    return FirewallDevice(
        name="retry-rest", vendor="huawei_usg", adapter_type="rest", mode="live", is_simulated=False,
        base_url="https://93.184.216.34", username="api-user", password="api-pass", api_key="api-key",
        verify_tls=True, timeout_seconds=5, field_mapping=mapping, command_templates={}, enabled=True,
    )


def test_http_retry_policy_success_failure_and_no_business_retry(monkeypatch):
    slept = []
    monkeypatch.setattr(resp_adapters.time, "sleep", lambda seconds: slept.append(seconds))
    mapping = {"block_ip": {
        "method": "POST", "path": "/block", "body_template": {"ip": "{{ip}}"},
        "success_field": "code", "success_value": 0,
        "retry": {"max_attempts": 3, "backoff_ms": 25},
    }}
    adapter = resp_adapters.build_adapter(_retry_device(mapping))
    http = _ScriptedHttp([
        resp_adapters.HttpResult(503, "unavailable"), resp_adapters.HttpResult(503, "unavailable"),
        resp_adapters.HttpResult(200, '{"code": 0}'),
    ])
    monkeypatch.setattr(resp_adapters, "http_request", http)
    res = adapter.execute("block_ip", "ip", "203.0.113.40", {})
    assert res["ok"] is True and len(http.calls) == 3
    assert [a["status_code"] for a in res["attempts"]] == [503, 503, 200]
    assert slept == [0.025, 0.025]

    mapping["block_ip"]["retry"] = {"max_attempts": 2, "backoff_ms": 0}
    adapter = resp_adapters.build_adapter(_retry_device(mapping))
    http = _ScriptedHttp([
        resp_adapters.HttpResult(503, "unavailable"), resp_adapters.HttpResult(503, "unavailable"),
        resp_adapters.HttpResult(200, '{"code": 0}'),
    ])
    monkeypatch.setattr(resp_adapters, "http_request", http)
    res = adapter.execute("block_ip", "ip", "203.0.113.41", {})
    assert res["ok"] is False and len(http.calls) == 2 and len(res["attempts"]) == 2

    # HTTP 200 with a failed business code is not a retryable transport/status error.
    http = _ScriptedHttp([
        resp_adapters.HttpResult(200, '{"code": 1}'), resp_adapters.HttpResult(200, '{"code": 0}'),
    ])
    monkeypatch.setattr(resp_adapters, "http_request", http)
    res = adapter.execute("block_ip", "ip", "203.0.113.42", {})
    assert res["ok"] is False and len(http.calls) == 1 and len(res["attempts"]) == 1

    # Only the explicitly configured status list is retried.
    m500 = {"block_ip": dict(mapping["block_ip"], retry={
        "max_attempts": 3, "backoff_ms": 0, "retry_statuses": [503],
    })}
    http = _ScriptedHttp([
        resp_adapters.HttpResult(500, "oops"), resp_adapters.HttpResult(200, '{"code": 0}'),
    ])
    monkeypatch.setattr(resp_adapters, "http_request", http)
    res = resp_adapters.build_adapter(_retry_device(m500)).execute("block_ip", "ip", "203.0.113.43", {})
    assert res["ok"] is False and len(http.calls) == 1

    # Transport exceptions are retried, and the error evidence is kept.
    http = _ScriptedHttp([OSError("temporary down"), resp_adapters.HttpResult(200, '{"code": 0}')])
    monkeypatch.setattr(resp_adapters, "http_request", http)
    res = adapter.execute("block_ip", "ip", "203.0.113.44", {})
    assert res["ok"] is True and len(http.calls) == 2
    assert "temporary down" in res["attempts"][0]["error"]

    # Validation (for example SSRF policy) is deterministic: never retried.
    http = _ScriptedHttp([ValidationAppError("blocked by policy"), resp_adapters.HttpResult(200, '{"code": 0}')])
    monkeypatch.setattr(resp_adapters, "http_request", http)
    with pytest.raises(resp_adapters.AdapterError) as exc:
        adapter.execute("block_ip", "ip", "203.0.113.45", {})
    assert len(http.calls) == 1 and len(exc.value.attempts) == 1


def test_live_retry_attempt_evidence_audit_manual_retry(
    client, admin_headers, analyst_headers, live_enabled, monkeypatch
):
    monkeypatch.setattr(response_service, "_core_validate_outbound_url", lambda *a, **kw: None)
    mapping = {"block_ip": {
        "method": "POST", "path": "/block", "body_template": {"ip": "{{ip}}"},
        "success_field": "code", "success_value": 0,
        "retry": {"max_attempts": 2, "backoff_ms": 0},
    }}
    http = _ScriptedHttp([
        resp_adapters.HttpResult(503, "unavailable"), resp_adapters.HttpResult(200, '{"code": 0}'),
        resp_adapters.HttpResult(503, "unavailable"), resp_adapters.HttpResult(503, "unavailable"),
    ])
    monkeypatch.setattr(resp_adapters, "http_request", http)
    r = client.post(API + "/firewalls", headers=admin_headers, json={
        "name": "live-retry", "vendor": "huawei_usg", "adapter_type": "rest", "mode": "live",
        "base_url": "https://93.184.216.34", "username": "api-user", "password": "api-pass",
        "api_key": "api-key", "verify_tls": True, "timeout_seconds": 5, "field_mapping": mapping,
    })
    assert r.status_code == 201, r.text
    device = r.json()

    def create(target):
        response = client.post(API + "/actions", headers=analyst_headers, json={
            "action_type": "block_ip", "target_value": target, "firewall_device_id": device["id"],
        })
        assert response.status_code == 201, response.text
        return response.json()

    a1 = create("203.0.113.90")
    assert len(http.calls) == 0
    r = client.post(f"{API}/actions/{a1['id']}/approve", json={}, headers=admin_headers)
    assert r.status_code == 200, r.text
    done = r.json()
    assert done["status"] == "success" and len(http.calls) == 2
    assert [a["status_code"] for a in done["result"]["attempts"]] == [503, 200]
    assert done["logs"][-1]["response"]["attempts"] == done["result"]["attempts"]
    executes = [x for x in _audit_rows(a1["id"]) if x[0] == "response.action.execute"]
    assert executes[-1][2].get("attempts") == 2

    a2 = create("203.0.113.91")
    r = client.post(f"{API}/actions/{a2['id']}/approve", json={}, headers=admin_headers)
    assert r.status_code == 200, r.text
    failed = r.json()
    assert failed["status"] == "failed" and len(http.calls) == 4
    assert [a["status_code"] for a in failed["result"]["attempts"]] == [503, 503]
    assert len(failed["logs"][-1]["response"]["attempts"]) == 2
    assert failed["error_message"]

    http.script.append(resp_adapters.HttpResult(200, '{"code": 0}'))
    r = client.post(f"{API}/actions/{a2['id']}/retry", json={}, headers=admin_headers)
    assert r.status_code == 200, r.text
    retried = r.json()
    assert retried["status"] == "success" and retried["retry_count"] == 1
    assert [a["status_code"] for a in retried["result"]["attempts"]] == [200]
    actions = [x[0] + ":" + x[1] for x in _audit_rows(a2["id"])]
    assert "response.action.retry:success" in actions
    final_execs = [x for x in _audit_rows(a2["id"]) if x[0] == "response.action.execute"]
    assert final_execs[-1][2].get("attempts") == 1


# ---------------------------------------------------------------------------
# Real local paramiko SSH server implementing NETCONF base:1.0 (loopback only)
# ---------------------------------------------------------------------------
NETCONF_NS = "urn:ietf:params:xml:ns:netconf:base:1.0"
EOM = "]]>]]>"
NC_TEMPLATES = {
    "test": {"rpc": "<get/>"},
    "block_ip": {"rpc": (
        '<edit-config><target><candidate/></target><config><ndr-block>'
        '<ip>{{ip}}</ip><ttl>{{ttl}}</ttl></ndr-block></config></edit-config>'
    )},
    "unblock_ip": {"rpc": (
        '<edit-config><target><candidate/></target><config><ndr-unblock>'
        '<ip>{{ip}}</ip></ndr-unblock></config></edit-config>'
    )},
}


class _ConnectionClosed(Exception):
    pass


def _recv_eom(channel, buffer, timeout=8.0):
    """Read one NETCONF EOM frame while retaining bytes of the next frame.

    The client can send its hello and first RPC back-to-back. A stateless
    recv() would discard the second frame when both arrive in one chunk.
    """
    channel.settimeout(timeout)
    while EOM.encode() not in buffer[0]:
        chunk = channel.recv(4096)
        if not chunk:
            if not buffer[0]:
                raise _ConnectionClosed()
            break
        buffer[0] += chunk
    assert EOM.encode() in buffer[0], "client message missing EOM"
    message, buffer[0] = buffer[0].split(EOM.encode(), 1)
    return message


def _local(tag):
    return str(tag).rsplit("}", 1)[-1]


class _NetconfInterface(paramiko.ServerInterface):
    def __init__(self, username, password, subsystem_event, stats):
        self.username = username
        self.password = password
        self.subsystem_event = subsystem_event
        self.stats = stats
        self.subsystems = []

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_SUCCEEDED if kind == "session" else paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_auth_password(self, username, password):
        self.stats["auth_attempts"] += 1
        if username == self.username and password == self.password:
            self.stats["auth_successes"] += 1
            return paramiko.AUTH_SUCCESSFUL
        return paramiko.AUTH_FAILED

    def get_allowed_auths(self, username):
        return "password"

    def check_channel_subsystem_request(self, channel, name):
        self.subsystems.append(name)
        self.stats["subsystems"] += 1
        if name == "netconf":
            self.subsystem_event.set()
            return True
        return False


class _NetconfLab:
    def __init__(self, tmp_path, monkeypatch):
        self.state = set()
        self.errors = []
        self.connections = 0
        self.rpc_count = 0
        self.disconnects = 0
        self.drop_before_reply = 0
        self.reject_rpc = False
        self.stats = {"auth_attempts": 0, "auth_successes": 0, "subsystems": 0}
        self.stop_event = threading.Event()
        self.host_key = paramiko.RSAKey.generate(2048)
        self.username = "netconf-user"
        self.password = "netconf-pass"
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        known_hosts = tmp_path / "known_hosts"
        known_hosts.write_text(
            f"[127.0.0.1]:{self.port} ssh-rsa {self.host_key.get_base64()}\n", encoding="ascii"
        )
        monkeypatch.setenv("NDR_SSH_KNOWN_HOSTS", str(known_hosts))
        self.thread = threading.Thread(target=self._accept_loop, daemon=True)
        self.thread.start()

    def close(self):
        self.stop_event.set()
        self.thread.join(timeout=4)
        try:
            self.sock.close()
        except Exception:
            pass

    def _accept_loop(self):
        while not self.stop_event.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            self.connections += 1
            transport = None
            channel = None
            try:
                transport = paramiko.Transport(conn)
                transport.add_server_key(self.host_key)
                event = threading.Event()
                iface = _NetconfInterface(self.username, self.password, event, self.stats)
                transport.start_server(server=iface)
                channel = transport.accept(8)
                if channel is None or not event.wait(8) or "netconf" not in iface.subsystems:
                    raise RuntimeError("netconf subsystem was not opened")
                receive_buffer = [b""]
                hello = (
                    '<?xml version="1.0" encoding="UTF-8"?>'
                    f'<hello xmlns="{NETCONF_NS}"><capabilities>'
                    '<capability>urn:ietf:params:netconf:base:1.0</capability>'
                    '</capabilities></hello>'
                ).encode("utf-8") + EOM.encode()
                channel.sendall(hello)
                client_hello = ET.fromstring(_recv_eom(channel, receive_buffer))
                assert _local(client_hello.tag) == "hello"
                while not self.stop_event.is_set():
                    raw = _recv_eom(channel, receive_buffer)
                    root = ET.fromstring(raw)
                    assert _local(root.tag) == "rpc"
                    message_id = root.attrib["message-id"]
                    child = list(root)[0]
                    op = _local(child.tag)
                    self.rpc_count += 1
                    if self.drop_before_reply > 0:
                        self.drop_before_reply -= 1
                        self.disconnects += 1
                        break
                    if self.reject_rpc:
                        body = (
                            '<rpc-error><error-type>application</error-type>'
                            '<error-tag>access-denied</error-tag>'
                            '<error-severity>error</error-severity>'
                            '<error-message>rejected by lab policy</error-message></rpc-error>'
                        )
                    elif op == "get":
                        body = f'<data><blocked-count xmlns="urn:sulan:ndr">{len(self.state)}</blocked-count></data>'
                    elif op == "edit-config":
                        ip_node = next((n for n in child.iter() if _local(n.tag) == "ip"), None)
                        assert ip_node is not None and ip_node.text
                        if any(_local(n.tag) == "ndr-unblock" for n in child.iter()):
                            self.state.discard(ip_node.text)
                        elif any(_local(n.tag) == "ndr-block" for n in child.iter()):
                            ttl_node = next((n for n in child.iter() if _local(n.tag) == "ttl"), None)
                            assert ttl_node is not None and ttl_node.text.isdigit() and int(ttl_node.text) > 0
                            self.state.add(ip_node.text)
                        else:
                            raise RuntimeError("unknown edit-config payload")
                        body = "<ok/>"
                    else:
                        raise RuntimeError("unexpected RPC " + op)
                    reply = (
                        f'<rpc-reply xmlns="{NETCONF_NS}" message-id="{message_id}">'
                        f'{body}</rpc-reply>{EOM}'
                    )
                    channel.sendall(reply.encode("utf-8"))
            except _ConnectionClosed:
                pass  # normal client close after a reply
            except Exception as exc:  # record lab failures; never hide them in the test
                self.errors.append(repr(exc))
            finally:
                try:
                    if channel is not None:
                        channel.close()
                except Exception:
                    pass
                try:
                    if transport is not None:
                        transport.close()
                except Exception:
                    pass
                try:
                    conn.close()
                except Exception:
                    pass


@pytest.fixture()
def netconf_lab(tmp_path, monkeypatch):
    lab = _NetconfLab(tmp_path, monkeypatch)
    try:
        yield lab
    finally:
        lab.close()


def _netconf_device(lab, templates=None):
    return FirewallDevice(
        name="local-netconf", vendor="huawei_usg", adapter_type="netconf", mode="live",
        is_simulated=False, host="127.0.0.1", port=lab.port, username=lab.username,
        password=lab.password, verify_tls=True, timeout_seconds=3,
        field_mapping={}, command_templates=templates if templates is not None else NC_TEMPLATES,
        enabled=True,
    )


def test_local_netconf_protocol_block_unblock_and_xml_escape(netconf_lab):
    lab = netconf_lab
    adapter = resp_adapters.build_adapter(_netconf_device(lab))
    tested = adapter.test()
    assert tested["ok"] is True and "NETCONF" in tested["message"]
    assert tested["request"]["transport"] == "netconf"
    assert tested["request"]["subsystem"] == "netconf"
    assert len(tested["attempts"]) == 1

    target = "203.0.113.77"
    res = adapter.execute("block_ip", "ip", target, {"ttl": 120})
    assert res["ok"] is True, res
    assert target in lab.state and res["status_code"] == 0
    assert res["request"]["message_id"].startswith("sulan-")
    res = adapter.execute("unblock_ip", "ip", target, {"ttl": 120})
    assert res["ok"] is True and target not in lab.state

    # Values are XML-escaped before insertion; the server parses them back losslessly.
    hostile = '203.0.113.9<&"\'>'
    res = adapter.execute("block_ip", "ip", hostile, {"ttl": 120})
    assert res["ok"] is True, res
    assert "<ip>203.0.113.9&lt;&amp;&quot;&apos;&gt;</ip>" in res["request"]["rpc"]
    assert hostile in lab.state
    res = adapter.execute("unblock_ip", "ip", hostile, {"ttl": 120})
    assert res["ok"] is True and hostile not in lab.state

    with pytest.raises(resp_adapters.AdapterError):
        adapter.execute("block_ip", "ip", "203.0.113.1\x01", {"ttl": 120})

    # Default templates expose only a standard NETCONF health probe, never fabricated vendor writes.
    fallback = resp_adapters.build_adapter(_netconf_device(lab, templates={}))
    assert fallback.test()["ok"] is True
    with pytest.raises(resp_adapters.AdapterError) as exc:
        fallback.execute("block_ip", "ip", "203.0.113.78", {})
    assert "NETCONF 模板缺少动作 block_ip" in exc.value.message
    assert not lab.errors, lab.errors


def test_local_netconf_rpc_error_and_missing_known_host(netconf_lab, tmp_path, monkeypatch):
    lab = netconf_lab
    templates = {name: dict(spec, retry={"max_attempts": 3, "backoff_ms": 0})
                 for name, spec in NC_TEMPLATES.items() if name == "block_ip"}
    adapter = resp_adapters.build_adapter(_netconf_device(lab, templates=templates))
    lab.reject_rpc = True
    before = lab.connections
    res = adapter.execute("block_ip", "ip", "203.0.113.80", {"ttl": 120})
    assert res["ok"] is False and "NETCONF rpc-error" in res["error"]
    assert "access-denied" in res["error"]
    assert len(res["attempts"]) == 1 and lab.connections == before + 1
    assert not lab.state

    with pytest.raises(resp_adapters.AdapterError) as exc:
        resp_adapters.NetconfAdapter._parse_reply(
            f'<rpc-reply xmlns="{NETCONF_NS}" message-id="different"><ok/></rpc-reply>', "expected"
        )
    assert "message-id" in exc.value.message
    with pytest.raises(resp_adapters.AdapterError):
        resp_adapters.NetconfAdapter._parse_reply("<not-xml", "expected")

    # Unknown host key is rejected before authentication / NETCONF RPC.
    assert not lab.errors, lab.errors
    lab.reject_rpc = False
    known = tmp_path / "empty_known_hosts"
    known.write_text("", encoding="ascii")
    monkeypatch.setenv("NDR_SSH_KNOWN_HOSTS", str(known))
    templates = {"test": {"rpc": "<get/>", "retry": {"max_attempts": 2, "backoff_ms": 0}}}
    before_rpc = lab.rpc_count
    before_auth = lab.stats["auth_attempts"]
    with pytest.raises(resp_adapters.AdapterError) as host_exc:
        resp_adapters.build_adapter(_netconf_device(lab, templates)).test()
    assert len(host_exc.value.attempts) == 2
    assert "not found in known_hosts" in host_exc.value.message
    assert lab.rpc_count == before_rpc and lab.stats["auth_attempts"] == before_auth
    assert not lab.state


def test_local_netconf_retry_after_transport_drop(netconf_lab):
    lab = netconf_lab
    templates = {"block_ip": dict(NC_TEMPLATES["block_ip"], retry={
        "max_attempts": 2, "backoff_ms": 0,
    })}
    adapter = resp_adapters.build_adapter(_netconf_device(lab, templates=templates))
    lab.drop_before_reply = 1
    res = adapter.execute("block_ip", "ip", "203.0.113.81", {"ttl": 120})
    assert res["ok"] is True, res
    assert len(res["attempts"]) == 2
    assert res["attempts"][0]["ok"] is False and res["attempts"][1]["ok"] is True
    assert lab.connections == 2 and lab.disconnects == 1 and lab.rpc_count == 2
    assert lab.state == {"203.0.113.81"}
    assert not lab.errors, lab.errors


def test_api_netconf_approval_rollback_and_capabilities(
    netconf_lab, client, admin_headers, analyst_headers, live_enabled, monkeypatch
):
    lab = netconf_lab
    monkeypatch.setattr(response_service, "_core_validate_outbound_url", lambda *a, **kw: None)
    r = client.post(API + "/firewalls", headers=admin_headers, json={
        "name": "live-netconf", "vendor": "huawei_usg", "adapter_type": "netconf", "mode": "live",
        "host": "127.0.0.1", "port": lab.port, "username": lab.username,
        "password": lab.password, "timeout_seconds": 3, "command_templates": NC_TEMPLATES,
    })
    assert r.status_code == 201, r.text
    dev = r.json()
    assert dev["is_simulated"] is False
    assert set(dev["capabilities"]["supported_actions"]) == {"block_ip", "unblock_ip"}
    assert "block_session" not in dev["capabilities"]["supported_actions"]
    r = client.post(f"{API}/firewalls/{dev['id']}/test", headers=admin_headers)
    assert r.status_code == 200 and r.json()["ok"] is True, r.text

    target = "203.0.113.82"
    r = client.post(API + "/actions", headers=analyst_headers, json={
        "action_type": "block_ip", "target_value": target, "firewall_device_id": dev["id"],
    })
    assert r.status_code == 201, r.text
    action = r.json()
    assert action["status"] == "pending_approval" and target not in lab.state
    r = client.post(f"{API}/actions/{action['id']}/approve", json={}, headers=admin_headers)
    assert r.status_code == 200, r.text
    done = r.json()
    assert done["status"] == "success" and done["result"]["executed"] is True, (done, lab.errors)
    assert done["result"]["adapter_type"] == "netconf" and done["result"]["status_code"] == 0
    assert target in lab.state
    r = client.post(f"{API}/actions/{action['id']}/rollback", headers=admin_headers)
    assert r.status_code == 201, r.text
    comp = r.json()["action"]
    assert comp["action_type"] == "unblock_ip" and target in lab.state
    r = client.post(f"{API}/actions/{comp['id']}/approve", json={}, headers=admin_headers)
    assert r.status_code == 200 and r.json()["status"] == "success", r.text
    assert target not in lab.state
    assert client.get(f"{API}/actions/{action['id']}", headers=admin_headers).json()["status"] == "rolled_back"
    assert not lab.errors, lab.errors
