"""Response domain tests: vendors, firewall devices, adapters (t11)."""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from tests.conftest import wait_until
from app.core import settings as core_settings
from app.core import update_settings
from app.core.db import SessionLocal
from app.domains.response import adapters as resp_adapters
from app.domains.response.vendors import default_adapter_type
from app.models.auth import AuditLog
from app.models.response import FirewallDevice, ResponseAction

API = "/api/v1/response"


class _Handler(BaseHTTPRequestHandler):
    requests = []
    responses = {}

    def _handle(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        type(self).requests.append({
            "method": self.command, "path": self.path,
            "body": body.decode("utf-8", "replace"), "headers": dict(self.headers),
        })
        key = self.path.split("?")[0]
        code, resp = type(self).responses.get(key, (200, '{"code":0,"msg":"ok"}'))
        data = resp.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = do_PUT = do_DELETE = _handle

    def log_message(self, *args):  # silence test server
        pass


@pytest.fixture()
def local_server():
    _Handler.requests = []
    _Handler.responses = {}
    srv = HTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        yield srv, _Handler
    finally:
        srv.shutdown()
        srv.server_close()


@pytest.fixture()
def live_enabled(monkeypatch, db_session):
    monkeypatch.setenv("NDR_RESPONSE_LIVE_ENABLED", "true")
    monkeypatch.setattr(core_settings, "response_live_enabled", True)
    update_settings(db_session, [("response.live_enabled", True)])
    db_session.commit()
    yield


def _fake_device(**overrides):
    base = dict(
        name="fake-fw", vendor="huawei_usg", adapter_type="rest", mode="live",
        is_simulated=False, base_url="https://10.0.0.1", host=None, port=443,
        username="admin", password="pw", api_key="k", verify_tls=False,
        timeout_seconds=5, field_mapping={}, command_templates={}, device_group=None,
        enabled=True,
    )
    base.update(overrides)
    return FirewallDevice(**base)


def _create(client, admin_headers, **payload):
    body = {"name": "fw-1", "vendor": "huawei_usg"}
    body.update(payload)
    return client.post(API + "/firewalls", json=body, headers=admin_headers)


# ---------------------------------------------------------------------------
# Vendors
# ---------------------------------------------------------------------------
def test_vendors_catalog(client, viewer_headers):
    r = client.get(API + "/vendors", headers=viewer_headers)
    assert r.status_code == 200, r.text
    items = r.json()["items"]
    vendors = {v["vendor"] for v in items}
    assert vendors == {
        "huawei_usg", "sangfor_af", "qianxin", "hillstone", "topsec", "venustech",
        "nsfocus", "h3c", "dptech", "dbappsecurity", "generic",
    }
    for v in items:
        for key in ("vendor", "display_name", "adapter_type", "live_supported", "notes", "config_fields"):
            assert key in v
        assert isinstance(v["config_fields"], list) and v["config_fields"]
        for f in v["config_fields"]:
            assert {"name", "label", "type", "required"} <= set(f.keys())
        assert v["adapter_type"] in ("rest", "webhook", "ssh_cli", "command_template", "mock")
    # unauthenticated access is rejected
    assert client.get(API + "/vendors").status_code == 401


# ---------------------------------------------------------------------------
# Device CRUD
# ---------------------------------------------------------------------------
def test_device_crud_and_secret_masking(client, admin_headers, viewer_headers, db_session):
    r = _create(client, admin_headers, name="fw-huawei", vendor="huawei_usg",
                base_url="https://10.0.0.1:8443", username="admin",
                password="S3cret!Pass", api_key="key-123456")
    assert r.status_code == 201, r.text
    dev = r.json()
    dev_id = dev["id"]
    assert dev["name"] == "fw-huawei"
    assert dev["mode"] == "simulated" and dev["is_simulated"] is True
    assert dev["enabled"] is True
    assert dev["adapter_type"] == default_adapter_type("huawei_usg")
    assert dev["has_password"] is True and dev["has_api_key"] is True
    assert "password" not in dev and "api_key" not in dev
    assert isinstance(dev["field_mapping"], dict) and "block_ip" in dev["field_mapping"]
    assert isinstance(dev["command_templates"], dict) and dev["command_templates"]
    for key in ("verify_tls", "timeout_seconds", "model", "device_group", "last_test_at",
                "last_test_status", "last_test_message", "created_at", "updated_at"):
        assert key in dev

    # never leaked through list / detail
    assert "S3cret!Pass" not in r.text and "key-123456" not in r.text
    listing = client.get(API + "/firewalls", params={"q": "huawei"}, headers=viewer_headers)
    assert listing.status_code == 200
    body = listing.json()
    assert body["total"] == 1 and body["items"][0]["id"] == dev_id
    assert "S3cret!Pass" not in listing.text
    detail = client.get(API + "/firewalls/" + str(dev_id), headers=viewer_headers)
    assert detail.status_code == 200 and "key-123456" not in detail.text

    # duplicate name
    dup = _create(client, admin_headers, name="fw-huawei", vendor="h3c")
    assert dup.status_code == 409
    # unknown vendor
    assert _create(client, admin_headers, name="fw-x", vendor="no_such_vendor").status_code == 422
    # analyst cannot create devices
    assert client.post(API + "/firewalls", json={"name": "x", "vendor": "h3c"}).status_code == 401

    # PATCH: omitted secrets stay, empty string clears, vendor immutable
    p = client.patch(API + "/firewalls/" + str(dev_id), json={"username": "ops"}, headers=admin_headers)
    assert p.status_code == 200, p.text
    assert p.json()["username"] == "ops"
    assert p.json()["has_password"] is True and p.json()["has_api_key"] is True
    p = client.patch(API + "/firewalls/" + str(dev_id), json={"password": "", "api_key": ""}, headers=admin_headers)
    assert p.status_code == 200
    assert p.json()["has_password"] is False and p.json()["has_api_key"] is False
    p = client.patch(API + "/firewalls/" + str(dev_id), json={"vendor": "h3c"}, headers=admin_headers)
    assert p.status_code == 200 and p.json()["vendor"] == "huawei_usg"
    p = client.patch(API + "/firewalls/" + str(dev_id), json={"timeout_seconds": 0}, headers=admin_headers)
    assert p.status_code == 422
    p = client.patch(API + "/firewalls/" + str(dev_id), json={"enabled": False}, headers=admin_headers)
    assert p.status_code == 200 and p.json()["enabled"] is False

    # audit trail
    actions = [a.action for a in db_session.query(AuditLog).all()]
    assert "response.firewall.create" in actions
    assert "response.firewall.update" in actions

    # delete
    assert client.delete(API + "/firewalls/" + str(dev_id), headers=admin_headers).status_code == 204
    assert client.get(API + "/firewalls/" + str(dev_id), headers=admin_headers).status_code == 404
    assert client.delete(API + "/firewalls/" + str(dev_id), headers=admin_headers).status_code == 404


def test_device_filters(client, admin_headers, viewer_headers):
    assert _create(client, admin_headers, name="a", vendor="h3c", device_group="edge").status_code == 201
    assert _create(client, admin_headers, name="b", vendor="nsfocus").status_code == 201
    r = client.get(API + "/firewalls", params={"vendor": "h3c"}, headers=viewer_headers)
    assert r.json()["total"] == 1 and r.json()["items"][0]["name"] == "a"
    r = client.get(API + "/firewalls", params={"mode": "live"}, headers=viewer_headers)
    assert r.json()["total"] == 0
    r = client.get(API + "/firewalls", params={"enabled": "false"}, headers=viewer_headers)
    assert r.json()["total"] == 0
    r = client.get(API + "/firewalls", params={"page": 1, "page_size": 1}, headers=viewer_headers)
    assert r.json()["total"] == 2 and len(r.json()["items"]) == 1 and r.json()["pages"] == 2


# ---------------------------------------------------------------------------
# Live mode gating / SSRF
# ---------------------------------------------------------------------------
def test_live_mode_disabled_by_default(client, admin_headers, analyst_headers):
    r = _create(client, admin_headers, name="live-1", vendor="generic", adapter_type="rest",
                mode="live", base_url="https://10.0.0.2")
    assert r.status_code == 409, r.text
    err = r.json()["error"]
    assert err["code"] == "LIVE_MODE_DISABLED"
    # creating a simulated device works without the live switch
    assert _create(client, admin_headers, name="sim-1", vendor="generic").status_code == 201


def test_live_mode_validation_with_env_enabled(client, admin_headers, live_enabled):
    # loopback / private / metadata / non-http schemes are rejected for live devices
    for url in ("http://127.0.0.1:8080", "http://169.254.169.254/latest", "http://localhost:9000",
                "ftp://10.0.0.9", "http://0.0.0.0", "https://10.0.0.2", "https://192.168.1.10",
                "https://172.16.0.5", "https://100.64.0.1", "http://127.1", "http://2130706433"):
        r = _create(client, admin_headers, name="live-bad", vendor="generic", adapter_type="rest",
                    mode="live", base_url=url)
        assert r.status_code == 422, (url, r.text)
    # mock adapter cannot run live
    r = _create(client, admin_headers, name="live-mock", vendor="generic", adapter_type="mock",
                mode="live", base_url="https://93.184.216.34")
    assert r.status_code == 422
    # ssh_cli requires host
    r = _create(client, admin_headers, name="live-ssh", vendor="huawei_usg", adapter_type="ssh_cli",
                mode="live")
    assert r.status_code == 422
    # live rest requires base_url
    r = _create(client, admin_headers, name="live-rest", vendor="generic", adapter_type="rest",
                mode="live")
    assert r.status_code == 422
    # a valid live device
    r = _create(client, admin_headers, name="live-ok", vendor="generic", adapter_type="rest",
                mode="live", base_url="https://93.184.216.34")
    assert r.status_code == 201, r.text
    dev = r.json()
    assert dev["mode"] == "live" and dev["is_simulated"] is False
    # PATCH to live also passes the same validation
    sim = _create(client, admin_headers, name="sim-2", vendor="generic", adapter_type="rest").json()
    p = client.patch(API + "/firewalls/" + str(sim["id"]), json={"mode": "live"}, headers=admin_headers)
    assert p.status_code == 422
    p = client.patch(API + "/firewalls/" + str(sim["id"]),
                     json={"mode": "live", "base_url": "https://93.184.216.35"}, headers=admin_headers)
    assert p.status_code == 200 and p.json()["mode"] == "live" and p.json()["is_simulated"] is False
    # creating a live device while env enabled but setting off -> 409 LIVE_MODE_DISABLED
    db = SessionLocal()
    try:
        update_settings(db, [("response.live_enabled", False)])
        db.commit()
    finally:
        db.close()
    r = _create(client, admin_headers, name="live-off", vendor="generic", adapter_type="rest",
                mode="live", base_url="https://93.184.216.36")
    assert r.status_code == 409 and r.json()["error"]["code"] == "LIVE_MODE_DISABLED"


def test_simulated_device_allows_local_url(client, admin_headers):
    r = _create(client, admin_headers, name="sim-local", vendor="generic", adapter_type="webhook",
                mode="simulated", base_url="http://127.0.0.1:9000/hook")
    assert r.status_code == 201
    assert r.json()["is_simulated"] is True


# ---------------------------------------------------------------------------
# Device tests
# ---------------------------------------------------------------------------
def test_device_test_simulated_never_hits_network(client, admin_headers, monkeypatch):
    def boom(*a, **k):  # pragma: no cover - must not be called
        raise AssertionError("simulated device test must not perform network I/O")

    monkeypatch.setattr(resp_adapters, "http_request", boom)
    dev = _create(client, admin_headers, name="sim-test", vendor="topsec").json()
    r = client.post(API + "/firewalls/" + str(dev["id"]) + "/test", headers=admin_headers)
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["ok"] is True and out["status"] == "simulated" and out["simulated"] is True
    assert out["mode"] == "simulated" and "latency_ms" in out and out["checked_at"]
    detail = client.get(API + "/firewalls/" + str(dev["id"]), headers=admin_headers).json()
    assert detail["last_test_status"] == "simulated" and detail["last_test_at"]


def test_device_test_live_success_and_failure(client, admin_headers, live_enabled, monkeypatch):
    calls = []

    def fake_ok(method, url, **kw):
        calls.append((method, url))
        return resp_adapters.HttpResult(200, '{"code":0,"msg":"ok"}')

    monkeypatch.setattr(resp_adapters, "http_request", fake_ok)
    dev = _create(client, admin_headers, name="live-test", vendor="sangfor_af", adapter_type="rest",
                  mode="live", base_url="https://93.184.216.34").json()
    r = client.post(API + "/firewalls/" + str(dev["id"]) + "/test", headers=admin_headers)
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["ok"] is True and out["status"] == "ok" and out["simulated"] is False and out["mode"] == "live"
    assert calls and calls[0][0] == "GET" and calls[0][1].startswith("https://93.184.216.34/")

    def fake_fail(method, url, **kw):
        return resp_adapters.HttpResult(500, "internal error")

    monkeypatch.setattr(resp_adapters, "http_request", fake_fail)
    r = client.post(API + "/firewalls/" + str(dev["id"]) + "/test", headers=admin_headers)
    out = r.json()
    assert out["ok"] is False and out["status"] == "failed" and out["simulated"] is False
    assert "500" in out["message"]
    detail = client.get(API + "/firewalls/" + str(dev["id"]), headers=admin_headers).json()
    assert detail["last_test_status"] == "failed"

    # network exception -> failed, not 5xx
    def fake_raise(method, url, **kw):
        raise ConnectionError("connection refused")

    monkeypatch.setattr(resp_adapters, "http_request", fake_raise)
    r = client.post(API + "/firewalls/" + str(dev["id"]) + "/test", headers=admin_headers)
    assert r.status_code == 200
    out = r.json()
    assert out["ok"] is False and out["status"] == "failed"


# ---------------------------------------------------------------------------
# Adapter-level tests against a local HTTP server
# ---------------------------------------------------------------------------
def test_rest_adapter_against_local_server(local_server, monkeypatch):
    # Local test server is on 127.0.0.1; bypass the outbound SSRF guard for this transport test.
    monkeypatch.setattr(resp_adapters, "check_outbound_url", lambda *a, **k: None)
    srv, handler = local_server
    port = srv.server_address[1]
    device = _fake_device(base_url="http://127.0.0.1:" + str(port))
    adapter = resp_adapters.build_adapter(device)
    assert isinstance(adapter, resp_adapters.RestAdapter)

    res = adapter.execute("block_ip", "ip", "10.1.2.3", {"ttl": 600})
    assert res["ok"] is True and res["status_code"] == 200
    req = handler.requests[-1]
    assert req["method"] == "POST"
    assert "/blacklist/ip" in req["path"]
    body = json.loads(req["body"])
    assert body["ip"] == "10.1.2.3" and body["action"] == "block" and body["ttl"] == "600"
    assert "X-API-Key" in req["headers"]

    # unblock_ip renders the target into the path with DELETE
    res = adapter.execute("unblock_ip", "ip", "10.1.2.3", None)
    assert res["ok"] is True
    req = handler.requests[-1]
    assert req["method"] == "DELETE" and "/blacklist/ip/10.1.2.3" in req["path"]

    # failure status -> ok False with error, no exception
    handler.responses["/restconf/data/huawei-usg/blacklist/domain"] = (400, '{"msg":"bad request"}')
    res = adapter.execute("block_domain", "domain", "evil.example.com", None)
    assert res["ok"] is False and res["status_code"] == 400 and "400" in res["error"]

    # test() hits the status endpoint
    tres = adapter.test()
    assert tres["ok"] is True and tres["status_code"] == 200

    # simulated adapter never performs I/O
    handler.requests.clear()
    sim = resp_adapters.build_adapter(_fake_device(mode="simulated", is_simulated=True,
                                                   base_url="http://127.0.0.1:" + str(port)))
    assert isinstance(sim, resp_adapters.SimulatedAdapter)
    out = sim.execute("block_ip", "ip", "10.1.2.3", None)
    assert out["ok"] is True and out["simulated"] is True and out["executed"] is False
    assert out["message"] == "模拟执行成功（未下发到真实设备）"
    assert handler.requests == []


def test_webhook_and_command_template_adapters_local_server(local_server, monkeypatch):
    monkeypatch.setattr(resp_adapters, "check_outbound_url", lambda *a, **k: None)
    srv, handler = local_server
    port = srv.server_address[1]
    base = "http://127.0.0.1:" + str(port)

    hook_dev = _fake_device(vendor="generic", adapter_type="webhook", base_url=base + "/hook")
    hook = resp_adapters.build_adapter(hook_dev)
    assert isinstance(hook, resp_adapters.WebhookAdapter)
    res = hook.execute("block_ip", "ip", "203.0.113.9", None)
    assert res["ok"] is True
    req = handler.requests[-1]
    assert req["path"] == "/hook" and req["method"] == "POST"
    body = json.loads(req["body"])
    assert body["action"] == "block_ip" and body["target"] == "203.0.113.9" and body["target_type"] == "ip"
    # test() posts the test action
    assert hook.test()["ok"] is True
    assert json.loads(handler.requests[-1]["body"])["action"] == "test"

    templates = {
        "block_ip": {"steps": [
            {"method": "POST", "url": "/step1", "body": {"ip": "{{ip}}", "action": "pre"}},
            {"method": "POST", "url": "/step2", "body": '{"ip": "{{ip}}", "done": true}'},
        ]},
    }
    cmd_dev = _fake_device(vendor="generic", adapter_type="command_template", base_url=base,
                           command_templates=templates)
    cmd = resp_adapters.build_adapter(cmd_dev)
    assert isinstance(cmd, resp_adapters.CommandTemplateAdapter)
    handler.requests.clear()
    res = cmd.execute("block_ip", "ip", "198.51.100.7", None)
    assert res["ok"] is True and res["step"] == 2
    assert [r["path"] for r in handler.requests] == ["/step1", "/step2"]
    assert json.loads(handler.requests[0]["body"]) == {"ip": "198.51.100.7", "action": "pre"}
    assert json.loads(handler.requests[1]["body"]) == {"ip": "198.51.100.7", "done": True}

    # a failing step stops the chain
    handler.responses["/step1"] = (500, "boom")
    handler.requests.clear()
    res = cmd.execute("block_ip", "ip", "198.51.100.7", None)
    assert res["ok"] is False and res["step"] == 1 and len(handler.requests) == 1


def test_adapter_missing_config_errors():
    dev = _fake_device(vendor="generic", adapter_type="webhook", base_url="")
    with pytest.raises(resp_adapters.AdapterError):
        resp_adapters.build_adapter(dev).execute("block_ip", "ip", "1.2.3.4", None)
    dev = _fake_device(vendor="generic", adapter_type="command_template", base_url="https://10.0.0.1",
                       command_templates={"block_ip": {"steps": []}})
    with pytest.raises(resp_adapters.AdapterError):
        resp_adapters.build_adapter(dev).execute("block_ip", "ip", "1.2.3.4", None)


def test_url_sanitize_and_render_helpers():
    assert resp_adapters.sanitize_url_for_log("https://user:pw@10.0.0.1:8443/api?token=abc#x") == "https://10.0.0.1/api"
    ctx = {"ip": "1.2.3.4", "target": "1.2.3.4", "action": "block_ip"}
    assert resp_adapters.render_template("x-{{ip}}-{{ missing }}", ctx) == "x-1.2.3.4-"
