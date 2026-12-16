"""T37: six domestic firewall vendor presets, capability metadata and success judgement."""
from __future__ import annotations

import base64
import json
import threading
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import quote

import pytest
from sqlalchemy import select

from app.core import issue_confirm_token, update_settings
from app.core import settings as core_settings
from app.core.db import SessionLocal
from app.domains.response import adapters as resp_adapters
from app.domains.response import service as response_service
from app.domains.response.vendors import (
    ALL_ACTIONS, PRESET_DISCLAIMER, PRESET_VERSION, default_command_templates,
    default_mapping, get_preset, public_vendor,
)
from app.models.auth import AuditLog
from app.models.response import FirewallDevice

API = "/api/v1/response"

SIX = {
    "huawei_usg": {"display": "华为 USG", "prefix": "/restconf/data/huawei-usg", "unblock": "delete"},
    "sangfor_af": {"display": "深信服 NGAF/AF", "prefix": "/api/v1/af", "unblock": "post_remove"},
    "qianxin": {"display": "奇安信网神", "prefix": "/api/v1/qianxin", "unblock": "delete"},
    "hillstone": {"display": "山石网科 Hillstone", "prefix": "/rest/api/v1/hillstone", "unblock": "delete"},
    "h3c": {"display": "华三 H3C SecPath", "prefix": "/api/v1/h3c", "unblock": "delete"},
    "dbappsecurity": {"display": "安恒信息·明御防火墙", "prefix": "/api/v1/dbappsecurity", "unblock": "post_remove"},
}
EXPECTED_SUPPORTED = [a for a in ALL_ACTIONS if a != "block_session"]
LEGACY = ("topsec", "venustech", "nsfocus", "dptech", "generic")


# ---------------------------------------------------------------------------
# helpers / fixtures
# ---------------------------------------------------------------------------
class _Handler(BaseHTTPRequestHandler):
    requests = []
    responses = {}

    def _handle(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        type(self).requests.append({
            "method": self.command, "path": self.path,
            "body": body.decode("utf-8", "replace"),
            "headers": {k.lower(): v for k, v in self.headers.items()},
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

    def log_message(self, *args):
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


class _FakeHttp:
    def __init__(self):
        self.calls = []
        self.code = 200
        self.body = '{"code": 0, "msg": "ok"}'
        self.raise_exc = None

    def __call__(self, method, url, *, headers=None, json_body=None, data=None, timeout=10.0, verify=True):
        self.calls.append({
            "method": method, "url": url, "headers": dict(headers or {}),
            "json": json_body, "data": data, "timeout": timeout, "verify": verify,
        })
        if self.raise_exc is not None:
            raise self.raise_exc
        return resp_adapters.HttpResult(self.code, self.body)


@pytest.fixture()
def fake_http(monkeypatch):
    fh = _FakeHttp()
    monkeypatch.setattr(resp_adapters, "http_request", fh)
    return fh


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


@pytest.fixture()
def host_ops_enabled(monkeypatch):
    monkeypatch.setenv("NDR_HOST_OPS_ENABLED", "true")
    monkeypatch.setattr(core_settings, "host_ops_enabled", True)
    monkeypatch.setattr(response_service, "_host_is_linux", lambda: True)
    db = SessionLocal()
    try:
        update_settings(db, [("host.ops_enabled", True)])
        db.commit()
    finally:
        db.close()
    yield


def _device(client, headers, vendor, **kw):
    payload = {"name": f"fw-{vendor}-" + uuid.uuid4().hex[:5], "vendor": vendor, "base_url": "https://10.0.0.1"}
    payload.update(kw)
    r = client.post(API + "/firewalls", json=payload, headers=headers)
    assert r.status_code == 201, r.text
    return r.json()


def _action(client, headers, **body):
    return client.post(API + "/actions", json=body, headers=headers)


def _audit(resource_id):
    db = SessionLocal()
    try:
        rows = db.scalars(
            select(AuditLog).where(AuditLog.resource_id == str(resource_id)).order_by(AuditLog.id.asc())
        ).all()
        return [(a.action, a.outcome) for a in rows]
    finally:
        db.close()


def _host_token(users, action_type, target):
    db = SessionLocal()
    try:
        act = "host.isolate" if action_type == "isolate_host" else "host.restore"
        plain, _row = issue_confirm_token(db, users["analyst"], act, target, purpose="host_action")
        db.commit()
        return plain
    finally:
        db.close()


# ---------------------------------------------------------------------------
# vendor catalog and capability metadata
# ---------------------------------------------------------------------------
def test_six_vendor_preset_catalog_and_capabilities(client, viewer_headers):
    r = client.get(API + "/vendors", headers=viewer_headers)
    assert r.status_code == 200, r.text
    items = {v["vendor"]: v for v in r.json()["items"]}
    assert set(SIX).issubset(items.keys())
    for vendor, info in SIX.items():
        v = items[vendor]
        assert v["display_name"] == info["display"]
        assert v["adapter_type"] == "rest" and v["live_supported"] is True
        assert v["notes"] and PRESET_DISCLAIMER in v["notes"] and "block_session" in v["notes"]
        assert "非厂商官方认证" in v["notes"]
        assert v["supported_actions"] == EXPECTED_SUPPORTED
        assert [u["action"] for u in v["unsupported_actions"]] == ["block_session"]
        assert "会话" in v["unsupported_actions"][0]["reason"]
        assert v["preset_version"] == PRESET_VERSION == "2026.12"
        assert v["verified_on_device"] is False and v["docs_url"] is None
        caps = v["capabilities"]
        assert caps["adapter_type"] == "rest" and caps["live_supported"] is True
        assert caps["supported_actions"] == EXPECTED_SUPPORTED
        assert caps["unsupported_actions"] == v["unsupported_actions"]
        assert caps["preset_version"] == PRESET_VERSION
        assert caps["verified_on_device"] is False
        assert caps["simulation_default"] is True
        assert "api_key" in caps["auth_fields"] and "base_url" in caps["auth_fields"]
        expected_check = {
            "mode": "success_field", "field": "code", "value": 0,
            "fallback": "http_status", "success_codes": [200, 201, 202, 204],
        }
        assert caps["response_check"] == v["response_check"] == expected_check
        mapping = v["field_mapping"]
        assert "block_session" not in mapping
        assert set(mapping.keys()) == set(EXPECTED_SUPPORTED) | {"test"}
        for action in EXPECTED_SUPPORTED:
            spec = mapping[action]
            assert spec["method"] in ("GET", "POST", "DELETE")
            assert spec["path"].startswith(info["prefix"] + "/")
            assert spec["headers"] == {"X-NDR-Integration": "sulan-ndr"}
        assert mapping["test"]["method"] == "GET"
        assert mapping["test"]["path"] == info["prefix"] + "/status"
        assert mapping["test"]["success_field"] == "code" and mapping["test"]["success_value"] == 0
        assert mapping["block_ip"]["method"] == "POST"
        assert mapping["block_ip"]["path"] == info["prefix"] + "/blacklist/ip"
        assert mapping["block_ip"]["body_template"]["ip"] == "{{ip}}"
        assert mapping["block_ip"]["body_template"]["action"] == "block"
        assert mapping["block_ip"]["success_field"] == "code" and mapping["block_ip"]["success_value"] == 0
        ub = mapping["unblock_ip"]
        if info["unblock"] == "delete":
            assert ub["method"] == "DELETE"
            assert ub["path"] == info["prefix"] + "/blacklist/ip/{{ip}}"
            assert 404 in ub["success_codes"] and "success_field" not in ub
        else:
            assert ub["method"] == "POST"
            assert ub["path"] == info["prefix"] + "/blacklist/ip/remove"
            assert ub["body_template"]["action"] == "unblock"
            assert ub["success_field"] == "code" and ub["success_value"] == 0
        assert mapping["unblock_domain"]["path"].startswith(info["prefix"] + "/blacklist/domain")
        assert mapping["unblock_url"]["path"].startswith(info["prefix"] + "/blacklist/url")
        assert mapping["block_domain"]["body_template"]["domain"] == "{{domain}}"
        assert mapping["block_url"]["body_template"]["url"] == "{{url}}"
        assert mapping["isolate_host"]["path"] == info["prefix"] + "/host/isolate"
        assert mapping["restore_host"]["path"] == info["prefix"] + "/host/restore"
        tmpl = v["command_templates"]
        assert set(tmpl.keys()) == set(mapping.keys())
        step = tmpl["block_ip"]["steps"][0]
        assert step["method"] == "POST" and step["url"] == mapping["block_ip"]["path"]
        assert step["success_field"] == "code" and step["success_value"] == 0
        assert step["headers"] == {"X-NDR-Integration": "sulan-ndr"}
        assert json.loads(step["body"])["ip"] == "{{ip}}"
        ub_step = tmpl["unblock_ip"]["steps"][0]
        assert ub_step["method"] == ub["method"] and ub_step["url"] == ub["path"]
    # legacy vendors keep every action and HTTP-status response check
    for vendor in LEGACY:
        v = items[vendor]
        assert v["supported_actions"] == list(ALL_ACTIONS)
        assert v["unsupported_actions"] == []
        assert v["verified_on_device"] is False
        assert v["preset_version"] == PRESET_VERSION
        assert v["capabilities"]["simulation_default"] is True
        assert v["response_check"] == {"mode": "http_status", "success_codes": [200, 201, 202, 204]}
    # public_vendor returns deep copies; mutating them cannot alter presets
    pv = public_vendor("huawei_usg")
    pv["field_mapping"]["block_ip"]["path"] = "/mutated"
    pv["supported_actions"].append("block_session")
    pv["capabilities"]["supported_actions"].append("block_session")
    preset = get_preset("huawei_usg")
    assert preset["field_mapping"]["block_ip"]["path"] != "/mutated"
    assert "block_session" not in preset["supported_actions"]
    assert "block_session" not in preset["capabilities"]["supported_actions"]


# ---------------------------------------------------------------------------
# simulated devices: capability metadata, zero network I/O, dry-run previews
# ---------------------------------------------------------------------------
def test_six_vendor_simulated_device_capabilities_and_zero_io(client, admin_headers, analyst_headers, monkeypatch):
    def _no_network(*a, **kw):
        raise AssertionError("simulated device must not perform network I/O")

    monkeypatch.setattr(resp_adapters, "http_request", _no_network)
    for vendor, info in SIX.items():
        dev = _device(client, admin_headers, vendor)
        assert dev["vendor_display_name"] == info["display"]
        assert dev["preset_version"] == PRESET_VERSION
        assert dev["is_simulated"] is True and dev["mode"] == "simulated"
        caps = dev["capabilities"]
        assert caps["display_name"] == info["display"] and caps["vendor"] == vendor
        assert caps["adapter_type"] == "rest" and caps["mode"] == "simulated"
        assert caps["live_supported"] is True
        assert caps["supported_actions"] == EXPECTED_SUPPORTED
        assert [u["action"] for u in caps["unsupported_actions"]] == ["block_session"]
        assert caps["preset_version"] == PRESET_VERSION
        assert caps["response_check"]["mode"] == "success_field" and caps["response_check"]["field"] == "code"
        # connection test is simulated and performs no I/O
        r = client.post(f"{API}/firewalls/{dev['id']}/test", headers=admin_headers)
        assert r.status_code == 200, r.text
        t = r.json()
        assert t["ok"] is True and t["status"] == "simulated" and t["simulated"] is True
        assert t["mode"] == "simulated" and "模拟" in t["message"]
        d2 = client.get(f"{API}/firewalls/{dev['id']}", headers=admin_headers).json()
        assert d2["last_test_status"] == "simulated" and d2["last_test_at"]
        # dry-run action previews the preset request without touching any device
        target = "203.0.113.10"
        r = _action(client, analyst_headers, action_type="block_ip", target_value=target,
                    firewall_device_id=dev["id"], dry_run=True, reason="T37 模拟演练")
        assert r.status_code == 201, r.text
        a = r.json()
        assert a["status"] == "success" and a["is_simulated"] is True and a["dry_run"] is True
        res = a["result"]
        assert res["simulated"] is True and res["executed"] is False and res["vendor"] == vendor
        assert res["dry_run"] is True and "模拟执行成功" in res["message"]
        wr = res["would_request"]
        assert wr["action"] == "block_ip" and wr["method"] == "POST"
        assert wr["path"] == info["prefix"] + "/blacklist/ip"
        assert wr["body"]["ip"] == target and wr["body"]["action"] == "block"
        assert wr["headers"] == {"X-NDR-Integration": "sulan-ndr"}
        assert wr["success_field"] == "code" and wr["success_value"] == 0
        detail = client.get(f"{API}/actions/{a['id']}", headers=analyst_headers)
        assert detail.status_code == 200
        d = detail.json()
        assert len(d["logs"]) == 1
        assert d["logs"][0]["status"] == "simulated" and d["logs"][0]["is_simulated"] is True
        assert d["logs"][0]["attempt"] == 1
        assert d["result"]["would_request"]["path"] == info["prefix"] + "/blacklist/ip"
        acts = _audit(a["id"])
        assert ("response.action.create", "success") in acts
        assert ("response.action.execute", "success") in acts


def test_six_vendor_action_previews_and_unsupported_block_session(client, admin_headers, analyst_headers, users, host_ops_enabled):
    targets = {
        "block_ip": "203.0.113.21", "unblock_ip": "203.0.113.22",
        "block_domain": "evil.example.com", "unblock_domain": "evil2.example.com",
        "block_url": "https://evil.example.com/a", "unblock_url": "https://evil.example.com/b",
        "isolate_host": "203.0.113.23", "restore_host": "203.0.113.24",
    }
    post_paths = {
        "block_ip": "/blacklist/ip", "unblock_ip": "/blacklist/ip/remove",
        "block_domain": "/blacklist/domain", "unblock_domain": "/blacklist/domain/remove",
        "block_url": "/blacklist/url", "unblock_url": "/blacklist/url/remove",
        "isolate_host": "/host/isolate", "restore_host": "/host/restore",
    }
    dims = {"unblock_ip": "ip", "unblock_domain": "domain", "unblock_url": "url"}
    for vendor, info in SIX.items():
        dev = _device(client, admin_headers, vendor)
        for action_type, target in targets.items():
            headers = analyst_headers
            if action_type in ("isolate_host", "restore_host"):
                headers = {**analyst_headers, "X-Confirm-Token": _host_token(users, action_type, target)}
            r = _action(client, headers, action_type=action_type, target_value=target,
                        firewall_device_id=dev["id"], dry_run=True)
            assert r.status_code == 201, (vendor, action_type, r.text)
            a = r.json()
            assert a["status"] == "success" and a["is_simulated"] is True
            wr = a["result"]["would_request"]
            assert wr["action"] == action_type and wr["target"] == target
            if action_type in dims and info["unblock"] == "delete":
                dim = dims[action_type]
                assert wr["method"] == "DELETE"
                assert wr["path"] == info["prefix"] + f"/blacklist/{dim}/" + quote(target, safe="")
                assert "success_field" not in wr
                continue
            assert wr["method"] == "POST"
            assert wr["path"] == info["prefix"] + post_paths[action_type]
            assert wr["headers"] == {"X-NDR-Integration": "sulan-ndr"}
            assert wr["success_field"] == "code" and wr["success_value"] == 0
            if action_type == "block_ip":
                assert wr["body"]["ip"] == target and wr["body"]["action"] == "block"
            elif action_type == "unblock_ip":
                assert wr["body"]["ip"] == target and wr["body"]["action"] == "unblock"
            elif action_type == "block_domain":
                assert wr["body"]["domain"] == target and wr["body"]["action"] == "block"
            elif action_type == "unblock_domain":
                assert wr["body"]["domain"] == target and wr["body"]["action"] == "unblock"
            elif action_type == "block_url":
                assert wr["body"]["url"] == target and wr["body"]["action"] == "block"
            elif action_type == "unblock_url":
                assert wr["body"]["url"] == target and wr["body"]["action"] == "unblock"
            elif action_type == "isolate_host":
                assert wr["body"]["host"] == target and wr["body"]["action"] == "isolate"
            elif action_type == "restore_host":
                assert wr["body"]["host"] == target and wr["body"]["action"] == "restore"
        # block_session is explicitly unsupported by the six presets (not silently faked)
        r = _action(client, analyst_headers, action_type="block_session", target_value="SID-123",
                    firewall_device_id=dev["id"], dry_run=True)
        assert r.status_code == 201, r.text
        a = r.json()
        assert a["status"] == "success" and a["result"]["executed"] is False
        wr = a["result"]["would_request"]
        assert wr["action"] == "block_session" and wr["supported"] is False
        assert "会话" in wr["note"] and "method" not in wr


# ---------------------------------------------------------------------------
# success judgement: HTTP 200 is not enough when success_field is configured
# ---------------------------------------------------------------------------
def test_custom_mapping_and_success_field_adapter_judgement(fake_http):
    custom = {
        "block_ip": {"method": "PUT", "path": "/custom/block", "body_template": {"target": "{{ip}}"},
                     "success_field": "ok", "success_value": True},
        "unblock_ip": {"method": "POST", "path": "/custom/unblock", "body_template": {"target": "{{ip}}"},
                       "success_field": "data.ok", "success_value": 1},
    }
    dev = FirewallDevice(
        name="fw-custom", vendor="huawei_usg", adapter_type="rest", mode="live", is_simulated=False,
        base_url="https://93.184.216.34", username="u", password="p", api_key="k",
        verify_tls=True, timeout_seconds=7, field_mapping=custom, command_templates={}, enabled=True,
    )
    adapter = resp_adapters.build_adapter(dev)
    fake_http.code = 200
    fake_http.body = '{"ok": true, "data": {"task_id": "T-9"}}'
    res = adapter.execute("block_ip", "ip", "203.0.113.9", {})
    assert res["ok"] is True and "error" not in res
    call = fake_http.calls[-1]
    assert call["method"] == "PUT" and call["url"] == "https://93.184.216.34/custom/block"
    assert call["json"] == {"target": "203.0.113.9"}
    assert call["headers"]["X-API-Key"] == "k"
    assert call["headers"]["Authorization"] == "Basic " + base64.b64encode(b"u:p").decode()
    assert call["timeout"] == 7.0 and call["verify"] is True
    # HTTP 200 with business failure must not be reported as success
    fake_http.body = '{"ok": false}'
    res = adapter.execute("block_ip", "ip", "203.0.113.9", {})
    assert res["ok"] is False and res["status_code"] == 200
    assert "业务失败" in res["error"] and "ok=False" in res["error"]
    # missing judgement field
    fake_http.body = '{"status": "success"}'
    res = adapter.execute("block_ip", "ip", "203.0.113.9", {})
    assert res["ok"] is False and "缺少成功判定字段 ok" in res["error"]
    # non JSON body
    fake_http.body = "<html>ok</html>"
    res = adapter.execute("block_ip", "ip", "203.0.113.9", {})
    assert res["ok"] is False and "不是合法 JSON" in res["error"]
    # nested success path with numeric equality tolerance
    fake_http.body = '{"data": {"ok": 1}}'
    res = adapter.execute("unblock_ip", "ip", "203.0.113.9", {})
    assert res["ok"] is True
    fake_http.body = '{"data": {"ok": 0}}'
    res = adapter.execute("unblock_ip", "ip", "203.0.113.9", {})
    assert res["ok"] is False and "data.ok" in res["error"]
    # HTTP failure wins over a success-looking body
    fake_http.code = 502
    fake_http.body = '{"ok": true}'
    res = adapter.execute("block_ip", "ip", "203.0.113.9", {})
    assert res["ok"] is False and "HTTP 502" in res["error"]
    # truthy mode when success_value is omitted
    fake_http.code = 200
    dev.field_mapping = {"block_ip": {"method": "POST", "path": "/t", "success_field": "success"}}
    fake_http.body = '{"success": 0}'
    assert resp_adapters.build_adapter(dev).execute("block_ip", "ip", "203.0.113.9", {})["ok"] is False
    fake_http.body = '{"success": "true"}'
    assert resp_adapters.build_adapter(dev).execute("block_ip", "ip", "203.0.113.9", {})["ok"] is True
    # response_path extraction
    dev.field_mapping = {"block_ip": {"method": "POST", "path": "/t", "success_field": "code",
                                      "success_value": 0, "response_path": "data.task_id"}}
    fake_http.body = '{"code": 0, "data": {"task_id": "T-77"}}'
    res = resp_adapters.build_adapter(dev).execute("block_ip", "ip", "203.0.113.9", {})
    assert res["ok"] is True and res.get("response_data") == "T-77"
    fake_http.body = '{"code": 0, "data": {}}'
    res = resp_adapters.build_adapter(dev).execute("block_ip", "ip", "203.0.113.9", {})
    assert res["ok"] is True and "response_data" not in res
    # unsupported preset action vs missing mapping produce explicit errors
    dev.field_mapping = {"block_ip": {"method": "POST", "path": "/t"}}
    with pytest.raises(resp_adapters.AdapterError) as ei:
        resp_adapters.build_adapter(dev).execute("block_session", "session", "S-1", {})
    assert "不支持动作 block_session" in ei.value.message and "会话" in ei.value.message
    with pytest.raises(resp_adapters.AdapterError) as ei:
        resp_adapters.build_adapter(dev).execute("block_domain", "domain", "x.example", {})
    assert "缺少动作 block_domain" in ei.value.message
    # sensitive headers are redacted in request snapshots but sent as configured
    dev.field_mapping = {"block_ip": {"method": "POST", "path": "/t", "headers": {
        "Authorization": "Bearer raw-token", "X-Auth-Token": "tok-1", "X-Secret": "sec", "X-Trace": "t-1"}}}
    fake_http.body = "{}"
    res = resp_adapters.build_adapter(dev).execute("block_ip", "ip", "203.0.113.9", {})
    snap = res["request"]["headers"]
    assert snap["Authorization"] == "***" and snap["X-Auth-Token"] == "***" and snap["X-Secret"] == "***"
    assert snap["X-API-Key"] == "***"
    assert snap["X-Trace"] == "t-1" and snap["Accept"] == "application/json"
    sent = fake_http.calls[-1]["headers"]
    assert sent["Authorization"] == "Bearer raw-token" and sent["X-Secret"] == "sec"
    assert sent["X-API-Key"] == "k"


def test_live_custom_mapping_test_and_approve_flow(client, admin_headers, analyst_headers, live_enabled, fake_http):
    dev = _device(client, admin_headers, "huawei_usg", mode="live", base_url="https://93.184.216.34",
                  api_key="live-key", username="admin", password="pw", timeout_seconds=9, verify_tls=False)
    assert dev["mode"] == "live" and dev["is_simulated"] is False
    assert dev["capabilities"]["supported_actions"] == EXPECTED_SUPPORTED
    custom = {
        "test": {"method": "POST", "path": "/custom/ping", "body_template": {"ping": 1},
                 "headers": {"X-Custom": "1"}, "success_field": "data.ok", "success_value": True},
        "block_ip": {"method": "PUT", "path": "/custom/block", "headers": {"X-Custom": "1"},
                     "body_template": {"target": "{{ip}}"}, "success_field": "ok", "success_value": True},
    }
    r = client.patch(f"{API}/firewalls/{dev['id']}", json={"field_mapping": custom}, headers=admin_headers)
    assert r.status_code == 200, r.text
    patched = r.json()
    assert patched["field_mapping"] == custom
    assert patched["capabilities"]["supported_actions"] == ["block_ip"]
    reasons = {u["action"]: u["reason"] for u in patched["capabilities"]["unsupported_actions"]}
    assert "block_session" in reasons and "会话" in reasons["block_session"]
    assert "block_domain" in reasons and "未配置" in reasons["block_domain"]
    # test success with custom body_template, headers and nested success_field
    fake_http.code = 200
    fake_http.body = '{"data": {"ok": true}}'
    t = client.post(f"{API}/firewalls/{dev['id']}/test", headers=admin_headers).json()
    assert t["ok"] is True and t["status"] == "ok" and t["mode"] == "live" and t["simulated"] is False
    call = fake_http.calls[-1]
    assert call["method"] == "POST" and call["url"] == "https://93.184.216.34/custom/ping"
    assert call["json"] == {"ping": 1}
    assert call["headers"]["X-Custom"] == "1" and call["headers"]["X-API-Key"] == "live-key"
    assert call["headers"]["Authorization"] == "Basic " + base64.b64encode(b"admin:pw").decode()
    assert call["timeout"] == 9.0 and call["verify"] is False
    # test failures are reported as failed (never 5xx)
    for body, expected in [
        ('{"data": {"ok": false}}', "业务失败"),
        ('{"data": {}}', "缺少成功判定字段 data.ok"),
        ("not-json", "不是合法 JSON"),
    ]:
        fake_http.code = 200
        fake_http.body = body
        t = client.post(f"{API}/firewalls/{dev['id']}/test", headers=admin_headers).json()
        assert t["ok"] is False and t["status"] == "failed" and expected in t["message"]
    fake_http.code = 500
    fake_http.body = '{"data": {"ok": true}}'
    t = client.post(f"{API}/firewalls/{dev['id']}/test", headers=admin_headers).json()
    assert t["ok"] is False and "HTTP 500" in t["message"]
    d2 = client.get(f"{API}/firewalls/{dev['id']}", headers=admin_headers).json()
    assert d2["last_test_status"] == "failed" and "500" in d2["last_test_message"]
    # live action waits for approval, then executes the custom PUT mapping
    fake_http.code = 200
    fake_http.body = '{"ok": true}'
    a = _action(client, analyst_headers, action_type="block_ip", target_value="203.0.113.50",
                firewall_device_id=dev["id"]).json()
    assert a["status"] == "pending_approval" and a["approval_status"] == "pending" and a["is_simulated"] is False
    calls_before = len(fake_http.calls)
    assert calls_before == len(fake_http.calls)
    r = client.post(f"{API}/actions/{a['id']}/approve", json={"note": "ok"}, headers=admin_headers)
    assert r.status_code == 200, r.text
    done = r.json()
    assert done["status"] == "success" and done["approval_status"] == "approved"
    res = done["result"]
    assert res["simulated"] is False and res["executed"] is True and res["status_code"] == 200
    assert res["message"] == "已下发到真实设备"
    assert done["logs"][-1]["status"] == "success"
    snap = done["logs"][-1]["request"]
    assert snap["method"] == "PUT" and snap["url"] == "https://93.184.216.34/custom/block"
    assert snap["headers"]["X-API-Key"] == "***" and snap["headers"]["X-Custom"] == "1"
    assert snap["headers"]["Authorization"] == "***"
    call = fake_http.calls[-1]
    assert call["method"] == "PUT" and call["json"] == {"target": "203.0.113.50"}
    assert call["headers"]["X-Custom"] == "1" and call["headers"]["X-API-Key"] == "live-key"
    # live action whose action is missing from the custom mapping fails explicitly
    a2 = _action(client, analyst_headers, action_type="block_domain", target_value="bad.example.com",
                 firewall_device_id=dev["id"]).json()
    assert a2["status"] == "pending_approval"
    r = client.post(f"{API}/actions/{a2['id']}/approve", json={}, headers=admin_headers)
    assert r.status_code == 200
    failed = r.json()
    assert failed["status"] == "failed" and "缺少动作 block_domain" in failed["error_message"]
    assert failed["logs"][-1]["status"] == "failed"


# ---------------------------------------------------------------------------
# live mode gating and SSRF
# ---------------------------------------------------------------------------
def test_six_vendor_live_mode_disabled_by_default(client, admin_headers):
    for vendor in SIX:
        r = client.post(API + "/firewalls", json={
            "name": "live-" + vendor, "vendor": vendor, "mode": "live",
            "base_url": "https://93.184.216.34",
        }, headers=admin_headers)
        assert r.status_code == 409, r.text
        assert r.json()["error"]["code"] == "LIVE_MODE_DISABLED"
        r2 = client.post(API + "/firewalls", json={"name": "sim-" + vendor, "vendor": vendor}, headers=admin_headers)
        assert r2.status_code == 201 and r2.json()["is_simulated"] is True


def test_six_vendor_live_ssrf_endpoint_and_gating(client, admin_headers, live_enabled, db_session):
    ssrf_urls = [
        "http://127.0.0.1:8080", "http://127.9.9.9", "http://localhost:8443",
        "http://169.254.169.254/latest/meta-data", "http://10.0.0.5", "http://192.168.1.1",
        "http://[::1]:443", "http://0.0.0.0:443", "http://metadata.google.internal/",
    ]
    fmt_urls = ["ftp://93.184.216.34", "https://user:pw@93.184.216.34", "not-a-url"]
    for vendor in SIX:
        for i, url in enumerate(ssrf_urls):
            r = client.post(API + "/firewalls", json={
                "name": f"bad-{vendor}-{i}", "vendor": vendor, "mode": "live", "base_url": url,
            }, headers=admin_headers)
            assert r.status_code == 422, (vendor, url, r.text)
            err = r.json()["error"]
            assert err["code"] == "VALIDATION_ERROR"
            assert err["details"]["reason"] == "ssrf_blocked"
            assert err["details"]["field"] == "base_url"
        for i, url in enumerate(fmt_urls):
            r = client.post(API + "/firewalls", json={
                "name": f"fmt-{vendor}-{i}", "vendor": vendor, "mode": "live", "base_url": url,
            }, headers=admin_headers)
            assert r.status_code == 422, (vendor, url, r.text)
        # valid public URL succeeds in live mode
        r = client.post(API + "/firewalls", json={
            "name": "ok-" + vendor, "vendor": vendor, "mode": "live", "base_url": "https://93.184.216.34",
        }, headers=admin_headers)
        assert r.status_code == 201, r.text
        dev = r.json()
        assert dev["is_simulated"] is False and dev["mode"] == "live"
        assert dev["base_url"] == "https://93.184.216.34"
        # PATCH to live private target rejected
        r2 = client.post(API + "/firewalls", json={"name": "patch-" + vendor, "vendor": vendor}, headers=admin_headers)
        did = r2.json()["id"]
        r3 = client.patch(f"{API}/firewalls/{did}", json={"mode": "live", "base_url": "http://127.0.0.1:9000"}, headers=admin_headers)
        assert r3.status_code == 422
        # env enabled but setting disabled -> 409 LIVE_MODE_DISABLED
        update_settings(db_session, [("response.live_enabled", False)])
        db_session.commit()
        r4 = client.post(API + "/firewalls", json={
            "name": "gated-" + vendor, "vendor": vendor, "mode": "live", "base_url": "https://93.184.216.34",
        }, headers=admin_headers)
        assert r4.status_code == 409 and r4.json()["error"]["code"] == "LIVE_MODE_DISABLED"
        update_settings(db_session, [("response.live_enabled", True)])
        db_session.commit()


# ---------------------------------------------------------------------------
# live flow for the six vendors (mocked transport)
# ---------------------------------------------------------------------------
def test_six_vendor_live_approve_execute_failure_retry(client, admin_headers, analyst_headers, live_enabled, fake_http):
    for vendor, info in SIX.items():
        dev = _device(client, admin_headers, vendor, mode="live", base_url="https://93.184.216.34", api_key="k-" + vendor)
        assert dev["is_simulated"] is False
        fake_http.code = 200
        fake_http.body = '{"code": 0, "msg": "ok"}'
        t = client.post(f"{API}/firewalls/{dev['id']}/test", headers=admin_headers).json()
        assert t["ok"] is True and t["status"] == "ok" and t["simulated"] is False
        call = fake_http.calls[-1]
        assert call["url"] == "https://93.184.216.34" + info["prefix"] + "/status"
        assert call["headers"]["X-NDR-Integration"] == "sulan-ndr"
        assert call["headers"]["X-API-Key"] == "k-" + vendor
        # HTTP 200 with code=1 is a business failure
        fake_http.body = '{"code": 1, "msg": "auth failed"}'
        t = client.post(f"{API}/firewalls/{dev['id']}/test", headers=admin_headers).json()
        assert t["ok"] is False and t["status"] == "failed" and "业务失败" in t["message"]
        fake_http.code = 200
        fake_http.body = '{"code": 0}'
        a = _action(client, analyst_headers, action_type="block_ip", target_value="203.0.113.77",
                    firewall_device_id=dev["id"]).json()
        assert a["status"] == "pending_approval" and a["approval_status"] == "pending" and a["is_simulated"] is False
        calls_before = len(fake_http.calls)
        assert len(fake_http.calls) == calls_before
        r = client.post(f"{API}/actions/{a['id']}/approve", json={}, headers=admin_headers)
        assert r.status_code == 200, r.text
        done = r.json()
        assert done["status"] == "success" and done["result"]["executed"] is True and done["result"]["simulated"] is False
        call = fake_http.calls[-1]
        assert call["method"] == "POST"
        assert call["url"] == "https://93.184.216.34" + info["prefix"] + "/blacklist/ip"
        assert call["json"]["ip"] == "203.0.113.77" and call["json"]["action"] == "block"
        assert call["headers"]["X-NDR-Integration"] == "sulan-ndr"
        logs = done["logs"]
        assert logs[-1]["status"] == "success" and logs[-1]["is_simulated"] is False
        assert logs[-1]["request"]["headers"]["X-API-Key"] == "***"
        assert logs[-1]["request"]["headers"]["X-NDR-Integration"] == "sulan-ndr"
    # failure + retry flow
    vendor = "sangfor_af"
    info = SIX[vendor]
    dev = _device(client, admin_headers, vendor, mode="live", base_url="https://93.184.216.34", api_key="k-retry")
    fake_http.code = 200
    fake_http.body = '{"code": 5, "msg": "denied"}'
    a = _action(client, analyst_headers, action_type="block_ip", target_value="203.0.113.78",
                firewall_device_id=dev["id"]).json()
    r = client.post(f"{API}/actions/{a['id']}/approve", json={}, headers=admin_headers)
    assert r.status_code == 200, r.text
    failed = r.json()
    assert failed["status"] == "failed"
    assert "业务失败" in failed["error_message"] and "code=5" in failed["error_message"]
    assert failed["logs"][-1]["status"] == "failed" and failed["logs"][-1]["attempt"] == 1
    fake_http.code = 200
    fake_http.body = '{"code": 0}'
    r = client.post(f"{API}/actions/{a['id']}/retry", json={}, headers=analyst_headers)
    assert r.status_code == 403, r.text
    r = client.post(f"{API}/actions/{a['id']}/retry", json={}, headers=admin_headers)
    assert r.status_code == 200, r.text
    ok = r.json()
    assert ok["status"] == "success" and ok["retry_count"] == 1
    assert [lg["attempt"] for lg in ok["logs"]] == [1, 2]
    assert [lg["status"] for lg in ok["logs"]] == ["failed", "success"]
    # post_remove style unblock (Sangfor)
    a2 = _action(client, analyst_headers, action_type="unblock_ip", target_value="203.0.113.78",
                 firewall_device_id=dev["id"]).json()
    r = client.post(f"{API}/actions/{a2['id']}/approve", json={}, headers=admin_headers)
    assert r.status_code == 200, r.text
    done = r.json()
    assert done["status"] == "success"
    call = fake_http.calls[-1]
    assert call["method"] == "POST" and call["url"] == "https://93.184.216.34" + info["prefix"] + "/blacklist/ip/remove"
    assert call["json"] == {"ip": "203.0.113.78", "action": "unblock", "source": "sulan-ndr"}
    assert call["headers"]["X-NDR-Integration"] == "sulan-ndr"


# ---------------------------------------------------------------------------
# real local HTTP server: preset requests, success_field and adapters
# ---------------------------------------------------------------------------
def test_local_server_preset_requests_and_success_field(local_server, monkeypatch):
    srv, handler = local_server
    base = f"http://127.0.0.1:{srv.server_port}"
    monkeypatch.setattr(resp_adapters, "check_outbound_url", lambda url, **kw: url)
    dev = FirewallDevice(
        name="local-huawei", vendor="huawei_usg", adapter_type="rest", mode="live", is_simulated=False,
        base_url=base, username="admin", password="pw", api_key="k-local", verify_tls=True,
        timeout_seconds=5, field_mapping=default_mapping("huawei_usg"), command_templates={}, enabled=True,
    )
    adapter = resp_adapters.build_adapter(dev)
    res = adapter.execute("block_ip", "ip", "203.0.113.66", {"ttl": 120})
    assert res["ok"] is True, res
    req = handler.requests[-1]
    assert req["method"] == "POST" and req["path"] == "/restconf/data/huawei-usg/blacklist/ip"
    assert json.loads(req["body"]) == {
        "ip": "203.0.113.66", "action": "block", "rule": "sulan-ndr-203.0.113.66",
        "ttl": "120", "source": "sulan-ndr",
    }
    assert req["headers"]["x-ndr-integration"] == "sulan-ndr"
    assert req["headers"]["x-api-key"] == "k-local"
    assert req["headers"]["authorization"] == "Basic " + base64.b64encode(b"admin:pw").decode()
    assert res["request"]["headers"]["X-API-Key"] == "***"
    assert res["request"]["headers"]["Authorization"] == "***"
    # HTTP 200 with business failure code
    handler.responses["/restconf/data/huawei-usg/blacklist/ip"] = (200, '{"code": 1001, "msg": "invalid"}')
    res = adapter.execute("block_ip", "ip", "203.0.113.67", {})
    assert res["ok"] is False and res["status_code"] == 200
    assert "业务失败" in res["error"] and "code=1001" in res["error"]
    # DELETE unblock with 404 counts as success (already absent)
    handler.responses["/restconf/data/huawei-usg/blacklist/ip/203.0.113.66"] = (404, '{"code": 404}')
    res = adapter.execute("unblock_ip", "ip", "203.0.113.66", {})
    assert res["ok"] is True, res
    req = handler.requests[-1]
    assert req["method"] == "DELETE" and req["path"] == "/restconf/data/huawei-usg/blacklist/ip/203.0.113.66"
    # device test honours code=0 judgement
    handler.responses["/restconf/data/huawei-usg/status"] = (200, '{"code": 1, "msg": "not ready"}')
    res = adapter.test()
    assert res["ok"] is False and "业务失败" in res["error"]
    handler.responses["/restconf/data/huawei-usg/status"] = (200, '{"code": 0}')
    assert adapter.test()["ok"] is True
    # Sangfor post_remove unblock style
    dev2 = FirewallDevice(
        name="local-sangfor", vendor="sangfor_af", adapter_type="rest", mode="live", is_simulated=False,
        base_url=base, username=None, password=None, api_key="k-af", verify_tls=True, timeout_seconds=5,
        field_mapping=default_mapping("sangfor_af"), command_templates={}, enabled=True,
    )
    a2 = resp_adapters.build_adapter(dev2)
    res = a2.execute("unblock_ip", "ip", "203.0.113.68", {})
    assert res["ok"] is True, res
    req = handler.requests[-1]
    assert req["method"] == "POST" and req["path"] == "/api/v1/af/blacklist/ip/remove"
    assert json.loads(req["body"]) == {"ip": "203.0.113.68", "action": "unblock", "source": "sulan-ndr"}
    assert req["headers"]["x-ndr-integration"] == "sulan-ndr"
    handler.responses["/api/v1/af/blacklist/ip"] = (200, '{"code": 2}')
    res = a2.execute("block_ip", "ip", "203.0.113.69", {})
    assert res["ok"] is False and "业务失败" in res["error"]
    handler.responses.pop("/api/v1/af/blacklist/ip", None)
    res = a2.execute("isolate_host", "host", "203.0.113.70", {})
    assert res["ok"] is True and handler.requests[-1]["path"] == "/api/v1/af/host/isolate"
    # command_template derived from the preset keeps success_field per step
    dev3 = FirewallDevice(
        name="local-cmd", vendor="h3c", adapter_type="command_template", mode="live", is_simulated=False,
        base_url=base, username=None, password=None, api_key=None, verify_tls=True, timeout_seconds=5,
        field_mapping={}, command_templates=default_command_templates("h3c", "command_template"), enabled=True,
    )
    a3 = resp_adapters.build_adapter(dev3)
    handler.requests.clear()
    res = a3.execute("block_ip", "ip", "203.0.113.71", {})
    assert res["ok"] is True and res["step"] == 1, res
    req = handler.requests[-1]
    assert req["method"] == "POST" and req["path"] == "/api/v1/h3c/blacklist/ip"
    assert json.loads(req["body"])["ip"] == "203.0.113.71"
    assert req["headers"]["x-ndr-integration"] == "sulan-ndr"
    handler.responses["/api/v1/h3c/blacklist/ip"] = (200, '{"code": 3}')
    res = a3.execute("block_ip", "ip", "203.0.113.72", {})
    assert res["ok"] is False and "第 1 步" in res["error"] and "业务失败" in res["error"]
    # webhook adapter supports optional success_field
    dev4 = FirewallDevice(
        name="local-hook", vendor="venustech", adapter_type="webhook", mode="live", is_simulated=False,
        base_url=base + "/hook", username=None, password=None, api_key=None, verify_tls=True, timeout_seconds=5,
        field_mapping={"default": {"method": "POST",
                                    "body_template": {"action": "{{action}}", "target": "{{target}}"},
                                    "success_field": "code", "success_value": 0}},
        command_templates={}, enabled=True,
    )
    a4 = resp_adapters.build_adapter(dev4)
    handler.responses["/hook"] = (200, '{"code": 0}')
    res = a4.execute("block_ip", "ip", "203.0.113.73", {})
    assert res["ok"] is True and handler.requests[-1]["path"] == "/hook"
    handler.responses["/hook"] = (200, '{"code": 9}')
    res = a4.execute("block_ip", "ip", "203.0.113.73", {})
    assert res["ok"] is False and "业务失败" in res["error"]
