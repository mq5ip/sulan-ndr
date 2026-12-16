"""Response policies, actions, approvals, live adapters, rollback and auto-response tests (t11)."""
from __future__ import annotations

import uuid
from datetime import timedelta

import pytest
from sqlalchemy import select

from tests.conftest import wait_until
from app.core import event_bus, issue_confirm_token, to_iso, utcnow
from app.core import settings as core_settings
from app.core import update_settings
from app.core.db import SessionLocal
from app.domains.response import adapters as resp_adapters
from app.domains.response import service as response_service
from app.models.alert import Alert
from app.models.auth import AuditLog
from app.models.response import FirewallDevice, ResponseAction, ResponseActionLog, ResponsePolicy
from app.models.system import ConfirmationToken

API = "/api/v1/response"


# ---------------------------------------------------------------------------
# helpers / fixtures
# ---------------------------------------------------------------------------
def _settings(pairs):
    db = SessionLocal()
    try:
        update_settings(db, pairs)
        db.commit()
    finally:
        db.close()


def _device(client, headers, **kw):
    payload = {"name": "fw-sim-" + uuid.uuid4().hex[:5], "vendor": "generic", "adapter_type": "mock"}
    payload.update(kw)
    r = client.post(API + "/firewalls", json=payload, headers=headers)
    assert r.status_code == 201, r.text
    return r.json()


def _live_device(client, headers, **kw):
    payload = {
        "name": "fw-live-" + uuid.uuid4().hex[:5], "vendor": "generic",
        "adapter_type": "webhook", "mode": "live", "base_url": "https://93.184.216.34/hook",
    }
    payload.update(kw)
    r = client.post(API + "/firewalls", json=payload, headers=headers)
    assert r.status_code == 201, r.text
    d = r.json()
    assert d["is_simulated"] is False
    return d


def _policy(client, headers, device_id, **kw):
    payload = {
        "name": "policy-" + uuid.uuid4().hex[:6],
        "conditions": {"operator": "and", "items": []},
        "action_type": "block_ip", "device_id": device_id,
    }
    payload.update(kw)
    return client.post(API + "/policies", json=payload, headers=headers)


def _action(client, headers, **body):
    return client.post(API + "/actions", json=body, headers=headers)


def _token(users, key, action, target):
    db = SessionLocal()
    try:
        plain, _row = issue_confirm_token(db, users[key], action, target, purpose="host_action")
        db.commit()
        return plain
    finally:
        db.close()


def _audit_actions(resource_id=None):
    db = SessionLocal()
    try:
        stmt = select(AuditLog)
        if resource_id is not None:
            stmt = stmt.where(AuditLog.resource_id == str(resource_id))
        rows = db.scalars(stmt.order_by(AuditLog.id.asc())).all()
        return [(a.action, a.outcome) for a in rows]
    finally:
        db.close()


def _make_alert(db, **kw):
    alert = Alert(
        alert_uid="ALT-T11-" + uuid.uuid4().hex[:10],
        title=kw.get("title", "SSH 暴力破解"),
        severity=kw.get("severity", "high"),
        alert_type=kw.get("alert_type", "brute_force"),
        source=kw.get("source", "ids"),
        engine=kw.get("engine", "signature"),
        src_ip=kw.get("src_ip", "198.51.100.7"),
        dst_ip=kw.get("dst_ip", "10.0.0.5"),
        confidence=kw.get("confidence", 0.9),
        evidence=kw.get("evidence", {}),
        status=kw.get("status", "new"),
    )
    db.add(alert)
    db.commit()
    db.refresh(alert)
    return alert


def _emit_alert(alert):
    event_bus.emit("alert.created", {
        "id": alert.id, "alert_uid": alert.alert_uid, "severity": alert.severity,
        "status": alert.status, "source": alert.source, "title": alert.title,
        "src_ip": alert.src_ip, "dst_ip": alert.dst_ip, "created_at": to_iso(alert.created_at),
    })


@pytest.fixture()
def live_enabled(monkeypatch):
    monkeypatch.setenv("NDR_RESPONSE_LIVE_ENABLED", "true")
    monkeypatch.setattr(core_settings, "response_live_enabled", True)
    _settings([("response.live_enabled", True)])
    return True


@pytest.fixture()
def host_ops_enabled(monkeypatch):
    monkeypatch.setenv("NDR_HOST_OPS_ENABLED", "true")
    monkeypatch.setattr(core_settings, "host_ops_enabled", True)
    _settings([("host.ops_enabled", True)])
    return True


class _FakeHttp:
    """Monkeypatch-able transport for live firewall adapters."""

    def __init__(self):
        self.calls = []
        self.code = 200
        self.body = '{"code": 0, "msg": "ok"}'
        self.raise_exc = None

    def __call__(self, method, url, *, headers=None, json_body=None, data=None, timeout=10.0, verify=True):
        self.calls.append({"method": method, "url": url, "headers": headers, "json": json_body,
                           "data": data, "timeout": timeout, "verify": verify})
        if self.raise_exc is not None:
            raise self.raise_exc
        return resp_adapters.HttpResult(self.code, self.body)


@pytest.fixture()
def fake_http(monkeypatch):
    fake = _FakeHttp()
    monkeypatch.setattr(resp_adapters, "http_request", fake)
    return fake


# ---------------------------------------------------------------------------
# policies CRUD
# ---------------------------------------------------------------------------
def test_policy_crud_validation_and_permissions(client, users, admin_headers, analyst_headers, viewer_headers):
    dev = _device(client, admin_headers)

    r = _policy(client, admin_headers, dev["id"], name="auto-block-brute", enabled=True,
                conditions={"operator": "and", "items": [
                    {"field": "severity", "op": "eq", "value": "high"},
                    {"field": "alert_type", "op": "in", "value": ["brute_force", "port_scan"]},
                ]})
    assert r.status_code == 201, r.text
    p = r.json()
    assert p["name"] == "auto-block-brute"
    assert p["enabled"] is True
    assert p["mode"] == "approval"
    assert p["dry_run"] is True
    assert p["priority"] == 100
    assert p["device_id"] == dev["id"]
    assert p["action_type"] == "block_ip"
    assert p["conditions"]["items"][0]["field"] == "severity"
    assert p["created_at"].endswith("Z")

    # duplicate name
    r = _policy(client, admin_headers, dev["id"], name="auto-block-brute")
    assert r.status_code == 409
    assert r.json()["error"]["code"] == "CONFLICT"

    # unknown condition field
    r = _policy(client, admin_headers, dev["id"], conditions={"operator": "and", "items": [
        {"field": "evil_field", "op": "eq", "value": "x"}]})
    assert r.status_code == 422
    # unknown operator
    r = _policy(client, admin_headers, dev["id"], conditions={"operator": "and", "items": [
        {"field": "severity", "op": "regex", "value": "x"}]})
    assert r.status_code == 422
    # nonexistent device
    r = _policy(client, admin_headers, 999999)
    assert r.status_code == 422
    # bad mode
    r = _policy(client, admin_headers, dev["id"], mode="weird")
    assert r.status_code == 422
    # bad action type
    r = _policy(client, admin_headers, dev["id"], action_type="rm_rf")
    assert r.status_code == 422
    # priority bounds
    r = _policy(client, admin_headers, dev["id"], priority=1001)
    assert r.status_code == 422
    # mode dry_run forces dry_run True
    r = _policy(client, admin_headers, dev["id"], mode="dry_run", dry_run=False)
    assert r.status_code == 201, r.text
    dr = r.json()
    assert dr["dry_run"] is True and dr["mode"] == "dry_run"

    # permissions
    r = _policy(client, analyst_headers, dev["id"])
    assert r.status_code == 403
    r = _policy(client, viewer_headers, dev["id"])
    assert r.status_code == 403
    assert client.get(API + "/policies", headers=viewer_headers).status_code == 200

    # list + filters, priority ascending
    r = client.get(API + "/policies", params={"enabled": "true"}, headers=viewer_headers)
    assert r.status_code == 200
    body = r.json()
    assert body["total"] == 1 and body["items"][0]["name"] == "auto-block-brute"
    r = client.get(API + "/policies", params={"mode": "dry_run"}, headers=viewer_headers)
    assert [x["id"] for x in r.json()["items"]] == [dr["id"]]

    # detail + patch
    r = client.get(API + "/policies/" + str(p["id"]), headers=viewer_headers)
    assert r.status_code == 200 and r.json()["name"] == "auto-block-brute"
    r = client.patch(API + "/policies/" + str(p["id"]), headers=admin_headers,
                     json={"name": "auto-block-brute-v2", "priority": 5, "mode": "auto", "dry_run": False})
    assert r.status_code == 200, r.text
    patched = r.json()
    assert patched["name"] == "auto-block-brute-v2"
    assert patched["priority"] == 5 and patched["mode"] == "auto" and patched["dry_run"] is False
    # ensure old name is free again
    r = _policy(client, admin_headers, dev["id"], name="auto-block-brute")
    assert r.status_code == 201
    # duplicate name on patch
    r = client.patch(API + "/policies/" + str(patched["id"]), headers=admin_headers, json={"name": "auto-block-brute"})
    assert r.status_code == 409
    # analyst cannot patch or delete
    r = client.patch(API + "/policies/" + str(patched["id"]), headers=analyst_headers, json={"priority": 50})
    assert r.status_code == 403
    r = client.delete(API + "/policies/" + str(patched["id"]), headers=analyst_headers)
    assert r.status_code == 403
    # delete
    r = client.delete(API + "/policies/" + str(patched["id"]), headers=admin_headers)
    assert r.status_code == 204
    assert client.get(API + "/policies/" + str(patched["id"]), headers=viewer_headers).status_code == 404
    assert client.get(API + "/policies/999999", headers=viewer_headers).status_code == 404


def test_policy_and_device_delete_referenced(client, users, admin_headers, analyst_headers, viewer_headers):
    dev = _device(client, admin_headers)
    r = _policy(client, admin_headers, dev["id"], enabled=True)
    assert r.status_code == 201
    pid = r.json()["id"]

    # action created via policy -> pending_approval (require_approval default True)
    r = _action(client, analyst_headers, action_type="block_ip", target_value="203.0.113.30", policy_id=pid)
    assert r.status_code == 201, r.text
    a = r.json()
    assert a["status"] == "pending_approval" and a["approval_status"] == "pending"
    assert a["policy_id"] == pid and a["firewall_device_id"] == dev["id"]

    # deleting the referenced policy / device is blocked
    r = client.delete(API + "/policies/" + str(pid), headers=admin_headers)
    assert r.status_code == 409
    err = r.json()["error"]
    assert err["details"]["reason"] == "referenced_by"
    assert err["details"]["referenced_by"]["active_actions"] == 1
    r = client.delete(API + "/firewalls/" + str(dev["id"]), headers=admin_headers)
    assert r.status_code == 409
    assert r.json()["error"]["details"]["reason"] == "referenced_by"

    # cancel the action, then policy can be deleted and the action's policy_id is detached
    r = client.post(API + "/actions/" + str(a["id"]) + "/cancel", headers=analyst_headers)
    assert r.status_code == 200 and r.json()["status"] == "cancelled"
    r = client.delete(API + "/policies/" + str(pid), headers=admin_headers)
    assert r.status_code == 204
    detail = client.get(API + "/actions/" + str(a["id"]), headers=viewer_headers).json()
    assert detail["policy_id"] is None

    # device still referenced by the cancelled action -> 409; remove action row -> delete works
    r = client.delete(API + "/firewalls/" + str(dev["id"]), headers=admin_headers)
    assert r.status_code == 409
    db = SessionLocal()
    try:
        row = db.get(ResponseAction, a["id"])
        row.firewall_device_id = None
        db.commit()
    finally:
        db.close()
    r = client.delete(API + "/firewalls/" + str(dev["id"]), headers=admin_headers)
    assert r.status_code == 204


# ---------------------------------------------------------------------------
# actions: simulated / dry-run / approval
# ---------------------------------------------------------------------------
def test_dry_run_executes_simulated_immediately(client, users, admin_headers, analyst_headers, viewer_headers):
    dev = _device(client, admin_headers)
    r = _action(client, viewer_headers, action_type="block_ip", target_value="203.0.113.10", firewall_device_id=dev["id"])
    assert r.status_code == 403
    r = _action(client, analyst_headers, action_type="block_ip", target_value="203.0.113.10",
                firewall_device_id=dev["id"], dry_run=True, reason="演练")
    assert r.status_code == 201, r.text
    a = r.json()
    assert a["status"] == "success"
    assert a["approval_status"] == "not_required"
    assert a["is_simulated"] is True and a["dry_run"] is True
    assert a["target_type"] == "ip" and a["target_value"] == "203.0.113.10"
    assert a["requested_by"] == users["analyst"].id and a["requested_by_name"] == "t_analyst"
    assert a["action_uid"].startswith("RSP-")
    res = a["result"]
    assert res["simulated"] is True and res["executed"] is False and res["dry_run"] is True
    assert "模拟执行成功" in res["message"]
    assert res["vendor"] == "generic" and res["action_type"] == "block_ip"
    assert a["parameters"]["reason"] == "演练"
    assert a["firewall_device_name"] == dev["name"]

    # detail includes logs
    d = client.get(API + "/actions/" + str(a["id"]), headers=viewer_headers).json()
    assert len(d["logs"]) == 1
    log = d["logs"][0]
    assert log["attempt"] == 1 and log["status"] == "simulated" and log["is_simulated"] is True
    r = client.get(API + "/actions/" + str(a["id"]) + "/logs", headers=viewer_headers).json()
    assert r["total"] == 1 and r["items"][0]["attempt"] == 1

    acts = _audit_actions(a["id"])
    assert ("response.action.create", "success") in acts
    assert ("response.action.execute", "success") in acts


def test_approval_flow_approve(client, users, admin_headers, analyst_headers, viewer_headers):
    dev = _device(client, admin_headers)
    r = _action(client, analyst_headers, action_type="block_ip", target_value="203.0.113.11",
                firewall_device_id=dev["id"])
    assert r.status_code == 201, r.text
    a = r.json()
    assert a["status"] == "pending_approval"
    assert a["approval_status"] == "pending"
    assert a["is_simulated"] is True and a["dry_run"] is False
    assert a["approved_by"] is None and a["approved_at"] is None
    d = client.get(API + "/actions/" + str(a["id"]), headers=viewer_headers).json()
    assert d["logs"] == []

    # only admin can approve / reject
    for h in (analyst_headers, viewer_headers):
        r = client.post(API + "/actions/" + str(a["id"]) + "/approve", headers=h, json={})
        assert r.status_code == 403
        r = client.post(API + "/actions/" + str(a["id"]) + "/reject", headers=h, json={})
        assert r.status_code == 403

    # not-yet-approved cannot be retried / rolled back
    r = client.post(API + "/actions/" + str(a["id"]) + "/retry", headers=analyst_headers)
    assert r.status_code == 409 and r.json()["error"]["details"]["reason"] == "not_retryable"
    r = client.post(API + "/actions/" + str(a["id"]) + "/rollback", headers=analyst_headers)
    assert r.status_code == 409 and r.json()["error"]["details"]["reason"] == "invalid_status"

    r = client.post(API + "/actions/" + str(a["id"]) + "/approve", headers=admin_headers, json={"note": "确认封禁"})
    assert r.status_code == 200, r.text
    done = r.json()
    assert done["status"] == "success"
    assert done["approval_status"] == "approved"
    assert done["approved_by"] == users["admin"].id and done["approved_by_name"] == "t_admin"
    assert done["approved_at"] is not None
    assert done["is_simulated"] is True and done["dry_run"] is False
    assert done["result"]["simulated"] is True and done["result"]["executed"] is False
    assert done["result"].get("dry_run") is None
    assert done["parameters"]["approval_note"] == "确认封禁"
    assert len(done["logs"]) == 1 and done["logs"][0]["status"] == "simulated" and done["logs"][0]["attempt"] == 1

    # second approve / reject now invalid
    r = client.post(API + "/actions/" + str(a["id"]) + "/approve", headers=admin_headers)
    assert r.status_code == 409 and r.json()["error"]["details"]["reason"] == "not_pending_approval"
    r = client.post(API + "/actions/" + str(a["id"]) + "/reject", headers=admin_headers)
    assert r.status_code == 409 and r.json()["error"]["details"]["reason"] == "not_pending_approval"

    acts = _audit_actions(a["id"])
    assert ("response.action.approve", "success") in acts
    assert ("response.action.execute", "success") in acts


def test_reject_cancel_and_ownership(client, users, admin_headers, analyst_headers, viewer_headers):
    dev = _device(client, admin_headers)

    # reject
    a1 = _action(client, analyst_headers, action_type="block_ip", target_value="203.0.113.12",
                 firewall_device_id=dev["id"]).json()
    r = client.post(API + "/actions/" + str(a1["id"]) + "/reject", headers=admin_headers, json={"reason": "风险过高"})
    assert r.status_code == 200, r.text
    rej = r.json()
    assert rej["status"] == "rejected" and rej["approval_status"] == "rejected"
    assert rej["error_message"] == "风险过高"
    assert rej["approved_by"] == users["admin"].id
    d = client.get(API + "/actions/" + str(a1["id"]), headers=viewer_headers).json()
    assert len(d["logs"]) == 1 and d["logs"][0]["status"] == "skipped" and d["logs"][0]["error"] == "风险过高"
    r = client.post(API + "/actions/" + str(a1["id"]) + "/cancel", headers=admin_headers)
    assert r.status_code == 409 and r.json()["error"]["details"]["reason"] == "not_cancellable"

    # cancel own pending action
    a2 = _action(client, analyst_headers, action_type="block_ip", target_value="203.0.113.13",
                 firewall_device_id=dev["id"]).json()
    r = client.post(API + "/actions/" + str(a2["id"]) + "/cancel", headers=analyst_headers)
    assert r.status_code == 200 and r.json()["status"] == "cancelled"
    r = client.post(API + "/actions/" + str(a2["id"]) + "/approve", headers=admin_headers)
    assert r.status_code == 409 and r.json()["error"]["details"]["reason"] == "not_pending_approval"
    d = client.get(API + "/actions/" + str(a2["id"]), headers=viewer_headers).json()
    assert d["logs"][-1]["status"] == "skipped"
    r = client.post(API + "/actions/" + str(a2["id"]) + "/cancel", headers=analyst_headers)
    assert r.status_code == 409 and r.json()["error"]["details"]["reason"] == "not_cancellable"

    # admin may cancel another user's pending action
    a3 = _action(client, analyst_headers, action_type="block_ip", target_value="203.0.113.14",
                 firewall_device_id=dev["id"]).json()
    r = client.post(API + "/actions/" + str(a3["id"]) + "/cancel", headers=admin_headers)
    assert r.status_code == 200 and r.json()["status"] == "cancelled"

    # viewer cannot cancel; analyst cannot cancel someone else's action
    a4 = _action(client, analyst_headers, action_type="block_ip", target_value="203.0.113.15",
                 firewall_device_id=dev["id"]).json()
    r = client.post(API + "/actions/" + str(a4["id"]) + "/cancel", headers=viewer_headers)
    assert r.status_code == 403
    a5 = _action(client, admin_headers, action_type="block_ip", target_value="203.0.113.16",
                 firewall_device_id=dev["id"]).json()
    assert a5["requested_by"] == users["admin"].id
    r = client.post(API + "/actions/" + str(a5["id"]) + "/cancel", headers=analyst_headers)
    assert r.status_code == 403
    assert r.json()["error"]["details"]["reason"] == "not_requester"

    acts = _audit_actions(a1["id"])
    assert ("response.action.reject", "success") in acts
    assert ("response.action.cancel", "success") in _audit_actions(a2["id"])


def test_require_approval_false_auto_executes_simulated(client, users, admin_headers, analyst_headers):
    _settings([("response.require_approval", False)])
    dev = _device(client, admin_headers)
    r = _action(client, analyst_headers, action_type="block_ip", target_value="203.0.113.17",
                firewall_device_id=dev["id"])
    assert r.status_code == 201, r.text
    a = r.json()
    assert a["status"] == "success" and a["approval_status"] == "not_required"
    assert a["is_simulated"] is True
    assert a["result"]["simulated"] is True and a["result"]["executed"] is False
    detail = client.get(API + "/actions/" + str(a["id"]), headers=analyst_headers).json()
    assert detail["logs"][-1]["status"] == "simulated"
    assert detail["logs"][-1]["attempt"] == 1

    # policy in "approval" mode still needs approval even when global require_approval is False
    p = _policy(client, admin_headers, dev["id"], mode="approval").json()
    r = _action(client, analyst_headers, action_type="block_ip", target_value="203.0.113.18", policy_id=p["id"])
    assert r.status_code == 201 and r.json()["status"] == "pending_approval"


# ---------------------------------------------------------------------------
# target validation & self protection
# ---------------------------------------------------------------------------
def test_target_validation(client, users, admin_headers, analyst_headers):
    dev = _device(client, admin_headers)
    disabled = _device(client, admin_headers, enabled=False)
    cases = [
        {"action_type": "rm_rf", "target_value": "1.2.3.4", "firewall_device_id": dev["id"]},
        {"action_type": "block_ip", "target_value": "not-an-ip", "firewall_device_id": dev["id"]},
        {"action_type": "block_ip", "target_value": "999.1.1.1", "firewall_device_id": dev["id"]},
        {"action_type": "block_ip", "firewall_device_id": dev["id"]},
        {"action_type": "block_ip", "target_value": "1.2.3.4", "firewall_device_id": 999999},
        {"action_type": "block_ip", "target_value": "1.2.3.4", "policy_id": 999999},
        {"action_type": "block_ip", "target_value": "1.2.3.4", "firewall_device_id": disabled["id"]},
        {"action_type": "block_ip", "target_value": "203.0.113.1", "target_type": "domain", "firewall_device_id": dev["id"]},
        {"action_type": "block_ip", "target_value": "203.0.113.1"},
        {"action_type": "block_ip", "target_value": "203.0.113.1", "firewall_device_id": dev["id"], "dry_run": "yes"},
        {"action_type": "block_domain", "target_value": "bad domain!", "firewall_device_id": dev["id"]},
        {"action_type": "block_domain", "target_value": "-evil.com", "firewall_device_id": dev["id"]},
        {"action_type": "block_url", "target_value": "ftp://example.com/x", "firewall_device_id": dev["id"]},
        {"action_type": "block_url", "target_value": "not a url", "firewall_device_id": dev["id"]},
        {"action_type": "block_session", "target_value": "bad session id", "firewall_device_id": dev["id"]},
        {"action_type": "block_ip", "firewall_device_id": dev["id"], "target_asset_id": 999999},
    ]
    for body in cases:
        r = _action(client, analyst_headers, **body)
        assert r.status_code == 422, (body, r.status_code, r.text)
        assert r.json()["error"]["code"] == "VALIDATION_ERROR"

    # valid explicit types
    r = _action(client, analyst_headers, action_type="block_domain", target_value="evil.example.com",
                firewall_device_id=dev["id"], dry_run=True)
    assert r.status_code == 201 and r.json()["target_type"] == "domain"
    r = _action(client, analyst_headers, action_type="block_url", target_value="http://evil.example.com/a?b=1",
                firewall_device_id=dev["id"], dry_run=True)
    assert r.status_code == 201 and r.json()["target_type"] == "url"
    r = _action(client, analyst_headers, action_type="block_session", target_value="sess-1:abcdef",
                firewall_device_id=dev["id"], dry_run=True)
    assert r.status_code == 201 and r.json()["target_type"] == "session"


def test_protected_targets(client, users, admin_headers, analyst_headers, host_ops_enabled, monkeypatch):
    monkeypatch.setattr(response_service, "_host_is_linux", lambda: False)
    dev = _device(client, admin_headers)
    for tgt in ("127.0.0.1", "127.5.5.5", "::1", "::ffff:127.0.0.1"):
        r = _action(client, analyst_headers, action_type="block_ip", target_value=tgt,
                    firewall_device_id=dev["id"], dry_run=True)
        assert r.status_code == 400, (tgt, r.text)
        err = r.json()["error"]
        assert err["code"] == "TARGET_BLOCKED"
        assert err["details"]["reason"] == "protected_target"
        assert err["details"]["target"] == tgt

    # configured protected targets (CIDR + single IP)
    _settings([("response.protected_targets", ["10.99.0.0/24", "203.0.113.200"])])
    r = _action(client, analyst_headers, action_type="block_ip", target_value="10.99.0.7",
                firewall_device_id=dev["id"], dry_run=True)
    assert r.status_code == 400 and r.json()["error"]["code"] == "TARGET_BLOCKED"
    r = _action(client, analyst_headers, action_type="block_ip", target_value="203.0.113.200",
                firewall_device_id=dev["id"], dry_run=True)
    assert r.status_code == 400
    r = _action(client, analyst_headers, action_type="block_ip", target_value="203.0.113.201",
                firewall_device_id=dev["id"], dry_run=True)
    assert r.status_code == 201

    # unblocking a protected IP is allowed (only block/isolate are guarded)
    r = _action(client, analyst_headers, action_type="unblock_ip", target_value="127.0.0.1",
                firewall_device_id=dev["id"], dry_run=True)
    assert r.status_code == 201

    # isolate_host guard applies as well
    token = _token(users, "analyst", "host.isolate", "127.0.0.1")
    r = _action(client, analyst_headers, action_type="isolate_host", target_value="127.0.0.1",
                firewall_device_id=dev["id"], dry_run=True)
    assert r.status_code == 400 and r.json()["error"]["code"] == "TARGET_BLOCKED"
    del token


# ---------------------------------------------------------------------------
# host operations (confirmation token gating)
# ---------------------------------------------------------------------------
def test_host_ops_disabled_by_default(client, users, admin_headers, analyst_headers):
    dev = _device(client, admin_headers)
    for action_type in ("isolate_host", "restore_host"):
        r = _action(client, analyst_headers, action_type=action_type, target_value="203.0.113.60",
                    firewall_device_id=dev["id"])
        assert r.status_code == 409, r.text
        err = r.json()["error"]
        assert err["code"] == "HOST_OPS_DISABLED"
        assert err["details"]["reason"] == "host_ops_disabled"
    # even dry_run host action is gated
    r = _action(client, analyst_headers, action_type="isolate_host", target_value="203.0.113.60",
                firewall_device_id=dev["id"], dry_run=True)
    assert r.status_code == 409


def test_host_ops_confirm_token_and_simulated_execution(client, users, admin_headers, analyst_headers,
                                                       host_ops_enabled, monkeypatch):
    monkeypatch.setattr(response_service, "_host_is_linux", lambda: False)
    dev = _device(client, admin_headers)
    body = {"action_type": "isolate_host", "target_value": "203.0.113.60", "firewall_device_id": dev["id"]}

    # missing token
    r = _action(client, analyst_headers, **body)
    assert r.status_code == 428, r.text
    assert r.json()["error"]["code"] == "CONFIRMATION_REQUIRED"
    assert r.json()["error"]["details"]["reason"] == "missing"

    # bogus token
    r = _action(client, analyst_headers, **body, confirm_token="not-a-real-token-1234567890")
    assert r.status_code == 428 and r.json()["error"]["details"]["reason"] == "invalid"

    # token for a different target -> mismatch 422
    other = _token(users, "analyst", "host.isolate", "203.0.113.99")
    r = _action(client, analyst_headers, **{**body, "confirm_token": other})
    assert r.status_code == 422, r.text
    err = r.json()["error"]
    assert err["code"] == "CONFIRMATION_REQUIRED" and err["details"]["reason"] == "mismatch"

    # token for the wrong action -> mismatch
    wrong_action = _token(users, "analyst", "host.restore", "203.0.113.60")
    r = _action(client, analyst_headers, **{**body, "confirm_token": wrong_action})
    assert r.status_code == 422

    # valid token issued to the caller -> pending approval (token only peeked, not consumed)
    token_a = _token(users, "analyst", "host.isolate", "203.0.113.60")
    r = _action(client, analyst_headers, **body, confirm_token=token_a)
    assert r.status_code == 201, r.text
    a = r.json()
    assert a["status"] == "pending_approval" and a["approval_status"] == "pending"
    assert a["is_simulated"] is True and a["dry_run"] is False
    assert a["target_type"] == "host"
    db = SessionLocal()
    try:
        row = db.scalar(select(ConfirmationToken))
        assert row.used_at is None
    finally:
        db.close()

    # approval needs an admin-bound token; missing -> 428
    r = client.post(API + "/actions/" + str(a["id"]) + "/approve", headers=admin_headers)
    assert r.status_code == 428 and r.json()["error"]["details"]["reason"] == "missing"
    # analyst's token does not match the admin approver -> 422
    r = client.post(API + "/actions/" + str(a["id"]) + "/approve",
                    headers={**admin_headers, "X-Confirm-Token": token_a})
    assert r.status_code == 422 and r.json()["error"]["details"]["reason"] == "mismatch"
    # still pending after failed attempts
    assert client.get(API + "/actions/" + str(a["id"]), headers=admin_headers).json()["status"] == "pending_approval"

    token_b = _token(users, "admin", "host.isolate", "203.0.113.60")
    r = client.post(API + "/actions/" + str(a["id"]) + "/approve",
                    headers={**admin_headers, "X-Confirm-Token": token_b})
    assert r.status_code == 200, r.text
    done = r.json()
    assert done["status"] == "success" and done["is_simulated"] is True
    assert done["result"]["simulated"] is True and done["result"]["executed"] is False
    assert done["logs"][-1]["status"] == "simulated"
    # token_b is consumed
    r = client.post(API + "/actions/" + str(a["id"]) + "/approve",
                    headers={**admin_headers, "X-Confirm-Token": token_b})
    assert r.status_code == 409  # action no longer pending_approval

    # restore_host with a token bound to the asset id (target_asset_id) is accepted
    token_r = _token(users, "analyst", "host.restore", "203.0.113.60")
    r = _action(client, analyst_headers, action_type="restore_host", target_value="203.0.113.60",
                firewall_device_id=dev["id"], confirm_token=token_r)
    assert r.status_code == 201 and r.json()["status"] == "pending_approval"

    # when approval is not required the token is consumed at creation and simulated host ops execute
    _settings([("response.require_approval", False)])
    token_c = _token(users, "analyst", "host.isolate", "203.0.113.61")
    r = _action(client, analyst_headers, action_type="isolate_host", target_value="203.0.113.61",
                firewall_device_id=dev["id"], confirm_token=token_c)
    assert r.status_code == 201, r.text
    auto = r.json()
    assert auto["status"] == "success" and auto["approval_status"] == "not_required"
    assert auto["is_simulated"] is True and auto["result"]["executed"] is False
    # token reuse -> 428 used
    r = _action(client, analyst_headers, action_type="isolate_host", target_value="203.0.113.61",
                firewall_device_id=dev["id"], confirm_token=token_c)
    assert r.status_code == 428 and r.json()["error"]["details"]["reason"] == "used"


def test_host_ops_linux_live_execution(client, users, admin_headers, analyst_headers,
                                       host_ops_enabled, live_enabled, fake_http, monkeypatch):
    monkeypatch.setattr(response_service, "_host_is_linux", lambda: True)
    dev = _live_device(client, admin_headers)
    token_a = _token(users, "analyst", "host.isolate", "203.0.113.62")
    r = _action(client, analyst_headers, action_type="isolate_host", target_value="203.0.113.62",
                firewall_device_id=dev["id"], confirm_token=token_a)
    assert r.status_code == 201, r.text
    a = r.json()
    # Linux + live device -> real execution is scheduled, but approval is still required first
    assert a["status"] == "pending_approval" and a["approval_status"] == "pending"
    assert a["is_simulated"] is False and a["dry_run"] is False
    assert len(fake_http.calls) == 0

    # approval requires a fresh admin-bound confirm token
    r = client.post(API + "/actions/" + str(a["id"]) + "/approve", headers=admin_headers)
    assert r.status_code == 428 and r.json()["error"]["details"]["reason"] == "missing"
    token_admin = _token(users, "admin", "host.isolate", "203.0.113.62")
    r = client.post(API + "/actions/" + str(a["id"]) + "/approve",
                    headers={**admin_headers, "X-Confirm-Token": token_admin})
    assert r.status_code == 200, r.text
    done = r.json()
    assert done["status"] == "success" and done["is_simulated"] is False
    assert done["result"]["executed"] is True and done["result"]["simulated"] is False
    assert done["logs"][-1]["status"] == "success" and done["logs"][-1]["is_simulated"] is False
    assert len(fake_http.calls) == 1
    assert fake_http.calls[0]["url"].startswith("https://93.184.216.34/hook")


# ---------------------------------------------------------------------------
# live mode
# ---------------------------------------------------------------------------
def test_live_mode_disabled_blocks_execution(client, users, admin_headers, analyst_headers, live_enabled,
                                           monkeypatch):
    dev = _live_device(client, admin_headers)
    r = _action(client, analyst_headers, action_type="block_ip", target_value="203.0.113.20",
                firewall_device_id=dev["id"])
    assert r.status_code == 201, r.text
    a = r.json()
    assert a["status"] == "pending_approval" and a["is_simulated"] is False

    # switch the runtime setting off -> approve must fail with 409 and leave the action untouched
    _settings([("response.live_enabled", False)])
    r = client.post(API + "/actions/" + str(a["id"]) + "/approve", headers=admin_headers)
    assert r.status_code == 409, r.text
    err = r.json()["error"]
    assert err["code"] == "LIVE_MODE_DISABLED"
    after = client.get(API + "/actions/" + str(a["id"]), headers=admin_headers).json()
    assert after["status"] == "pending_approval" and after["approval_status"] == "pending"

    # re-enable and approve successfully
    _settings([("response.live_enabled", True)])
    fake = _FakeHttp()
    monkeypatch.setattr(resp_adapters, "http_request", fake)
    r = client.post(API + "/actions/" + str(a["id"]) + "/approve", headers=admin_headers)
    assert r.status_code == 200, r.text
    done = r.json()
    assert done["status"] == "success" and done["is_simulated"] is False
    assert done["result"]["executed"] is True and done["result"]["simulated"] is False
    assert len(fake.calls) == 1


def test_live_action_failure_retry_and_audit(client, users, admin_headers, analyst_headers, viewer_headers,
                                             live_enabled, fake_http):
    dev = _live_device(client, admin_headers)
    r = _action(client, analyst_headers, action_type="block_ip", target_value="203.0.113.21",
                firewall_device_id=dev["id"])
    assert r.status_code == 201, r.text
    a = r.json()
    assert a["status"] == "pending_approval" and a["is_simulated"] is False and a["dry_run"] is False

    # first execution fails (device HTTP 500)
    fake_http.code = 500
    fake_http.body = '{"error": "internal error"}'
    r = client.post(API + "/actions/" + str(a["id"]) + "/approve", headers=admin_headers)
    assert r.status_code == 200, r.text
    failed = r.json()
    assert failed["status"] == "failed" and failed["approval_status"] == "approved"
    assert failed["error_message"]
    assert failed["result"]["executed"] is False and failed["result"]["simulated"] is False
    assert failed["result"]["status_code"] == 500
    assert failed["retry_count"] == 0
    assert len(failed["logs"]) == 1
    log1 = failed["logs"][0]
    assert log1["attempt"] == 1 and log1["status"] == "failed" and log1["is_simulated"] is False
    assert log1["request"]["method"] == "POST"
    assert "127.0.0.1" not in str(log1["request"]) and "93.184.216.34" in log1["request"]["url"]
    assert len(fake_http.calls) == 1
    assert fake_http.calls[0]["timeout"] == 10.0

    # analyst may not retry live actions; viewer neither
    r = client.post(API + "/actions/" + str(a["id"]) + "/retry", headers=analyst_headers)
    assert r.status_code == 403 and r.json()["error"]["details"]["reason"] == "admin_required"
    r = client.post(API + "/actions/" + str(a["id"]) + "/retry", headers=viewer_headers)
    assert r.status_code == 403

    # admin retries; second call succeeds
    fake_http.code = 200
    fake_http.body = '{"code": 0, "msg": "blocked"}'
    r = client.post(API + "/actions/" + str(a["id"]) + "/retry", headers=admin_headers)
    assert r.status_code == 200, r.text
    ok = r.json()
    assert ok["status"] == "success" and ok["retry_count"] == 1
    assert ok["is_simulated"] is False
    assert ok["error_message"] is None
    assert ok["result"]["executed"] is True and ok["result"]["simulated"] is False
    assert ok["result"]["status_code"] == 200
    assert len(ok["logs"]) == 2
    assert [x["attempt"] for x in ok["logs"]] == [1, 2]
    assert [x["status"] for x in ok["logs"]] == ["failed", "success"]
    assert ok["logs"][1]["duration_ms"] is not None
    assert len(fake_http.calls) == 2

    # success cannot be retried
    r = client.post(API + "/actions/" + str(a["id"]) + "/retry", headers=admin_headers)
    assert r.status_code == 409 and r.json()["error"]["details"]["reason"] == "not_retryable"

    acts = _audit_actions(a["id"])
    assert ("response.action.approve", "success") in acts
    assert ("response.action.retry", "success") in acts
    assert ("response.action.execute", "failure") in acts
    assert ("response.action.execute", "success") in acts

    # logs endpoint
    logs = client.get(API + "/actions/" + str(a["id"]) + "/logs", headers=viewer_headers).json()
    assert logs["total"] == 2 and logs["items"][0]["attempt"] == 1


def test_retry_max_attempts_exceeded(client, users, admin_headers, analyst_headers):
    dev = _device(client, admin_headers)
    a = _action(client, analyst_headers, action_type="block_ip", target_value="203.0.113.22",
                firewall_device_id=dev["id"], dry_run=True).json()
    db = SessionLocal()
    try:
        row = db.get(ResponseAction, a["id"])
        row.status = "failed"
        row.retry_count = row.max_retries
        row.error_message = "boom"
        db.commit()
    finally:
        db.close()
    r = client.post(API + "/actions/" + str(a["id"]) + "/retry", headers=analyst_headers)
    assert r.status_code == 409, r.text
    assert r.json()["error"]["details"]["reason"] == "max_retries_exceeded"

    # simulated failure can be retried by an analyst and succeeds
    db = SessionLocal()
    try:
        row = db.get(ResponseAction, a["id"])
        row.retry_count = 0
        row.is_simulated = True
        row.approval_status = "not_required"
        db.commit()
    finally:
        db.close()
    r = client.post(API + "/actions/" + str(a["id"]) + "/retry", headers=analyst_headers)
    assert r.status_code == 200, r.text
    retried = r.json()
    assert retried["status"] == "success" and retried["retry_count"] == 1
    assert retried["is_simulated"] is True
    assert retried["logs"][-1]["status"] == "simulated"


def test_live_device_unavailable_or_disabled_fails_cleanly(client, users, admin_headers, analyst_headers,
                                                           live_enabled, fake_http):
    dev = _live_device(client, admin_headers)
    a = _action(client, analyst_headers, action_type="block_ip", target_value="203.0.113.23",
                firewall_device_id=dev["id"]).json()

    # disable the device after the action was queued -> failure "已停用"
    r = client.patch(API + "/firewalls/" + str(dev["id"]), headers=admin_headers, json={"enabled": False})
    assert r.status_code == 200 and r.json()["enabled"] is False
    r = client.post(API + "/actions/" + str(a["id"]) + "/approve", headers=admin_headers)
    assert r.status_code == 200, r.text
    res = r.json()
    assert res["status"] == "failed"
    assert "停用" in res["error_message"]
    assert res["result"]["executed"] is False
    assert len(fake_http.calls) == 0
    assert res["logs"][-1]["status"] == "failed"

    # transport exception is normalized into a failed result with the error text
    r = client.patch(API + "/firewalls/" + str(dev["id"]), headers=admin_headers, json={"enabled": True})
    assert r.status_code == 200
    b = _action(client, analyst_headers, action_type="block_ip", target_value="203.0.113.24",
                firewall_device_id=dev["id"]).json()
    fake_http.raise_exc = ConnectionError("connect timeout")
    r = client.post(API + "/actions/" + str(b["id"]) + "/approve", headers=admin_headers)
    assert r.status_code == 200, r.text
    res = r.json()
    assert res["status"] == "failed"
    assert "connect timeout" in res["error_message"]
    assert res["logs"][-1]["is_simulated"] is False


# ---------------------------------------------------------------------------
# rollback
# ---------------------------------------------------------------------------
def test_rollback_simulated_and_guards(client, users, admin_headers, analyst_headers, viewer_headers):
    dev = _device(client, admin_headers)
    a = _action(client, analyst_headers, action_type="block_ip", target_value="203.0.113.30",
                firewall_device_id=dev["id"], dry_run=True).json()
    assert a["status"] == "success"

    r = client.post(API + "/actions/" + str(a["id"]) + "/rollback", headers=viewer_headers)
    assert r.status_code == 403
    r = client.post(API + "/actions/" + str(a["id"]) + "/rollback", headers=analyst_headers)
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["original_action_id"] == a["id"]
    assert body["original_status"] == "rolled_back"
    comp = body["action"]
    assert comp["action_type"] == "unblock_ip"
    assert comp["target_value"] == "203.0.113.30" and comp["target_type"] == "ip"
    assert comp["rollback_of_id"] == a["id"]
    assert comp["status"] == "success" and comp["is_simulated"] is True and comp["dry_run"] is True
    assert comp["result"]["simulated"] is True and comp["result"]["executed"] is False
    assert comp["policy_id"] is None

    # original now rolled_back; second rollback is rejected
    orig = client.get(API + "/actions/" + str(a["id"]), headers=viewer_headers).json()
    assert orig["status"] == "rolled_back"
    r = client.post(API + "/actions/" + str(a["id"]) + "/rollback", headers=analyst_headers)
    assert r.status_code == 409 and r.json()["error"]["details"]["reason"] == "already_rolled_back"

    # rollback of a rolled_back compensation is itself reversible -> creates block_ip again
    r = client.post(API + "/actions/" + str(comp["id"]) + "/rollback", headers=analyst_headers)
    assert r.status_code == 201, r.text
    comp2 = r.json()["action"]
    assert comp2["action_type"] == "block_ip" and comp2["rollback_of_id"] == comp["id"]

    # block_session is not reversible
    s = _action(client, analyst_headers, action_type="block_session", target_value="sess-9:xyz",
                firewall_device_id=dev["id"], dry_run=True).json()
    r = client.post(API + "/actions/" + str(s["id"]) + "/rollback", headers=analyst_headers)
    assert r.status_code == 409 and r.json()["error"]["details"]["reason"] == "not_reversible"

    # pending / failed actions cannot be rolled back
    p = _action(client, analyst_headers, action_type="block_ip", target_value="203.0.113.31",
                firewall_device_id=dev["id"]).json()
    assert p["status"] == "pending_approval"
    r = client.post(API + "/actions/" + str(p["id"]) + "/rollback", headers=admin_headers)
    assert r.status_code == 409 and r.json()["error"]["details"]["reason"] == "invalid_status"

    assert ("response.action.rollback", "success") in _audit_actions(a["id"])
    assert ("response.action.rolled_back", "success") in _audit_actions(a["id"])


def test_rollback_live_requires_admin_and_approval(client, users, admin_headers, analyst_headers,
                                                   live_enabled, fake_http):
    dev = _live_device(client, admin_headers)
    a = _action(client, analyst_headers, action_type="block_ip", target_value="203.0.113.32",
                firewall_device_id=dev["id"]).json()
    r = client.post(API + "/actions/" + str(a["id"]) + "/approve", headers=admin_headers)
    assert r.status_code == 200 and r.json()["status"] == "success", r.text

    # analyst cannot roll back a live action
    r = client.post(API + "/actions/" + str(a["id"]) + "/rollback", headers=analyst_headers)
    assert r.status_code == 403 and r.json()["error"]["details"]["reason"] == "admin_required"

    # admin rollback creates a pending live compensation (never auto-executed)
    r = client.post(API + "/actions/" + str(a["id"]) + "/rollback", headers=admin_headers)
    assert r.status_code == 201, r.text
    body = r.json()
    comp = body["action"]
    assert comp["action_type"] == "unblock_ip"
    assert comp["status"] == "pending_approval" and comp["approval_status"] == "pending"
    assert comp["is_simulated"] is False and comp["rollback_of_id"] == a["id"]
    assert body["original_status"] == "success"
    orig = client.get(API + "/actions/" + str(a["id"]), headers=admin_headers).json()
    assert orig["status"] == "success"

    # approving the compensation executes it and marks the original as rolled_back
    r = client.post(API + "/actions/" + str(comp["id"]) + "/approve", headers=admin_headers)
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "success"
    orig = client.get(API + "/actions/" + str(a["id"]), headers=admin_headers).json()
    assert orig["status"] == "rolled_back"
    r = client.post(API + "/actions/" + str(a["id"]) + "/rollback", headers=admin_headers)
    assert r.status_code == 409 and r.json()["error"]["details"]["reason"] == "already_rolled_back"
    assert len(fake_http.calls) == 2


# ---------------------------------------------------------------------------
# auto-response policies triggered by alert events
# ---------------------------------------------------------------------------
def test_auto_policy_block_ip_on_alert_event(client, users, admin_headers, analyst_headers):
    _settings([("response.require_approval", False)])
    dev = _device(client, admin_headers)
    cond = {"operator": "and", "items": [
        {"field": "severity", "op": "eq", "value": "high"},
        {"field": "alert_type", "op": "eq", "value": "brute_force"},
        {"field": "src_ip", "op": "startswith", "value": "198.51.100."},
    ]}
    p = _policy(client, admin_headers, dev["id"], enabled=True, mode="auto", dry_run=False,
                conditions=cond, priority=10, action_type="block_ip").json()
    # lower priority (higher number) matching policy must not fire for the same alert
    p2 = _policy(client, admin_headers, dev["id"], enabled=True, mode="auto", dry_run=False,
                 conditions=cond, priority=50, action_type="block_session").json()
    # disabled policy is ignored
    _policy(client, admin_headers, dev["id"], enabled=False, mode="auto", dry_run=False,
            conditions=cond, action_type="block_session")

    db = SessionLocal()
    try:
        alert = _make_alert(db, severity="high", alert_type="brute_force", src_ip="198.51.100.7")
        _emit_alert(alert)
        alert_id = alert.id
    finally:
        db.close()

    r = client.get(API + "/actions", params={"alert_id": alert_id}, headers=analyst_headers)
    assert r.status_code == 200
    items = r.json()["items"]
    assert len(items) == 1, items
    a = items[0]
    assert a["action_type"] == "block_ip"
    assert a["target_value"] == "198.51.100.7" and a["target_type"] == "ip"
    assert a["policy_id"] == p["id"] and a["firewall_device_id"] == dev["id"]
    assert a["status"] == "success" and a["is_simulated"] is True and a["dry_run"] is False
    assert a["approval_status"] == "not_required"
    assert a["requested_by"] is None and a["requested_by_name"] == "系统自动"
    assert a["parameters"]["policy_id"] == p["id"]
    assert a["parameters"]["alert_uid"]
    detail = client.get(API + "/actions/" + str(a["id"]), headers=analyst_headers).json()
    assert detail["result"]["simulated"] is True and detail["result"]["executed"] is False
    assert detail["logs"][-1]["status"] == "simulated"
    assert p2["id"] != p["id"]

    # emitting the same alert again does not create duplicates
    db = SessionLocal()
    try:
        alert = db.get(Alert, alert_id)
        _emit_alert(alert)
    finally:
        db.close()
    r = client.get(API + "/actions", params={"alert_id": alert_id}, headers=analyst_headers)
    assert r.json()["total"] == 1

    # non-matching alert -> nothing
    db = SessionLocal()
    try:
        other = _make_alert(db, severity="low", alert_type="port_scan", src_ip="203.0.113.250")
        _emit_alert(other)
        other_id = other.id
    finally:
        db.close()
    r = client.get(API + "/actions", params={"alert_id": other_id}, headers=analyst_headers)
    assert r.json()["total"] == 0


def test_auto_policy_dry_run_and_approval_modes(client, users, admin_headers, live_enabled, fake_http):
    dev = _device(client, admin_headers)
    cond = {"operator": "and", "items": [{"field": "alert_type", "op": "eq", "value": "port_scan"}]}
    # dry-run policy (mode=dry_run forces dry_run) with require_approval True: still executes simulated immediately
    pd = _policy(client, admin_headers, dev["id"], enabled=True, mode="dry_run", dry_run=False,
                 conditions=cond, priority=10, action_type="block_ip").json()
    assert pd["dry_run"] is True

    db = SessionLocal()
    try:
        alert = _make_alert(db, severity="high", alert_type="port_scan", src_ip="203.0.113.70")
        _emit_alert(alert)
        alert_id = alert.id
    finally:
        db.close()
    items = client.get(API + "/actions", params={"alert_id": alert_id}, headers=admin_headers).json()["items"]
    assert len(items) == 1
    a = items[0]
    assert a["status"] == "success" and a["dry_run"] is True and a["is_simulated"] is True
    assert a["policy_id"] == pd["id"]
    d = client.get(API + "/actions/" + str(a["id"]), headers=admin_headers).json()
    assert d["result"]["dry_run"] is True and d["result"]["executed"] is False

    # approval policy + global require_approval True -> pending_approval
    cond2 = {"operator": "and", "items": [{"field": "alert_type", "op": "eq", "value": "c2_beacon"}]}
    p2 = _policy(client, admin_headers, dev["id"], enabled=True, mode="auto", dry_run=False,
                 conditions=cond2, action_type="block_ip").json()
    db = SessionLocal()
    try:
        alert = _make_alert(db, severity="high", alert_type="c2_beacon", src_ip="203.0.113.71")
        _emit_alert(alert)
        alert_id = alert.id
    finally:
        db.close()
    items = client.get(API + "/actions", params={"alert_id": alert_id}, headers=admin_headers).json()["items"]
    assert len(items) == 1
    a = items[0]
    assert a["policy_id"] == p2["id"]
    assert a["status"] == "pending_approval" and a["approval_status"] == "pending"
    r = client.post(API + "/actions/" + str(a["id"]) + "/approve", headers=admin_headers)
    assert r.status_code == 200 and r.json()["status"] == "success"
    assert r.json()["logs"][-1]["status"] == "simulated"

    # a live device target always requires approval, even with require_approval False / mode auto
    _settings([("response.require_approval", False)])
    ldev = _live_device(client, admin_headers)
    cond3 = {"operator": "and", "items": [{"field": "alert_type", "op": "eq", "value": "c2_live"}]}
    p3 = _policy(client, admin_headers, ldev["id"], enabled=True, mode="auto", dry_run=False,
                 conditions=cond3, action_type="block_ip").json()
    db = SessionLocal()
    try:
        alert = _make_alert(db, severity="critical", alert_type="c2_live", src_ip="203.0.113.72")
        _emit_alert(alert)
        alert_id = alert.id
    finally:
        db.close()
    items = client.get(API + "/actions", params={"alert_id": alert_id}, headers=admin_headers).json()["items"]
    assert len(items) == 1
    a = items[0]
    assert a["policy_id"] == p3["id"]
    assert a["status"] == "pending_approval" and a["is_simulated"] is False
    assert len(fake_http.calls) == 0

    # resolved alerts are ignored
    db = SessionLocal()
    try:
        alert = _make_alert(db, severity="high", alert_type="port_scan", src_ip="203.0.113.73", status="resolved")
        _emit_alert(alert)
        alert_id = alert.id
    finally:
        db.close()
    assert client.get(API + "/actions", params={"alert_id": alert_id}, headers=admin_headers).json()["total"] == 0


# ---------------------------------------------------------------------------
# listing / stats
# ---------------------------------------------------------------------------
def test_actions_listing_filters_and_stats(client, users, admin_headers, analyst_headers, viewer_headers):
    dev1 = _device(client, admin_headers, name="fw-a")
    dev2 = _device(client, admin_headers, name="fw-b")

    a_ok = _action(client, analyst_headers, action_type="block_ip", target_value="203.0.113.40",
                   firewall_device_id=dev1["id"], dry_run=True).json()
    a_pending = _action(client, analyst_headers, action_type="block_domain", target_value="evil.example.com",
                        firewall_device_id=dev1["id"]).json()
    a_cancel = _action(client, analyst_headers, action_type="block_url", target_value="http://evil.example.com/x",
                       firewall_device_id=dev2["id"]).json()
    client.post(API + "/actions/" + str(a_cancel["id"]) + "/cancel", headers=analyst_headers)
    a_rej = _action(client, admin_headers, action_type="block_ip", target_value="203.0.113.41",
                    firewall_device_id=dev2["id"]).json()
    client.post(API + "/actions/" + str(a_rej["id"]) + "/reject", headers=admin_headers)

    r = client.get(API + "/actions", headers=viewer_headers)
    assert r.status_code == 200
    body = r.json()
    assert body["total"] == 4 and body["page"] == 1 and body["page_size"] == 20 and body["pages"] == 1
    assert all("logs" not in x for x in body["items"])
    # default sort -created_at (newest first)
    assert body["items"][0]["id"] == a_rej["id"]

    r = client.get(API + "/actions", params={"status": ["success", "cancelled"]}, headers=viewer_headers)
    assert {x["id"] for x in r.json()["items"]} == {a_ok["id"], a_cancel["id"]}
    r = client.get(API + "/actions", params={"status": "pending_approval", "approval_status": "pending"},
                   headers=viewer_headers)
    assert [x["id"] for x in r.json()["items"]] == [a_pending["id"]]
    r = client.get(API + "/actions", params={"dry_run": "true"}, headers=viewer_headers)
    assert [x["id"] for x in r.json()["items"]] == [a_ok["id"]]
    r = client.get(API + "/actions", params={"is_simulated": "true"}, headers=viewer_headers)
    assert r.json()["total"] == 4
    r = client.get(API + "/actions", params={"action_type": "block_domain"}, headers=viewer_headers)
    assert [x["id"] for x in r.json()["items"]] == [a_pending["id"]]
    r = client.get(API + "/actions", params={"firewall_device_id": dev2["id"]}, headers=viewer_headers)
    assert {x["id"] for x in r.json()["items"]} == {a_cancel["id"], a_rej["id"]}
    r = client.get(API + "/actions", params={"requested_by": users["admin"].id}, headers=viewer_headers)
    assert [x["id"] for x in r.json()["items"]] == [a_rej["id"]]
    r = client.get(API + "/actions", params={"q": "evil.example.com"}, headers=viewer_headers)
    assert {x["id"] for x in r.json()["items"]} == {a_pending["id"], a_cancel["id"]}
    r = client.get(API + "/actions", params={"q": a_ok["action_uid"]}, headers=viewer_headers)
    assert [x["id"] for x in r.json()["items"]] == [a_ok["id"]]
    r = client.get(API + "/actions", params={"sort": "created_at"}, headers=viewer_headers)
    assert r.json()["items"][0]["id"] == a_ok["id"]
    r = client.get(API + "/actions", params={"include": "result"}, headers=viewer_headers)
    assert "result" in r.json()["items"][0]
    r = client.get(API + "/actions", params={"sort": "bogus"}, headers=viewer_headers)
    assert r.status_code == 200
    # request-id style error body on 404
    r = client.get(API + "/actions/999999", headers=viewer_headers)
    assert r.status_code == 404
    err = r.json()["error"]
    assert set(err) >= {"code", "message", "details", "request_id"}
    # time range filter (start/end need timezone; naive -> 422)
    future = utcnow() + timedelta(hours=1)
    r = client.get(API + "/actions", params={"start": to_iso(future), "end": to_iso(future + timedelta(hours=1))},
                   headers=viewer_headers)
    assert r.status_code == 200 and r.json()["total"] == 0
    r = client.get(API + "/actions", params={"start": "not-a-date"}, headers=viewer_headers)
    assert r.status_code == 422
    r = client.get(API + "/actions", params={"start": to_iso(future), "end": to_iso(future - timedelta(hours=1))},
                   headers=viewer_headers)
    assert r.status_code == 200 and r.json()["total"] == 0

    # stats
    r = client.get(API + "/stats", headers=viewer_headers)
    assert r.status_code == 200, r.text
    st = r.json()
    assert st["total"] == 4
    assert st["by_status"]["success"] == 1 and st["by_status"]["pending_approval"] == 1
    assert st["by_status"]["cancelled"] == 1 and st["by_status"]["rejected"] == 1
    assert st["simulated"] == 4 and st["live"] == 0 and st["pending_approval"] == 1
    types = {x["action_type"]: x for x in st["by_action_type"]}
    assert types["block_ip"]["count"] == 2
    assert types["block_ip"]["success"] == 1
    assert types["block_domain"]["count"] == 1 and types["block_domain"]["failed"] == 0
    devices = {x["device_id"]: x for x in st["by_device"]}
    assert devices[dev1["id"]]["count"] == 2 and devices[dev1["id"]]["name"] == "fw-a"
    assert devices[dev2["id"]]["count"] == 2
    assert "avg_duration_ms" in st
    assert isinstance(st["timeline"], list) and sum(x["count"] for x in st["timeline"]) == 4
    # future range -> empty
    r = client.get(API + "/stats", params={"start": to_iso(future), "end": to_iso(future + timedelta(hours=1))},
                   headers=viewer_headers)
    assert r.status_code == 200 and r.json()["total"] == 0
    r = client.get(API + "/stats", params={"start": to_iso(future), "end": to_iso(future - timedelta(hours=1))},
                   headers=viewer_headers)
    assert r.status_code == 422
