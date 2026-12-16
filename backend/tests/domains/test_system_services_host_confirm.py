"""Tests for /system/services, /system/confirmations and /system/host/reboot."""
from __future__ import annotations

from types import SimpleNamespace

import pytest
from sqlalchemy import select

from app.domains.system import hostops
from app.models.system import ConfirmationToken, SystemSetting

API = "/api/v1"


def _force_non_linux(monkeypatch):
    monkeypatch.setattr(hostops, "is_linux", lambda: False)
    monkeypatch.setattr(hostops, "systemd_available", lambda: False)
    monkeypatch.setattr(hostops, "is_docker", lambda: False)


def _enable_host_ops(monkeypatch, db_session):
    monkeypatch.setattr(hostops, "host_ops_env_enabled", lambda: True)
    row = db_session.scalar(select(SystemSetting).where(SystemSetting.key == "host.ops_enabled"))
    assert row is not None
    row.value = True
    db_session.commit()


def _issue(client, headers, action, target, purpose=None):
    payload = {"action": action, "target": target}
    if purpose is not None:
        payload["purpose"] = purpose
    resp = client.post(f"{API}/system/confirmations", headers=headers, json=payload)
    assert resp.status_code == 201, resp.text
    return resp.json()


@pytest.fixture()
def no_subprocess(monkeypatch):
    calls = []

    def _fail(*args, **kwargs):  # pragma: no cover - guard
        calls.append((args, kwargs))
        raise AssertionError("real subprocess.run must not be called in tests")

    monkeypatch.setattr(hostops.subprocess, "run", _fail)
    return calls


# ---------------------------------------------------------------------------
# Services
# ---------------------------------------------------------------------------
def test_services_list_non_linux_simulated(client, viewer_headers, analyst_headers, monkeypatch):
    _force_non_linux(monkeypatch)
    assert client.get(f"{API}/system/services").status_code == 401
    for headers in (viewer_headers, analyst_headers):
        resp = client.get(f"{API}/system/services", headers=headers)
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert body["platform"] == {"is_linux": False, "is_docker": False, "systemd_available": False}
        assert len(body["items"]) == 1
        item = body["items"][0]
        assert item["name"] == "ndr-api"
        assert item["status"] == "running"
        assert item["managed"] is False
        assert item["restartable"] is False
        assert item["requires_confirm"] is True
        assert item["simulated"] is True
        assert item["on_linux"] is False
        assert isinstance(item["pid"], int) and item["pid"] > 0
        assert item["last_checked_at"].endswith("Z")
        assert item["display_name"] == "溯澜 NDR 后端服务"


def test_service_restart_simulated_and_permissions(
    client, admin_headers, analyst_headers, viewer_headers, monkeypatch, no_subprocess
):
    _force_non_linux(monkeypatch)
    url = f"{API}/system/services/ndr-api/restart"
    assert client.post(url).status_code == 401
    assert client.post(url, headers=viewer_headers).status_code == 403
    assert client.post(url, headers=analyst_headers).status_code == 403

    resp = client.post(url, headers=admin_headers)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["name"] == "ndr-api"
    assert body["status"] == "simulated"
    assert body["executed"] is False
    assert body["simulated"] is True
    assert "模拟" in body["message"]
    assert no_subprocess == []

    # explicit body without token still simulated (no token required off-Linux)
    resp = client.post(url, headers=admin_headers, json={})
    assert resp.status_code == 200 and resp.json()["simulated"] is True

    # unknown service
    assert client.post(
        f"{API}/system/services/not-a-service/restart", headers=admin_headers
    ).status_code == 404

    # audit trail exists
    logs = client.get(
        f"{API}/audit-logs",
        headers=admin_headers,
        params={"action": "system.service.restart", "page_size": 50},
    ).json()
    assert logs["total"] >= 2
    detail = logs["items"][0].get("detail")
    assert detail is None or detail.get("simulated") is True


def test_services_linux_unmanaged_falls_back_to_simulated(client, admin_headers, monkeypatch):
    monkeypatch.setattr(hostops, "is_linux", lambda: True)
    monkeypatch.setattr(hostops, "systemd_available", lambda: True)
    monkeypatch.setattr(hostops, "is_docker", lambda: False)

    def fake_run(argv, timeout=15.0, input_text=None):
        return hostops.CommandResult(
            ok=True, returncode=0, stdout="LoadState=not-found\nActiveState=inactive\nSubState=dead\nMainPID=0\nActiveEnterTimestamp=\n"
        )

    monkeypatch.setattr(hostops, "run_command", fake_run)
    resp = client.get(f"{API}/system/services", headers=admin_headers)
    assert resp.status_code == 200
    body = resp.json()
    assert body["platform"]["is_linux"] is True
    assert body["platform"]["systemd_available"] is True
    assert len(body["items"]) == 1
    item = body["items"][0]
    assert item["name"] == "ndr-api"
    assert item["simulated"] is True
    assert item["managed"] is False
    assert item["on_linux"] is True

    # still simulated restart, no token needed
    resp = client.post(f"{API}/system/services/ndr-api/restart", headers=admin_headers)
    assert resp.status_code == 200
    assert resp.json()["simulated"] is True


def test_services_linux_managed_restart_flow(
    client, admin_headers, db_session, monkeypatch
):
    monkeypatch.setattr(hostops, "is_linux", lambda: True)
    monkeypatch.setattr(hostops, "systemd_available", lambda: True)
    monkeypatch.setattr(hostops, "is_docker", lambda: False)

    recorded = []

    def fake_run(argv, timeout=15.0, input_text=None):
        argv = list(argv)
        recorded.append(argv)
        if argv[:2] == ["systemctl", "show"]:
            unit = argv[2]
            if unit == "ndr-api.service":
                return hostops.CommandResult(
                    ok=True,
                    returncode=0,
                    stdout=(
                        "LoadState=loaded\nActiveState=active\nSubState=running\n"
                        "MainPID=4321\nActiveEnterTimestamp=\n"
                    ),
                    argv=argv,
                )
            return hostops.CommandResult(ok=True, returncode=0, stdout="LoadState=not-found\nActiveState=inactive\nSubState=dead\nMainPID=0\nActiveEnterTimestamp=\n", argv=argv)
        return hostops.CommandResult(ok=True, returncode=0, stdout="", stderr="", argv=argv)

    monkeypatch.setattr(hostops, "run_command", fake_run)
    scheduled = []

    def fake_schedule(delay, func, *, name="host-op"):
        scheduled.append((delay, func, name))
        return SimpleNamespace(cancel=lambda: None, daemon=True)

    monkeypatch.setattr(hostops, "schedule_background", fake_schedule)

    # listing reflects the managed unit
    resp = client.get(f"{API}/system/services", headers=admin_headers)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert len(body["items"]) == 1
    item = body["items"][0]
    assert item["name"] == "ndr-api"
    assert item["status"] == "running"
    assert item["managed"] is True
    assert item["restartable"] is True
    assert item["on_linux"] is True
    assert item["simulated"] is False
    assert item["pid"] == 4321
    show_calls = [c for c in recorded if c[:2] == ["systemctl", "show"]]
    assert len(show_calls) >= 1
    shown_units = {c[2] for c in show_calls}
    assert "ndr-api.service" in shown_units
    assert shown_units <= {
        "ndr-api.service", "ndr-capture.service", "ndr-probe.service",
        "postgresql.service", "docker.service",
    }
    assert all(len(c) >= 4 and c[3] == "-p" for c in show_calls)

    url = f"{API}/system/services/ndr-api/restart"

    # 1) missing token -> 428, nothing scheduled
    resp = client.post(url, headers=admin_headers, json={})
    assert resp.status_code == 428, resp.text
    err = resp.json()["error"]
    assert err["code"] == "CONFIRMATION_REQUIRED"
    assert err["details"]["reason"] == "missing"
    assert scheduled == []

    # 2) token issued for another action -> mismatch 422
    other = _issue(client, admin_headers, "host.reboot", "host")
    resp = client.post(url, headers={**admin_headers, "X-Confirm-Token": other["token"]}, json={})
    assert resp.status_code == 422, resp.text
    assert resp.json()["error"]["details"]["reason"] == "mismatch"
    assert scheduled == []

    # 3) valid token -> 202 and a delayed systemctl restart
    tok = _issue(client, admin_headers, "service.restart", "ndr-api")
    resp = client.post(url, headers={**admin_headers, "X-Confirm-Token": tok["token"]}, json={})
    assert resp.status_code == 202, resp.text
    body = resp.json()
    assert body["name"] == "ndr-api"
    assert body["status"] == "restarting"
    assert body["executed"] is True
    assert body["simulated"] is False
    assert "提交" in body["message"]
    assert len(scheduled) == 1
    delay, func, name = scheduled[0]
    assert delay == 1.0
    assert name == "service-restart-ndr-api"

    # invoke the delayed callback: it should run systemctl restart
    recorded.clear()
    func()
    assert any(c == ["systemctl", "restart", "ndr-api.service"] for c in recorded)

    # 4) token reuse -> 428 used
    resp = client.post(url, headers={**admin_headers, "X-Confirm-Token": tok["token"]}, json={})
    assert resp.status_code == 428
    assert resp.json()["error"]["details"]["reason"] == "used"
    assert len(scheduled) == 1

    # audit for the successful restart
    logs = client.get(
        f"{API}/audit-logs",
        headers=admin_headers,
        params={"action": "system.service.restart", "page_size": 50},
    ).json()
    assert any(it.get("outcome") == "success" for it in logs["items"])


def test_services_linux_restart_failure_is_clean(client, admin_headers, monkeypatch):
    monkeypatch.setattr(hostops, "is_linux", lambda: True)
    monkeypatch.setattr(hostops, "systemd_available", lambda: True)
    monkeypatch.setattr(hostops, "is_docker", lambda: False)

    def fake_run(argv, timeout=15.0, input_text=None):
        argv = list(argv)
        if argv[:2] == ["systemctl", "show"]:
            unit = argv[2]
            if unit == "ndr-capture.service":
                return hostops.CommandResult(
                    ok=True,
                    returncode=0,
                    stdout="LoadState=loaded\nActiveState=active\nSubState=running\nMainPID=555\nActiveEnterTimestamp=\n",
                    argv=argv,
                )
            if unit == "ndr-api.service":
                return hostops.CommandResult(
                    ok=True,
                    returncode=0,
                    stdout="LoadState=loaded\nActiveState=active\nSubState=running\nMainPID=4321\nActiveEnterTimestamp=\n",
                    argv=argv,
                )
            return hostops.CommandResult(ok=True, returncode=0, stdout="LoadState=not-found\n", argv=argv)
        if argv[:2] == ["systemctl", "restart"]:
            return hostops.CommandResult(ok=False, returncode=1, stderr="unit failed", error="unit failed", argv=argv)
        return hostops.CommandResult(ok=True, returncode=0, argv=argv)

    monkeypatch.setattr(hostops, "run_command", fake_run)

    tok = _issue(client, admin_headers, "service.restart", "ndr-capture")
    resp = client.post(
        f"{API}/system/services/ndr-capture/restart",
        headers={**admin_headers, "X-Confirm-Token": tok["token"]},
        json={},
    )
    assert resp.status_code == 409, resp.text
    err = resp.json()["error"]
    assert err["code"] == "CONFLICT"
    assert err["details"]["reason"] == "restart_failed"
    assert err["details"]["service"] == "ndr-capture"


def test_service_restart_token_in_body(client, admin_headers, monkeypatch):
    _force_non_linux(monkeypatch)
    resp = client.post(f"{API}/system/services/ndr-api/restart", headers=admin_headers, json={"confirm_token": "x" * 20})
    assert resp.status_code == 200
    assert resp.json()["simulated"] is True


# ---------------------------------------------------------------------------
# Confirmation tokens
# ---------------------------------------------------------------------------
def test_confirmations_issue_list_and_ttl(client, admin_headers, analyst_headers, viewer_headers, users, db_session):
    assert client.post(f"{API}/system/confirmations", json={"action": "host.reboot", "target": "host"}).status_code == 401
    assert client.post(
        f"{API}/system/confirmations", headers=analyst_headers, json={"action": "host.reboot", "target": "host"}
    ).status_code == 403
    assert client.post(
        f"{API}/system/confirmations", headers=viewer_headers, json={"action": "host.reboot", "target": "host"}
    ).status_code == 403

    # set a short TTL and verify it is honoured
    resp = client.put(
        f"{API}/system/settings",
        headers=admin_headers,
        json={"items": [{"key": "security.confirm_token_ttl_seconds", "value": 60}]},
    )
    assert resp.status_code == 200, resp.text

    long_purpose = "p" * 80
    issued = _issue(client, admin_headers, "network.apply", "eth0", purpose=long_purpose)
    assert issued["token_type"] == "X-Confirm-Token"
    assert issued["action"] == "network.apply"
    assert issued["target"] == "eth0"
    assert len(issued["token"]) >= 16
    assert issued["purpose"] == "p" * 32  # truncated to the model column width
    assert issued["expires_in_seconds"] == 60
    assert issued["expires_at"].endswith("Z")

    # plaintext token is never stored or listed
    row = db_session.scalar(
        select(ConfirmationToken).where(ConfirmationToken.target == "eth0")
    )
    assert row is not None
    assert row.token_hash != issued["token"]
    assert issued["token"] not in (row.token_hash or "")

    resp = client.get(f"{API}/system/confirmations", headers=admin_headers)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["total"] == 1
    item = body["items"][0]
    assert item["action"] == "network.apply"
    assert item["target"] == "eth0"
    assert item["is_active"] is True
    assert item["used_at"] is None
    assert item["issued_to"] == users["admin"].id
    assert "token" not in item and "token_hash" not in item
    assert issued["token"] not in resp.text

    # default purpose
    issued2 = _issue(client, admin_headers, "service.restart", "ndr-api")
    assert issued2["purpose"] == "host_action"

    # invalid action -> 422; blank target -> 422
    resp = client.post(
        f"{API}/system/confirmations", headers=admin_headers, json={"action": "evil.action", "target": "host"}
    )
    assert resp.status_code == 422
    assert resp.json()["error"]["code"] == "VALIDATION_ERROR"
    resp = client.post(
        f"{API}/system/confirmations", headers=admin_headers, json={"action": "host.reboot", "target": "   "}
    )
    assert resp.status_code == 422

    # list permissions
    assert client.get(f"{API}/system/confirmations", headers=analyst_headers).status_code == 403
    assert client.get(f"{API}/system/confirmations", headers=viewer_headers).status_code == 403

    # audit trail for issuing
    logs = client.get(
        f"{API}/audit-logs",
        headers=admin_headers,
        params={"action": "system.confirmation.issue", "page_size": 50},
    ).json()
    assert logs["total"] >= 2


# ---------------------------------------------------------------------------
# Host reboot
# ---------------------------------------------------------------------------
def test_host_reboot_requires_env_and_setting(client, admin_headers, analyst_headers, viewer_headers, db_session, monkeypatch):
    _force_non_linux(monkeypatch)
    url = f"{API}/system/host/reboot"
    assert client.post(url, json={}).status_code == 401
    assert client.post(url, headers=viewer_headers, json={}).status_code == 403
    assert client.post(url, headers=analyst_headers, json={}).status_code == 403

    # env off + setting off
    resp = client.post(url, headers=admin_headers, json={})
    assert resp.status_code == 409, resp.text
    err = resp.json()["error"]
    assert err["code"] == "HOST_OPS_DISABLED"
    assert err["details"]["reason"] == "host_ops_disabled"
    assert err["details"]["env_enabled"] is False
    assert err["details"]["setting_enabled"] is False

    # env on but setting still off
    monkeypatch.setattr(hostops, "host_ops_env_enabled", lambda: True)
    resp = client.post(url, headers=admin_headers, json={})
    assert resp.status_code == 409
    err = resp.json()["error"]
    assert err["details"]["env_enabled"] is True
    assert err["details"]["setting_enabled"] is False

    # enable the setting directly, non-Linux -> simulated (no token required)
    _enable_host_ops(monkeypatch, db_session)
    resp = client.post(url, headers=admin_headers, json={})
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["executed"] is False
    assert body["simulated"] is True
    assert "模拟" in body["message"]

    # info reflects the enabled switch
    info = client.get(f"{API}/system/info", headers=admin_headers).json()
    assert info["features"]["host_ops"] is True

    # bad body values
    assert client.post(url, headers=admin_headers, json={"delay_seconds": 301}).status_code == 422
    assert client.post(url, headers=admin_headers, json={"delay_seconds": -1}).status_code == 422
    assert client.post(url, headers=admin_headers, json={"unknown": 1}).status_code == 422

    # audit
    logs = client.get(
        f"{API}/audit-logs",
        headers=admin_headers,
        params={"action": "system.host.reboot", "page_size": 50},
    ).json()
    assert logs["total"] >= 1
    assert logs["items"][0]["outcome"] == "success"


def test_host_reboot_linux_double_confirmation_and_schedule(
    client, admin_headers, db_session, monkeypatch
):
    _enable_host_ops(monkeypatch, db_session)
    monkeypatch.setattr(hostops, "is_linux", lambda: True)
    monkeypatch.setattr(hostops, "systemd_available", lambda: True)

    scheduled = []

    def fake_schedule(delay, func, *, name="host-op"):
        scheduled.append((delay, func, name))
        return SimpleNamespace(cancel=lambda: None, daemon=True)

    monkeypatch.setattr(hostops, "schedule_background", fake_schedule)
    recorded = []

    def fake_run(argv, timeout=15.0, input_text=None):
        recorded.append(list(argv))
        return hostops.CommandResult(ok=True, returncode=0, argv=list(argv))

    monkeypatch.setattr(hostops, "run_command", fake_run)

    url = f"{API}/system/host/reboot"

    # missing token -> 428, nothing scheduled
    resp = client.post(url, headers=admin_headers, json={"delay_seconds": 5})
    assert resp.status_code == 428, resp.text
    err = resp.json()["error"]
    assert err["code"] == "CONFIRMATION_REQUIRED"
    assert err["details"]["reason"] == "missing"
    assert scheduled == []

    # wrong action token -> 422 mismatch
    other = _issue(client, admin_headers, "dns.apply", "system")
    resp = client.post(url, headers={**admin_headers, "X-Confirm-Token": other["token"]}, json={})
    assert resp.status_code == 422
    assert resp.json()["error"]["details"]["reason"] == "mismatch"
    assert scheduled == []

    # valid token (header) -> 202 and delayed reboot
    tok = _issue(client, admin_headers, "host.reboot", "host")
    resp = client.post(url, headers={**admin_headers, "X-Confirm-Token": tok["token"]}, json={"delay_seconds": 5})
    assert resp.status_code == 202, resp.text
    body = resp.json()
    assert body["executed"] is True
    assert body["simulated"] is False
    assert body["scheduled_at"].endswith("Z")
    assert "5 秒后重启" in body["message"]
    assert len(scheduled) == 1
    delay, func, name = scheduled[0]
    assert delay == 5.0
    assert name == "host-reboot"

    func()
    assert recorded == [["systemctl", "reboot"]]

    # reuse -> 428 used
    resp = client.post(url, headers={**admin_headers, "X-Confirm-Token": tok["token"]}, json={})
    assert resp.status_code == 428
    assert resp.json()["error"]["details"]["reason"] == "used"
    assert len(scheduled) == 1

    # token in body works too; delay 0 is allowed
    tok2 = _issue(client, admin_headers, "host.reboot", "host")
    resp = client.post(url, headers=admin_headers, json={"delay_seconds": 0, "confirm_token": tok2["token"]})
    assert resp.status_code == 202, resp.text
    assert scheduled[-1][0] == 0.0


# ---------------------------------------------------------------------------
# hostops unit tests: allowlist / no shell
# ---------------------------------------------------------------------------
def test_hostops_validate_argv_blocks_shell_and_injection():
    with pytest.raises(hostops.HostOpsError):
        hostops.validate_argv(["bash", "-c", "id"])
    with pytest.raises(hostops.HostOpsError):
        hostops.validate_argv(["/bin/sh", "-c", "id"])
    with pytest.raises(hostops.HostOpsError):
        hostops.validate_argv(["systemctl; rm -rf /"])
    with pytest.raises(hostops.HostOpsError):
        hostops.validate_argv(["ip", "addr\nrm -rf /"])
    with pytest.raises(hostops.HostOpsError):
        hostops.validate_argv(["ip", "addr\r"])
    with pytest.raises(hostops.HostOpsError):
        hostops.validate_argv([])
    with pytest.raises(hostops.HostOpsError):
        hostops.validate_argv("ip addr")
    with pytest.raises(hostops.HostOpsError):
        hostops.validate_argv(["ip", 123])
    with pytest.raises(hostops.HostOpsError):
        hostops.validate_argv(["ip", "x" * 600])
    assert hostops.validate_argv(["systemctl", "restart", "ndr-api.service"]) == [
        "systemctl",
        "restart",
        "ndr-api.service",
    ]


def test_hostops_run_command_never_shells_out(monkeypatch):
    called = []

    def fake_subprocess_run(args, **kwargs):
        called.append((list(args), kwargs))
        return SimpleNamespace(returncode=0, stdout="ok", stderr="")

    monkeypatch.setattr(hostops.subprocess, "run", fake_subprocess_run)

    # allowlisted argv -> subprocess.run with shell=False
    result = hostops.run_command(["ip", "-4", "route", "show"], timeout=3.0)
    assert result.ok is True and result.stdout == "ok"
    args, kwargs = called[0]
    assert args == ["ip", "-4", "route", "show"]
    assert kwargs["shell"] is False

    # non-allowlisted binary -> rejected before reaching subprocess
    called.clear()
    result = hostops.run_command(["bash", "-c", "rm -rf /"])
    assert result.ok is False
    assert "不允许" in (result.error or "")
    assert called == []

    # newline injection rejected before subprocess
    result = hostops.run_command(["ip", "addr\nrm -rf /"])
    assert result.ok is False
    assert called == []

    # subprocess failure caught and surfaced as CommandResult(ok=False)
    monkeypatch.setattr(
        hostops.subprocess, "run", lambda *a, **k: SimpleNamespace(returncode=1, stdout="", stderr="boom")
    )
    result = hostops.run_command(["ip", "link", "show"])
    assert result.ok is False
    assert result.returncode == 1
    assert "boom" in (result.error or "")

    # binary missing handled
    def raise_missing(*a, **k):
        raise FileNotFoundError("no such file")

    monkeypatch.setattr(hostops.subprocess, "run", raise_missing)
    result = hostops.run_command(["systemctl", "reboot"])
    assert result.ok is False
    assert "不存在" in (result.error or "")

    # timeout handled
    def raise_timeout(*a, **k):
        raise hostops.subprocess.TimeoutExpired(cmd="ip", timeout=1)

    monkeypatch.setattr(hostops.subprocess, "run", raise_timeout)
    result = hostops.run_command(["ip", "addr", "show"])
    assert result.ok is False
    assert "超时" in (result.error or "")
