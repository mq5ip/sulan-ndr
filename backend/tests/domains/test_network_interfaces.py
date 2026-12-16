"""Tests for /network/interfaces: listing, config, dry-run and Linux apply."""
from __future__ import annotations

from types import SimpleNamespace

import pytest
from sqlalchemy import func, select

from app.domains.network import service as network_service
from app.domains.system import hostops
from app.models.network import NetworkInterface

API = "/api/v1"


def _force_non_linux(monkeypatch):
    monkeypatch.setattr(hostops, "is_linux", lambda: False)


def _baselines():
    return [
        {
            "name": "lo",
            "role": "other",
            "alias": "Loopback",
            "mac": "00:00:00:00:00:00",
            "is_up": True,
            "speed_mbps": None,
            "mtu": 65536,
            "mode": "static",
            "ipv4_address": "127.0.0.1",
            "prefix_len": 8,
            "gateway": None,
            "dns_servers": [],
            "is_management": False,
            "capture_enabled": False,
            "promiscuous": False,
            "description": None,
            "is_loopback": True,
        },
        {
            "name": "eth0",
            "role": "management",
            "alias": "管理口",
            "mac": "02:00:00:00:00:01",
            "is_up": True,
            "speed_mbps": 1000,
            "mtu": 1500,
            "mode": "static",
            "ipv4_address": "192.168.1.10",
            "prefix_len": 24,
            "gateway": "192.168.1.1",
            "dns_servers": ["223.5.5.5"],
            "is_management": True,
            "capture_enabled": False,
            "promiscuous": False,
            "description": None,
            "is_loopback": False,
        },
        {
            "name": "eth1",
            "role": "capture",
            "alias": "采集口",
            "mac": "02:00:00:00:00:02",
            "is_up": True,
            "speed_mbps": 10000,
            "mtu": 1500,
            "mode": "dhcp",
            "ipv4_address": None,
            "prefix_len": None,
            "gateway": None,
            "dns_servers": [],
            "is_management": False,
            "capture_enabled": True,
            "promiscuous": True,
            "description": None,
            "is_loopback": False,
        },
    ]


@pytest.fixture()
def linux_env(monkeypatch):
    monkeypatch.setattr(hostops, "is_linux", lambda: True)
    monkeypatch.setattr(
        network_service, "_read_linux_interfaces", lambda db: [dict(b) for b in _baselines()]
    )
    recorded = []

    def fake_run(argv, timeout=15.0, input_text=None):
        argv = list(argv)
        recorded.append(argv)
        return hostops.CommandResult(ok=True, returncode=0, stdout="", argv=argv)

    monkeypatch.setattr(hostops, "run_command", fake_run)
    monkeypatch.setattr(
        hostops,
        "schedule_background",
        lambda delay, func, *, name="host-op": SimpleNamespace(cancel=lambda: None, daemon=True),
    )
    return recorded


def _issue(client, headers, action, target):
    resp = client.post(
        f"{API}/system/confirmations", headers=headers, json={"action": action, "target": target}
    )
    assert resp.status_code == 201, resp.text
    return resp.json()["token"]


def _listing(client, headers):
    resp = client.get(f"{API}/network/interfaces", headers=headers)
    assert resp.status_code == 200, resp.text
    return resp.json()


def _by_name(listing):
    return {item["name"]: item for item in listing["items"]}


# ---------------------------------------------------------------------------
# Listing
# ---------------------------------------------------------------------------
def test_interfaces_list_non_linux(client, viewer_headers, analyst_headers, monkeypatch):
    _force_non_linux(monkeypatch)
    assert client.get(f"{API}/network/interfaces").status_code == 401
    for headers in (viewer_headers, analyst_headers):
        body = _listing(client, headers)
        assert body["simulated"] is True
        plat = body["platform"]
        assert plat["is_linux"] is False
        assert plat["simulated"] is True
        assert isinstance(plat["raw_available"], bool)
        assert body["generated_at"].endswith("Z")
        items = _by_name(body)
        assert list(items.keys()) == ["lo", "eth0", "eth1"]

        lo = items["lo"]
        assert lo["role"] == "other"
        assert lo["mode"] == "static"
        assert lo["ipv4_address"] == "127.0.0.1"
        assert lo["prefix_len"] == 8
        assert lo["is_management"] is False
        assert lo["exists"] is False
        assert lo["id"] is None
        assert lo["state"] == "up"
        assert lo["display_name"] == lo["alias"] or lo["alias"] is None
        assert lo["last_seen"].endswith("Z")

        eth0 = items["eth0"]
        assert eth0["role"] == "management"
        assert eth0["is_management"] is True
        assert eth0["ipv4_address"] == "192.168.1.10"
        assert eth0["prefix_len"] == 24
        assert eth0["gateway"] == "192.168.1.1"
        assert eth0["dns_servers"] == ["223.5.5.5", "119.29.29.29"] or eth0["dns_servers"] == ["223.5.5.5"]
        assert eth0["speed_mbps"] == 1000
        assert eth0["mtu"] == 1500

        eth1 = items["eth1"]
        assert eth1["role"] == "capture"
        assert eth1["capture_enabled"] is True
        assert eth1["promiscuous"] is True
        assert eth1["mode"] == "dhcp"
        assert eth1["ipv4_address"] is None
        assert eth1["speed_mbps"] == 10000
        for key in (
            "id",
            "name",
            "role",
            "alias",
            "mac",
            "is_up",
            "speed_mbps",
            "mtu",
            "mode",
            "ipv4_address",
            "prefix_len",
            "gateway",
            "dns_servers",
            "is_management",
            "capture_enabled",
            "promiscuous",
            "description",
            "last_seen",
            "created_at",
            "updated_at",
            "exists",
            "display_name",
            "state",
        ):
            assert key in eth1, key


def test_interfaces_list_linux_live_baselines(client, admin_headers, linux_env, monkeypatch):
    body = _listing(client, admin_headers)
    assert body["simulated"] is False
    assert body["platform"]["is_linux"] is True
    items = _by_name(body)
    assert set(items.keys()) == {"lo", "eth0", "eth1"}
    assert all(item["exists"] is False for item in items.values())
    assert items["eth0"]["ipv4_address"] == "192.168.1.10"
    assert items["eth0"]["is_management"] is True
    assert items["eth1"]["mode"] == "dhcp"
    assert items["eth1"]["is_up"] is True

    # No commands were run just for listing (baselines are patched).
    assert linux_env == []


# ---------------------------------------------------------------------------
# Validation / permissions
# ---------------------------------------------------------------------------
def test_interface_validation_errors(client, admin_headers, monkeypatch, db_session):
    _force_non_linux(monkeypatch)
    url = f"{API}/network/interfaces/eth1"

    def patch(body, target=url, headers=admin_headers):
        return client.patch(target, headers=headers, json=body)

    cases = [
        (f"{API}/network/interfaces/lo", {"alias": "x"}, 422),
        (f"{API}/network/interfaces/eth9", {"alias": "x"}, 404),
        (url, {}, 422),
        (url, {"mode": "static", "prefix_len": 24}, 422),
        (url, {"mode": "static", "ipv4_address": "999.1.1.1", "prefix_len": 24}, 422),
        (url, {"mode": "static", "ipv4_address": "127.0.0.5", "prefix_len": 24}, 422),
        (url, {"mode": "static", "ipv4_address": "203.0.113.20; reboot", "prefix_len": 24}, 422),
        (url, {"mode": "static", "ipv4_address": "203.0.113.20", "prefix_len": 24, "gateway": "10.0.0.1"}, 422),
        (url, {"mode": "static", "ipv4_address": "203.0.113.20", "prefix_len": 24, "gateway": "203.0.113.20"}, 422),
        (url, {"mode": "static", "ipv4_address": "203.0.113.20", "prefix_len": 24, "gateway": "192.168.1.1;reboot"}, 422),
        (url, {"mode": "static", "ipv4_address": "203.0.113.20", "prefix_len": 33}, 422),
        (url, {"mode": "static", "ipv4_address": "203.0.113.20", "prefix_len": 0}, 422),
        (url, {"dns_servers": ["not-an-ip"]}, 422),
        (url, {"dns_servers": ["1.1.1.1"] * 9}, 422),
        (url, {"role": "bogus"}, 422),
        (url, {"evil": "x"}, 422),
        (url, {"mode": "bogus"}, 422),
        (url, {"capture_enabled": "yes"}, 422),
        (f"{API}/network/interfaces/eth1%3Breboot", {"alias": "x"}, 422),
    ]
    for target, body, expected in cases:
        resp = patch(body, target=target)
        assert resp.status_code == expected, (target, body, resp.status_code, resp.text)
        err = resp.json()["error"]
        if expected == 422:
            assert err["code"] in ("VALIDATION_ERROR",), (body, err)
        if expected == 404:
            assert err["code"] == "NOT_FOUND"

    # Nothing was persisted by any of the failed requests.
    listing = _listing(client, admin_headers)
    eth1 = _by_name(listing)["eth1"]
    assert eth1["exists"] is False
    assert eth1["mode"] == "dhcp"
    assert eth1["alias"] == "采集口"
    assert db_session.scalar(select(func.count()).select_from(NetworkInterface)) == 0


def test_interface_permissions(client, admin_headers, analyst_headers, viewer_headers, monkeypatch):
    _force_non_linux(monkeypatch)
    url = f"{API}/network/interfaces/eth1"
    assert client.patch(url, json={"alias": "x"}).status_code == 401
    assert client.patch(url, headers=viewer_headers, json={"alias": "x"}).status_code == 403
    assert client.patch(url, headers=analyst_headers, json={"alias": "x"}).status_code == 403
    preview = f"{API}/network/interfaces/eth1/preview"
    assert client.post(preview, json={"alias": "x"}).status_code == 401
    assert client.post(preview, headers=viewer_headers, json={"alias": "x"}).status_code == 403
    assert client.post(preview, headers=analyst_headers, json={"alias": "x"}).status_code == 403
    assert client.get(f"{API}/network/interfaces", headers=viewer_headers).status_code == 200
    assert client.get(f"{API}/network/interfaces", headers=analyst_headers).status_code == 200
    # metadata change by admin works
    resp = client.patch(url, headers=admin_headers, json={"alias": "cap-x"})
    assert resp.status_code == 200, resp.text
    # PUT alias behaves the same as PATCH
    resp = client.put(url, headers=admin_headers, json={"alias": "cap-put"})
    assert resp.status_code == 200, resp.text
    assert resp.json()["interface"]["alias"] == "cap-put"
    # analyst/admin cannot see the alias? viewer can read interfaces
    assert _by_name(_listing(client, viewer_headers))["eth1"]["alias"] == "cap-put"


# ---------------------------------------------------------------------------
# Metadata and L3 (simulated platform)
# ---------------------------------------------------------------------------
def test_interface_metadata_patch_persists_non_linux(client, admin_headers, monkeypatch, db_session):
    _force_non_linux(monkeypatch)
    url = f"{API}/network/interfaces/eth1"
    resp = client.patch(
        url,
        headers=admin_headers,
        json={
            "alias": "cap-1",
            "description": "edge capture",
            "promiscuous": False,
            "capture_enabled": True,
            "role": "capture",
        },
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["name"] == "eth1"
    assert body["simulated"] is False
    assert body["executed"] is True
    assert body["message"] == "网卡元数据已保存"
    item = body["interface"]
    assert item["alias"] == "cap-1"
    assert item["description"] == "edge capture"
    assert item["promiscuous"] is False
    assert item["exists"] is True
    assert isinstance(item["id"], int)
    assert item["mode"] == "dhcp"

    listing = _by_name(_listing(client, admin_headers))["eth1"]
    assert listing["alias"] == "cap-1"
    assert listing["exists"] is True
    assert listing["id"] == item["id"]

    db_session.expire_all()
    row = db_session.scalar(select(NetworkInterface).where(NetworkInterface.name == "eth1"))
    assert row is not None
    assert row.alias == "cap-1"
    assert row.description == "edge capture"
    assert row.promiscuous is False
    assert row.capture_enabled is True

    # alias can be cleared with null, description too
    resp = client.patch(url, headers=admin_headers, json={"alias": None, "description": None})
    assert resp.status_code == 200, resp.text
    assert resp.json()["interface"]["alias"] is None
    assert resp.json()["interface"]["description"] is None


def test_interface_l3_simulated_non_linux(client, admin_headers, monkeypatch, db_session):
    _force_non_linux(monkeypatch)
    url = f"{API}/network/interfaces/eth1"
    resp = client.patch(
        url,
        headers=admin_headers,
        json={
            "mode": "static",
            "ipv4_address": "203.0.113.20",
            "prefix_len": 24,
            "gateway": "203.0.113.1",
            "dns_servers": ["8.8.8.8", "1.1.1.1"],
        },
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["name"] == "eth1"
    assert body["simulated"] is True
    assert body["executed"] is False
    assert "模拟" in body["message"]
    assert body["applied"] == {
        "mode": "static",
        "ipv4_address": "203.0.113.20",
        "prefix_len": 24,
        "gateway": "203.0.113.1",
        "dns_servers": ["8.8.8.8", "1.1.1.1"],
    }
    item = body["interface"]
    assert item["mode"] == "static"
    assert item["ipv4_address"] == "203.0.113.20"
    assert item["prefix_len"] == 24
    assert item["gateway"] == "203.0.113.1"
    assert item["dns_servers"] == ["8.8.8.8", "1.1.1.1"]
    assert item["exists"] is True

    listing = _by_name(_listing(client, admin_headers))["eth1"]
    assert listing["mode"] == "static"
    assert listing["ipv4_address"] == "203.0.113.20"

    db_session.expire_all()
    row = db_session.scalar(select(NetworkInterface).where(NetworkInterface.name == "eth1"))
    assert row is not None
    assert row.mode == "static"
    assert row.ipv4_address == "203.0.113.20"
    assert row.prefix_len == 24
    assert row.gateway == "203.0.113.1"
    assert list(row.dns_servers) == ["8.8.8.8", "1.1.1.1"]

    # switch to dhcp clears L3 but keeps DNS servers
    resp = client.patch(url, headers=admin_headers, json={"mode": "dhcp"})
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["applied"] == {
        "mode": "dhcp",
        "ipv4_address": None,
        "prefix_len": None,
        "gateway": None,
        "dns_servers": ["8.8.8.8", "1.1.1.1"],
    }
    item = body["interface"]
    assert item["mode"] == "dhcp"
    assert item["ipv4_address"] is None
    assert item["gateway"] is None
    assert item["dns_servers"] == ["8.8.8.8", "1.1.1.1"]
    listing = _by_name(_listing(client, admin_headers))["eth1"]
    assert listing["mode"] == "dhcp"
    assert listing["ipv4_address"] is None


def test_interface_dry_run_has_no_side_effects(client, admin_headers, monkeypatch, db_session):
    _force_non_linux(monkeypatch)
    url = f"{API}/network/interfaces/eth1"
    body = {
        "mode": "static",
        "ipv4_address": "203.0.113.30",
        "prefix_len": 24,
        "gateway": "203.0.113.1",
    }
    resp = client.patch(url, headers=admin_headers, json={**body, "dry_run": True})
    assert resp.status_code == 200, resp.text
    preview = resp.json()
    assert preview["dry_run"] is True
    assert preview["valid"] is True
    assert preview["persisted"] is False
    assert preview["executed"] is False
    assert preview["simulated"] is True
    assert preview["name"] == "eth1"
    assert preview["applied"] == {
        "mode": "static",
        "ipv4_address": "203.0.113.30",
        "prefix_len": 24,
        "gateway": "203.0.113.1",
        "dns_servers": [],
    }
    assert preview["current"]["mode"] == "dhcp"
    assert preview["desired"] == preview["applied"]
    assert preview["commands"] == [
        ["ip", "addr", "replace", "203.0.113.30/24", "dev", "eth1"],
        ["ip", "route", "replace", "default", "via", "203.0.113.1", "dev", "eth1"],
    ]
    assert preview["changes"] == sorted(body.keys())
    assert "演练" in preview["message"]
    assert preview["interface"]["name"] == "eth1"

    # The dedicated preview endpoint behaves the same.
    resp = client.post(f"{API}/network/interfaces/eth1/preview", headers=admin_headers, json=body)
    assert resp.status_code == 200, resp.text
    preview2 = resp.json()
    assert preview2["dry_run"] is True
    assert preview2["persisted"] is False
    assert preview2["commands"] == preview["commands"]

    # No persisted state and no audit record from either dry-run.
    listing = _by_name(_listing(client, admin_headers))["eth1"]
    assert listing["mode"] == "dhcp"
    assert listing["exists"] is False
    assert db_session.scalar(select(func.count()).select_from(NetworkInterface)) == 0
    logs = client.get(
        f"{API}/audit-logs",
        headers=admin_headers,
        params={"action": "network.interface.update", "page_size": 50},
    ).json()
    assert logs["total"] == 0


# ---------------------------------------------------------------------------
# Linux apply paths
# ---------------------------------------------------------------------------
def test_interface_linux_metadata_no_token(client, admin_headers, linux_env, db_session):
    resp = client.patch(
        f"{API}/network/interfaces/eth1",
        headers=admin_headers,
        json={"alias": "cap0", "promiscuous": True},
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["simulated"] is False
    assert body["executed"] is True
    assert body["message"] == "网卡元数据已保存"
    assert body["interface"]["alias"] == "cap0"
    assert body["interface"]["exists"] is True
    assert linux_env == []  # metadata-only change runs no commands

    db_session.expire_all()
    row = db_session.scalar(select(NetworkInterface).where(NetworkInterface.name == "eth1"))
    assert row is not None and row.alias == "cap0" and row.promiscuous is True


def test_interface_linux_static_apply_requires_token_and_runs_commands(
    client, admin_headers, linux_env, db_session
):
    url = f"{API}/network/interfaces/eth1"
    change = {
        "mode": "static",
        "ipv4_address": "203.0.113.10",
        "prefix_len": 24,
        "gateway": "203.0.113.1",
    }
    # 1) no token -> 428, nothing executed
    resp = client.patch(url, headers=admin_headers, json=change)
    assert resp.status_code == 428, resp.text
    err = resp.json()["error"]
    assert err["code"] == "CONFIRMATION_REQUIRED"
    assert err["details"]["reason"] == "missing"
    assert linux_env == []
    db_session.expire_all()
    assert db_session.scalar(select(NetworkInterface).where(NetworkInterface.name == "eth1")) is None

    # 2) token for the wrong target -> mismatch 422
    wrong = _issue(client, admin_headers, "network.apply", "eth0")
    resp = client.patch(url, headers={**admin_headers, "X-Confirm-Token": wrong}, json=change)
    assert resp.status_code == 422, resp.text
    assert resp.json()["error"]["details"]["reason"] == "mismatch"
    assert linux_env == []

    # 3) valid token -> commands executed and config persisted in DB
    token = _issue(client, admin_headers, "network.apply", "eth1")
    resp = client.patch(url, headers={**admin_headers, "X-Confirm-Token": token}, json=change)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["simulated"] is False
    assert body["executed"] is True
    assert body["message"] == "网卡配置已应用"
    assert body["applied"] == {
        "mode": "static",
        "ipv4_address": "203.0.113.10",
        "prefix_len": 24,
        "gateway": "203.0.113.1",
        "dns_servers": [],
    }
    assert "requires_reconnect" not in body  # not a management interface
    assert linux_env == [
        ["ip", "addr", "replace", "203.0.113.10/24", "dev", "eth1"],
        ["ip", "route", "replace", "default", "via", "203.0.113.1", "dev", "eth1"],
    ]
    db_session.expire_all()
    row = db_session.scalar(select(NetworkInterface).where(NetworkInterface.name == "eth1"))
    assert row is not None
    assert row.ipv4_address == "203.0.113.10"
    assert row.prefix_len == 24
    assert row.gateway == "203.0.113.1"

    # 4) token reuse -> 428 used, no new commands
    resp = client.patch(url, headers={**admin_headers, "X-Confirm-Token": token}, json=change)
    assert resp.status_code == 428, resp.text
    assert resp.json()["error"]["details"]["reason"] == "used"
    assert len(linux_env) == 2


def test_interface_linux_management_session_protection(client, admin_headers, linux_env, db_session):
    url = f"{API}/network/interfaces/eth0"

    # metadata-only changes on the management interface need no token
    resp = client.patch(url, headers=admin_headers, json={"alias": "mgmt0"})
    assert resp.status_code == 200, resp.text
    assert resp.json()["executed"] is True
    assert linux_env == []

    token = _issue(client, admin_headers, "network.apply", "eth0")
    # Changing the management IP without allow_reconnect -> 409 before the token is consumed.
    resp = client.patch(
        url, headers={**admin_headers, "X-Confirm-Token": token}, json={"ipv4_address": "192.168.1.20"}
    )
    assert resp.status_code == 409, resp.text
    err = resp.json()["error"]
    assert err["code"] == "CONFLICT"
    assert err["details"]["reason"] == "management_session_protected"
    assert err["details"]["interface"] == "eth0"
    assert linux_env == []

    # The same token still works once allow_reconnect is acknowledged.
    resp = client.patch(
        url,
        headers={**admin_headers, "X-Confirm-Token": token},
        json={"ipv4_address": "192.168.1.20", "allow_reconnect": True},
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["executed"] is True
    assert body["requires_reconnect"] is True
    assert body["applied"]["ipv4_address"] == "192.168.1.20"
    assert linux_env == [
        ["ip", "addr", "replace", "192.168.1.20/24", "dev", "eth0"],
        ["ip", "addr", "del", "192.168.1.10/24", "dev", "eth0"],
        ["ip", "route", "replace", "default", "via", "192.168.1.1", "dev", "eth0"],
    ]
    db_session.expire_all()
    row = db_session.scalar(select(NetworkInterface).where(NetworkInterface.name == "eth0"))
    assert row is not None and row.ipv4_address == "192.168.1.20"
    assert row.is_management is True


def test_interface_linux_dry_run_no_token_no_side_effects(client, admin_headers, linux_env, db_session):
    url = f"{API}/network/interfaces/eth0"
    resp = client.patch(
        url,
        headers=admin_headers,
        json={
            "mode": "static",
            "ipv4_address": "192.168.1.30",
            "prefix_len": 24,
            "gateway": "192.168.1.1",
            "dry_run": True,
        },
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["dry_run"] is True
    assert body["executed"] is False
    assert body["simulated"] is False
    assert body["persisted"] is False
    assert body["commands"] == [
        ["ip", "addr", "replace", "192.168.1.30/24", "dev", "eth0"],
        ["ip", "addr", "del", "192.168.1.10/24", "dev", "eth0"],
        ["ip", "route", "replace", "default", "via", "192.168.1.1", "dev", "eth0"],
    ]
    # management protection does not block a dry-run
    assert "management_session_protected" not in resp.text
    assert linux_env == []
    db_session.expire_all()
    assert db_session.scalar(select(NetworkInterface).where(NetworkInterface.name == "eth0")) is None


def test_interface_linux_apply_failure_rolls_back(client, admin_headers, linux_env, monkeypatch, db_session):
    url = f"{API}/network/interfaces/eth1"
    good = {
        "mode": "static",
        "ipv4_address": "203.0.113.10",
        "prefix_len": 24,
        "gateway": "203.0.113.1",
    }
    tok1 = _issue(client, admin_headers, "network.apply", "eth1")
    resp = client.patch(url, headers={**admin_headers, "X-Confirm-Token": tok1}, json=good)
    assert resp.status_code == 200, resp.text
    linux_env.clear()

    def failing_run(argv, timeout=15.0, input_text=None):
        argv = list(argv)
        linux_env.append(argv)
        if "203.0.113.20/24" in argv:
            return hostops.CommandResult(
                ok=False, returncode=2, stderr="RTNETLINK answers: File exists", error="RTNETLINK answers: File exists", argv=argv
            )
        return hostops.CommandResult(ok=True, returncode=0, stdout="", argv=argv)

    monkeypatch.setattr(hostops, "run_command", failing_run)

    tok2 = _issue(client, admin_headers, "network.apply", "eth1")
    resp = client.patch(
        url,
        headers={**admin_headers, "X-Confirm-Token": tok2},
        json={
            "mode": "static",
            "ipv4_address": "203.0.113.20",
            "prefix_len": 24,
            "gateway": "203.0.113.1",
        },
    )
    assert resp.status_code == 409, resp.text
    err = resp.json()["error"]
    assert err["code"] == "CONFLICT"
    details = err["details"]
    assert details["reason"] == "apply_failed"
    assert len(details["errors"]) == 1
    assert details["errors"][0]["command"][:3] == ["ip", "addr", "replace"]
    assert details["rollback_attempted"] is True
    assert isinstance(details["rollback_errors"], list)
    # apply command failed, then rollback restored the pre-change live state
    # (the fake live baseline for eth1 is dhcp, so rollback flushes the address and brings the link up)
    assert linux_env[0] == ["ip", "addr", "replace", "203.0.113.20/24", "dev", "eth1"]
    assert ["ip", "addr", "flush", "dev", "eth1"] in linux_env
    assert ["ip", "link", "set", "dev", "eth1", "up"] in linux_env

    # DB keeps the last successfully applied config
    db_session.expire_all()
    row = db_session.scalar(select(NetworkInterface).where(NetworkInterface.name == "eth1"))
    assert row is not None
    assert row.ipv4_address == "203.0.113.10"
    assert row.prefix_len == 24
    assert row.gateway == "203.0.113.1"

    logs = client.get(
        f"{API}/audit-logs",
        headers=admin_headers,
        params={"action": "network.interface.update", "outcome": "failure", "page_size": 20},
    ).json()
    assert logs["total"] >= 1
    assert logs["items"][0]["outcome"] == "failure"
