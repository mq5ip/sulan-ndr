"""Tests for /network/routes and the pure command builders."""
from __future__ import annotations

import pytest
from sqlalchemy import func, select

from app.domains.network import executor
from app.domains.system import hostops
from app.models.network import StaticRoute

API = "/api/v1"

SAMPLE_ROUTES = (
    "default via 192.168.1.1 dev eth0 metric 100\n"
    "10.20.0.0/16 via 192.168.1.1 dev eth0 metric 100\n"
    "172.17.0.0/16 dev docker0 proto kernel scope link src 172.17.0.1\n"
)


def _force_non_linux(monkeypatch):
    monkeypatch.setattr(hostops, "is_linux", lambda: False)


def _no_exec(monkeypatch):
    def _fail(*args, **kwargs):  # pragma: no cover - guard
        raise AssertionError("host command must not run in this test")

    monkeypatch.setattr(hostops, "run_command", _fail)


def _issue(client, headers, action, target):
    resp = client.post(
        f"{API}/system/confirmations", headers=headers, json={"action": action, "target": target}
    )
    assert resp.status_code == 201, resp.text
    return resp.json()["token"]


def _create_route(client, headers, **overrides):
    payload = {
        "destination": "10.20.0.0",
        "prefix_len": 16,
        "gateway": "192.168.1.1",
        "interface": "eth0",
        "metric": 100,
        "description": "branch",
    }
    payload.update(overrides)
    resp = client.post(f"{API}/network/routes", headers=headers, json=payload)
    assert resp.status_code == 201, resp.text
    return resp.json()


def _routes(client, headers, **params):
    resp = client.get(f"{API}/network/routes", headers=headers, params=params)
    assert resp.status_code == 200, resp.text
    return resp.json()


# ---------------------------------------------------------------------------
# Static routes: list / create / validation
# ---------------------------------------------------------------------------
def test_routes_list_initial_and_permissions(client, viewer_headers, analyst_headers):
    assert client.get(f"{API}/network/routes").status_code == 401
    for headers in (viewer_headers, analyst_headers):
        body = _routes(client, headers)
        assert body["items"] == []
        assert body["total"] == 0
        assert body["page"] == 1
        assert body["page_size"] == 20
        assert body["pages"] == 0
        assert body["system_routes"] == []


def test_route_create_and_audit(client, admin_headers, analyst_headers, viewer_headers, users, monkeypatch):
    _force_non_linux(monkeypatch)
    url = f"{API}/network/routes"
    assert client.post(url, json={"destination": "10.0.0.0", "prefix_len": 8, "gateway": "192.168.1.1"}).status_code == 401
    for headers in (viewer_headers, analyst_headers):
        assert client.post(
            url, headers=headers, json={"destination": "10.0.0.0", "prefix_len": 8, "gateway": "192.168.1.1"}
        ).status_code == 403

    resp = client.post(
        url,
        headers=admin_headers,
        json={
            "destination": "10.20.0.0",
            "prefix_len": 16,
            "gateway": "192.168.1.1",
            "interface": "eth0",
            "metric": 100,
            "description": "branch",
        },
    )
    assert resp.status_code == 201, resp.text
    route = resp.json()
    assert isinstance(route["id"], int)
    assert route["destination"] == "10.20.0.0"
    assert route["prefix_len"] == 16
    assert route["gateway"] == "192.168.1.1"
    assert route["interface"] == "eth0"
    assert route["metric"] == 100
    assert route["enabled"] is True
    assert route["description"] == "branch"
    assert route["created_by"] == users["admin"].id
    assert route["created_at"].endswith("Z")
    assert route["updated_at"] == route["created_at"]

    # on-link route: no gateway, interface only; and gateway-only route
    r2 = _create_route(client, admin_headers, destination="172.17.0.0", prefix_len=16, gateway=None, interface="docker0", metric=50)
    assert r2["gateway"] is None
    assert r2["interface"] == "docker0"
    assert r2["metric"] == 50
    r3 = _create_route(client, admin_headers, destination="10.30.0.0", prefix_len=16, gateway="192.168.1.254", interface=None)
    assert r3["gateway"] == "192.168.1.254"
    assert r3["interface"] is None

    body = _routes(client, admin_headers)
    assert body["total"] == 3
    assert [item["id"] for item in body["items"]] == sorted(item["id"] for item in body["items"])

    logs = client.get(
        f"{API}/audit-logs",
        headers=admin_headers,
        params={"action": "network.route.create", "page_size": 50},
    ).json()
    assert logs["total"] >= 3


def test_route_validation_rejects_bad_input(client, admin_headers, monkeypatch, db_session):
    _force_non_linux(monkeypatch)
    url = f"{API}/network/routes"
    base = {"destination": "10.20.0.0", "prefix_len": 16, "gateway": "192.168.1.1", "interface": "eth0"}
    bad_cases = [
        {**base, "destination": "10.20.0.0/16"},
        {**base, "destination": "not-an-ip"},
        {**base, "destination": "10.20.0.0; reboot"},
        {**base, "destination": ""},
        {**base, "prefix_len": 33},
        {**base, "prefix_len": -1},
        {**base, "prefix_len": "abc"},
        {**base, "gateway": "192.168.1.1;reboot"},
        {**base, "gateway": "not-an-ip"},
        {**base, "gateway": "127.0.0.1"},
        {**base, "interface": "eth0; rm -rf /"},
        {**base, "interface": "eth0\nrm"},
        {**base, "interface": "eth0 gateway 1.2.3.4"},
        {**base, "metric": -1},
        {**base, "metric": 70000},
        {**base, "enabled": "yes"},
        {**base, "enabled": None},
        {**base, "extra_field": 1},
        {"destination": "10.20.0.0", "prefix_len": 16},
        {"destination": "10.20.0.0", "prefix_len": 16, "gateway": "  ", "interface": None},
    ]
    for payload in bad_cases:
        resp = client.post(url, headers=admin_headers, json=payload)
        assert resp.status_code == 422, (payload, resp.status_code, resp.text)
        assert resp.json()["error"]["code"] == "VALIDATION_ERROR", payload

    route = _create_route(client, admin_headers)
    resp = client.patch(f"{API}/network/routes/{route['id']}", headers=admin_headers, json={"gateway": "1.2.3.4 && reboot"})
    assert resp.status_code == 422

    db_session.expire_all()
    assert db_session.scalar(select(func.count()).select_from(StaticRoute)) == 1


def test_route_duplicate_update_delete(client, admin_headers, analyst_headers, monkeypatch, db_session):
    _force_non_linux(monkeypatch)
    url = f"{API}/network/routes"
    r1 = _create_route(client, admin_headers)
    resp = client.post(
        url,
        headers=admin_headers,
        json={"destination": "10.20.0.0", "prefix_len": 16, "gateway": "192.168.1.1", "interface": "eth0"},
    )
    assert resp.status_code == 409, resp.text
    err = resp.json()["error"]
    assert err["code"] == "CONFLICT"
    assert err["details"]["reason"] == "route_exists"
    r2 = _create_route(client, admin_headers, gateway="192.168.1.2")
    r3 = _create_route(client, admin_headers, destination="10.30.0.0", prefix_len=16, gateway="192.168.1.3")
    assert r2["id"] != r3["id"]

    resp = client.patch(
        f"{url}/{r1['id']}",
        headers=admin_headers,
        json={"metric": 200, "description": "updated", "enabled": False},
    )
    assert resp.status_code == 200, resp.text
    updated = resp.json()
    assert updated["metric"] == 200
    assert updated["description"] == "updated"
    assert updated["enabled"] is False
    assert updated["destination"] == r1["destination"]
    assert updated["gateway"] == r1["gateway"]
    assert updated["interface"] == r1["interface"]
    assert updated["created_at"] == r1["created_at"]
    assert updated["updated_at"] == r1["created_at"]

    assert client.patch(f"{url}/{r1['id']}", headers=admin_headers, json={}).status_code == 422
    assert client.patch(f"{url}/999999", headers=admin_headers, json={"metric": 5}).status_code == 404
    resp = client.patch(
        f"{url}/{r3['id']}", headers=admin_headers, json={"destination": "10.20.0.0", "gateway": "192.168.1.2"}
    )
    assert resp.status_code == 409
    assert resp.json()["error"]["details"]["reason"] == "route_exists"
    resp = client.patch(f"{url}/{r1['id']}", headers=admin_headers, json={"gateway": None, "interface": None})
    assert resp.status_code == 422
    assert client.patch(f"{url}/{r1['id']}", headers=admin_headers, json={"destination": "bad"}).status_code == 422
    assert client.patch(f"{url}/{r1['id']}", headers=admin_headers, json={"enabled": None}).status_code == 422
    assert client.patch(f"{url}/{r1['id']}", headers=analyst_headers, json={"metric": 5}).status_code == 403
    assert client.delete(f"{url}/{r1['id']}", headers=analyst_headers).status_code == 403
    assert client.patch(f"{url}/{r1['id']}", json={"metric": 5}).status_code == 401

    resp = client.delete(f"{url}/{r2['id']}", headers=admin_headers)
    assert resp.status_code == 204
    assert resp.content == b""
    assert client.delete(f"{url}/{r2['id']}", headers=admin_headers).status_code == 404
    assert client.delete(f"{url}/999999", headers=admin_headers).status_code == 404

    db_session.expire_all()
    remaining = {row.destination for row in db_session.scalars(select(StaticRoute)).all()}
    assert remaining == {"10.20.0.0", "10.30.0.0"}
    logs = client.get(
        f"{API}/audit-logs",
        headers=admin_headers,
        params={"action": "network.route.delete", "page_size": 20},
    ).json()
    assert logs["total"] >= 1


def test_routes_filters_and_pagination(client, admin_headers, viewer_headers, monkeypatch):
    _force_non_linux(monkeypatch)
    r1 = _create_route(client, admin_headers, destination="10.1.0.0", prefix_len=16, gateway="192.168.1.1", interface="eth0", enabled=True)
    r2 = _create_route(client, admin_headers, destination="10.2.0.0", prefix_len=16, gateway="192.168.1.1", interface="eth1", enabled=True)
    r3 = _create_route(client, admin_headers, destination="10.3.0.0", prefix_len=16, gateway="192.168.1.1", interface="eth0", enabled=False)

    assert [i["id"] for i in _routes(client, viewer_headers, enabled="false")["items"]] == [r3["id"]]
    assert [i["id"] for i in _routes(client, viewer_headers, enabled="true")["items"]] == [r1["id"], r2["id"]]
    assert [i["id"] for i in _routes(client, viewer_headers, interface="eth1")["items"]] == [r2["id"]]
    assert [i["id"] for i in _routes(client, viewer_headers, enabled="true", interface="eth0")["items"]] == [r1["id"]]
    assert _routes(client, viewer_headers, interface="eth9")["total"] == 0

    page1 = _routes(client, viewer_headers, page=1, page_size=2)
    assert page1["total"] == 3
    assert page1["pages"] == 2
    assert page1["page_size"] == 2
    assert len(page1["items"]) == 2
    page2 = _routes(client, viewer_headers, page=2, page_size=2)
    assert len(page2["items"]) == 1
    assert [i["id"] for i in page1["items"] + page2["items"]] == [r1["id"], r2["id"], r3["id"]]


def test_routes_include_system(client, viewer_headers, monkeypatch):
    monkeypatch.setattr(hostops, "is_linux", lambda: True)

    def fake_run(argv, timeout=15.0, input_text=None):
        argv = list(argv)
        assert argv == ["ip", "-4", "route", "show"]
        return hostops.CommandResult(ok=True, returncode=0, stdout=SAMPLE_ROUTES, argv=argv)

    monkeypatch.setattr(hostops, "run_command", fake_run)

    body = _routes(client, viewer_headers)
    assert body["system_routes"] == []

    body = _routes(client, viewer_headers, include_system="true")
    assert body["items"] == []
    sys_routes = body["system_routes"]
    assert len(sys_routes) == 3
    assert sys_routes[0] == {
        "destination": "0.0.0.0",
        "prefix_len": 0,
        "gateway": "192.168.1.1",
        "interface": "eth0",
        "metric": 100,
        "protocol": None,
        "flags": [],
    }
    assert sys_routes[1] == {
        "destination": "10.20.0.0",
        "prefix_len": 16,
        "gateway": "192.168.1.1",
        "interface": "eth0",
        "metric": 100,
        "protocol": None,
        "flags": [],
    }
    assert sys_routes[2]["destination"] == "172.17.0.0"
    assert sys_routes[2]["gateway"] is None
    assert sys_routes[2]["interface"] == "docker0"
    assert sys_routes[2]["protocol"] == "kernel"
    assert sys_routes[2]["metric"] is None


def test_routes_preview_and_dry_run(client, admin_headers, analyst_headers, viewer_headers, monkeypatch):
    _force_non_linux(monkeypatch)
    _no_exec(monkeypatch)
    r1 = _create_route(client, admin_headers)
    r2 = _create_route(client, admin_headers, destination="172.17.0.0", prefix_len=16, gateway=None, interface="docker0", metric=50)

    resp = client.post(f"{API}/network/routes/preview", headers=admin_headers, json={"route_ids": [r1["id"]]})
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["dry_run"] is True
    assert body["executed"] is False
    assert body["simulated"] is True
    assert body["route_ids"] == [r1["id"]]
    assert body["commands"] == [
        ["ip", "route", "replace", "10.20.0.0/16", "via", "192.168.1.1", "dev", "eth0", "metric", "100"]
    ]
    assert "演练" in body["message"]

    resp = client.post(f"{API}/network/routes/preview", headers=admin_headers, json={})
    assert resp.status_code == 200
    assert resp.json()["route_ids"] == [r1["id"], r2["id"]]
    assert resp.json()["commands"] == [
        ["ip", "route", "replace", "10.20.0.0/16", "via", "192.168.1.1", "dev", "eth0", "metric", "100"],
        ["ip", "route", "replace", "172.17.0.0/16", "dev", "docker0", "metric", "50"],
    ]

    assert client.post(f"{API}/network/routes/preview", headers=admin_headers, json={"route_ids": []}).status_code == 422
    assert client.post(f"{API}/network/routes/preview", headers=admin_headers, json={"route_ids": [999999]}).status_code == 404
    assert client.post(f"{API}/network/routes/preview", headers=analyst_headers, json={}).status_code == 403
    assert client.post(f"{API}/network/routes/preview", headers=viewer_headers, json={}).status_code == 403
    assert client.post(f"{API}/network/routes/preview", json={}).status_code == 401

    resp = client.post(f"{API}/network/routes/apply", headers=admin_headers, json={"dry_run": True, "route_ids": [r1["id"]]})
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["dry_run"] is True
    assert body["executed"] is False
    assert body["simulated"] is True
    assert body["applied_route_ids"] == []
    assert body["planned_route_ids"] == [r1["id"]]
    assert body["commands"] == [
        ["ip", "route", "replace", "10.20.0.0/16", "via", "192.168.1.1", "dev", "eth0", "metric", "100"]
    ]
    logs = client.get(
        f"{API}/audit-logs",
        headers=admin_headers,
        params={"action": "network.route.apply", "page_size": 20},
    ).json()
    assert logs["total"] == 0


def test_routes_apply_simulated_non_linux(client, admin_headers, analyst_headers, viewer_headers, monkeypatch):
    _force_non_linux(monkeypatch)
    _no_exec(monkeypatch)
    r1 = _create_route(client, admin_headers, destination="10.1.0.0", prefix_len=16, gateway="192.168.1.1", interface="eth0")
    r2 = _create_route(client, admin_headers, destination="10.2.0.0", prefix_len=16, gateway="192.168.1.1", interface="eth1")
    r3 = _create_route(client, admin_headers, destination="10.3.0.0", prefix_len=16, gateway="192.168.1.1", interface="eth0", enabled=False)

    url = f"{API}/network/routes/apply"
    assert client.post(url, json={}).status_code == 401
    assert client.post(url, headers=viewer_headers, json={}).status_code == 403
    assert client.post(url, headers=analyst_headers, json={}).status_code == 403

    resp = client.post(url, headers=admin_headers, json={})
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["simulated"] is True
    assert body["executed"] is False
    assert body["applied_route_ids"] == [r1["id"], r2["id"]]
    assert "模拟" in body["message"]

    resp = client.post(url, headers=admin_headers, json={"route_ids": [r3["id"]]})
    assert resp.status_code == 200
    assert resp.json()["applied_route_ids"] == [r3["id"]]

    assert client.post(url, headers=admin_headers, json={"route_ids": []}).status_code == 422
    assert client.post(url, headers=admin_headers, json={"route_ids": [999999]}).status_code == 404
    assert client.post(url, headers=admin_headers, json={"route_ids": ["x"]}).status_code == 422

    logs = client.get(
        f"{API}/audit-logs",
        headers=admin_headers,
        params={"action": "network.route.apply", "outcome": "success", "page_size": 20},
    ).json()
    assert logs["total"] >= 2


def test_routes_apply_linux_token_commands_and_failure(client, admin_headers, monkeypatch):
    monkeypatch.setattr(hostops, "is_linux", lambda: True)
    recorded = []
    fail_prefix = {"value": None}

    def fake_run(argv, timeout=15.0, input_text=None):
        argv = list(argv)
        recorded.append(argv)
        if fail_prefix["value"] and fail_prefix["value"] in " ".join(argv):
            return hostops.CommandResult(ok=False, returncode=2, stderr="RTNETLINK answers: Invalid argument", error="RTNETLINK answers: Invalid argument", argv=argv)
        return hostops.CommandResult(ok=True, returncode=0, stdout="", argv=argv)

    monkeypatch.setattr(hostops, "run_command", fake_run)
    r1 = _create_route(client, admin_headers, destination="10.20.0.0", prefix_len=16, gateway="192.168.1.1", interface="eth0", metric=100)
    r2 = _create_route(client, admin_headers, destination="172.17.0.0", prefix_len=16, gateway=None, interface="docker0", metric=50)
    url = f"{API}/network/routes/apply"

    resp = client.post(url, headers=admin_headers, json={"route_ids": [r1["id"], r2["id"]]})
    assert resp.status_code == 428, resp.text
    err = resp.json()["error"]
    assert err["code"] == "CONFIRMATION_REQUIRED"
    assert err["details"]["reason"] == "missing"
    assert recorded == []

    wrong = _issue(client, admin_headers, "network.apply", "eth0")
    resp = client.post(url, headers={**admin_headers, "X-Confirm-Token": wrong}, json={"route_ids": [r1["id"]]})
    assert resp.status_code == 422, resp.text
    assert resp.json()["error"]["details"]["reason"] == "mismatch"
    assert recorded == []

    token = _issue(client, admin_headers, "network.apply", "routes")
    resp = client.post(url, headers={**admin_headers, "X-Confirm-Token": token}, json={"route_ids": [r1["id"], r2["id"]]})
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["simulated"] is False
    assert body["executed"] is True
    assert body["applied_route_ids"] == [r1["id"], r2["id"]]
    assert recorded == [
        ["ip", "route", "replace", "10.20.0.0/16", "via", "192.168.1.1", "dev", "eth0", "metric", "100"],
        ["ip", "route", "replace", "172.17.0.0/16", "dev", "docker0", "metric", "50"],
    ]
    resp = client.post(url, headers={**admin_headers, "X-Confirm-Token": token}, json={"route_ids": [r1["id"]]})
    assert resp.status_code == 428
    assert resp.json()["error"]["details"]["reason"] == "used"

    recorded.clear()
    fail_prefix["value"] = "10.20.0.0/16"
    token2 = _issue(client, admin_headers, "network.apply", "routes")
    resp = client.post(url, headers={**admin_headers, "X-Confirm-Token": token2}, json={"route_ids": [r1["id"], r2["id"]]})
    assert resp.status_code == 409, resp.text
    err = resp.json()["error"]
    assert err["code"] == "CONFLICT"
    assert err["details"]["reason"] == "apply_failed"
    assert [e["route_id"] for e in err["details"]["errors"]] == [r1["id"]]
    assert err["details"]["applied_route_ids"] == [r2["id"]]
    assert len(recorded) == 2
    logs = client.get(
        f"{API}/audit-logs",
        headers=admin_headers,
        params={"action": "network.route.apply", "outcome": "failure", "page_size": 20},
    ).json()
    assert logs["total"] >= 1

    recorded.clear()
    fail_prefix["value"] = None
    resp = client.post(url, headers=admin_headers, json={"route_ids": [r1["id"]], "dry_run": True})
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["dry_run"] is True and body["executed"] is False and body["simulated"] is False
    assert recorded == []


# ---------------------------------------------------------------------------
# Pure builders / validators
# ---------------------------------------------------------------------------
def test_executor_builders_and_validators_reject_injection():
    with pytest.raises(ValueError):
        executor.build_route_commands({"destination": "10.0.0.0", "prefix_len": 8, "gateway": "192.168.1.1;reboot"})
    with pytest.raises(ValueError):
        executor.build_route_commands({"destination": "10.0.0.0", "prefix_len": 8, "interface": "eth0;rm -rf /"})
    with pytest.raises(ValueError):
        executor.build_route_commands({"destination": "10.0.0.0;rm", "prefix_len": 8, "gateway": "192.168.1.1"})
    with pytest.raises(ValueError):
        executor.build_route_commands({"destination": "10.0.0.0", "prefix_len": 8})
    with pytest.raises(ValueError):
        executor.build_route_commands({"destination": "10.0.0.0", "prefix_len": 33, "gateway": "192.168.1.1"})
    with pytest.raises(ValueError):
        executor.build_route_commands({"destination": "10.0.0.0", "prefix_len": 8, "gateway": "127.0.0.1"})
    with pytest.raises(ValueError):
        executor.build_interface_commands("eth0; reboot", {"mode": "dhcp"})
    with pytest.raises(ValueError):
        executor.build_interface_commands("eth1", {"mode": "static", "ipv4_address": "999.1.1.1", "prefix_len": 24})

    assert executor.build_route_commands(
        {"destination": "10.20.0.0", "prefix_len": 16, "gateway": "192.168.1.1", "interface": "eth0", "metric": 100}
    ) == [["ip", "route", "replace", "10.20.0.0/16", "via", "192.168.1.1", "dev", "eth0", "metric", "100"]]
    assert executor.build_route_commands({"destination": "0.0.0.0", "prefix_len": 0, "gateway": "192.168.1.1"}) == [
        ["ip", "route", "replace", "0.0.0.0/0", "via", "192.168.1.1"]
    ]
    assert executor.build_route_commands(
        {"destination": "172.17.0.0", "prefix_len": 16, "interface": "docker0"}
    ) == [["ip", "route", "replace", "172.17.0.0/16", "dev", "docker0"]]

    assert executor.build_interface_commands("eth1", {"mode": "dhcp"}) == [
        ["ip", "link", "set", "dev", "eth1", "up"],
        ["dhclient", "-1", "eth1"],
    ]
    commands = executor.build_interface_commands(
        "eth0",
        {"mode": "static", "ipv4_address": "192.168.1.20", "prefix_len": 24, "gateway": "192.168.1.1"},
        {"mode": "static", "ipv4_address": "192.168.1.10", "prefix_len": 24, "gateway": "192.168.1.1"},
    )
    assert commands == [
        ["ip", "addr", "replace", "192.168.1.20/24", "dev", "eth0"],
        ["ip", "addr", "del", "192.168.1.10/24", "dev", "eth0"],
        ["ip", "route", "replace", "default", "via", "192.168.1.1", "dev", "eth0"],
    ]
    commands = executor.build_interface_commands(
        "eth0",
        {"mode": "static", "ipv4_address": "192.168.1.10", "prefix_len": 24, "gateway": None},
        {"mode": "static", "ipv4_address": "192.168.1.10", "prefix_len": 24, "gateway": "192.168.1.1"},
    )
    assert commands == [
        ["ip", "addr", "replace", "192.168.1.10/24", "dev", "eth0"],
        ["ip", "route", "del", "default", "via", "192.168.1.1", "dev", "eth0"],
    ]
    same = executor.build_interface_commands(
        "eth0",
        {"mode": "static", "ipv4_address": "192.168.1.10", "prefix_len": 24, "gateway": None},
        {"mode": "static", "ipv4_address": "192.168.1.10", "prefix_len": 24, "gateway": None},
    )
    assert same == [["ip", "addr", "replace", "192.168.1.10/24", "dev", "eth0"]]

    assert executor.build_rollback_commands(
        "eth1",
        {"mode": "dhcp", "ipv4_address": None, "prefix_len": None, "gateway": None, "dns_servers": []},
        {"mode": "static", "ipv4_address": "203.0.113.10", "prefix_len": 24, "gateway": "203.0.113.1", "dns_servers": []},
    ) == [["ip", "addr", "flush", "dev", "eth1"], ["ip", "link", "set", "dev", "eth1", "up"]]

    bad_chars = set(";&|" + chr(96) + "$()")
    for argv in commands:
        assert isinstance(argv, list) and all(isinstance(part, str) for part in argv)
        assert not (bad_chars & set(" ".join(argv)))

    assert executor.render_resolv_conf(["1.1.1.1", "8.8.8.8"], ["example.com", "corp.local"]) == (
        "# Generated by Sulan NDR (network domain)\n"
        "nameserver 1.1.1.1\n"
        "nameserver 8.8.8.8\n"
        "search example.com corp.local\n"
    )
    assert executor.render_resolv_conf(["1.1.1.1"]) == "# Generated by Sulan NDR (network domain)\nnameserver 1.1.1.1\n"
    with pytest.raises(ValueError):
        executor.render_resolv_conf(["1.1.1.1"], ["bad domain"])

    assert executor.validate_domain("example.com.") == "example.com"
    assert executor.validate_domain("sub-1.example.com") == "sub-1.example.com"
    for bad in ("bad domain", "a;b", "-bad.com", "", "a" * 260, "exa_mple.com"):
        with pytest.raises(ValueError):
            executor.validate_domain(bad)

    assert executor.validate_ifname("eth0.100") == "eth0.100"
    assert executor.validate_ifname("eth0:1") == "eth0:1"
    for bad in ("eth0;reboot", "eth0 reboot", "", "-eth0", "lo\n"):
        with pytest.raises(ValueError):
            executor.validate_ifname(bad)
    for bad in ("0.0.0.0", "127.0.0.1", "224.0.0.1", "255.255.255.255", "not-an-ip"):
        with pytest.raises(ValueError):
            executor.validate_ipv4(bad)

    parsed = executor.parse_ip_routes(SAMPLE_ROUTES)
    assert len(parsed) == 3
    assert parsed[0]["destination"] == "0.0.0.0" and parsed[0]["prefix_len"] == 0
    assert parsed[0]["gateway"] == "192.168.1.1" and parsed[0]["interface"] == "eth0" and parsed[0]["metric"] == 100
    assert parsed[2]["gateway"] is None and parsed[2]["protocol"] == "kernel"
    assert parsed[2]["flags"] == []
    assert executor.parse_ip_routes("") == []
    assert executor.parse_ip_routes("garbage line\n") == []
    assert executor.parse_default_routes(SAMPLE_ROUTES) == {"eth0": "192.168.1.1"}
    assert executor.parse_default_routes("") == {}
