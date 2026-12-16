"""T67: visibility and guidance for the dual environment+setting gates.

Covers GET /system/settings env_gates, GET /system/info features.env_gates,
and additive 409 error details while preserving the strict env+setting gate.
"""
from __future__ import annotations

from app.core import config as core_config
from app.core.db import SessionLocal
from app.domains.response import service as response_service

GATE_KEYS = ("response_live_enabled", "host_ops_enabled")


def _gates_from_settings(client, headers):
    r = client.get("/api/v1/system/settings", headers=headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert "items" in body and "total" in body and "categories" in body
    return body


def _info(client, headers):
    r = client.get("/api/v1/system/info", headers=headers)
    assert r.status_code == 200, r.text
    return r.json()


def _assert_gate_shape(gate, *, env_name, setting_key, env_enabled, setting_value, effective):
    assert gate["gate"] in GATE_KEYS
    assert gate["env_name"] == env_name
    assert gate["env_enabled"] is env_enabled
    assert gate["setting_key"] == setting_key
    assert gate["setting_value"] is setting_value
    assert gate["effective"] is effective
    assert isinstance(gate["required_for"], str) and gate["required_for"]
    assert isinstance(gate["how_to_enable"], str) and env_name in gate["how_to_enable"]
    assert "true" in gate["how_to_enable"]


def test_env_off_reports_gates_and_blocks_switches(client, admin_headers, viewer_headers):
    body = _gates_from_settings(client, viewer_headers)
    gates = body["env_gates"]
    assert set(gates) >= set(GATE_KEYS)
    _assert_gate_shape(
        gates["response_live_enabled"],
        env_name="NDR_RESPONSE_LIVE_ENABLED",
        setting_key="response.live_enabled",
        env_enabled=False,
        setting_value=False,
        effective=False,
    )
    _assert_gate_shape(
        gates["host_ops_enabled"],
        env_name="NDR_HOST_OPS_ENABLED",
        setting_key="host.ops_enabled",
        env_enabled=False,
        setting_value=False,
        effective=False,
    )
    by_key = {i["key"]: i for i in body["items"]}
    assert by_key["response.live_enabled"]["env_gate"] == "response_live_enabled"
    assert by_key["host.ops_enabled"]["env_gate"] == "host_ops_enabled"
    assert "env_gate" not in by_key["site.name"]

    # env off: enabling either switch is still a strict 409 with guidance.
    r = client.put(
        "/api/v1/system/settings",
        headers=admin_headers,
        json={"items": [{"key": "response.live_enabled", "value": True}]},
    )
    assert r.status_code == 409
    err = r.json()["error"]
    assert err["code"] == "LIVE_MODE_DISABLED"
    assert err["message"] == "真实响应功能未启用（需要环境变量 NDR_RESPONSE_LIVE_ENABLED=true）"
    d = err["details"]
    assert d["reason"] == "env_disabled" and d["env"] == "NDR_RESPONSE_LIVE_ENABLED"
    assert d["env_name"] == "NDR_RESPONSE_LIVE_ENABLED"
    assert d["env_enabled"] is False
    assert d["setting_key"] == "response.live_enabled"
    assert d["effective"] is False
    assert "NDR_RESPONSE_LIVE_ENABLED=true" in d["how_to_enable"]
    assert d["required_for"]

    r = client.put(
        "/api/v1/system/settings",
        headers=admin_headers,
        json={"items": [{"key": "host.ops_enabled", "value": True}]},
    )
    assert r.status_code == 409
    err = r.json()["error"]
    assert err["code"] == "HOST_OPS_DISABLED"
    assert err["message"] == "主机级真实操作未启用（需要环境变量 NDR_HOST_OPS_ENABLED=true）"
    d = err["details"]
    assert d["reason"] == "env_disabled" and d["env"] == "NDR_HOST_OPS_ENABLED"
    assert d["env_name"] == "NDR_HOST_OPS_ENABLED"
    assert d["env_enabled"] is False
    assert d["setting_key"] == "host.ops_enabled"
    assert d["effective"] is False
    assert "NDR_HOST_OPS_ENABLED=true" in d["how_to_enable"]

    # Nothing was persisted and /system/info mirrors the same state.
    after = _gates_from_settings(client, admin_headers)
    by_key = {i["key"]: i for i in after["items"]}
    assert by_key["response.live_enabled"]["value"] is False
    assert by_key["host.ops_enabled"]["value"] is False
    info = _info(client, viewer_headers)
    assert info["features"]["live_response"] is False
    assert info["features"]["host_ops"] is False
    ig = info["features"]["env_gates"]
    _assert_gate_shape(
        ig["response_live_enabled"],
        env_name="NDR_RESPONSE_LIVE_ENABLED",
        setting_key="response.live_enabled",
        env_enabled=False,
        setting_value=False,
        effective=False,
    )
    _assert_gate_shape(
        ig["host_ops_enabled"],
        env_name="NDR_HOST_OPS_ENABLED",
        setting_key="host.ops_enabled",
        env_enabled=False,
        setting_value=False,
        effective=False,
    )


def test_env_on_setting_off_then_enable_via_setting(client, admin_headers, monkeypatch):
    monkeypatch.setattr(core_config.settings, "response_live_enabled", True)

    body = _gates_from_settings(client, admin_headers)
    gate = body["env_gates"]["response_live_enabled"]
    _assert_gate_shape(
        gate,
        env_name="NDR_RESPONSE_LIVE_ENABLED",
        setting_key="response.live_enabled",
        env_enabled=True,
        setting_value=False,
        effective=False,
    )
    # The other gate is still closed.
    assert body["env_gates"]["host_ops_enabled"]["env_enabled"] is False
    info = _info(client, admin_headers)
    assert info["features"]["live_response"] is False
    assert info["features"]["env_gates"]["response_live_enabled"]["env_enabled"] is True
    assert info["features"]["env_gates"]["response_live_enabled"]["effective"] is False

    # env on + setting off: saving the setting succeeds (200, not 409).
    r = client.put(
        "/api/v1/system/settings",
        headers=admin_headers,
        json={"items": [{"key": "response.live_enabled", "value": True}]},
    )
    assert r.status_code == 200, r.text
    assert r.json()["updated"] == [{"key": "response.live_enabled", "value": True}]

    body = _gates_from_settings(client, admin_headers)
    _assert_gate_shape(
        body["env_gates"]["response_live_enabled"],
        env_name="NDR_RESPONSE_LIVE_ENABLED",
        setting_key="response.live_enabled",
        env_enabled=True,
        setting_value=True,
        effective=True,
    )
    info = _info(client, admin_headers)
    assert info["features"]["live_response"] is True
    assert info["features"]["env_gates"]["response_live_enabled"]["effective"] is True
    assert info["features"]["env_gates"]["host_ops_enabled"]["effective"] is False

    # Turning the setting back off keeps env_enabled but effective becomes false.
    r = client.put(
        "/api/v1/system/settings",
        headers=admin_headers,
        json={"items": [{"key": "response.live_enabled", "value": False}]},
    )
    assert r.status_code == 200
    body = _gates_from_settings(client, admin_headers)
    gate = body["env_gates"]["response_live_enabled"]
    assert gate["env_enabled"] is True and gate["setting_value"] is False and gate["effective"] is False
    assert _info(client, admin_headers)["features"]["live_response"] is False


def test_host_ops_gate_dynamic_env_and_effective(client, admin_headers, monkeypatch):
    # Dynamic process-env reading works even when the Settings instance still
    # holds its startup value (cfg attribute stays False here).
    monkeypatch.setenv("NDR_HOST_OPS_ENABLED", "true")

    body = _gates_from_settings(client, admin_headers)
    gate = body["env_gates"]["host_ops_enabled"]
    _assert_gate_shape(
        gate,
        env_name="NDR_HOST_OPS_ENABLED",
        setting_key="host.ops_enabled",
        env_enabled=True,
        setting_value=False,
        effective=False,
    )
    info = _info(client, admin_headers)
    assert info["features"]["host_ops"] is False
    assert info["features"]["env_gates"]["host_ops_enabled"]["env_enabled"] is True
    assert info["features"]["env_gates"]["host_ops_enabled"]["effective"] is False

    r = client.put(
        "/api/v1/system/settings",
        headers=admin_headers,
        json={"items": [{"key": "host.ops_enabled", "value": True}]},
    )
    assert r.status_code == 200, r.text

    body = _gates_from_settings(client, admin_headers)
    _assert_gate_shape(
        body["env_gates"]["host_ops_enabled"],
        env_name="NDR_HOST_OPS_ENABLED",
        setting_key="host.ops_enabled",
        env_enabled=True,
        setting_value=True,
        effective=True,
    )
    info = _info(client, admin_headers)
    assert info["features"]["host_ops"] is True
    assert info["features"]["env_gates"]["host_ops_enabled"]["effective"] is True
    # response gate is independent and still closed.
    r = client.put(
        "/api/v1/system/settings",
        headers=admin_headers,
        json={"items": [{"key": "response.live_enabled", "value": True}]},
    )
    assert r.status_code == 409
    assert r.json()["error"]["code"] == "LIVE_MODE_DISABLED"
    assert r.json()["error"]["details"]["env_enabled"] is False


def test_other_settings_save_normally_with_gates_closed(client, admin_headers):
    r = client.put(
        "/api/v1/system/settings",
        headers=admin_headers,
        json={"items": [
            {"key": "site.name", "value": "门控可见性测试"},
            {"key": "retention.flow_days", "value": 45},
            {"key": "response.live_enabled", "value": False},
        ]},
    )
    assert r.status_code == 200, r.text
    updated = {i["key"]: i["value"] for i in r.json()["updated"]}
    assert updated == {
        "site.name": "门控可见性测试",
        "retention.flow_days": 45,
        "response.live_enabled": False,
    }
    body = _gates_from_settings(client, admin_headers)
    by_key = {i["key"]: i for i in body["items"]}
    assert by_key["site.name"]["value"] == "门控可见性测试"
    assert by_key["retention.flow_days"]["value"] == 45
    assert body["env_gates"]["response_live_enabled"]["effective"] is False
    assert body["env_gates"]["host_ops_enabled"]["effective"] is False

    # Category filtering still returns all items metadata plus env_gates.
    r = client.get("/api/v1/system/settings?category=response", headers=admin_headers)
    assert r.status_code == 200
    filtered = r.json()
    assert filtered["total"] == len(filtered["items"]) > 0
    assert "env_gates" in filtered


def test_response_and_host_runtime_helpers_share_env_resolver(client, admin_headers, monkeypatch):
    monkeypatch.setenv("NDR_RESPONSE_LIVE_ENABLED", "true")
    monkeypatch.setenv("NDR_HOST_OPS_ENABLED", "true")
    r = client.put(
        "/api/v1/system/settings",
        headers=admin_headers,
        json={"items": [
            {"key": "response.live_enabled", "value": True},
            {"key": "host.ops_enabled", "value": True},
        ]},
    )
    assert r.status_code == 200, r.text
    db = SessionLocal()
    try:
        assert response_service.live_runtime_enabled(db) is True
        assert response_service.host_ops_runtime_enabled(db) is True
    finally:
        db.close()
    info = _info(client, admin_headers)
    assert info["features"]["live_response"] is True
    assert info["features"]["host_ops"] is True


def test_env_gate_tracks_dynamic_environment_value(client, admin_headers, monkeypatch):
    # The gate is resolved per request: toggling the process environment changes
    # env_enabled/effective without restarting or mutating the Settings object.
    monkeypatch.setenv("NDR_RESPONSE_LIVE_ENABLED", "true")
    gate = _gates_from_settings(client, admin_headers)["env_gates"]["response_live_enabled"]
    assert gate["env_enabled"] is True and gate["effective"] is False
    monkeypatch.setenv("NDR_RESPONSE_LIVE_ENABLED", "false")
    gate = _gates_from_settings(client, admin_headers)["env_gates"]["response_live_enabled"]
    assert gate["env_enabled"] is False and gate["effective"] is False
    r = client.put(
        "/api/v1/system/settings",
        headers=admin_headers,
        json={"items": [{"key": "response.live_enabled", "value": True}]},
    )
    assert r.status_code == 409
    err = r.json()["error"]
    assert err["code"] == "LIVE_MODE_DISABLED"
    assert err["details"]["env_enabled"] is False
    assert err["details"]["how_to_enable"]