"""System settings registry, validation and persistence."""
from __future__ import annotations

from app.domains.system.settings_registry import CATEGORIES, SETTINGS_REGISTRY, SETTINGS_BY_KEY


def test_get_settings_lists_registry(client, admin_headers, viewer_headers):
    r = client.get("/api/v1/system/settings", headers=viewer_headers)
    assert r.status_code == 200
    body = r.json()
    assert body["total"] == len(SETTINGS_REGISTRY)
    assert len(body["items"]) == len(SETTINGS_REGISTRY)
    assert len(body["categories"]) == len(CATEGORIES) == 17
    by_key = {i["key"]: i for i in body["items"]}
    assert set(by_key) == set(SETTINGS_BY_KEY)
    for key, item in by_key.items():
        assert {"key", "value", "default", "type", "category", "description",
                "is_secret", "updated_at", "updated_by"} <= set(item)
    assert by_key["site.timezone"]["value"] == "Asia/Shanghai"
    assert by_key["site.name"]["value"] == SETTINGS_BY_KEY["site.name"].default
    assert by_key["signature.ids_version"]["readonly"] is True
    assert by_key["retention.flow_days"]["min"] == 1 and by_key["retention.flow_days"]["max"] == 365
    assert by_key["retention.pcap_max_mb"]["value"] == 20480
    assert by_key["retention.pcap_max_mb"]["min"] == 0 and by_key["retention.pcap_max_mb"]["max"] == 1048576
    assert by_key["retention.pcap_disk_max_percent"]["value"] == 85
    assert by_key["retention.pcap_disk_max_percent"]["min"] == 50 and by_key["retention.pcap_disk_max_percent"]["max"] == 95
    assert by_key["retention.disk_emergency_percent"]["value"] == 90
    assert by_key["retention.disk_target_percent"]["value"] == 80
    assert by_key["retention.disk_guard_enabled"]["value"] is True
    assert by_key["retention.dns_days"]["value"] == 30 and by_key["retention.tls_days"]["value"] == 30
    assert "response.protected_targets" in by_key

    # category filter
    r = client.get("/api/v1/system/settings?category=retention", headers=admin_headers)
    assert r.status_code == 200
    assert r.json()["total"] == 13
    assert all(i["category"] == "retention" for i in r.json()["items"])

    r = client.get("/api/v1/system/settings?category=nope", headers=admin_headers)
    assert r.status_code == 422
    assert r.json()["error"]["code"] == "VALIDATION_ERROR"

    # unauthenticated
    assert client.get("/api/v1/system/settings").status_code == 401


def test_update_settings_persists_and_audits(client, admin_headers, viewer_headers):
    # viewer cannot update
    r = client.put("/api/v1/system/settings", headers=viewer_headers, json={"items": [{"key": "site.name", "value": "x"}]})
    assert r.status_code == 403

    r = client.put(
        "/api/v1/system/settings",
        headers=admin_headers,
        json={"items": [
            {"key": "site.name", "value": "溯澜 NDR 测试"},
            {"key": "retention.flow_days", "value": 45},
            {"key": "ai.privacy_mode", "value": False},
            {"key": "capture.bpf_filter", "value": "not port 22"},
        ]},
    )
    assert r.status_code == 200, r.text
    updated = {i["key"]: i["value"] for i in r.json()["updated"]}
    assert updated == {
        "site.name": "溯澜 NDR 测试",
        "retention.flow_days": 45,
        "ai.privacy_mode": False,
        "capture.bpf_filter": "not port 22",
    }

    items = {i["key"]: i for i in client.get("/api/v1/system/settings", headers=admin_headers).json()["items"]}
    assert items["site.name"]["value"] == "溯澜 NDR 测试"
    assert items["site.name"]["default"] == SETTINGS_BY_KEY["site.name"].default
    assert items["retention.flow_days"]["value"] == 45
    assert items["ai.privacy_mode"]["value"] is False
    assert items["site.name"]["updated_by"]

    logs = client.get("/api/v1/audit-logs?action=system.settings.update", headers=admin_headers).json()
    assert logs["total"] == 1


def test_update_settings_validation(client, admin_headers):
    # unknown key
    r = client.put("/api/v1/system/settings", headers=admin_headers, json={"items": [{"key": "no.such.key", "value": 1}]})
    assert r.status_code == 422
    assert "no.such.key" in r.json()["error"]["details"]["keys"]

    # wrong type
    r = client.put("/api/v1/system/settings", headers=admin_headers, json={"items": [{"key": "retention.flow_days", "value": "abc"}]})
    assert r.status_code == 422
    # out of range
    r = client.put("/api/v1/system/settings", headers=admin_headers, json={"items": [{"key": "security.session.access_minutes", "value": 1}]})
    assert r.status_code == 422
    # PCAP quota boundaries: 0 disables the capacity cap; disk threshold is 50-95.
    r = client.put("/api/v1/system/settings", headers=admin_headers, json={"items": [{"key": "retention.pcap_max_mb", "value": -1}]})
    assert r.status_code == 422
    r = client.put("/api/v1/system/settings", headers=admin_headers, json={"items": [{"key": "retention.pcap_disk_max_percent", "value": 49}]})
    assert r.status_code == 422
    r = client.put("/api/v1/system/settings", headers=admin_headers, json={"items": [{"key": "retention.pcap_disk_max_percent", "value": 96}]})
    assert r.status_code == 422
    r = client.put(
        "/api/v1/system/settings",
        headers=admin_headers,
        json={"items": [{"key": "retention.pcap_max_mb", "value": 0}, {"key": "retention.pcap_disk_max_percent", "value": 95}]},
    )
    assert r.status_code == 200, r.text
    # bool must not be accepted as int
    r = client.put("/api/v1/system/settings", headers=admin_headers, json={"items": [{"key": "retention.flow_days", "value": True}]})
    assert r.status_code == 422
    # read-only
    r = client.put("/api/v1/system/settings", headers=admin_headers, json={"items": [{"key": "signature.ids_version", "value": "9.9.9"}]})
    assert r.status_code == 422
    # transactional: a valid item before an invalid one must not be saved
    r = client.put(
        "/api/v1/system/settings",
        headers=admin_headers,
        json={"items": [{"key": "site.name", "value": "should-not-save"}, {"key": "retention.flow_days", "value": -5}]},
    )
    assert r.status_code == 422
    items = {i["key"]: i for i in client.get("/api/v1/system/settings", headers=admin_headers).json()["items"]}
    assert items["site.name"]["value"] != "should-not-save"
    assert items["retention.flow_days"]["value"] == 30


def test_live_and_host_ops_require_env(client, admin_headers):
    r = client.put("/api/v1/system/settings", headers=admin_headers, json={"items": [{"key": "response.live_enabled", "value": True}]})
    assert r.status_code == 409
    assert r.json()["error"]["code"] == "LIVE_MODE_DISABLED"
    r = client.put("/api/v1/system/settings", headers=admin_headers, json={"items": [{"key": "host.ops_enabled", "value": True}]})
    assert r.status_code == 409
    assert r.json()["error"]["code"] == "HOST_OPS_DISABLED"
    items = {i["key"]: i for i in client.get("/api/v1/system/settings", headers=admin_headers).json()["items"]}
    assert items["response.live_enabled"]["value"] is False
    assert items["host.ops_enabled"]["value"] is False


def test_system_version_public(client):
    r = client.get("/api/v1/system/version")
    assert r.status_code == 200
    body = r.json()
    assert body["name"] == "Sulan NDR"
    assert body["api_version"] == "v1"
    assert body["started_at"].endswith("Z")
    assert set(body.keys()) >= {"name", "version", "api_version", "build", "git_commit", "python_version", "started_at"}
