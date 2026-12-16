"""AI Provider management: status, CRUD, masking/encryption, SSRF guards, test & set-default."""
from __future__ import annotations

import json

import pytest

from app.core import SessionLocal, update_settings
from app.domains.ai import providers as providers_mod
from app.models.ai import AiProvider
from app.models.auth import AuditLog

B = "/api/v1/ai"
OPENAI = "https://api.example.com/v1"


@pytest.fixture(autouse=True)
def _reset_limits():
    providers_mod.reset_rate_limits()
    yield
    providers_mod.reset_rate_limits()


def _settings(pairs):
    db = SessionLocal()
    try:
        update_settings(db, pairs)
        db.commit()
    finally:
        db.close()


def _audit_actions():
    db = SessionLocal()
    try:
        from sqlalchemy import select

        rows = db.execute(select(AuditLog).where(AuditLog.action.like("ai.%"))).scalars().all()
        return [(r.action, r.outcome) for r in rows]
    finally:
        db.close()


class FakeHttp:
    def __init__(self, status_code=200, body=None, lines=None, raise_exc=None):
        self.status_code = status_code
        self.body = body
        self.lines = lines
        self.raise_exc = raise_exc
        self.calls = []

    def __call__(self, method, url, *, headers=None, json_body=None, timeout=30.0, stream=False, allow_local=False, allow_private=False):
        self.calls.append({"method": method, "url": url, "headers": dict(headers or {}), "json": json_body, "timeout": timeout, "stream": stream, "allow_local": allow_local, "allow_private": allow_private})
        if self.raise_exc is not None:
            raise self.raise_exc
        text = self.body if isinstance(self.body, str) else json.dumps(self.body if self.body is not None else {})
        return providers_mod.HttpResp(self.status_code, text, lines=self.lines)


def _create(client, headers, **kw):
    body = {"name": kw.pop("name", "p1")}
    body.update(kw)
    return client.post(B + "/providers", json=body, headers=headers)


def test_status_defaults_and_permissions(client, viewer_headers, admin_headers):
    r = client.get(B + "/status", headers=viewer_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["enabled"] is True
    assert body["degraded"] is True
    assert body["mode"] == "fallback"
    assert body["default_provider"] is None
    assert body["providers"] == []
    assert body["local_engine"]["available"] is True
    assert body["privacy_mode"] is True
    assert body["context_max_tokens"] == 6000
    assert body["features"] == {"chat": True, "triage": True, "report": True, "stream": True}
    assert client.get(B + "/status").status_code == 401
    assert client.get(B + "/providers", headers=admin_headers).status_code == 200
    # providers list is admin-only; viewer/analyst forbidden
    assert client.get(B + "/providers", headers=viewer_headers).status_code == 403


def test_provider_create_masking_and_encryption(client, admin_headers, analyst_headers, viewer_headers):
    r = _create(client, admin_headers, name="local-one", provider_type="local")
    assert r.status_code == 201, r.text
    p = r.json()
    assert p["provider_type"] == "local"
    assert p["model"] == "local-rules"
    assert p["is_default"] is True
    assert p["is_available"] is True
    assert p["has_api_key"] is False
    assert "api_key" not in p
    assert p["enabled"] is True

    r = _create(
        client, admin_headers, name="remote-one", provider_type="openai_compatible",
        base_url=OPENAI, model="gpt-x", api_key="sk-secret-123", temperature=0.4, max_tokens=1024,
        timeout_seconds=20, max_retries=0, rate_limit_per_minute=60, privacy_mode=False,
        system_prompt="你是助手", config={"extra": "x"},
    )
    assert r.status_code == 201, r.text
    p2 = r.json()
    assert p2["has_api_key"] is True
    assert "api_key" not in p2
    assert p2["is_default"] is False
    assert p2["is_available"] is True
    assert p2["temperature"] == 0.4
    # stored encrypted, never plaintext
    db = SessionLocal()
    try:
        row = db.get(AiProvider, p2["id"])
        assert row.api_key and row.api_key != "sk-secret-123"
        assert row.api_key.startswith("enc:v1:")
        assert providers_mod.decrypt_secret(row.api_key) == "sk-secret-123"
    finally:
        db.close()

    # listing never returns the secret
    lst = client.get(B + "/providers", headers=admin_headers)
    assert lst.status_code == 200
    assert lst.json()["total"] == 2
    assert "sk-secret-123" not in lst.text
    assert all("api_key" not in item for item in lst.json()["items"])

    # non-admin writes forbidden
    assert _create(client, analyst_headers, name="x").status_code == 403
    assert _create(client, viewer_headers, name="x").status_code == 403
    # duplicate name
    assert _create(client, admin_headers, name="remote-one", base_url=OPENAI, model="m").status_code == 409

    # update: omitted api_key kept, empty string clears, config merged
    r = client.patch(B + "/providers/" + str(p2["id"]), json={"temperature": 0.9, "config": {"extra2": "y"}}, headers=admin_headers)
    assert r.status_code == 200, r.text
    up = r.json()
    assert up["temperature"] == 0.9
    assert up["has_api_key"] is True
    assert up["config"] == {"extra": "x", "extra2": "y"}
    r = client.patch(B + "/providers/" + str(p2["id"]), json={"api_key": ""}, headers=admin_headers)
    assert r.status_code == 200 and r.json()["has_api_key"] is False
    r = client.patch(B + "/providers/" + str(p2["id"]), json={"api_key": "sk-new"}, headers=admin_headers)
    assert r.json()["has_api_key"] is True
    # invalid patch values
    for bad in ({"temperature": 3}, {"max_tokens": 10}, {"timeout_seconds": 1}, {"max_retries": 9}, {"rate_limit_per_minute": 0}, {"provider_type": "weird"}):
        r = client.patch(B + "/providers/" + str(p2["id"]), json=bad, headers=admin_headers)
        assert r.status_code == 422, (bad, r.text)

    # audit trail
    actions = [a for a, _ in _audit_actions()]
    assert actions.count("ai.provider.create") == 2
    assert actions.count("ai.provider.update") == 3


def test_provider_validation_and_ssrf(client, admin_headers):
    # missing required fields
    assert _create(client, admin_headers, name="", provider_type="local").status_code == 422
    assert _create(client, admin_headers, name="a", provider_type="openai_compatible", model="m").status_code == 422
    assert _create(client, admin_headers, name="a", provider_type="openai_compatible", base_url=OPENAI).status_code == 422
    assert _create(client, admin_headers, name="a", provider_type="weird").status_code == 422
    for bad in ("ftp://api.example.com/v1", "not-a-url", "https://user:pw@api.example.com/v1"):
        r = _create(client, admin_headers, name="a", provider_type="openai_compatible", base_url=bad, model="m")
        assert r.status_code == 422, (bad, r.text)
    # loopback & cloud metadata blocked by default
    for bad in ("http://127.0.0.1:8000/v1", "http://localhost:8000/v1", "http://169.254.169.254/latest", "http://metadata.google.internal/v1"):
        r = _create(client, admin_headers, name="a", provider_type="openai_compatible", base_url=bad, model="m")
        assert r.status_code == 422, (bad, r.text)
    # allow_local opens loopback but never cloud metadata
    r = _create(client, admin_headers, name="localall", provider_type="openai_compatible", base_url="http://127.0.0.1:11434/v1", model="qwen", config={"allow_local": True})
    assert r.status_code == 201, r.text
    r = _create(client, admin_headers, name="meta", provider_type="openai_compatible", base_url="http://169.254.169.254/v1", model="m", config={"allow_local": True})
    assert r.status_code == 422
    assert r.json()["error"]["details"].get("reason") == "ssrf_blocked"
    # T30 F-02: RFC1918 / link-local private addresses are rejected by default too
    # (allow_local only unlocks loopback, never private networks).
    for bad in ("http://10.1.2.3:8080/v1", "http://192.168.1.10:8080/v1", "http://172.16.0.5/v1", "http://[::1]:11434/v1"):
        r = _create(client, admin_headers, name="priv", provider_type="openai_compatible", base_url=bad, model="qwen")
        assert r.status_code == 422, (bad, r.text)
        assert r.json()["error"]["details"].get("reason") == "ssrf_blocked", (bad, r.text)
    # allow_local unlocks loopback only.
    r = _create(client, admin_headers, name="priv-local", provider_type="openai_compatible", base_url="http://10.1.2.3:8080/v1", model="qwen", config={"allow_local": True})
    assert r.status_code == 422, r.text
    # invalid id
    assert client.get(B + "/providers/99999", headers=admin_headers).status_code == 404
    assert client.get(B + "/providers/abc", headers=admin_headers).status_code == 422


def test_provider_test_local_remote_and_failure(client, admin_headers, monkeypatch):
    local = _create(client, admin_headers, name="loc", provider_type="local").json()
    r = client.post(B + "/providers/" + str(local["id"]) + "/test", headers=admin_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["ok"] is True and body["status"] == "local"
    assert body["latency_ms"] >= 0
    assert "checked_at" in body
    # last_test_* updated
    got = client.get(B + "/providers/" + str(local["id"]), headers=admin_headers).json()
    assert got["last_test_status"] == "local"
    assert got["last_test_at"] is not None

    remote = _create(
        client, admin_headers, name="rem", provider_type="openai_compatible",
        base_url=OPENAI, model="gpt-x", api_key="sk-abc", max_retries=0,
    ).json()
    fake = FakeHttp(200, {"choices": [{"message": {"content": "pong"}}], "usage": {"prompt_tokens": 3, "completion_tokens": 1, "total_tokens": 4}, "model": "gpt-x"})
    monkeypatch.setattr(providers_mod, "http_request", fake)
    r = client.post(B + "/providers/" + str(remote["id"]) + "/test", headers=admin_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["ok"] is True and body["status"] == "ok"
    assert body["message"]
    assert fake.calls and fake.calls[0]["url"] == OPENAI + "/chat/completions"
    assert fake.calls[0]["headers"]["Authorization"] == "Bearer sk-abc"
    assert fake.calls[0]["json"]["model"] == "gpt-x"
    assert fake.calls[0]["stream"] is False
    got = client.get(B + "/providers/" + str(remote["id"]), headers=admin_headers).json()
    assert got["last_test_status"] == "ok"

    # failing remote: HTTP 401 -> failed, never 5xx
    fake_fail = FakeHttp(401, {"error": "unauthorized"})
    monkeypatch.setattr(providers_mod, "http_request", fake_fail)
    r = client.post(B + "/providers/" + str(remote["id"]) + "/test", headers=admin_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["ok"] is False and body["status"] == "failed"
    assert "401" in body["message"]
    got = client.get(B + "/providers/" + str(remote["id"]), headers=admin_headers).json()
    assert got["last_test_status"] == "failed"

    # network error -> failed (not 5xx)
    fake_err = FakeHttp(raise_exc=RuntimeError("boom"))
    monkeypatch.setattr(providers_mod, "http_request", fake_err)
    r = client.post(B + "/providers/" + str(remote["id"]) + "/test", headers=admin_headers)
    assert r.status_code == 200 and r.json()["status"] == "failed"

    outcomes = _audit_actions()
    assert ("ai.provider.test", "success") in outcomes
    assert ("ai.provider.test", "failure") in outcomes


def test_set_default_delete_and_audit(client, admin_headers):
    a = _create(client, admin_headers, name="a", provider_type="local").json()
    b = _create(client, admin_headers, name="b", provider_type="local").json()
    c = _create(client, admin_headers, name="c", provider_type="local", enabled=False).json()
    assert a["is_default"] is True and b["is_default"] is False
    r = client.post(B + "/providers/" + str(b["id"]) + "/set-default", headers=admin_headers)
    assert r.status_code == 200 and r.json()["is_default"] is True
    got_a = client.get(B + "/providers/" + str(a["id"]), headers=admin_headers).json()
    assert got_a["is_default"] is False
    # disabled provider cannot be default
    r = client.post(B + "/providers/" + str(c["id"]) + "/set-default", headers=admin_headers)
    assert r.status_code == 422
    assert client.post(B + "/providers/9999/set-default", headers=admin_headers).status_code == 404

    # status reflects the default & mode follows the default provider type
    st = client.get(B + "/status", headers=admin_headers).json()
    assert st["mode"] == "local"
    assert st["degraded"] is False
    assert st["default_provider"]["id"] == b["id"]
    assert st["default_provider"]["is_default"] is True

    # delete default -> promote another enabled provider
    assert client.delete(B + "/providers/" + str(b["id"]), headers=admin_headers).status_code == 204
    st = client.get(B + "/status", headers=admin_headers).json()
    assert st["default_provider"]["id"] == a["id"]
    got_a = client.get(B + "/providers/" + str(a["id"]), headers=admin_headers).json()
    assert got_a["is_default"] is True
    assert client.get(B + "/providers/" + str(b["id"]), headers=admin_headers).status_code == 404
    # delete last enabled -> no default
    assert client.delete(B + "/providers/" + str(a["id"]), headers=admin_headers).status_code == 204
    st = client.get(B + "/status", headers=admin_headers).json()
    assert st["default_provider"] is None
    # non-admin cannot delete
    assert client.delete(B + "/providers/" + str(c["id"]), headers=admin_headers).status_code == 204
    actions = [x for x, _ in _audit_actions()]
    assert "ai.provider.set_default" in actions
    assert actions.count("ai.provider.delete") == 3


def test_ai_disabled_setting_reflected_in_status(client, admin_headers):
    _settings([("ai.enabled", False)])
    st = client.get(B + "/status", headers=admin_headers).json()
    assert st["enabled"] is False
    assert st["degraded"] is True
    assert st["mode"] == "fallback"
    _settings([("ai.enabled", True), ("ai.privacy_mode", False), ("ai.context_max_tokens", 4000)])
    st = client.get(B + "/status", headers=admin_headers).json()
    assert st["enabled"] is True and st["privacy_mode"] is False and st["context_max_tokens"] == 4000
