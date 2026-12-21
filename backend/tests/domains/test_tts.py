"""TTS backend configuration contract tests (offline protocol-level transport)."""
from __future__ import annotations

import base64
import json
import logging
from dataclasses import replace
from types import SimpleNamespace
import xml.etree.ElementTree as ET

import pytest
import requests
from sqlalchemy import select

from app.core import SessionLocal
from app.core.crypto import encrypt_secret
from app.core.errors import ValidationAppError
from app.domains.tts import providers
from app.models.auth import AuditLog
from app.models.tts import TtsConfig

BASE = "/api/v1/tts"
PUBLIC = "https://8.8.8.8/v1"
SECRET = "tts-UNIT-SECRET-marker-one-987"
SECRET2 = "tts-UNIT-SECRET-marker-two-654"


class FakeResponse:
    def __init__(self, status_code=200, *, headers=None, chunks=None, error=None):
        self.status_code = status_code
        self.headers = headers if headers is not None else {"Content-Type": "audio/mpeg"}
        self.chunks = list(chunks or [])
        self.error = error
        self.closed = False
        self.iterated = False

    def iter_content(self, chunk_size=8192):
        self.iterated = True
        if self.error is not None:
            raise self.error
        yield from self.chunks

    def close(self):
        self.closed = True


def _openai_payload(**overrides):
    payload = {
        "provider": "openai_compatible",
        "base_url": PUBLIC,
        "api_key": SECRET,
        "model": "tts-1",
        "voice": "alloy",
        "speed": 1.0,
        "audio_format": "mp3",
        "timeout_seconds": 5,
        "fallback_policy": "local",
        "extra_params": {},
    }
    payload.update(overrides)
    return payload


def _configure(client, admin_headers, **overrides):
    r = client.put(BASE + "/config", json=_openai_payload(**overrides), headers=admin_headers)
    assert r.status_code == 200, r.text
    return r.json()


def _row():
    db = SessionLocal()
    try:
        return db.get(TtsConfig, 1)
    finally:
        db.close()


def _audits(action=None):
    db = SessionLocal()
    try:
        rows = db.scalars(select(AuditLog).order_by(AuditLog.id.asc())).all()
        return [row for row in rows if action is None or row.action == action]
    finally:
        db.close()


def _fake_request(monkeypatch, response_or_func):
    calls = []
    if callable(response_or_func):
        def fake(method, url, **kwargs):
            calls.append((method, url, kwargs))
            return response_or_func(method, url, **kwargs)
    else:
        def fake(method, url, **kwargs):
            calls.append((method, url, kwargs))
            return response_or_func
    monkeypatch.setattr(providers, "_request", fake)
    return calls


def _cfg(**kw):
    values = dict(
        provider="openai_compatible", base_url=PUBLIC, api_key_encrypted=None,
        model="tts-1", voice="alloy", speed=1.0, audio_format="mp3",
        timeout_seconds=5.0, extra_params={}, fallback_policy="local",
    )
    values.update(kw)
    return SimpleNamespace(**values)


# ---------------------------------------------------------------------------
# Default local mode, read API, permissions
# ---------------------------------------------------------------------------
def test_default_is_local_and_availability_makes_no_external_call(client, viewer_headers, analyst_headers, admin_headers, monkeypatch):
    def fail(*a, **k):
        raise AssertionError("default local TTS must not perform network I/O")

    monkeypatch.setattr(providers, "_request", fail)
    r = client.get(BASE + "/config", headers=viewer_headers)
    assert r.status_code == 200
    cfg = r.json()
    assert cfg["provider"] == "local"
    assert cfg["base_url"] == ""
    assert cfg["model"] == "" and cfg["voice"] == ""
    assert cfg["speed"] == 1.0 and cfg["fallback_policy"] == "local"
    assert cfg["api_key_configured"] is False
    assert cfg["credential_status"] == "not_configured"
    assert cfg["external_ready"] is False
    assert cfg["extra_params"] == {}
    assert cfg["updated_at"] is None
    assert cfg["last_test"] is None and cfg["last_probe"] is None
    assert "api_key_encrypted" not in cfg and "api_key" not in cfg

    a = client.get(BASE + "/availability", headers=viewer_headers)
    assert a.status_code == 200
    av = a.json()
    assert av["default_mode"] == "local"
    assert av["configured_provider"] == "local"
    assert av["local"] == {
        "engine": "browser_speechSynthesis", "server_audio": False, "requires_client_capability": True,
    }
    assert av["external"]["configured"] is False and av["external"]["ready"] is False
    assert av["external"]["provider"] is None
    assert av["effective_mode"] == "local"
    assert av["degradation_order"] == ["local", "text"]
    assert _row() is None, "GET must not create or mutate the config row"

    # Missing auth, and mutations limited to admin.
    assert client.get(BASE + "/config").status_code == 401
    assert client.put(BASE + "/config", json={"provider": "local"}, headers=analyst_headers).status_code == 403
    assert client.patch(BASE + "/config", json={"speed": 1.2}, headers=viewer_headers).status_code == 403
    assert client.delete(BASE + "/config", headers=analyst_headers).status_code == 403
    assert client.post(BASE + "/test", json={}, headers=viewer_headers).status_code == 403
    assert client.post(BASE + "/probe", headers=analyst_headers).status_code == 403
    assert client.post(BASE + "/synthesize", json={"text": "hi"}, headers=viewer_headers).status_code == 403

    # Analyst may synthesize. Local mode returns an instruction, not fake audio.
    s = client.post(BASE + "/synthesize", json={"text": "  紧急告警：边界异常  ", "speed": 1.25}, headers=analyst_headers)
    assert s.status_code == 200, s.text
    out = s.json()
    assert out["ok"] is True and out["mode"] == "local" and out["provider"] == "local"
    assert out["requested_provider"] == "local"
    assert out["synthesized"] is False and out["fallback_used"] is False
    assert out["audio_base64"] is None and out["bytes"] == 0 and out["reason"] is None
    assert out["text"] == "紧急告警：边界异常"
    assert out["local_instruction"] == {
        "engine": "browser_speechSynthesis", "text": "紧急告警：边界异常", "rate": 1.25,
    }
    assert out["speed"] == 1.25
    assert _row() is None, "read-only local synthesis does not persist per-request overrides"


def test_local_test_and_probe_are_recorded_without_claiming_server_audio(client, admin_headers, viewer_headers, caplog):
    with caplog.at_level(logging.DEBUG):
        r = client.post(BASE + "/test", json={"text": "本地测试播报"}, headers=admin_headers)
    assert r.status_code == 200, r.text
    result = r.json()
    assert result["mode"] == "local" and result["ok"] is True and result["synthesized"] is False
    assert result["local_instruction"]["text"] == "本地测试播报"
    cfg = client.get(BASE + "/config", headers=viewer_headers).json()
    assert cfg["last_test"]["ok"] is True and cfg["last_test"]["status"] == "local"
    assert "无需外部服务" in cfg["last_test"]["message"]
    assert cfg["last_test"]["latency_ms"] == 0

    p = client.post(BASE + "/probe", headers=admin_headers)
    assert p.status_code == 200, p.text
    probe = p.json()
    assert probe == {
        "ok": True, "available": True, "provider": "local", "status": "local",
        "reason": None, "message": "本地浏览器语音模式，无需外部探测", "latency_ms": 0,
    }
    cfg = client.get(BASE + "/config", headers=viewer_headers).json()
    assert cfg["last_probe"]["ok"] is True and cfg["last_probe"]["status"] == "local"
    actions = [row.action for row in _audits()]
    assert actions == ["tts.test", "tts.probe"]
    test_row = _audits("tts.test")[0]
    assert test_row.detail["text_chars"] == 6
    assert _audits("tts.probe")[0].detail["text_chars"] == len("溯澜 NDR 语音播报可用性探测。")
    for row in _audits():
        assert "本地测试播报" not in json.dumps(row.detail, ensure_ascii=False)

    # Test with no body also uses the built-in short sentence.
    empty = client.post(BASE + "/test", headers=admin_headers)
    assert empty.status_code == 200, empty.text
    assert empty.json()["text"] == "语音播报测试：溯澜 NDR 运行正常。"


# ---------------------------------------------------------------------------
# Config validation, encrypted credential and redaction
# ---------------------------------------------------------------------------
def test_external_config_is_encrypted_redacted_and_audited(client, admin_headers, viewer_headers, caplog):
    with caplog.at_level(logging.DEBUG):
        r = client.put(BASE + "/config", json=_openai_payload(
            speed=1.2, timeout_seconds=7.5, extra_params={"language": "zh-CN", "style_hint": "calm"},
        ), headers=admin_headers)
    assert r.status_code == 200, r.text
    cfg = r.json()
    assert cfg["provider"] == "openai_compatible" and cfg["base_url"] == PUBLIC
    assert cfg["model"] == "tts-1" and cfg["voice"] == "alloy"
    assert cfg["speed"] == 1.2 and cfg["timeout_seconds"] == 7.5
    assert cfg["extra_params"] == {"language": "zh-CN", "style_hint": "calm"}
    assert cfg["api_key_configured"] is True and cfg["credential_status"] == "available"
    assert cfg["external_ready"] is True
    assert cfg["updated_at"]
    assert SECRET not in r.text and "api_key_encrypted" not in cfg
    assert SECRET not in caplog.text
    assert "tjenc:" not in r.text and "tjenc:" not in caplog.text

    row = _row()
    assert row.api_key_encrypted.startswith("tjenc:v1:")
    assert row.api_key_encrypted != SECRET and SECRET not in row.api_key_encrypted
    # Encryption is randomized: same plaintext does not yield the same envelope.
    enc2 = encrypt_secret(SECRET)
    assert enc2 != row.api_key_encrypted and SECRET not in enc2
    raw_db = SessionLocal()
    try:
        raw = raw_db.get(TtsConfig, 1)
        assert raw.api_key_encrypted == row.api_key_encrypted
    finally:
        raw_db.close()

    audits = _audits("tts.config.update")
    assert len(audits) == 1
    detail = audits[0].detail
    assert detail["provider"] == "openai_compatible"
    assert detail["key_updated"] is True and detail["key_cleared"] is False
    # Only values that actually changed are recorded. Initial defaults already
    # use MP3 and the local fallback policy, so those two are not in this delta.
    assert set(detail["changed_fields"]) == {
        "provider", "base_url", "model", "voice", "speed",
        "timeout_seconds", "extra_params", "api_key_encrypted",
    }
    dump = json.dumps(detail, ensure_ascii=False)
    assert SECRET not in dump and "tjenc:" not in dump and "Authorization" not in dump

    view = client.get(BASE + "/config", headers=viewer_headers)
    assert view.status_code == 200 and SECRET not in view.text and "tjenc:" not in view.text
    av = client.get(BASE + "/availability", headers=viewer_headers).json()
    assert av["effective_mode"] == "external" and av["external"]["ready"] is True
    assert av["degradation_order"] == ["openai_compatible", "local", "text"]
    assert SECRET not in json.dumps(av)


def test_patch_preserves_key_when_omitted_and_replaces_without_echo(client, admin_headers, viewer_headers, caplog):
    _configure(client, admin_headers)
    first_blob = _row().api_key_encrypted

    with caplog.at_level(logging.DEBUG):
        r = client.patch(BASE + "/config", json={"voice": "nova", "speed": 1.25}, headers=admin_headers)
    assert r.status_code == 200, r.text
    cfg = r.json()
    assert cfg["voice"] == "nova" and cfg["speed"] == 1.25 and cfg["api_key_configured"] is True
    assert SECRET not in r.text
    assert _row().api_key_encrypted == first_blob, "omitting api_key must preserve the existing envelope"
    assert _audits("tts.config.update")[-1].detail["key_updated"] is False

    # Explicit null is also treated as omitted, never as 'store null'.
    r = client.patch(BASE + "/config", json={"api_key": None, "timeout_seconds": 8}, headers=admin_headers)
    assert r.status_code == 200 and _row().api_key_encrypted == first_blob
    assert SECRET not in r.text

    r = client.patch(BASE + "/config", json={"api_key": SECRET2}, headers=admin_headers)
    assert r.status_code == 200, r.text
    second_blob = _row().api_key_encrypted
    assert second_blob != first_blob and second_blob.startswith("tjenc:v1:")
    assert SECRET not in r.text and SECRET2 not in r.text and SECRET not in caplog.text and SECRET2 not in caplog.text
    detail = _audits("tts.config.update")[-1].detail
    assert detail["key_updated"] is True and detail["changed_fields"] == ["api_key_encrypted"]
    assert SECRET2 not in json.dumps(detail) and "tjenc:" not in json.dumps(detail)

    # clear_api_key cannot leave an external provider without credentials.
    try:
        r = client.patch(BASE + "/config", json={"clear_api_key": True}, headers=admin_headers)
        assert r.status_code == 422
        err = r.json()["error"]
        assert err["code"] == "VALIDATION_ERROR"
        assert err["details"][0]["field"] == "api_key" and err["details"][0]["reason"] == "required"
        assert SECRET not in r.text and SECRET2 not in r.text
        assert _row().api_key_encrypted == second_blob
    finally:
        assert _row().api_key_encrypted == second_blob

    bad = client.patch(BASE + "/config", json={"api_key": SECRET2, "clear_api_key": True}, headers=admin_headers)
    assert bad.status_code == 422
    assert bad.json()["error"]["details"][0]["reason"] == "conflicting_clear"
    assert SECRET2 not in bad.text
    assert _row().api_key_encrypted == second_blob


def test_switching_provider_never_reuses_old_secret_and_local_clears_it(client, admin_headers, viewer_headers, caplog):
    _configure(client, admin_headers)
    encrypted_openai = _row().api_key_encrypted

    # Switching provider without a fresh key/base is rejected with no mutation.
    bad = client.patch(BASE + "/config", json={"provider": "azure_speech"}, headers=admin_headers)
    assert bad.status_code == 422, bad.text
    err = bad.json()["error"]["details"][0]
    assert err["field"] == "base_url" and err["reason"] == "required"
    assert SECRET not in bad.text
    assert _row().provider == "openai_compatible" and _row().api_key_encrypted == encrypted_openai

    # Changing only the provider with a new key but no new URL also fails.
    bad2 = client.patch(BASE + "/config", json={"provider": "azure_speech", "api_key": SECRET2}, headers=admin_headers)
    assert bad2.status_code == 422
    assert bad2.json()["error"]["details"][0]["field"] == "base_url"
    assert _row().provider == "openai_compatible" and _row().api_key_encrypted == encrypted_openai

    with caplog.at_level(logging.DEBUG):
        r = client.patch(BASE + "/config", json={
            "provider": "azure_speech", "base_url": "https://1.1.1.1", "api_key": SECRET2,
        }, headers=admin_headers)
    assert r.status_code == 200, r.text
    cfg = r.json()
    assert cfg["provider"] == "azure_speech"
    assert cfg["base_url"] == "https://1.1.1.1"
    assert cfg["model"] == "" and cfg["voice"] == "zh-CN-XiaoxiaoNeural"
    assert cfg["audio_format"] == "mp3" and cfg["extra_params"] == {}
    assert cfg["api_key_configured"] is True
    assert SECRET not in r.text and SECRET2 not in r.text
    new_blob = _row().api_key_encrypted
    assert new_blob != encrypted_openai and new_blob.startswith("tjenc:v1:")
    assert SECRET2 not in caplog.text
    detail = _audits("tts.config.update")[-1].detail
    assert detail["key_updated"] is True and "api_key_encrypted" in detail["changed_fields"]
    assert detail["host"] == "1.1.1.1"
    assert SECRET2 not in json.dumps(detail) and "1.1.1.1" not in json.dumps(detail.get("changed_fields"))

    # Switching back to local discards endpoint, model, voice, extras and credential.
    r = client.patch(BASE + "/config", json={"provider": "local", "speed": 0.9}, headers=admin_headers)
    assert r.status_code == 200, r.text
    cfg = r.json()
    assert cfg["provider"] == "local" and cfg["base_url"] == ""
    assert cfg["model"] == "" and cfg["voice"] == ""
    assert cfg["api_key_configured"] is False and cfg["credential_status"] == "not_configured"
    assert cfg["external_ready"] is False and cfg["extra_params"] == {}
    assert cfg["speed"] == 0.9
    assert SECRET not in r.text and SECRET2 not in r.text
    assert _row().api_key_encrypted is None
    detail = _audits("tts.config.update")[-1].detail
    assert detail["key_cleared"] is True and detail["key_updated"] is False
    assert detail["provider"] == "local" and detail["host"] is None
    assert SECRET not in json.dumps(detail) and SECRET2 not in json.dumps(detail)
    av = client.get(BASE + "/availability", headers=viewer_headers).json()
    assert av["effective_mode"] == "local" and av["external"]["configured"] is False


def test_delete_resets_to_local_and_removes_secret_and_runtime_state(client, admin_headers, viewer_headers, caplog):
    _configure(client, admin_headers)
    client.post(BASE + "/test", json={}, headers=admin_headers)
    first = _row().api_key_encrypted
    with caplog.at_level(logging.DEBUG):
        r = client.delete(BASE + "/config", headers=admin_headers)
    assert r.status_code == 200, r.text
    cfg = r.json()
    assert cfg["provider"] == "local" and cfg["api_key_configured"] is False
    assert cfg["last_test"] is None and cfg["last_probe"] is None and cfg["updated_at"] is None
    assert SECRET not in r.text and SECRET not in caplog.text
    assert _row() is None
    audits = _audits("tts.config.reset")
    assert len(audits) == 1
    detail = audits[0].detail
    assert detail["provider"] == "local" and detail["key_cleared"] is True and detail["key_updated"] is False
    assert SECRET not in json.dumps(detail) and first not in json.dumps(detail)
    # Idempotent reset of an already-default config.
    again = client.delete(BASE + "/config", headers=admin_headers)
    assert again.status_code == 200 and again.json()["provider"] == "local"
    assert len(_audits("tts.config.reset")) == 1


@pytest.mark.parametrize(("overrides", "field", "reason"), [
    ({"provider": "unknown"}, "provider", "unsupported_provider"),
    ({"provider": 3}, "provider", "unsupported_provider"),
    ({"base_url": ""}, "base_url", "required"),
    ({"base_url": "http://8.8.8.8/v1"}, "base_url", "invalid_url"),
    ({"base_url": "https://127.0.0.1/v1"}, "base_url", "ssrf_blocked"),
    ({"base_url": "https://localhost/v1"}, "base_url", "ssrf_blocked"),
    ({"base_url": "https://10.0.0.8/v1"}, "base_url", "ssrf_blocked"),
    ({"base_url": "https://[::1]/v1"}, "base_url", "ssrf_blocked"),
    ({"base_url": "https://169.254.169.254/latest"}, "base_url", "ssrf_blocked"),
    ({"base_url": "https://8.8.8.8@127.0.0.1/v1"}, "base_url", "invalid_url"),
    ({"base_url": "https://evil.example@8.8.8.8/v1"}, "base_url", "invalid_url"),
    ({"base_url": "ftp://8.8.8.8/v1"}, "base_url", "invalid_url"),
    ({"base_url": 123}, "base_url", "type"),
    ({"base_url": "https://8.8.8.8/" + "a" * 2100}, "base_url", "too_long"),
    ({"api_key": ""}, "api_key", "empty"),
    ({"api_key": "   "}, "api_key", "empty"),
    ({"api_key": "bad\r\nX-Injected: yes"}, "api_key", "control_characters"),
    ({"api_key": 123}, "api_key", "type"),
    ({"api_key": "k" * 4097}, "api_key", "too_long"),
    ({"voice": ""}, "voice", "required"),
    ({"voice": 5}, "voice", "type"),
    ({"voice": "v" * 129}, "voice", "too_long"),
    ({"model": ""}, "model", "required"),
    ({"model": "m" * 129}, "model", "too_long"),
    ({"speed": 0.1}, "speed", "out_of_range"),
    ({"speed": 4.1}, "speed", "out_of_range"),
    ({"speed": True}, "speed", "type"),
    ({"speed": "fast"}, "speed", "type"),
    ({"timeout_seconds": 0.5}, "timeout_seconds", "out_of_range"),
    ({"timeout_seconds": 31}, "timeout_seconds", "out_of_range"),
    ({"timeout_seconds": False}, "timeout_seconds", "type"),
    ({"fallback_policy": "silent"}, "fallback_policy", "unsupported_fallback_policy"),
    ({"fallback_policy": None}, "fallback_policy", "unsupported_fallback_policy"),
    ({"audio_format": "exe"}, "audio_format", "unsupported_audio_format"),
    ({"extra_params": []}, "extra_params", "type"),
    ({"extra_params": {"api_key": "nested-secret"}}, "extra_params", "sensitive_parameter_forbidden"),
    ({"extra_params": {"auth_token": "nested-secret"}}, "extra_params", "sensitive_parameter_forbidden"),
    ({"extra_params": {"password_hint": "nested-secret"}}, "extra_params", "sensitive_parameter_forbidden"),
    ({"extra_params": {"model": "override"}}, "extra_params", "reserved_parameter"),
    ({"extra_params": {"input": "override"}}, "extra_params", "reserved_parameter"),
    ({"extra_params": {"nested": {"a": 1}}}, "extra_params", "invalid_value"),
    ({"extra_params": {"bad key": "x"}}, "extra_params", "invalid_key"),
    ({"extra_params": {"x": "y" * 1025}}, "extra_params", "value_too_long"),
    ({"extra_params": {"x" * 65: "y"}}, "extra_params", "invalid_key"),
    ({"clear_api_key": "true"}, "clear_api_key", "type"),
])
def test_invalid_config_is_422_and_never_echoes_credentials(client, admin_headers, overrides, field, reason, caplog):
    # The sensitive cases use a marker; ensure no response/log contains it.
    with caplog.at_level(logging.DEBUG):
        r = client.put(BASE + "/config", json=_openai_payload(**overrides), headers=admin_headers)
    assert r.status_code == 422, r.text
    err = r.json()["error"]
    assert err["code"] == "VALIDATION_ERROR"
    first = err["details"][0]
    assert first["field"] == field and first["reason"] == reason, err
    assert SECRET not in r.text and "nested-secret" not in r.text
    assert SECRET not in caplog.text and "nested-secret" not in caplog.text
    assert _row() is None, "a rejected first configuration must not create or persist credentials"


def test_extra_param_limits_and_unknown_fields(client, admin_headers):
    too_many = {f"p{i}": i for i in range(25)}
    r = client.put(BASE + "/config", json=_openai_payload(extra_params=too_many), headers=admin_headers)
    assert r.status_code == 422 and r.json()["error"]["details"][0]["reason"] == "too_many_parameters"
    r = client.put(BASE + "/config", json=_openai_payload(extra_params={f"p{i}": "x" * 200 for i in range(23)}), headers=admin_headers)
    assert r.status_code == 422 and r.json()["error"]["details"][0]["reason"] == "too_large"
    r = client.put(BASE + "/config", json={**_openai_payload(), "apiKey": "typo-must-not-pass"}, headers=admin_headers)
    assert r.status_code == 422
    assert SECRET not in r.text and "typo-must-not-pass" not in r.text
    assert _row() is None
    # Python's json emits non-standard NaN tokens: either the JSON parser or
    # the service must reject them; they must never become stored configuration.
    raw = json.dumps(_openai_payload(extra_params={"x": "FINITE_PLACEHOLDER"})).replace('"FINITE_PLACEHOLDER"', "NaN")
    r = client.put(BASE + "/config", content=raw, headers={**admin_headers, "Content-Type": "application/json"})
    assert r.status_code == 422, r.text
    assert SECRET not in r.text
    assert _row() is None
    # Azure-specific restrictions.
    az = _openai_payload(provider="azure_speech", model="", voice="zh-CN-XiaoxiaoNeural", audio_format="ogg", extra_params={})
    r = client.put(BASE + "/config", json=az, headers=admin_headers)
    assert r.status_code == 422 and r.json()["error"]["details"][0]["field"] == "audio_format"
    az.update(audio_format="mp3", extra_params={"style": "cheerful"})
    r = client.put(BASE + "/config", json=az, headers=admin_headers)
    assert r.status_code == 422 and r.json()["error"]["details"][0]["reason"] == "unsupported_extra_params"
    assert _row() is None


def test_body_text_and_override_validation(client, admin_headers, analyst_headers):
    # Body-level validation works in local mode without creating config.
    for text, reason in [("", "required"), ("   ", "required"), ("x" * 2001, "too_long"), ("bad\x00text", "control_characters"), (123, "type")]:
        r = client.post(BASE + "/synthesize", json={"text": text}, headers=analyst_headers)
        assert r.status_code == 422, (text, r.text)
        assert r.json()["error"]["details"][0]["reason"] == reason
    r = client.post(BASE + "/synthesize", json={"text": "ok", "speed": 9}, headers=analyst_headers)
    assert r.status_code == 422 and r.json()["error"]["details"][0]["field"] == "speed"
    r = client.post(BASE + "/synthesize", json={"text": "ok", "voice": 12}, headers=analyst_headers)
    assert r.status_code == 422 and r.json()["error"]["details"][0]["field"] == "voice"
    r = client.post(BASE + "/synthesize", json={"text": "ok", "unexpected": True}, headers=analyst_headers)
    assert r.status_code == 422
    r = client.post(BASE + "/test", json={"text": "x" * 2001}, headers=admin_headers)
    assert r.status_code == 422
    assert _row() is None
    # Multi-line plain text is allowed and trimmed only at the ends.
    r = client.post(BASE + "/synthesize", json={"text": "第一行\n第二行\t结束"}, headers=analyst_headers)
    assert r.status_code == 200 and r.json()["text"] == "第一行\n第二行\t结束"


# ---------------------------------------------------------------------------
# Provider-native request builders
# ---------------------------------------------------------------------------
def test_prepare_openai_payload_is_provider_native():
    cfg = _cfg(speed=1.0, extra_params={"language": "zh-CN", "style_hint": "calm"})
    p = providers.prepare_speech(cfg, SECRET, "你好 <告警> & 测试", voice="nova", speed=1.25)
    assert p.provider == "openai_compatible" and p.method == "POST"
    assert p.url == "https://8.8.8.8/v1/audio/speech"
    assert p.headers["Authorization"] == "Bearer " + SECRET
    assert p.headers["Content-Type"] == "application/json"
    assert p.headers["Accept"] == "audio/*"
    assert p.headers["User-Agent"].startswith("sulan-ndr-tts/")
    assert p.json_body == {
        "model": "tts-1", "input": "你好 <告警> & 测试", "voice": "nova",
        "speed": 1.25, "response_format": "mp3", "language": "zh-CN", "style_hint": "calm",
    }
    assert p.data is None and p.timeout == 5.0
    assert p.max_bytes == 8 * 1024 * 1024
    assert SECRET not in repr(p.json_body)


def test_prepare_azure_ssml_escapes_text_and_uses_native_headers():
    cfg = _cfg(
        provider="azure_speech", base_url="https://8.8.8.8", model="",
        voice="zh-CN-XiaoxiaoNeural", audio_format="mp3", speed=1.0, extra_params={},
    )
    text = "紧急 <告警> & \"引号\" 与 '单引号'"
    p = providers.prepare_speech(cfg, SECRET, text, voice="zh-CN-YunxiNeural", speed=1.5)
    assert p.provider == "azure_speech" and p.method == "POST"
    assert p.url == "https://8.8.8.8/cognitiveservices/v1"
    assert p.headers == {
        "Ocp-Apim-Subscription-Key": SECRET,
        "Content-Type": "application/ssml+xml",
        "X-Microsoft-OutputFormat": "audio-24khz-48kbitrate-mono-mp3",
        "Accept": "audio/*",
        "User-Agent": "sulan-ndr-tts/1.0",
    }
    assert p.json_body is None
    raw = p.data.decode("utf-8")
    assert "<script" not in raw and text not in raw and "&lt;告警&gt;" in raw and "&amp;" in raw
    assert 'name="zh-CN-YunxiNeural"' in raw and 'rate="1.5"' in raw
    root = ET.fromstring(raw)
    ns = "http://www.w3.org/2001/10/synthesis"
    assert root.tag == "{" + ns + "}speak"
    assert root.attrib["{http://www.w3.org/XML/1998/namespace}lang"] == "zh-CN"
    assert root.attrib["version"] == "1.0"
    voice = root.find("{" + ns + "}voice")
    assert voice is not None and voice.attrib["name"] == "zh-CN-YunxiNeural"
    prosody = voice.find("{" + ns + "}prosody")
    assert prosody is not None and prosody.attrib["rate"] == "1.5"
    assert prosody.text == text, "XML parsing must recover the original literal text"

    waveform = providers.prepare_speech(
        _cfg(provider="azure_speech", base_url="https://8.8.8.8/cognitiveservices/v1/", model="",
             voice="en-US-JennyNeural", audio_format="wav", speed=1.0, extra_params={}),
        SECRET2, "hello <world>", speed=0.75,
    )
    assert waveform.url == "https://8.8.8.8/cognitiveservices/v1"
    assert waveform.headers["X-Microsoft-OutputFormat"] == "riff-24khz-16bit-mono-pcm"
    wav_root = ET.fromstring(waveform.data.decode("utf-8"))
    assert wav_root.attrib["{http://www.w3.org/XML/1998/namespace}lang"] == "en-US"
    assert wav_root.find("{" + ns + "}voice").attrib["name"] == "en-US-JennyNeural"


def test_prepare_rejects_invalid_provider_configuration_and_missing_key():
    with pytest.raises(providers.ProviderError) as e:
        providers.prepare_speech(_cfg(provider="local", voice="", model=""), SECRET, "x")
    assert str(e.value) == "invalid_configuration"
    with pytest.raises(providers.ProviderError) as e:
        providers.prepare_speech(_cfg(), None, "x")
    assert str(e.value) == "credentials_missing"
    with pytest.raises(providers.ProviderError) as e:
        providers.prepare_speech(_cfg(base_url=""), SECRET, "x")
    assert str(e.value) == "configuration_incomplete"
    for bad in (
        _cfg(provider="azure_speech", base_url="https://8.8.8.8", voice="zh-CN-XiaoxiaoNeural", model="",
             audio_format="mp3", speed=1.0, extra_params={"style": "cheerful"}),
        _cfg(provider="azure_speech", base_url="https://8.8.8.8", voice="zh-CN-XiaoxiaoNeural", model="",
             audio_format="ogg", speed=1.0, extra_params={}),
    ):
        with pytest.raises(providers.ProviderError) as e:
            providers.prepare_speech(bad, SECRET, "x")
        assert str(e.value) == "invalid_configuration"
    with pytest.raises(providers.ProviderError) as e:
        providers.prepare_speech(_cfg(extra_params={"input": "override"}), SECRET, "x")
    assert str(e.value) == "invalid_configuration"
    assert SECRET not in str(e.value)


# ---------------------------------------------------------------------------
# Bounded binary transport, redirects/errors and send-time SSRF re-check
# ---------------------------------------------------------------------------
def test_transport_sends_one_bounded_request_and_returns_audio(monkeypatch):
    prepared = providers.prepare_speech(_cfg(), SECRET, "hello")
    response = FakeResponse(chunks=[b"ID3", b"audio", b""], headers={"Content-Type": "audio/mpeg; charset=binary"})
    calls = _fake_request(monkeypatch, response)
    audio = providers.send(prepared)
    assert audio.audio == b"ID3audio" and audio.content_type == "audio/mpeg"
    assert response.closed is True and response.iterated is True
    assert len(calls) == 1
    method, url, kwargs = calls[0]
    assert (method, url) == ("POST", "https://8.8.8.8/v1/audio/speech")
    assert kwargs == {
        "headers": prepared.headers, "json": prepared.json_body, "data": None,
        "timeout": 5.0, "allow_redirects": False, "stream": True, "verify": True,
    }
    assert kwargs["headers"]["Authorization"] == "Bearer " + SECRET

    # Alternate acceptable content type is normalized; the seam is called once.
    ogg = FakeResponse(chunks=[b"OggSdata"], headers={"content-type": "Application/OGG; codecs=opus"})
    _fake_request(monkeypatch, ogg)
    out = providers.send(prepared)
    assert out.audio == b"OggSdata" and out.content_type == "application/ogg"
    assert ogg.closed is True


@pytest.mark.parametrize(("status", "headers", "chunks", "max_bytes", "code"), [
    (302, {"Location": "https://127.0.0.1/admin", "Content-Type": "audio/mpeg"}, [b"ignored"], 100, "redirect_blocked"),
    (401, {"Content-Type": "audio/mpeg"}, [b"unauthorized body"], 100, "upstream_http_error"),
    (404, {"Content-Type": "text/plain"}, [b"not found"], 100, "upstream_http_error"),
    (500, {"Content-Type": "audio/mpeg"}, [b"SECRET-ECHO"], 100, "upstream_http_error"),
    (200, {"Content-Type": "text/html"}, [b"<html>only fake body</html>"], 100, "invalid_content_type"),
    (200, {"Content-Type": "application/json"}, [b'{"error":"key ' + b"SECRET-ECHO" + b'"}'], 100, "invalid_content_type"),
    (200, {"Content-Type": "audio/mpeg"}, [], 100, "empty_audio"),
    (200, {"Content-Type": "audio/mpeg"}, [b""], 100, "empty_audio"),
    (200, {"Content-Type": "audio/mpeg"}, [b"123", b"456"], 5, "response_too_large"),
    (200, {"Content-Type": "audio/mpeg"}, [b"12345", b"6"], 5, "response_too_large"),
])
def test_transport_rejects_unsafe_or_invalid_responses_and_closes(monkeypatch, status, headers, chunks, max_bytes, code):
    prepared = replace(providers.prepare_speech(_cfg(), SECRET, "hello"), max_bytes=max_bytes)
    response = FakeResponse(status, headers=headers, chunks=chunks)
    calls = _fake_request(monkeypatch, response)
    with pytest.raises(providers.ProviderError) as e:
        providers.send(prepared)
    assert str(e.value) == code and e.value.code == code
    assert SECRET not in str(e.value) and "SECRET-ECHO" not in str(e.value)
    assert response.closed is True
    assert len(calls) == 1, "must neither retry nor follow redirects"
    assert calls[0][2]["allow_redirects"] is False
    if status >= 300:
        assert response.iterated is False, "HTTP error/redirect bodies must not be consumed"
        if code == "upstream_http_error":
            assert e.value.status_code == status
    else:
        # A successful status with a non-audio content type is rejected from
        # headers before any body is consumed; other audio protocol failures
        # happen while streaming the bounded body.
        assert response.iterated is (code != "invalid_content_type")


def test_transport_maps_timeouts_network_errors_and_always_closes(monkeypatch):
    prepared = providers.prepare_speech(_cfg(), SECRET, "hello")
    seen = []

    def timeout(method, url, **kwargs):
        seen.append(url)
        raise requests.Timeout("Bearer " + SECRET + " timed out")

    monkeypatch.setattr(providers, "_request", timeout)
    with pytest.raises(providers.ProviderError) as e:
        providers.send(prepared)
    assert str(e.value) == "timeout" and SECRET not in str(e.value)
    assert len(seen) == 1

    broken = FakeResponse(chunks=[b"partial"], error=requests.ConnectionError("Bearer " + SECRET + " reset"))
    _fake_request(monkeypatch, broken)
    with pytest.raises(providers.ProviderError) as e:
        providers.send(prepared)
    assert str(e.value) == "network_error" and SECRET not in str(e.value)
    assert broken.closed is True and broken.iterated is True

    # A non-requests exception must not be masked as a safe provider error.
    def unexpected(method, url, **kwargs):
        raise RuntimeError("unexpected bug")

    monkeypatch.setattr(providers, "_request", unexpected)
    with pytest.raises(RuntimeError):
        providers.send(prepared)


@pytest.mark.parametrize("url", [
    "https://127.0.0.1/audio/speech",
    "https://localhost/audio/speech",
    "https://169.254.169.254/latest/meta-data",
    "https://10.0.0.9/audio/speech",
    "http://8.8.8.8/audio/speech",
])
def test_send_time_outbound_check_blocks_before_transport(monkeypatch, url):
    prepared = replace(providers.prepare_speech(_cfg(), SECRET, "hello"), url=url)

    def fail(*a, **k):
        raise AssertionError("transport must not run when outbound validation fails")

    monkeypatch.setattr(providers, "_request", fail)
    with pytest.raises(providers.ProviderError) as e:
        providers.send(prepared)
    assert str(e.value) == "outbound_blocked"
    assert SECRET not in str(e.value)


# ---------------------------------------------------------------------------
# External synthesis, fallback modes and runtime state
# ---------------------------------------------------------------------------
def test_external_openai_synthesis_roundtrip_does_not_persist_overrides(client, admin_headers, analyst_headers, caplog, monkeypatch):
    cfg = _configure(client, admin_headers, extra_params={"language": "zh-CN"})
    assert cfg["voice"] == "alloy"
    original_blob = _row().api_key_encrypted
    response = FakeResponse(chunks=[b"ID3fake", b"-audio"], headers={"Content-Type": "audio/mpeg; charset=binary"})
    recorded = _fake_request(monkeypatch, response)
    audits_before = [(row.id, row.action) for row in _audits()]
    assert {action for _, action in audits_before} == {"tts.config.update"}
    with caplog.at_level(logging.DEBUG):
        r = client.post(BASE + "/synthesize", json={"text": "  紧急告警：边界异常  ", "voice": "nova", "speed": 1.25}, headers=analyst_headers)
    assert r.status_code == 200, r.text
    out = r.json()
    assert out == {
        "ok": True, "mode": "external", "provider": "openai_compatible",
        "requested_provider": "openai_compatible", "synthesized": True,
        "fallback_used": False, "reason": None,
        "audio_base64": base64.b64encode(b"ID3fake-audio").decode("ascii"),
        "content_type": "audio/mpeg", "bytes": 13, "voice": "nova", "speed": 1.25,
        "text": "紧急告警：边界异常", "local_instruction": None,
    }
    assert SECRET not in r.text and SECRET not in caplog.text
    assert "audio_base64" in out
    assert response.closed is True and response.iterated is True
    assert len(recorded) == 1
    method, url, kwargs = recorded[0]
    assert method == "POST" and url == "https://8.8.8.8/v1/audio/speech"
    assert kwargs["headers"]["Authorization"] == "Bearer " + SECRET
    assert kwargs["headers"]["Content-Type"] == "application/json"
    assert kwargs["json"] == {
        "model": "tts-1", "input": "紧急告警：边界异常", "voice": "nova", "speed": 1.25,
        "response_format": "mp3", "language": "zh-CN",
    }
    assert kwargs["data"] is None and kwargs["timeout"] == 5.0
    assert kwargs["allow_redirects"] is False and kwargs["stream"] is True and kwargs["verify"] is True
    # Per-request voice/speed and returned audio are not persisted.
    persisted = client.get(BASE + "/config", headers=admin_headers).json()
    assert persisted["voice"] == "alloy" and persisted["speed"] == 1.0 and persisted["model"] == "tts-1"
    assert persisted["last_test"] is None and persisted["last_probe"] is None
    assert _row().api_key_encrypted == original_blob
    # Synthesis is read-only: it must not add an audit row (the preceding
    # configuration update is the only audit already present).
    assert [(row.id, row.action) for row in _audits()] == audits_before


def test_azure_configuration_accepts_full_get_put_roundtrip_and_uses_ssml(client, admin_headers, analyst_headers, caplog, monkeypatch):
    payload = _openai_payload(
        provider="azure_speech", base_url="https://1.1.1.1", model="",
        voice="zh-CN-XiaoxiaoNeural", audio_format="wav", extra_params={},
    )
    first = client.put(BASE + "/config", json=payload, headers=admin_headers)
    assert first.status_code == 200, first.text
    cfg = first.json()
    assert cfg["provider"] == "azure_speech" and cfg["model"] == "" and cfg["audio_format"] == "wav"
    assert cfg["voice"] == "zh-CN-XiaoxiaoNeural" and cfg["external_ready"] is True
    assert SECRET not in first.text
    # A client may PUT the representation it just read from GET.
    full_view = {k: cfg[k] for k in (
        "provider", "base_url", "model", "voice", "speed", "audio_format",
        "timeout_seconds", "extra_params", "fallback_policy",
    )}
    second = client.put(BASE + "/config", json=full_view, headers=admin_headers)
    assert second.status_code == 200, second.text
    assert second.json()["api_key_configured"] is True
    assert _row().api_key_encrypted.startswith("tjenc:v1:")
    response = FakeResponse(chunks=[b"RIFFwavdata"], headers={"Content-Type": "audio/wav"})
    calls = _fake_request(monkeypatch, response)
    with caplog.at_level(logging.DEBUG):
        r = client.post(BASE + "/synthesize", json={"text": "告警 <级别> & 详情"}, headers=analyst_headers)
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["mode"] == "external" and out["provider"] == "azure_speech"
    assert out["content_type"] == "audio/wav" and out["bytes"] == 11
    assert base64.b64decode(out["audio_base64"]) == b"RIFFwavdata"
    assert SECRET not in r.text and SECRET not in caplog.text
    assert response.closed is True
    method, url, kwargs = calls[0]
    assert (method, url) == ("POST", "https://1.1.1.1/cognitiveservices/v1")
    assert kwargs["headers"]["Ocp-Apim-Subscription-Key"] == SECRET
    assert kwargs["headers"]["X-Microsoft-OutputFormat"] == "riff-24khz-16bit-mono-pcm"
    assert kwargs["data"].decode("utf-8").startswith('<speak version="1.0" xml:lang="zh-CN"')
    assert "&lt;级别&gt; &amp; 详情" in kwargs["data"].decode("utf-8")
    assert kwargs["json"] is None


@pytest.mark.parametrize(("policy", "mode", "provider"), [
    ("local", "local", "local"),
    ("text", "text", "text"),
])
def test_external_failure_degrades_by_policy_without_leaking_response_body(client, admin_headers, analyst_headers, caplog, policy, mode, provider, monkeypatch):
    _configure(client, admin_headers, fallback_policy=policy)
    response = FakeResponse(503, headers={"Content-Type": "text/plain"}, chunks=[b"upstream echoed " + SECRET.encode()])
    recorded = _fake_request(monkeypatch, response)
    with caplog.at_level(logging.DEBUG):
        r = client.post(BASE + "/synthesize", json={"text": "  告警详情  "}, headers=analyst_headers)
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["ok"] is True and out["mode"] == mode and out["provider"] == provider
    assert out["requested_provider"] == "openai_compatible"
    assert out["synthesized"] is False and out["fallback_used"] is True
    assert out["reason"] == "upstream_http_error"
    assert out["audio_base64"] is None and out["content_type"] is None and out["bytes"] == 0
    assert out["text"] == "告警详情" and out["speed"] == 1.0 and out["voice"] is None
    if mode == "local":
        assert out["local_instruction"] == {"engine": "browser_speechSynthesis", "text": "告警详情", "rate": 1.0}
    else:
        assert out["local_instruction"] is None
    assert SECRET not in r.text and SECRET not in caplog.text
    assert "upstream echoed" not in r.text and "upstream echoed" not in caplog.text
    assert len(recorded) == 1 and response.closed is True
    assert response.iterated is False, "an HTTP error body must not be buffered or logged"


def _mutate_row(**fields):
    db = SessionLocal()
    try:
        row = db.get(TtsConfig, 1)
        assert row is not None
        for key, value in fields.items():
            setattr(row, key, value)
        db.commit()
    finally:
        db.close()


def test_unreadable_credential_is_reported_and_never_sent(client, admin_headers, analyst_headers, viewer_headers, monkeypatch):
    _configure(client, admin_headers)
    _mutate_row(api_key_encrypted="tjenc:v1:DELIBERATELY-TAMPERED-BLOB")
    cfg = client.get(BASE + "/config", headers=viewer_headers).json()
    assert cfg["api_key_configured"] is True
    assert cfg["credential_status"] == "unreadable" and cfg["external_ready"] is False
    assert "tjenc:" not in json.dumps(cfg)
    av = client.get(BASE + "/availability", headers=viewer_headers).json()
    assert av["effective_mode"] == "local" and av["external"]["ready"] is False
    assert av["external"]["credential_status"] == "unreadable"
    assert av["degradation_order"] == ["local", "text"]

    def fail(*a, **k):
        raise AssertionError("unreadable credentials must not trigger transport or decryption bypass")

    monkeypatch.setattr(providers, "_request", fail)
    r = client.post(BASE + "/synthesize", json={"text": "告警"}, headers=analyst_headers)
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["mode"] == "local" and out["fallback_used"] is True
    assert out["reason"] == "credentials_unreadable" and out["synthesized"] is False
    assert out["local_instruction"]["text"] == "告警"
    assert "tjenc:" not in r.text and "TAMPERED" not in r.text

    p = client.post(BASE + "/probe", headers=admin_headers)
    assert p.status_code == 200, p.text
    probe = p.json()
    assert probe["ok"] is False and probe["available"] is False and probe["status"] == "failed"
    assert probe["reason"] == "credentials_unreadable"
    cfg = client.get(BASE + "/config", headers=viewer_headers).json()
    assert cfg["last_probe"]["ok"] is False and cfg["last_probe"]["status"] == "failed"
    assert "无法解密" in cfg["last_probe"]["message"]


def test_send_time_ssrf_revalidation_blocks_mutated_endpoint_without_dns_or_transport(client, admin_headers, analyst_headers, monkeypatch):
    _configure(client, admin_headers, fallback_policy="local")
    # Simulate a stored endpoint that later becomes unsafe (migration/manual DB edit).
    _mutate_row(base_url="https://127.0.0.1:9/v1")
    calls = []

    def fail(*a, **k):
        calls.append((a, k))
        raise AssertionError("outbound validation must reject before _request")

    monkeypatch.setattr(providers, "_request", fail)
    r = client.post(BASE + "/synthesize", json={"text": "告警"}, headers=analyst_headers)
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["mode"] == "local" and out["fallback_used"] is True
    assert out["reason"] == "outbound_blocked" and out["synthesized"] is False
    assert out["local_instruction"]["text"] == "告警"
    assert SECRET not in r.text and calls == []
    p = client.post(BASE + "/probe", headers=admin_headers)
    assert p.status_code == 200, p.text
    probe = p.json()
    assert probe["ok"] is False and probe["available"] is False
    assert probe["reason"] == "outbound_blocked" and calls == []


def test_external_test_success_records_safe_summary_and_audit(client, admin_headers, viewer_headers, caplog, monkeypatch):
    _configure(client, admin_headers)
    response = FakeResponse(chunks=[b"mp3data"], headers={"Content-Type": "audio/mpeg"})
    recorded = _fake_request(monkeypatch, response)
    with caplog.at_level(logging.DEBUG):
        r = client.post(BASE + "/test", json={"text": "外部测试播报", "speed": 0.9}, headers=admin_headers)
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["mode"] == "external" and out["synthesized"] is True and out["bytes"] == 7
    assert SECRET not in r.text and SECRET not in caplog.text
    assert len(recorded) == 1 and response.closed is True
    assert recorded[0][2]["json"]["input"] == "外部测试播报" and recorded[0][2]["json"]["speed"] == 0.9
    assert response.closed is True
    cfg = client.get(BASE + "/config", headers=viewer_headers).json()
    assert cfg["last_test"]["ok"] is True and cfg["last_test"]["status"] == "ok"
    assert cfg["last_test"]["message"] == "外部 TTS 服务合成成功"
    assert isinstance(cfg["last_test"]["latency_ms"], int) and cfg["last_test"]["latency_ms"] >= 0
    assert cfg["last_probe"] is None
    assert cfg["speed"] == 1.0, "per-test speed override is not persisted"
    audit = _audits("tts.test")
    assert len(audit) == 1 and audit[0].outcome == "success"
    assert audit[0].detail["provider"] == "openai_compatible" and audit[0].detail["mode"] == "external"
    assert audit[0].detail["synthesized"] is True and audit[0].detail["fallback_used"] is False
    assert audit[0].detail["text_chars"] == 6 and audit[0].detail["bytes"] == 7
    assert "外部测试播报" not in json.dumps(audit[0].detail, ensure_ascii=False)
    assert SECRET not in json.dumps(audit[0].detail)


@pytest.mark.parametrize(("policy", "mode", "outcome"), [
    ("local", "local", "success"), ("text", "text", "failure"),
])
def test_external_test_failure_records_degraded_status_not_external_success(client, admin_headers, viewer_headers, caplog, policy, mode, outcome):
    _configure(client, admin_headers, fallback_policy=policy)

    def timeout(method, url, **kwargs):
        raise requests.Timeout("Bearer " + SECRET + " timeout with sensitive detail")

    monkeypatch = pytest.MonkeyPatch()
    monkeypatch.setattr(providers, "_request", timeout)
    try:
        with caplog.at_level(logging.DEBUG):
            r = client.post(BASE + "/test", json={"text": "失败测试"}, headers=admin_headers)
    finally:
        monkeypatch.undo()
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["mode"] == mode and out["fallback_used"] is True and out["reason"] == "timeout"
    assert out["synthesized"] is False and out["audio_base64"] is None
    assert SECRET not in r.text and SECRET not in caplog.text
    cfg = client.get(BASE + "/config", headers=viewer_headers).json()
    assert cfg["last_test"]["ok"] is False and cfg["last_test"]["status"] == "degraded"
    expected_suffix = "；已降级为仅显示文本" if mode == "text" else "；已降级为本地浏览器语音"
    assert cfg["last_test"]["message"] == "外部 TTS 请求超时" + expected_suffix
    assert SECRET not in json.dumps(cfg, ensure_ascii=False)
    audit = _audits("tts.test")
    assert len(audit) == 1 and audit[0].outcome == outcome
    assert audit[0].detail["fallback_used"] is True and audit[0].detail["reason"] == "timeout"
    assert audit[0].detail["synthesized"] is False and audit[0].detail["bytes"] == 0
    assert "失败测试" not in json.dumps(audit[0].detail, ensure_ascii=False)


def test_probe_reports_external_availability_and_failure_truthfully(client, admin_headers, viewer_headers, caplog, monkeypatch):
    _configure(client, admin_headers)
    good = FakeResponse(chunks=[b"probeaudio"], headers={"Content-Type": "audio/mpeg"})
    recorded = _fake_request(monkeypatch, good)
    with caplog.at_level(logging.DEBUG):
        ok = client.post(BASE + "/probe", headers=admin_headers)
    assert ok.status_code == 200, ok.text
    data = ok.json()
    assert {k: data[k] for k in ("ok", "available", "provider", "status", "reason", "message", "bytes", "content_type")} == {
        "ok": True, "available": True, "provider": "openai_compatible", "status": "ok",
        "reason": None, "message": "外部 TTS 服务可用", "bytes": 10, "content_type": "audio/mpeg",
    }
    assert isinstance(data["latency_ms"], int) and data["latency_ms"] >= 0
    assert good.closed is True and len(recorded) == 1
    assert recorded[0][2]["json"]["input"] == "溯澜 NDR 语音播报可用性探测。"
    assert SECRET not in ok.text and SECRET not in caplog.text
    cfg = client.get(BASE + "/config", headers=viewer_headers).json()
    assert cfg["last_probe"]["ok"] is True and cfg["last_probe"]["status"] == "ok"
    assert cfg["last_probe"]["message"] == "外部 TTS 服务可用"
    audit = _audits("tts.probe")
    assert len(audit) == 1 and audit[0].outcome == "success" and audit[0].detail["bytes"] == 10

    # A probe verdict is external-only even under local fallback policy.
    def timeout(method, url, **kwargs):
        recorded.append((method, url, kwargs))
        raise requests.Timeout("Bearer " + SECRET)

    monkeypatch.setattr(providers, "_request", timeout)
    with caplog.at_level(logging.DEBUG):
        failed = client.post(BASE + "/probe", headers=admin_headers)
    assert failed.status_code == 200, failed.text
    bad = failed.json()
    assert bad == {
        "ok": False, "available": False, "provider": "openai_compatible", "status": "failed",
        "reason": "timeout", "message": "外部 TTS 请求超时", "latency_ms": bad["latency_ms"],
    }
    assert isinstance(bad["latency_ms"], int) and bad["latency_ms"] >= 0
    assert SECRET not in failed.text and SECRET not in caplog.text
    assert len(recorded) == 2 and recorded[1][0] == recorded[0][0] == "POST"
    cfg = client.get(BASE + "/config", headers=viewer_headers).json()
    assert cfg["last_probe"]["ok"] is False and cfg["last_probe"]["status"] == "failed"
    assert cfg["last_probe"]["message"] == "外部 TTS 请求超时"
    audit = _audits("tts.probe")
    assert len(audit) == 2 and audit[1].outcome == "failure" and audit[1].detail["reason"] == "timeout"
    assert SECRET not in json.dumps(audit[1].detail)
