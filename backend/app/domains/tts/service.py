"""TTS configuration service: validation, encrypted credentials and synthesis paths.

No secret is ever included in API-facing data, audit details, logs or errors.
Only the external provider transport performs network I/O; every call goes
through app.core.outbound, follows no redirects and has bounded time/size.
"""
from __future__ import annotations

import base64
import json
import math
import re
import time
from types import SimpleNamespace
from typing import Any
from urllib.parse import urlsplit

from app.core import AppError, ValidationAppError, to_iso, utcnow, write_audit
from app.core.crypto import SecretDecryptError, decrypt_secret, encrypt_secret
from app.core.outbound import validate_outbound_url
from app.models.tts import TtsConfig

from . import providers
from .providers import (
    ALL_PROVIDERS, AZURE_FORMATS, DEFAULT_MODELS, DEFAULT_VOICES, EXTERNAL_PROVIDERS,
    PROVIDER_AZURE, PROVIDER_LOCAL, PROVIDER_OPENAI, ProviderError,
)

MAX_TEXT_CHARS = 2000
MAX_API_KEY_CHARS = 4096
MAX_VOICE_CHARS = 128
MAX_MODEL_CHARS = 128
MAX_EXTRA_PARAMS = 24
MAX_EXTRA_BYTES = 4096
SPEED_MIN = 0.25
SPEED_MAX = 4.0
TIMEOUT_MIN = 1.0
TIMEOUT_MAX = 30.0
DEFAULT_TIMEOUT = 10.0
DEFAULT_SPEED = 1.0
DEFAULT_FALLBACK = "local"
FALLBACK_POLICIES = ("local", "text")
AUDIO_FORMATS = ("mp3", "wav", "ogg", "opus", "aac", "flac")
OPENAI_AUDIO_FORMATS = ("mp3", "wav", "opus", "aac", "flac")
LOCAL_ENGINE = "browser_speechSynthesis"
DEFAULT_TEST_TEXT = "语音播报测试：溯澜 NDR 运行正常。"
DEFAULT_PROBE_TEXT = "溯澜 NDR 语音播报可用性探测。"
_CONFIG_FIELDS = {
    "provider", "base_url", "api_key", "clear_api_key", "model", "voice", "speed",
    "audio_format", "timeout_seconds", "extra_params", "fallback_policy",
}
_RESERVED_EXTRA = frozenset({"model", "input", "voice", "speed", "response_format"})
_SENSITIVE_EXTRA_TOKENS = ("key", "token", "secret", "password", "passwd", "authorization", "credential", "cookie")
_EXTRA_KEY_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,63}$")


def _fail(field: str, reason: str, message: str) -> None:
    raise ValidationAppError(
        "TTS 配置校验失败",
        details=[{"field": field, "reason": reason, "message": message}],
    )


def _defaults() -> dict[str, Any]:
    return {
        "provider": PROVIDER_LOCAL,
        "base_url": "",
        "api_key_encrypted": None,
        "model": "",
        "voice": "",
        "speed": DEFAULT_SPEED,
        "audio_format": "mp3",
        "timeout_seconds": DEFAULT_TIMEOUT,
        "extra_params": {},
        "fallback_policy": DEFAULT_FALLBACK,
    }


def _state_of(row: TtsConfig | None) -> dict[str, Any]:
    if row is None:
        return _defaults()
    return {
        "provider": row.provider,
        "base_url": row.base_url or "",
        "api_key_encrypted": row.api_key_encrypted,
        "model": row.model or "",
        "voice": row.voice or "",
        "speed": float(row.speed),
        "audio_format": row.audio_format or "mp3",
        "timeout_seconds": float(row.timeout_seconds),
        "extra_params": dict(row.extra_params or {}),
        "fallback_policy": row.fallback_policy or DEFAULT_FALLBACK,
    }


def _apply_state(row: TtsConfig | None, state: dict[str, Any]) -> TtsConfig:
    if row is None:
        row = TtsConfig(id=1)
        defaults = _defaults()
        for key, value in {**defaults, **state}.items():
            setattr(row, key, value)
    else:
        for key, value in state.items():
            setattr(row, key, value)
    return row


def _validate_text(value: Any, field: str = "text", *, max_chars: int = MAX_TEXT_CHARS) -> str:
    if not isinstance(value, str):
        _fail(field, "type", "播报文本必须是字符串")
    value = value.strip()
    if not value:
        _fail(field, "required", "播报文本不能为空")
    if len(value) > max_chars:
        _fail(field, "too_long", f"播报文本长度不能超过 {max_chars}")
    if any((ord(ch) < 32 and ch not in "\n\t\r") or ord(ch) == 127 for ch in value):
        _fail(field, "control_characters", "播报文本包含非法控制字符")
    return value


def _validate_plain(value: Any, field: str, *, max_chars: int, required: bool = True, allow_chars: str | None = None) -> str:
    if not isinstance(value, str):
        _fail(field, "type", f"{field} 必须是字符串")
    value = value.strip()
    if not value:
        if required:
            _fail(field, "required", f"{field} 不能为空")
        return ""
    if len(value) > max_chars:
        _fail(field, "too_long", f"{field} 长度不能超过 {max_chars}")
    if any((ord(ch) < 32 and ch not in "\n\t\r") or ord(ch) == 127 for ch in value):
        _fail(field, "control_characters", f"{field} 包含非法控制字符")
    if allow_chars is not None and any(ch not in allow_chars for ch in value):
        _fail(field, "invalid_characters", f"{field} 包含不支持的字符")
    return value


def _validate_number(value: Any, field: str, *, low: float, high: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        _fail(field, "type", f"{field} 必须是数字")
    number = float(value)
    if not math.isfinite(number) or number < low or number > high:
        _fail(field, "out_of_range", f"{field} 必须在 {low:g} 到 {high:g} 之间")
    return number


def _validate_provider(value: Any) -> str:
    if not isinstance(value, str) or value not in ALL_PROVIDERS:
        _fail("provider", "unsupported_provider", "不支持的 TTS 供应商")
    return value


def _validate_choice(value: Any, field: str, choices: tuple[str, ...], reason: str) -> str:
    if not isinstance(value, str) or value not in choices:
        _fail(field, reason, f"{field} 取值无效")
    return value


def _validate_base_url(value: Any) -> str:
    if not isinstance(value, str):
        _fail("base_url", "type", "服务地址必须是字符串")
    candidate = value.strip()
    if not candidate:
        _fail("base_url", "required", "外部 TTS 服务地址不能为空")
    if len(candidate) > 2048:
        _fail("base_url", "too_long", "服务地址长度不能超过 2048")
    try:
        return validate_outbound_url(
            candidate, field="base_url", max_length=2048,
            require_https=True, resolve=True, message_prefix="TTS 服务地址",
        )
    except AppError as exc:
        detail = exc.details if isinstance(exc.details, dict) else {}
        reason = str(detail.get("reason") or "invalid_url")
        # Core messages contain at most the host name, never the full URL.
        _fail("base_url", reason, str(exc.message))


def _validate_api_key(value: Any) -> str:
    if not isinstance(value, str):
        _fail("api_key", "type", "API Key 必须是字符串")
    candidate = value.strip()
    if not candidate:
        _fail("api_key", "empty", "API Key 不能为空；如需清除凭据请使用 clear_api_key")
    if len(candidate) > MAX_API_KEY_CHARS:
        _fail("api_key", "too_long", f"API Key 长度不能超过 {MAX_API_KEY_CHARS}")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in candidate):
        _fail("api_key", "control_characters", "API Key 包含非法控制字符")
    return candidate


def _validate_extra_params(value: Any, provider: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        _fail("extra_params", "type", "extra_params 必须是对象")
    if provider != PROVIDER_OPENAI:
        if provider == PROVIDER_AZURE and value:
            _fail("extra_params", "unsupported_extra_params", "Azure Speech 当前不接受 extra_params")
        if provider == PROVIDER_LOCAL:
            _fail("extra_params", "unsupported_extra_params", "本地语音不接受 extra_params")
        return {}
    if len(value) > MAX_EXTRA_PARAMS:
        _fail("extra_params", "too_many_parameters", f"扩展参数不能超过 {MAX_EXTRA_PARAMS} 项")
    cleaned: dict[str, Any] = {}
    for key, item in value.items():
        if not isinstance(key, str) or not _EXTRA_KEY_RE.match(key):
            _fail("extra_params", "invalid_key", "扩展参数键名格式无效")
        lowered = key.lower()
        if any(token in lowered for token in _SENSITIVE_EXTRA_TOKENS):
            _fail("extra_params", "sensitive_parameter_forbidden", "扩展参数禁止包含凭据类字段，请使用专用 api_key")
        if key in _RESERVED_EXTRA:
            _fail("extra_params", "reserved_parameter", "扩展参数不能覆盖核心语音字段")
        if item is None or isinstance(item, (str, bool, int)):
            if isinstance(item, str) and len(item) > 1024:
                _fail("extra_params", "value_too_long", "扩展参数值过长")
        elif isinstance(item, float):
            if not math.isfinite(item):
                _fail("extra_params", "invalid_value", "扩展参数数值必须有限")
        else:
            _fail("extra_params", "invalid_value", "扩展参数值仅支持字符串、数字、布尔或 null")
        cleaned[key] = item
    try:
        encoded = json.dumps(cleaned, ensure_ascii=False, allow_nan=False).encode("utf-8")
    except (TypeError, ValueError):
        _fail("extra_params", "invalid_value", "扩展参数无法序列化")
    if len(encoded) > MAX_EXTRA_BYTES:
        _fail("extra_params", "too_large", f"扩展参数序列化后不能超过 {MAX_EXTRA_BYTES} 字节")
    return cleaned


def _validate_voice_value(value: Any, provider: str) -> str:
    voice = _validate_plain(value, "voice", max_chars=MAX_VOICE_CHARS)
    if provider == PROVIDER_LOCAL:
        return ""
    return voice


def _validate_model_value(value: Any, provider: str) -> str:
    # Azure selects voices rather than models. Accept the empty model returned
    # by GET so a client can round-trip that representation through PUT.
    model = _validate_plain(value, "model", max_chars=MAX_MODEL_CHARS, required=(provider != PROVIDER_AZURE))
    if provider == PROVIDER_AZURE:
        return ""
    if provider == PROVIDER_OPENAI and not model:
        _fail("model", "required", "模型不能为空")
    if provider == PROVIDER_LOCAL:
        return ""
    return model


def _validate_audio_format(value: Any, provider: str) -> str:
    fmt = _validate_plain(value, "audio_format", max_chars=16)
    if fmt not in AUDIO_FORMATS:
        _fail("audio_format", "unsupported_audio_format", "不支持的音频格式")
    if provider == PROVIDER_AZURE and fmt not in AZURE_FORMATS:
        _fail("audio_format", "unsupported_audio_format", "Azure Speech 仅支持 mp3 或 wav")
    if provider == PROVIDER_OPENAI and fmt not in OPENAI_AUDIO_FORMATS:
        _fail("audio_format", "unsupported_audio_format", "该供应商不支持所选音频格式")
    return fmt


def _validated_state(current: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(payload, dict):
        _fail("body", "type", "请求体必须是对象")
    unknown = set(payload) - _CONFIG_FIELDS
    if unknown:
        _fail("body", "unknown_fields", "请求包含未知的 TTS 配置字段")
    old_provider = current["provider"]
    new_provider = _validate_provider(payload["provider"] if "provider" in payload else old_provider)
    clear_key = payload.get("clear_api_key", False)
    if clear_key is None:
        clear_key = False
    if not isinstance(clear_key, bool):
        _fail("clear_api_key", "type", "clear_api_key 必须是布尔值")
    api_key_given = payload.get("api_key") is not None
    if clear_key and api_key_given:
        _fail("api_key", "conflicting_clear", "不能同时提供 api_key 与 clear_api_key=true")

    state = dict(current)
    state["extra_params"] = dict(current.get("extra_params") or {})
    state["provider"] = new_provider

    # Speed, timeout and fallback policy apply to both local and external modes.
    if "speed" in payload:
        state["speed"] = _validate_number(payload["speed"], "speed", low=SPEED_MIN, high=SPEED_MAX)
    if "timeout_seconds" in payload:
        state["timeout_seconds"] = _validate_number(
            payload["timeout_seconds"], "timeout_seconds", low=TIMEOUT_MIN, high=TIMEOUT_MAX,
        )
    if "fallback_policy" in payload:
        state["fallback_policy"] = _validate_choice(
            payload["fallback_policy"], "fallback_policy", FALLBACK_POLICIES,
            "unsupported_fallback_policy",
        )

    if new_provider == PROVIDER_LOCAL:
        # Local mode never retains a dormant external endpoint or credential.
        state.update(base_url="", api_key_encrypted=None, model="", voice="", extra_params={})
        if "audio_format" in payload:
            state["audio_format"] = _validate_audio_format(payload["audio_format"], new_provider)
        return state

    provider_changed = new_provider != old_provider
    if provider_changed:
        # Never silently reuse a credential across providers, nor send a secret
        # meant for one vendor to an endpoint left over from another vendor.
        state.update(
            base_url="", api_key_encrypted=None, model=DEFAULT_MODELS[new_provider],
            voice=DEFAULT_VOICES[new_provider], extra_params={}, audio_format="mp3",
        )

    if "base_url" in payload:
        base_url = _validate_base_url(payload["base_url"])
        state["base_url"] = base_url
    elif not state.get("base_url"):
        _fail("base_url", "required", "外部 TTS 服务地址不能为空")

    if clear_key:
        state["api_key_encrypted"] = None
    elif api_key_given:
        plain = _validate_api_key(payload["api_key"])
        try:
            state["api_key_encrypted"] = encrypt_secret(plain)
        except SecretDecryptError:
            raise AppError(500, "TTS_CREDENTIAL_STORAGE_ERROR", "无法安全保存 TTS 凭据") from None
    if not state.get("api_key_encrypted"):
        _fail("api_key", "required", "外部 TTS 必须配置 API Key")

    if "model" in payload:
        state["model"] = _validate_model_value(payload["model"], new_provider)
    elif new_provider == PROVIDER_OPENAI and not state.get("model"):
        _fail("model", "required", "模型不能为空")
    elif new_provider == PROVIDER_AZURE:
        state["model"] = ""
    if "voice" in payload:
        state["voice"] = _validate_voice_value(payload["voice"], new_provider)
    elif not state.get("voice"):
        _fail("voice", "required", "音色不能为空")
    if "audio_format" in payload:
        state["audio_format"] = _validate_audio_format(payload["audio_format"], new_provider)
    else:
        state["audio_format"] = _validate_audio_format(state.get("audio_format", "mp3"), new_provider)
    if "extra_params" in payload:
        state["extra_params"] = _validate_extra_params(payload["extra_params"], new_provider)
    else:
        state["extra_params"] = _validate_extra_params(state.get("extra_params") or {}, new_provider)
    return state


def get_config_row(db: Any) -> TtsConfig | None:
    return db.get(TtsConfig, 1)


def _credential_status(row: TtsConfig | None) -> str:
    if row is None or not row.api_key_encrypted:
        return "not_configured"
    try:
        decrypt_secret(row.api_key_encrypted)
    except (SecretDecryptError, TypeError):
        return "unreadable"
    return "available"


def _last_view(row: TtsConfig | None, prefix: str) -> dict[str, Any] | None:
    if row is None:
        return None
    at = getattr(row, prefix + "_at", None)
    if at is None:
        return None
    return {
        "at": to_iso(at),
        "ok": getattr(row, prefix + "_ok", None),
        "status": getattr(row, prefix + "_status", None),
        "message": getattr(row, prefix + "_message", None),
        "latency_ms": getattr(row, prefix + "_latency_ms", None),
    }


def config_view(row: TtsConfig | None) -> dict[str, Any]:
    state = _state_of(row)
    credential_status = _credential_status(row)
    provider = state["provider"]
    external_ready = bool(
        provider in EXTERNAL_PROVIDERS and state["base_url"] and credential_status == "available"
    )
    return {
        "provider": provider,
        "base_url": state["base_url"],
        "model": state["model"],
        "voice": state["voice"],
        "speed": state["speed"],
        "audio_format": state["audio_format"],
        "timeout_seconds": state["timeout_seconds"],
        "extra_params": state["extra_params"],
        "fallback_policy": state["fallback_policy"],
        "api_key_configured": bool(row is not None and row.api_key_encrypted),
        "credential_status": credential_status,
        "external_ready": external_ready,
        "updated_at": to_iso(row.updated_at) if row is not None and row.updated_at is not None else None,
        "last_test": _last_view(row, "last_test"),
        "last_probe": _last_view(row, "last_probe"),
    }


def _audit_config(db: Any, *, request: Any, user: Any, action: str, old: dict[str, Any], new: dict[str, Any]) -> None:
    changed = sorted(k for k in new if k != "api_key_encrypted" and old.get(k) != new.get(k))
    old_blob = old.get("api_key_encrypted")
    new_blob = new.get("api_key_encrypted")
    if old_blob != new_blob:
        changed.append("api_key_encrypted")
    host = None
    if new.get("base_url"):
        try:
            host = urlsplit(str(new["base_url"])).hostname
        except ValueError:
            host = None
    detail = {
        "provider": new.get("provider"),
        "host": host,
        "model": new.get("model") or None,
        "voice": new.get("voice") or None,
        "speed": new.get("speed"),
        "audio_format": new.get("audio_format"),
        "fallback_policy": new.get("fallback_policy"),
        "changed_fields": changed,
        # Avoid the masked audit names "api_key*"/"*credential*": these are
        # non-secret booleans and must remain readable to investigators.
        "key_updated": bool(new_blob) and new_blob != old_blob,
        "key_cleared": bool(old_blob) and not new_blob,
    }
    write_audit(
        db, request=request, user=user, action=action, resource_type="tts_config",
        resource_id="default", detail=detail,
    )


def update_config(db: Any, payload: dict[str, Any], *, request: Any = None, user: Any = None) -> dict[str, Any]:
    row = get_config_row(db)
    old_state = _state_of(row)
    new_state = _validated_state(old_state, payload)
    row = _apply_state(row, new_state)
    db.add(row)
    _audit_config(db, request=request, user=user, action="tts.config.update", old=old_state, new=new_state)
    db.flush()
    return config_view(row)


def reset_config(db: Any, *, request: Any = None, user: Any = None) -> dict[str, Any]:
    row = get_config_row(db)
    if row is not None:
        old_state = _state_of(row)
        new_state = _defaults()
        _audit_config(db, request=request, user=user, action="tts.config.reset", old=old_state, new=new_state)
        db.delete(row)
        db.flush()
    return config_view(None)


def availability_view(row: TtsConfig | None) -> dict[str, Any]:
    cfg = config_view(row)
    provider = cfg["provider"]
    is_external = provider in EXTERNAL_PROVIDERS
    ready = bool(is_external and cfg["external_ready"])
    policy = cfg["fallback_policy"]
    fallback_mode = "local" if policy == "local" else "text"
    if ready:
        effective = "external"
        order = [provider, fallback_mode]
        if fallback_mode == "local":
            order.append("text")
    else:
        effective = "local" if policy == "local" else "text"
        order = ["local", "text"] if effective == "local" else ["text"]
    return {
        "default_mode": "local",
        "configured_provider": provider,
        "local": {
            "engine": LOCAL_ENGINE,
            "server_audio": False,
            "requires_client_capability": True,
        },
        "external": {
            "configured": is_external,
            "provider": provider if is_external else None,
            "ready": ready,
            "credential_status": cfg["credential_status"],
            "last_probe": cfg["last_probe"],
        },
        "fallback_policy": policy,
        "effective_mode": effective,
        "degradation_order": order,
    }


def _local_instruction(text: str, rate: float) -> dict[str, Any]:
    return {"engine": LOCAL_ENGINE, "text": text, "rate": rate}


def _base_result(*, mode: str, provider: str, requested_provider: str, text: str, speed: float) -> dict[str, Any]:
    return {
        "ok": True,
        "mode": mode,
        "provider": provider,
        "requested_provider": requested_provider,
        "synthesized": False,
        "fallback_used": False,
        "reason": None,
        "audio_base64": None,
        "content_type": None,
        "bytes": 0,
        "voice": None,
        "speed": speed,
        "text": text,
        "local_instruction": None,
    }


def _local_result(text: str, speed: float, *, requested_provider: str, fallback_used: bool, reason: str | None) -> dict[str, Any]:
    result = _base_result(mode="local", provider="local", requested_provider=requested_provider, text=text, speed=speed)
    result.update(fallback_used=fallback_used, reason=reason, local_instruction=_local_instruction(text, speed))
    return result


def _text_result(text: str, speed: float, *, requested_provider: str, reason: str) -> dict[str, Any]:
    result = _base_result(mode="text", provider="text", requested_provider=requested_provider, text=text, speed=speed)
    result.update(fallback_used=True, reason=reason)
    return result


def synthesize(
    row: TtsConfig | None, text: str, *, voice: str | None = None, speed: float | None = None,
) -> dict[str, Any]:
    """Return audio_base64 for external success, or a client instruction for local/fallback."""
    cfg = SimpleNamespace(**_state_of(row))
    chosen_speed = cfg.speed if speed is None else speed
    if cfg.provider == PROVIDER_LOCAL:
        return _local_result(text, chosen_speed, requested_provider=PROVIDER_LOCAL, fallback_used=False, reason=None)

    chosen_voice = cfg.voice if voice is None else voice
    if voice is not None:
        chosen_voice = _validate_voice_value(voice, cfg.provider)
    started = time.monotonic()
    try:
        encrypted = cfg.api_key_encrypted
        if not encrypted:
            raise ProviderError("credentials_missing")
        try:
            api_key = decrypt_secret(encrypted)
        except (SecretDecryptError, TypeError):
            raise ProviderError("credentials_unreadable") from None
        prepared = providers.prepare_speech(cfg, api_key, text, voice=chosen_voice, speed=chosen_speed)
        audio = providers.send(prepared)
    except ProviderError as exc:
        result = (
            _local_result(
                text, chosen_speed, requested_provider=cfg.provider, fallback_used=True, reason=exc.code,
            )
            if cfg.fallback_policy == "local"
            else _text_result(text, chosen_speed, requested_provider=cfg.provider, reason=exc.code)
        )
        result["_external_ok"] = False
        result["_error_code"] = exc.code
        result["_latency_ms"] = int(round((time.monotonic() - started) * 1000))
        return result
    result = _base_result(
        mode="external", provider=cfg.provider, requested_provider=cfg.provider, text=text, speed=chosen_speed,
    )
    result.update(
        synthesized=True,
        audio_base64=base64.b64encode(audio.audio).decode("ascii"),
        content_type=audio.content_type,
        bytes=len(audio.audio),
        voice=chosen_voice,
    )
    result["_external_ok"] = True
    result["_error_code"] = None
    result["_latency_ms"] = int(round((time.monotonic() - started) * 1000))
    return result


def _public_result(result: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in result.items() if not k.startswith("_")}


def _validate_synthesis_inputs(target: dict[str, Any], *, voice: Any, speed: Any, provider: str) -> tuple[str | None, float | None]:
    chosen_voice: str | None = None
    chosen_speed: float | None = None
    if speed is not None:
        chosen_speed = _validate_number(speed, "speed", low=SPEED_MIN, high=SPEED_MAX)
    if voice is not None:
        if provider == PROVIDER_LOCAL:
            if not isinstance(voice, str):
                _fail("voice", "type", "voice 必须是字符串")
        else:
            chosen_voice = _validate_voice_value(voice, provider)
    return chosen_voice, chosen_speed


def synthesize_request(db: Any, payload: dict[str, Any]) -> dict[str, Any]:
    row = get_config_row(db)
    cfg = _state_of(row)
    if payload.get("text") is None:
        _fail("text", "required", "播报文本不能为空")
    text = _validate_text(payload["text"])
    voice, speed = _validate_synthesis_inputs({}, voice=payload.get("voice"), speed=payload.get("speed"), provider=cfg["provider"])
    return _public_result(synthesize(row, text, voice=voice, speed=speed))


def _ensure_row(db: Any, row: TtsConfig | None) -> TtsConfig:
    if row is None:
        row = _apply_state(None, _defaults())
        db.add(row)
    return row


def _audit_runtime(db: Any, *, request: Any, user: Any, action: str, provider: str, result: dict[str, Any], text: str, outcome: str) -> None:
    reason = result.get("reason") or result.get("_error_code")
    detail = {
        "provider": provider,
        "mode": result.get("mode"),
        "synthesized": bool(result.get("synthesized")),
        "fallback_used": bool(result.get("fallback_used")),
        "reason": reason,
        "latency_ms": result.get("_latency_ms"),
        "text_chars": len(text),
        "bytes": int(result.get("bytes") or 0),
    }
    write_audit(
        db, request=request, user=user, action=action, resource_type="tts_config",
        resource_id="default", outcome=outcome, detail=detail,
    )


def test_broadcast(db: Any, payload: dict[str, Any] | None = None, *, request: Any = None, user: Any = None) -> dict[str, Any]:
    payload = payload or {}
    row = get_config_row(db)
    cfg = _state_of(row)
    raw_text = payload.get("text") if payload.get("text") is not None else DEFAULT_TEST_TEXT
    text = _validate_text(raw_text)
    voice, speed = _validate_synthesis_inputs({}, voice=payload.get("voice"), speed=payload.get("speed"), provider=cfg["provider"])
    result = synthesize(row, text, voice=voice, speed=speed)
    external_ok = result.get("_external_ok")
    row = _ensure_row(db, row)
    row.last_test_at = utcnow()
    row.last_test_latency_ms = int(result.get("_latency_ms") or 0)
    if external_ok is None:
        row.last_test_ok = True
        row.last_test_status = "local"
        row.last_test_message = "本地浏览器语音模式，无需外部服务"
    elif external_ok:
        row.last_test_ok = True
        row.last_test_status = "ok"
        row.last_test_message = "外部 TTS 服务合成成功"
    else:
        code = str(result.get("reason") or "upstream_http_error")
        error = ProviderError(code)
        # status_code is intentionally not needed for the stored summary text;
        # the stable reason code records the failure without body/credential data.
        if result.get("mode") == "text":
            message = providers.safe_message(error) + "；已降级为仅显示文本"
        else:
            message = providers.safe_message(error) + "；已降级为本地浏览器语音"
        row.last_test_ok = False
        row.last_test_status = "degraded"
        row.last_test_message = message
    db.add(row)
    _audit_runtime(
        db, request=request, user=user, action="tts.test", provider=cfg["provider"],
        result=result, text=text, outcome="success" if result.get("mode") in ("external", "local") else "failure",
    )
    db.flush()
    return _public_result(result)


def probe(db: Any, *, request: Any = None, user: Any = None) -> dict[str, Any]:
    row = get_config_row(db)
    cfg = _state_of(row)
    if cfg["provider"] == PROVIDER_LOCAL:
        result = _local_result(
            DEFAULT_PROBE_TEXT, cfg["speed"], requested_provider=PROVIDER_LOCAL, fallback_used=False, reason=None,
        )
        result["_external_ok"] = None
        result["_error_code"] = None
        result["_latency_ms"] = 0
    else:
        # Synthesize normally (including fallback for the response), but the
        # probe's own availability verdict is external success/failure only.
        raw = synthesize(row, DEFAULT_PROBE_TEXT)
        if raw.get("_external_ok") is True:
            result = raw
        else:
            code = str(raw.get("reason") or "upstream_http_error")
            error = ProviderError(code)
            result = {
                "ok": False, "available": False, "provider": cfg["provider"], "status": "failed",
                "reason": code, "message": providers.safe_message(error),
                "latency_ms": raw.get("_latency_ms"), "_external_ok": False,
                "_error_code": code, "_latency_ms": raw.get("_latency_ms"),
            }
            # Keep the historical probe verdict (do not run a second request).
            _record_probe(db, row, cfg["provider"], result, ok=False, status="failed", message=result["message"])
            _audit_runtime(
                db, request=request, user=user, action="tts.probe", provider=cfg["provider"],
                result=result, text=DEFAULT_PROBE_TEXT, outcome="failure",
            )
            db.flush()
            return _public_result(result)
    _record_probe(db, row, cfg["provider"], result, ok=True, status="local" if cfg["provider"] == PROVIDER_LOCAL else "ok", message=(
        "本地浏览器语音模式，无需外部探测" if cfg["provider"] == PROVIDER_LOCAL else "外部 TTS 服务可用"
    ))
    _audit_runtime(
        db, request=request, user=user, action="tts.probe", provider=cfg["provider"],
        result=result, text=DEFAULT_PROBE_TEXT, outcome="success",
    )
    db.flush()
    if cfg["provider"] == PROVIDER_LOCAL:
        return {
            "ok": True, "available": True, "provider": PROVIDER_LOCAL, "status": "local",
            "reason": None, "message": "本地浏览器语音模式，无需外部探测", "latency_ms": 0,
        }
    return {
        "ok": True, "available": True, "provider": cfg["provider"], "status": "ok",
        "reason": None, "message": "外部 TTS 服务可用", "latency_ms": result.get("_latency_ms"),
        "bytes": result.get("bytes"), "content_type": result.get("content_type"),
    }


def _record_probe(db: Any, row: TtsConfig | None, provider: str, result: dict[str, Any], *, ok: bool, status: str, message: str) -> None:
    row = _ensure_row(db, row)
    row.last_probe_at = utcnow()
    row.last_probe_ok = ok
    row.last_probe_status = status
    row.last_probe_message = message[:512]
    row.last_probe_latency_ms = int(result.get("_latency_ms") or 0)
    db.add(row)
