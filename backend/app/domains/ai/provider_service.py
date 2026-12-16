"""Service for AI provider configuration, availability and usage recording."""
from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core import (
    ConflictError,
    NotFoundError,
    ValidationAppError,
    get_setting,
    utcnow,
    write_audit,
)
from app.models.ai import AiProvider, AiUsage

from . import providers
from .providers import decrypt_secret, encrypt_secret, provider_available, resolve_provider

PROVIDER_TYPES = ("openai_compatible", "local")
LOCAL_MODEL = "local-rules"


# ---------------------------------------------------------------------------
# small validators
# ---------------------------------------------------------------------------
def _bad(field: str, message: str):
    raise ValidationAppError(message, details=[{"field": field, "message": message}])


def _as_bool(value: Any, field: str) -> bool:
    if isinstance(value, bool):
        return value
    _bad(field, f"{field} 必须为布尔值")


def _as_int(value: Any, field: str, lo: int, hi: int) -> int:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        _bad(field, f"{field} 必须为整数")
    if isinstance(value, float) and not value.is_integer():
        _bad(field, f"{field} 必须为整数")
    iv = int(value)
    if iv < lo or iv > hi:
        _bad(field, f"{field} 必须在 {lo}–{hi} 之间")
    return iv


def _as_float(value: Any, field: str, lo: float, hi: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        _bad(field, f"{field} 必须为数字")
    fv = float(value)
    if fv < lo or fv > hi:
        _bad(field, f"{field} 必须在 {lo}–{hi} 之间")
    return fv


def _clean_text(value: Any, field: str, max_len: int, *, required: bool = False, allow_empty: bool = False) -> str | None:
    if value is None:
        if required:
            _bad(field, f"{field} 不能为空")
        return None
    if not isinstance(value, str):
        _bad(field, f"{field} 必须为字符串")
    s = value.strip()
    if not s:
        if required:
            _bad(field, f"{field} 不能为空")
        return None if not allow_empty else ""
    if len(s) > max_len:
        _bad(field, f"{field} 长度不能超过 {max_len}")
    return s


def serialize_provider(p: AiProvider, *, include_status: bool = True) -> dict[str, Any]:
    data = {
        "id": p.id,
        "name": p.name,
        "provider_type": p.provider_type,
        "base_url": p.base_url,
        "model": p.model,
        "has_api_key": bool(p.api_key),
        "enabled": bool(p.enabled),
        "is_default": bool(p.is_default),
        "temperature": p.temperature,
        "max_tokens": p.max_tokens,
        "timeout_seconds": p.timeout_seconds,
        "max_retries": p.max_retries,
        "rate_limit_per_minute": p.rate_limit_per_minute,
        "privacy_mode": bool(p.privacy_mode),
        "system_prompt": p.system_prompt,
        "config": dict(p.config or {}),
        "last_test_at": p.last_test_at,
        "last_test_status": p.last_test_status,
        "last_test_message": p.last_test_message,
        "created_at": p.created_at,
        "updated_at": p.updated_at,
    }
    if include_status:
        data["is_available"] = provider_available(p)
    return data


def get_provider_or_404(db: Session, provider_id: Any) -> AiProvider:
    try:
        pid = int(provider_id)
    except (TypeError, ValueError):
        raise NotFoundError("AI Provider 不存在", details={"reason": "not_found"})
    p = db.get(AiProvider, pid)
    if p is None:
        raise NotFoundError("AI Provider 不存在", details={"reason": "not_found", "id": pid})
    return p


def _clear_defaults(db: Session, keep_id: int | None = None) -> None:
    rows = db.execute(select(AiProvider).where(AiProvider.is_default.is_(True))).scalars().all()
    for row in rows:
        if keep_id is None or row.id != keep_id:
            row.is_default = False


def _config_flag(config: Any, key: str) -> bool:
    """Strict boolean flag reader for config.allow_local / config.allow_private."""
    if not isinstance(config, dict) or key not in config:
        return False
    value = config.get(key)
    if not isinstance(value, bool):
        _bad(f"config.{key}", f"config.{key} 必须为布尔值（true 或 false）")
    return value


def _validate_endpoint(ptype: str, base_url: str | None, model: str | None, config: dict) -> tuple[str | None, str | None]:
    allow_local = _config_flag(config, "allow_local")
    allow_private = _config_flag(config, "allow_private")
    if ptype == "openai_compatible":
        if not base_url:
            _bad("base_url", "openai_compatible 类型必须提供 base_url")
        if not model:
            _bad("model", "openai_compatible 类型必须提供 model")
        # raises ValidationAppError (ssrf_blocked / invalid_url) for unsafe URLs
        providers.validate_outbound_url(
            base_url, allow_local=allow_local, allow_private=allow_private, field="base_url", max_length=512
        )
        providers.build_completions_url(base_url, config, allow_local=allow_local, allow_private=allow_private)
        return base_url, model
    # local provider
    if model is None:
        model = LOCAL_MODEL
    if base_url:
        providers.validate_outbound_url(
            base_url, allow_local=allow_local, allow_private=allow_private, field="base_url", max_length=512
        )
    return base_url, model


def create_provider(db: Session, data: dict[str, Any], *, user: Any = None, request: Any = None) -> AiProvider:
    name = _clean_text(data.get("name"), "name", 64, required=True)
    dup = db.scalar(select(AiProvider).where(AiProvider.name == name))
    if dup is not None:
        raise ConflictError("Provider 名称已存在", details=[{"field": "name", "message": "名称已存在"}])
    ptype = data.get("provider_type")
    if ptype is None:
        ptype = "openai_compatible"
    if not isinstance(ptype, str) or ptype not in PROVIDER_TYPES:
        _bad("provider_type", "provider_type 必须为 openai_compatible 或 local")
    config = data.get("config")
    if config is None:
        config = {}
    if not isinstance(config, dict):
        _bad("config", "config 必须为对象")
    base_url = _clean_text(data.get("base_url"), "base_url", 512)
    model = _clean_text(data.get("model"), "model", 128)
    base_url, model = _validate_endpoint(ptype, base_url, model, config)
    api_key_raw = data.get("api_key")
    api_key = None
    if api_key_raw is not None:
        if not isinstance(api_key_raw, str):
            _bad("api_key", "api_key 必须为字符串")
        if api_key_raw.strip():
            if len(api_key_raw) > 512:
                _bad("api_key", "api_key 长度不能超过 512")
            api_key = encrypt_secret(api_key_raw.strip())
    enabled = _as_bool(data.get("enabled"), "enabled") if data.get("enabled") is not None else True
    existing_count = int(db.scalar(select(func.count()).select_from(AiProvider)) or 0)
    is_default_raw = data.get("is_default")
    if is_default_raw is not None:
        is_default = _as_bool(is_default_raw, "is_default")
    else:
        is_default = existing_count == 0
    temperature = _as_float(data.get("temperature"), "temperature", 0.0, 2.0) if data.get("temperature") is not None else 0.2
    max_tokens = _as_int(data.get("max_tokens"), "max_tokens", 64, 8192) if data.get("max_tokens") is not None else 2048
    timeout_seconds = _as_float(data.get("timeout_seconds"), "timeout_seconds", 5.0, 120.0) if data.get("timeout_seconds") is not None else 30.0
    max_retries = _as_int(data.get("max_retries"), "max_retries", 0, 3) if data.get("max_retries") is not None else 1
    rate_limit = _as_int(data.get("rate_limit_per_minute"), "rate_limit_per_minute", 1, 600) if data.get("rate_limit_per_minute") is not None else 30
    privacy_mode = _as_bool(data.get("privacy_mode"), "privacy_mode") if data.get("privacy_mode") is not None else True
    system_prompt = _clean_text(data.get("system_prompt"), "system_prompt", 4000)
    if is_default:
        _clear_defaults(db)
    now = utcnow()
    p = AiProvider(
        name=name,
        provider_type=ptype,
        base_url=base_url,
        model=model,
        api_key=api_key,
        enabled=enabled,
        is_default=is_default,
        temperature=temperature,
        max_tokens=max_tokens,
        timeout_seconds=timeout_seconds,
        max_retries=max_retries,
        rate_limit_per_minute=rate_limit,
        privacy_mode=privacy_mode,
        system_prompt=system_prompt,
        config=dict(config),
        created_at=now,
        updated_at=now,
    )
    db.add(p)
    db.flush()
    write_audit(
        db,
        request=request,
        user=user,
        action="ai.provider.create",
        resource_type="ai_provider",
        resource_id=p.id,
        detail={
            "name": p.name,
            "provider_type": p.provider_type,
            "model": p.model,
            "enabled": p.enabled,
            "is_default": p.is_default,
            "has_api_key": bool(p.api_key),
            "base_url": p.base_url,
            "allow_local": bool(config.get("allow_local")),
            "allow_private": bool(config.get("allow_private")),
        },
    )
    return p


def update_provider(db: Session, p: AiProvider, data: dict[str, Any], *, user: Any = None, request: Any = None) -> AiProvider:
    changed: list[str] = []
    if "name" in data and data["name"] is not None:
        name = _clean_text(data["name"], "name", 64, required=True)
        dup = db.scalar(select(AiProvider).where(AiProvider.name == name, AiProvider.id != p.id))
        if dup is not None:
            raise ConflictError("Provider 名称已存在", details=[{"field": "name", "message": "名称已存在"}])
        if name != p.name:
            p.name = name
            changed.append("name")
    ptype = p.provider_type
    if "provider_type" in data and data["provider_type"] is not None:
        if not isinstance(data["provider_type"], str) or data["provider_type"] not in PROVIDER_TYPES:
            _bad("provider_type", "provider_type 必须为 openai_compatible 或 local")
        ptype = data["provider_type"]
        if ptype != p.provider_type:
            changed.append("provider_type")
    config = dict(p.config or {})
    if "config" in data:
        new_cfg = data["config"]
        if new_cfg is None:
            new_cfg = {}
        if not isinstance(new_cfg, dict):
            _bad("config", "config 必须为对象")
        merged = dict(config)
        for k, v in new_cfg.items():
            if v is None:
                merged.pop(k, None)
            else:
                merged[k] = v
        config = merged
        changed.append("config")
    base_url = p.base_url
    if "base_url" in data:
        base_url = _clean_text(data["base_url"], "base_url", 512)
        changed.append("base_url")
    model = p.model
    if "model" in data:
        model = _clean_text(data["model"], "model", 128)
        changed.append("model")
    # for newly switched types make sure required fields resolve sensibly
    if ptype == "openai_compatible":
        base_url, model = _validate_endpoint(ptype, base_url, model, config)
    else:
        if "model" in data and not model:
            model = LOCAL_MODEL
        base_url, model = _validate_endpoint(ptype, base_url, model, config)
    if "api_key" in data and data["api_key"] is not None:
        raw = data["api_key"]
        if not isinstance(raw, str):
            _bad("api_key", "api_key 必须为字符串")
        if raw == "":
            p.api_key = None
            changed.append("api_key")
        else:
            if len(raw) > 512:
                _bad("api_key", "api_key 长度不能超过 512")
            p.api_key = encrypt_secret(raw.strip())
            changed.append("api_key")
    if "enabled" in data and data["enabled"] is not None:
        p.enabled = _as_bool(data["enabled"], "enabled")
        changed.append("enabled")
    if "temperature" in data and data["temperature"] is not None:
        p.temperature = _as_float(data["temperature"], "temperature", 0.0, 2.0)
        changed.append("temperature")
    if "max_tokens" in data and data["max_tokens"] is not None:
        p.max_tokens = _as_int(data["max_tokens"], "max_tokens", 64, 8192)
        changed.append("max_tokens")
    if "timeout_seconds" in data and data["timeout_seconds"] is not None:
        p.timeout_seconds = _as_float(data["timeout_seconds"], "timeout_seconds", 5.0, 120.0)
        changed.append("timeout_seconds")
    if "max_retries" in data and data["max_retries"] is not None:
        p.max_retries = _as_int(data["max_retries"], "max_retries", 0, 3)
        changed.append("max_retries")
    if "rate_limit_per_minute" in data and data["rate_limit_per_minute"] is not None:
        p.rate_limit_per_minute = _as_int(data["rate_limit_per_minute"], "rate_limit_per_minute", 1, 600)
        changed.append("rate_limit_per_minute")
    if "privacy_mode" in data and data["privacy_mode"] is not None:
        p.privacy_mode = _as_bool(data["privacy_mode"], "privacy_mode")
        changed.append("privacy_mode")
    if "system_prompt" in data:
        sp = data["system_prompt"]
        if sp is None:
            p.system_prompt = None
            changed.append("system_prompt")
        elif isinstance(sp, str):
            if len(sp) > 4000:
                _bad("system_prompt", "system_prompt 长度不能超过 4000")
            p.system_prompt = sp.strip() or None
            changed.append("system_prompt")
        else:
            _bad("system_prompt", "system_prompt 必须为字符串")
    p.provider_type = ptype
    p.base_url = base_url
    p.model = model
    p.config = config
    if "is_default" in data and data["is_default"] is not None:
        new_default = _as_bool(data["is_default"], "is_default")
        if new_default:
            _clear_defaults(db, keep_id=p.id)
        p.is_default = new_default
        changed.append("is_default")
    p.updated_at = utcnow()
    db.flush()
    write_audit(
        db,
        request=request,
        user=user,
        action="ai.provider.update",
        resource_type="ai_provider",
        resource_id=p.id,
        detail={
            "name": p.name,
            "changed": sorted(set(changed)),
            "allow_local": bool(config.get("allow_local")),
            "allow_private": bool(config.get("allow_private")),
        },
    )
    return p


def delete_provider(db: Session, p: AiProvider, *, user: Any = None, request: Any = None) -> None:
    pid = p.id
    pname = p.name
    was_default = bool(p.is_default)
    promoted = None
    if was_default:
        others = db.execute(
            select(AiProvider).where(AiProvider.id != p.id, AiProvider.enabled.is_(True)).order_by(AiProvider.id.asc())
        ).scalars().all()
        if others:
            others[0].is_default = True
            promoted = others[0].id
    db.delete(p)
    db.flush()
    write_audit(
        db,
        request=request,
        user=user,
        action="ai.provider.delete",
        resource_type="ai_provider",
        resource_id=pid,
        detail={"name": pname, "was_default": was_default, "promoted_default_id": promoted},
    )


def set_default_provider(db: Session, p: AiProvider, *, user: Any = None, request: Any = None) -> AiProvider:
    if not p.enabled:
        raise ValidationAppError("已停用的 Provider 不能被设为默认", details=[{"field": "enabled", "message": "Provider 已停用"}])
    _clear_defaults(db, keep_id=p.id)
    p.is_default = True
    p.updated_at = utcnow()
    db.flush()
    write_audit(
        db,
        request=request,
        user=user,
        action="ai.provider.set_default",
        resource_type="ai_provider",
        resource_id=p.id,
        detail={"name": p.name},
    )
    return p


def test_provider(db: Session, p: AiProvider, *, user: Any = None, request: Any = None) -> dict[str, Any]:
    result = providers.test_provider_connection(p)
    now = utcnow()
    p.last_test_at = now
    p.last_test_status = result.get("status") or ("ok" if result.get("ok") else "failed")
    p.last_test_message = str(result.get("message") or "")[:500]
    p.updated_at = now
    db.flush()
    write_audit(
        db,
        request=request,
        user=user,
        action="ai.provider.test",
        resource_type="ai_provider",
        resource_id=p.id,
        outcome="success" if result.get("ok") else "failure",
        detail={"name": p.name, "status": p.last_test_status, "latency_ms": result.get("latency_ms")},
    )
    return result


def list_providers(db: Session) -> list[AiProvider]:
    return list(db.execute(select(AiProvider).order_by(AiProvider.id.asc())).scalars().all())


def provider_status(db: Session) -> dict[str, Any]:
    enabled = bool(get_setting(db, "ai.enabled", True))
    resolved = resolve_provider(db)
    rows = list_providers(db)
    default_obj = resolved.provider
    default_provider = None
    if default_obj is not None:
        default_provider = {
            "id": default_obj.id,
            "name": default_obj.name,
            "provider_type": default_obj.provider_type,
            "model": default_obj.model,
            "is_default": bool(default_obj.is_default),
        }
    provider_items = []
    for p in rows:
        provider_items.append({
            "id": p.id,
            "name": p.name,
            "provider_type": p.provider_type,
            "model": p.model,
            "enabled": bool(p.enabled),
            "is_default": bool(p.is_default),
            "is_available": provider_available(p),
            "last_test_status": p.last_test_status,
            "last_test_at": p.last_test_at,
        })
    mode = resolved.mode
    return {
        "enabled": enabled,
        "degraded": mode == "fallback",
        "mode": mode,
        "default_provider": default_provider,
        "providers": provider_items,
        "local_engine": {
            "available": True,
            "name": "本地规则引擎",
            "description": "基于告警/事件/文件/IOC/流量结构化摘要的确定性规则研判与叙述生成；无远程模型可用时自动启用。",
        },
        "privacy_mode": bool(get_setting(db, "ai.privacy_mode", True)),
        "context_max_tokens": int(get_setting(db, "ai.context_max_tokens", 6000)),
        "features": {"chat": True, "triage": True, "report": True, "stream": True},
    }


# ---------------------------------------------------------------------------
# Usage recording (shared helper)
# ---------------------------------------------------------------------------
def record_usage(
    db: Session,
    *,
    user_id: int | None,
    conversation_id: int | None = None,
    provider: str | None,
    model: str | None,
    request_type: str,
    prompt_tokens: int = 0,
    completion_tokens: int = 0,
    latency_ms: float | int | None = 0,
    success: bool = True,
    fallback: bool = False,
) -> AiUsage:
    pt = int(prompt_tokens or 0)
    ct = int(completion_tokens or 0)
    try:
        lat = int(round(float(latency_ms or 0)))
    except (TypeError, ValueError):
        lat = 0
    row = AiUsage(
        user_id=user_id,
        conversation_id=conversation_id,
        provider=(provider or "fallback")[:32],
        model=(model or "")[:128] or None,
        request_type=request_type,
        total_tokens=pt + ct,
        prompt_tokens=pt,
        completion_tokens=ct,
        latency_ms=lat,
        success=bool(success),
        fallback=bool(fallback),
        created_at=utcnow(),
    )
    db.add(row)
    return row


def new_uid(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:16].upper()}"
