"""Typed settings access backed by system_settings + the registry.

All domains read/write settings through get_setting / get_settings /
update_settings; the registry lives in app/domains/system/settings_registry.py.
"""
from __future__ import annotations

import copy
import contextvars
import logging
import os
from contextlib import contextmanager
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.system import SystemSetting

from . import config as config_module
from .errors import AppError, ValidationAppError
from .time import to_iso, utcnow

logger = logging.getLogger("ndr.settings")

_UNSET = object()
_SETTING_READS: contextvars.ContextVar[list[int] | None] = contextvars.ContextVar(
    "ndr_setting_reads", default=None
)


@contextmanager
def setting_read_scope():
    """Count get_setting calls in the current task/batch, not process-wide."""
    counter = [0]
    token = _SETTING_READS.set(counter)
    try:
        yield counter
    finally:
        _SETTING_READS.reset(token)


def _note_setting_read() -> None:
    counter = _SETTING_READS.get()
    if counter is not None:
        counter[0] += 1


# Dual gates: a privileged switch is effective only when BOTH the process
# environment variable and the persisted setting are enabled. Gate metadata is
# shared by GET /system/settings, GET /system/info and the 409 errors returned
# by PUT /system/settings so the UI can explain exactly what is missing.
ENV_GATES: dict[str, dict[str, str]] = {
    "response_live_enabled": {
        "gate": "response_live_enabled",
        "env_name": "NDR_RESPONSE_LIVE_ENABLED",
        "setting_key": "response.live_enabled",
        "required_for": "真实响应（响应动作真实执行与防火墙 real 模式）",
        "error_code": "LIVE_MODE_DISABLED",
        "error_message": "真实响应功能未启用（需要环境变量 NDR_RESPONSE_LIVE_ENABLED=true）",
        "how_to_enable": (
            "1) 在服务运行环境中设置环境变量 NDR_RESPONSE_LIVE_ENABLED=true"
            "（systemd 部署写入 ndr.env，Docker 部署写入 compose environment 或 .env，"
            "Windows 本地演示在启动脚本/终端设置）；2) 重启 NDR 服务；"
            "3) 在 系统设置 → 响应处置 中开启 response.live_enabled 并保存。"
            "两项同时为 true 时生效（effective=true）。"
        ),
    },
    "host_ops_enabled": {
        "gate": "host_ops_enabled",
        "env_name": "NDR_HOST_OPS_ENABLED",
        "setting_key": "host.ops_enabled",
        "required_for": "主机级真实操作（主机隔离/恢复、服务与网络配置等）",
        "error_code": "HOST_OPS_DISABLED",
        "error_message": "主机级真实操作未启用（需要环境变量 NDR_HOST_OPS_ENABLED=true）",
        "how_to_enable": (
            "1) 在服务运行环境中设置环境变量 NDR_HOST_OPS_ENABLED=true"
            "（systemd 部署写入 ndr.env，Docker 部署写入 compose environment 或 .env，"
            "Windows 本地演示在启动脚本/终端设置）；2) 重启 NDR 服务；"
            "3) 在 系统设置 → 主机运维 中开启 host.ops_enabled 并保存。"
            "两项同时为 true 时生效（effective=true）。"
        ),
    },
}
_SETTING_TO_GATE: dict[str, str] = {meta["setting_key"]: gate for gate, meta in ENV_GATES.items()}
_ENV_TO_ATTR: dict[str, str] = {
    "NDR_RESPONSE_LIVE_ENABLED": "response_live_enabled",
    "NDR_HOST_OPS_ENABLED": "host_ops_enabled",
}
_TRUTHY = ("1", "true", "yes", "on")


def env_gate_enabled(env_name: str) -> bool:
    """Resolve the environment half of a gate at call time.

    Reads the live process environment (so tests/ops can toggle it) and falls
    back to the pydantic Settings instance (which also covers values loaded
    from .env files and monkeypatched settings attributes in tests)."""
    raw = os.environ.get(env_name)
    if raw is not None and raw.strip().lower() in _TRUTHY:
        return True
    attr = _ENV_TO_ATTR.get(env_name)
    if attr is None:
        return False
    return bool(getattr(config_module.settings, attr, False))


def get_env_gates(db: Session) -> dict[str, dict[str, Any]]:
    """Return the live status of every dual-gated switch for the UI."""
    gates: dict[str, dict[str, Any]] = {}
    for gate_key, meta in ENV_GATES.items():
        try:
            setting_value = bool(get_setting(db, meta["setting_key"], False))
        except Exception:
            setting_value = False
        env_enabled = env_gate_enabled(meta["env_name"])
        gates[gate_key] = {
            "gate": gate_key,
            "env_name": meta["env_name"],
            "env_enabled": env_enabled,
            "setting_key": meta["setting_key"],
            "setting_value": setting_value,
            "effective": bool(env_enabled and setting_value),
            "required_for": meta["required_for"],
            "how_to_enable": meta["how_to_enable"],
        }
    return gates


def _registry():
    from app.domains.system.settings_registry import (
        CATEGORIES,
        SETTINGS_BY_KEY,
        SETTINGS_REGISTRY,
    )

    return SETTINGS_REGISTRY, SETTINGS_BY_KEY, CATEGORIES

def _is_release() -> bool:
    return bool(getattr(config_module.settings, "is_release", False))


def _release_hidden() -> tuple[frozenset[str], frozenset[str]]:
    """Return demo-only setting keys/categories hidden in release edition."""
    if not _is_release():
        return frozenset(), frozenset()
    from app.domains.system.settings_registry import (
        RELEASE_HIDDEN_CATEGORIES,
        RELEASE_HIDDEN_KEYS,
    )

    return RELEASE_HIDDEN_KEYS, RELEASE_HIDDEN_CATEGORIES


def _release_registry_data():
    """Visible registry view for the current edition."""
    registry, by_key, categories = _registry()
    hidden_keys, hidden_categories = _release_hidden()
    if not hidden_keys and not hidden_categories:
        return registry, by_key, categories
    vis_registry = tuple(d for d in registry if d.key not in hidden_keys and d.category not in hidden_categories)
    vis_by_key = {d.key: d for d in vis_registry}
    # Hide categories whose only settings were removed in this edition (for
    # example "geo" in release, where only geo.demo_seed_enabled existed) so
    # the settings UI never shows an empty category with no rows.
    vis_categories = tuple(
        c
        for c in categories
        if c not in hidden_categories and any(d.category == c for d in vis_registry)
    )
    return vis_registry, vis_by_key, vis_categories


def demo_setting_disabled(feature: str, message: str, **extra: Any) -> AppError:
    """Build the uniform 403 DEMO_DISABLED error for release-only rejections."""
    details: dict[str, Any] = {"reason": "release_edition", "feature": feature}
    details.update(extra)
    return AppError(403, "DEMO_DISABLED", message, details=details)

def ensure_defaults(db: Session) -> int:
    """Insert missing registry rows (idempotent). Returns number inserted."""
    registry, _by_key, _categories = _release_registry_data()
    existing = set(db.scalars(select(SystemSetting.key)).all())
    inserted = 0
    now = utcnow()
    for d in registry:
        if d.key in existing:
            continue
        db.add(
            SystemSetting(
                key=d.key,
                value=d.default_value(),
                category=d.category,
                description=d.description,
                is_secret=d.is_secret,
                updated_by=None,
                created_at=now,
                updated_at=now,
            )
        )
        inserted += 1
    if inserted:
        db.flush()
    return inserted


def get_setting(db: Session, key: str, default: Any = _UNSET) -> Any:
    """Return the effective value of a registered key (default if unset)."""
    _note_setting_read()
    hidden_keys, _hidden_categories = _release_hidden()
    if key in hidden_keys:
        # Demo-only settings are unavailable in release even if a historical row exists.
        if default is not _UNSET:
            return default
        return None
    _registry_all, by_key, _categories = _registry()
    defn = by_key.get(key)
    row = db.scalar(select(SystemSetting).where(SystemSetting.key == key))
    if row is not None and row.value is not None:
        return copy.deepcopy(row.value)
    if defn is not None:
        if defn.default is not None:
            return defn.default_value()
    if default is not _UNSET:
        return default
    return None


def get_settings(db: Session) -> dict[str, Any]:
    """Return {key: value} for every registered key."""
    registry, _by_key, _categories = _release_registry_data()
    rows = {r.key: r for r in db.scalars(select(SystemSetting)).all()}
    out: dict[str, Any] = {}
    for d in registry:
        row = rows.get(d.key)
        if row is not None and row.value is not None:
            out[d.key] = copy.deepcopy(row.value)
        else:
            out[d.key] = d.default_value()
    return out


def get_setting_typed(db: Session, key: str, default: Any = _UNSET) -> Any:
    return get_setting(db, key, default)


def _item_dict(defn, row: SystemSetting | None) -> dict[str, Any]:
    value: Any = None
    is_set = False
    if row is not None and row.value is not None:
        value = copy.deepcopy(row.value)
        is_set = True
    else:
        value = defn.default_value()
    masked = False
    if defn.is_secret:
        masked = is_set
        value = None
    item = {
        "key": defn.key,
        "value": value,
        "default": defn.default_value(),
        "type": defn.type,
        "category": defn.category,
        "description": defn.description,
        "is_secret": defn.is_secret,
        "is_set": is_set if defn.is_secret else is_set,
        "masked": masked,
        "options": list(defn.options) if defn.options else None,
        "min": defn.min,
        "max": defn.max,
        "readonly": defn.readonly,
        "updated_at": to_iso(row.updated_at) if row is not None and row.updated_at is not None else None,
        "updated_by": row.updated_by if row is not None else None,
    }
    gate = _SETTING_TO_GATE.get(defn.key)
    if gate is not None:
        # Pointer into the top-level env_gates map of GET /system/settings.
        item["env_gate"] = gate
    return item


def get_settings_items(db: Session, category: str | None = None) -> dict[str, Any]:
    hidden_keys, hidden_categories = _release_hidden()
    if category is not None and category in hidden_categories:
        raise demo_setting_disabled(
            "demo_settings_category",
            "正式版已禁用演示配置分类",
            category=category,
        )
    registry, _by_key, categories = _release_registry_data()
    if category is not None and category not in categories:
        raise ValidationAppError(
            "未知的设置分类",
            details=[{"field": "category", "message": f"必须为 {', '.join(categories)} 之一"}],
        )
    rows = {r.key: r for r in db.scalars(select(SystemSetting)).all()}
    items = []
    for d in registry:
        if category is not None and d.category != category:
            continue
        items.append(_item_dict(d, rows.get(d.key)))
    return {
        "items": items,
        "total": len(items),
        "categories": list(categories),
        "env_gates": get_env_gates(db),
    }


def validate_setting_value(defn, value: Any) -> Any:
    """Validate and normalise a value for a registry entry; raises 422."""
    key = defn.key

    def _fail(msg: str) -> None:
        raise ValidationAppError(
            "设置值校验失败", details=[{"field": key, "message": msg}]
        )

    if defn.readonly:
        _fail("该设置为只读")
    t = defn.type
    if t == "bool":
        if not isinstance(value, bool):
            _fail("必须为布尔值")
        return value
    if t == "int":
        if isinstance(value, bool) or not isinstance(value, int):
            _fail("必须为整数")
        if defn.min is not None and value < defn.min:
            _fail(f"不得小于 {int(defn.min)}")
        if defn.max is not None and value > defn.max:
            _fail(f"不得大于 {int(defn.max)}")
        return int(value)
    if t == "float":
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            _fail("必须为数字")
        v = float(value)
        if defn.min is not None and v < defn.min:
            _fail(f"不得小于 {defn.min}")
        if defn.max is not None and v > defn.max:
            _fail(f"不得大于 {defn.max}")
        return v
    if t == "string":
        if not isinstance(value, str):
            _fail("必须为字符串")
        if defn.max_length is not None and len(value) > defn.max_length:
            _fail(f"长度不得超过 {defn.max_length}")
        return value
    if t == "select":
        if not isinstance(value, str) or (defn.options and value not in defn.options):
            _fail(f"必须为 {', '.join(defn.options or ())} 之一")
        return value
    if t == "json":
        if isinstance(defn.default, dict):
            if not isinstance(value, dict):
                _fail("必须为 JSON 对象")
        elif isinstance(defn.default, list):
            if not isinstance(value, list):
                _fail("必须为 JSON 数组")
        else:
            try:
                import json as _json

                _json.dumps(value)
            except (TypeError, ValueError):
                _fail("必须为合法 JSON 值")
        return copy.deepcopy(value)
    _fail("不支持的设置类型")
    return value


def _env_check(key: str, value: Any) -> None:
    gate_key = _SETTING_TO_GATE.get(key)
    if gate_key is None or value is not True:
        return
    meta = ENV_GATES[gate_key]
    if not env_gate_enabled(meta["env_name"]):
        raise AppError(
            409,
            meta["error_code"],
            meta["error_message"],
            details={
                "reason": "env_disabled",
                "env": meta["env_name"],
                "env_name": meta["env_name"],
                "env_enabled": False,
                "setting_key": key,
                "effective": False,
                "required_for": meta["required_for"],
                "how_to_enable": meta["how_to_enable"],
            },
        )


def update_settings(
    db: Session,
    items: list[dict[str, Any]] | list[tuple[str, Any]],
    *,
    user: Any = None,
) -> list[dict[str, Any]]:
    """Validate and apply a batch of setting updates (transactional, flushes only).

    Raises 422 for unknown keys / invalid values and 409 for env-gated switches.
    Nothing is written unless every item validates.
    """
    hidden_keys, _hidden_categories = _release_hidden()
    _registry_all, by_key, _categories = _registry()
    if not isinstance(items, (list, tuple)) or not items:
        raise ValidationAppError("items 不能为空", details=[{"field": "items", "message": "至少包含一项"}])
    normalised: list[tuple[str, Any]] = []
    unknown: list[str] = []
    hidden: list[str] = []
    errors: list[dict[str, str]] = []
    for item in items:
        if isinstance(item, dict):
            key = item.get("key")
            value = item.get("value")
        else:
            try:
                key, value = item
            except Exception:
                errors.append({"field": "items", "message": "格式必须为 {key, value}"})
                continue
        if isinstance(key, str) and key in hidden_keys:
            hidden.append(key)
            continue
        if not isinstance(key, str) or key not in by_key:
            unknown.append(str(key))
            continue
        defn = by_key[key]
        try:
            normalised.append((key, validate_setting_value(defn, value)))
        except ValidationAppError as exc:
            if isinstance(exc.details, list):
                errors.extend(exc.details)
            else:
                errors.append({"field": key, "message": exc.message})
    if hidden:
        raise demo_setting_disabled(
            "demo_settings",
            "正式版已禁用演示配置项",
            keys=sorted(set(hidden)),
        )
    if unknown:
        raise ValidationAppError(
            "存在未注册的设置键", details={"keys": unknown, "errors": errors} if errors else {"keys": unknown}
        )
    if errors:
        raise ValidationAppError("设置值校验失败", details=errors)
    # Duplicate keys: last one wins
    dedup: dict[str, Any] = {}
    for key, value in normalised:
        dedup[key] = value
    # Environment gates checked for the final batch state
    for key, value in dedup.items():
        _env_check(key, value)

    now = utcnow()
    uid = getattr(user, "id", None)
    rows = {r.key: r for r in db.scalars(select(SystemSetting).where(SystemSetting.key.in_(list(dedup)))).all()}
    updated: list[dict[str, Any]] = []
    for key, value in dedup.items():
        defn = by_key[key]
        row = rows.get(key)
        if row is None:
            row = SystemSetting(key=key, value=value, category=defn.category, description=defn.description, is_secret=defn.is_secret, created_at=now)
            db.add(row)
            rows[key] = row
        else:
            row.value = copy.deepcopy(value)
            row.category = defn.category
            row.description = defn.description
            row.is_secret = defn.is_secret
        row.updated_by = uid
        row.updated_at = now
        updated.append({"key": key, "value": None if defn.is_secret else value})
    db.flush()
    return updated
