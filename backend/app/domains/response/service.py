"""Response domain service: firewall devices, policies, actions and approvals."""
from __future__ import annotations

import ipaddress
import logging
import os
import re
import socket
import time
import uuid
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core import (
    AppError,
    BadRequestError,
    ConflictError,
    ForbiddenError,
    NotFoundError,
    ValidationAppError,
    event_bus,
    get_setting,
    publish_after_commit,
    require_confirm_token,
    session_scope,
    settings,
    to_iso,
    utcnow,
    write_audit,
)
from app.core.outbound import validate_outbound_url as _core_validate_outbound_url
from app.core.security import hash_confirm_token
from app.models.alert import Alert
from app.models.asset import Asset
from app.models.enums import ActionStatus, FirewallMode, FirewallVendor, ResponseActionType
from app.models.response import FirewallDevice, ResponseAction, ResponseActionLog, ResponsePolicy
from app.models.system import ConfirmationToken
from app.core.time import ensure_utc

from . import adapters
from .adapters import AdapterError, build_adapter, test_device_connection
from .conditions import POLICY_FIELDS, eval_conditions, validate_conditions
from .vendors import (
    ALL_ACTIONS,
    default_adapter_type,
    default_command_templates,
    default_mapping,
    get_preset,
)

logger = logging.getLogger("ndr.response")

TARGET_TYPE_BY_ACTION: dict[str, str] = {
    "block_ip": "ip", "unblock_ip": "ip",
    "block_domain": "domain", "unblock_domain": "domain",
    "block_url": "url", "unblock_url": "url",
    "block_session": "session",
    "isolate_host": "host", "restore_host": "host",
}

REVERSE_ACTIONS: dict[str, str | None] = {
    "block_ip": "unblock_ip", "unblock_ip": "block_ip",
    "block_domain": "unblock_domain", "unblock_domain": "block_domain",
    "block_url": "unblock_url", "unblock_url": "block_url",
    "isolate_host": "restore_host", "restore_host": "isolate_host",
    "block_session": None,
}

HOST_ACTIONS = ("isolate_host", "restore_host")
ALLOWED_ADAPTER_TYPES = ("mock", "rest", "webhook", "ssh_cli", "command_template", "netconf")
ALLOWED_POLICY_MODES = ("approval", "auto", "dry_run")
MAX_RESPONSE_CHARS = 2000
TERMINAL_STATUSES = ("success", "failed", "rolled_back", "cancelled", "rejected")

_DOMAIN_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)" + _DOMAIN_LABEL + r"(?:\." + _DOMAIN_LABEL + r")+$")
HOSTNAME_RE = re.compile(r"^(?=.{1,255}$)" + _DOMAIN_LABEL + r"(?:\." + _DOMAIN_LABEL + r")*$")
# Session identifiers are passed to firewall adapters (REST params / SSH CLI). Restrict the
# character set to avoid shell metacharacters, quotes and whitespace (T31 S-06).
SESSION_RE = re.compile(r"^[A-Za-z0-9_.:@/\-]{1,1024}$")
_URL_FORBIDDEN_CHARS = set(" \t\r\n\x00\x0b\x0c'\"\x60$;|&<>()\\")


# ---------------------------------------------------------------------------
# Runtime switch helpers (env + setting)
# ---------------------------------------------------------------------------
def _host_is_linux() -> bool:
    return bool(settings.is_linux)


def live_runtime_enabled(db: Session) -> bool:
    try:
        flag = bool(get_setting(db, "response.live_enabled", False))
    except Exception:
        flag = False
    from app.core.settings_service import env_gate_enabled

    return env_gate_enabled("NDR_RESPONSE_LIVE_ENABLED") and flag


def host_ops_runtime_enabled(db: Session) -> bool:
    try:
        flag = bool(get_setting(db, "host.ops_enabled", False))
    except Exception:
        flag = False
    from app.core.settings_service import env_gate_enabled

    return env_gate_enabled("NDR_HOST_OPS_ENABLED") and flag


def live_error() -> AppError:
    return AppError(
        409, "LIVE_MODE_DISABLED",
        "实时响应未启用：需同时设置环境变量 NDR_RESPONSE_LIVE_ENABLED=true 与设置 response.live_enabled=true",
        details={"reason": "live_disabled"},
    )


def host_ops_error() -> AppError:
    return AppError(
        409, "HOST_OPS_DISABLED",
        "主机隔离/恢复功能未启用：需同时设置环境变量 NDR_HOST_OPS_ENABLED=true 与设置 host.ops_enabled=true",
        details={"reason": "host_ops_disabled"},
    )


def effective_role(request: Any, user: Any) -> str:
    role = getattr(getattr(request, "state", None), "role", None)
    return role or getattr(user, "role", None) or "viewer"


def _username(user: Any) -> str | None:
    return getattr(user, "username", None) if user is not None else None


def _user_id(user: Any) -> int | None:
    return getattr(user, "id", None) if user is not None else None


def _async(event_type: str, data: dict[str, Any]) -> None:
    try:
        event_bus.publish(event_type, data)
    except Exception:  # pragma: no cover
        logger.exception("failed to publish %s", event_type)


# ---------------------------------------------------------------------------
# Serializers
# ---------------------------------------------------------------------------
def device_capabilities(d: FirewallDevice) -> dict[str, Any]:
    """Capability metadata for a configured device, derived from its editable templates."""
    preset = get_preset(d.vendor)
    mapping = d.field_mapping or {}
    templates = d.command_templates or {}
    if d.adapter_type == "netconf":
        # NETCONF can only drive actions that have an RPC template; a REST mapping must not imply support.
        if isinstance(templates.get("default"), dict):
            supported = list(ALL_ACTIONS)
        else:
            supported = [a for a in ALL_ACTIONS if isinstance(templates.get(a), dict)]
    elif isinstance(mapping.get("default"), dict):
        supported = list(ALL_ACTIONS)
    else:
        supported = [a for a in ALL_ACTIONS if isinstance(mapping.get(a), dict)]
    if d.adapter_type in ("command_template", "ssh_cli"):
        for action in ALL_ACTIONS:
            if isinstance(templates.get(action), dict) and action not in supported:
                supported.append(action)
    supported = [a for a in ALL_ACTIONS if a in supported]
    preset_reasons = {u["action"]: u["reason"] for u in (preset.get("unsupported_actions") or [])}
    unsupported = [
        {"action": a, "reason": preset_reasons.get(a) or "设备当前字段映射/命令模板未配置该动作，可通过 field_mapping / command_templates 自定义。"}
        for a in ALL_ACTIONS if a not in supported
    ]
    return {
        "vendor": d.vendor,
        "display_name": preset.get("display_name"),
        "adapter_type": d.adapter_type,
        "mode": d.mode,
        "live_supported": bool(preset.get("live_supported")),
        "supported_actions": supported,
        "unsupported_actions": unsupported,
        "preset_version": preset.get("preset_version"),
        "verified_on_device": bool(preset.get("verified_on_device", False)),
        "verification_status": preset.get("verification_status") or "unverified",
        "verification": dict(preset.get("verification") or {}),
        "docs_url": preset.get("docs_url"),
        "response_check": preset.get("response_check") or {},
    }


def serialize_device(d: FirewallDevice) -> dict[str, Any]:
    preset = get_preset(d.vendor)
    return {
        "id": d.id,
        "name": d.name,
        "vendor": d.vendor,
        "vendor_display_name": preset.get("display_name"),
        "preset_version": preset.get("preset_version"),
        "capabilities": device_capabilities(d),
        "model": d.model,
        "adapter_type": d.adapter_type,
        "mode": d.mode,
        "is_simulated": bool(d.is_simulated),
        "base_url": d.base_url,
        "host": d.host,
        "port": d.port,
        "username": d.username,
        "has_password": bool(d.password),
        "has_api_key": bool(d.api_key),
        "verify_tls": bool(d.verify_tls),
        "timeout_seconds": d.timeout_seconds,
        "field_mapping": d.field_mapping or {},
        "command_templates": d.command_templates or {},
        "device_group": d.device_group,
        "enabled": bool(d.enabled),
        "last_test_at": to_iso(d.last_test_at),
        "last_test_status": d.last_test_status,
        "last_test_message": d.last_test_message,
        "created_at": to_iso(d.created_at),
        "updated_at": to_iso(d.updated_at),
    }


def serialize_policy(p: ResponsePolicy) -> dict[str, Any]:
    return {
        "id": p.id,
        "name": p.name,
        "description": p.description,
        "enabled": bool(p.enabled),
        "mode": p.mode,
        "conditions": p.conditions or {},
        "action_type": p.action_type,
        "device_id": p.device_id,
        "dry_run": bool(p.dry_run),
        "priority": p.priority,
        "created_by": p.created_by,
        "created_at": to_iso(p.created_at),
        "updated_at": to_iso(p.updated_at),
    }


def serialize_log(log: ResponseActionLog) -> dict[str, Any]:
    return {
        "id": log.id,
        "attempt": log.attempt,
        "status": log.status,
        "is_simulated": bool(log.is_simulated),
        "request": log.request or {},
        "response": log.response or {},
        "error": log.error,
        "duration_ms": log.duration_ms,
        "created_at": to_iso(log.created_at),
    }


def serialize_action(a: ResponseAction, *, device_name: str | None = None,
                     logs: list[ResponseActionLog] | None = None,
                     include_result: bool = True) -> dict[str, Any]:
    out: dict[str, Any] = {
        "id": a.id,
        "action_uid": a.action_uid,
        "action_type": a.action_type,
        "target_type": a.target_type,
        "target_value": a.target_value,
        "target_asset_id": a.target_asset_id,
        "firewall_device_id": a.firewall_device_id,
        "firewall_device_name": device_name,
        "incident_id": a.incident_id,
        "alert_id": a.alert_id,
        "policy_id": a.policy_id,
        "status": a.status,
        "approval_status": a.approval_status,
        "is_simulated": bool(a.is_simulated),
        "dry_run": bool(a.dry_run),
        "parameters": a.parameters or {},
        "error_message": a.error_message,
        "retry_count": a.retry_count,
        "max_retries": a.max_retries,
        "rollback_of_id": a.rollback_of_id,
        "requested_by": a.requested_by,
        "requested_by_name": a.requested_by_name,
        "approved_by": a.approved_by,
        "approved_by_name": a.approved_by_name,
        "approved_at": to_iso(a.approved_at),
        "started_at": to_iso(a.started_at),
        "finished_at": to_iso(a.finished_at),
        "created_at": to_iso(a.created_at),
        "updated_at": to_iso(a.updated_at),
    }
    if include_result:
        out["result"] = a.result or {}
    if logs is not None:
        out["logs"] = [serialize_log(x) for x in logs]
    return out


# ---------------------------------------------------------------------------
# Firewall device validation
# ---------------------------------------------------------------------------
_BLOCKED_HOSTS = {"localhost", "localhost.localdomain", "metadata.google.internal", "metadata.goog"}


def _is_loopback_or_metadata(host: str) -> bool:
    h = (host or "").strip().strip("[]").lower()
    if not h:
        return False
    if h in _BLOCKED_HOSTS or h.endswith(".localhost"):
        return True
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return bool(ip.is_loopback or ip.is_unspecified or str(ip) == "169.254.169.254")


def _url_host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").strip()
    except Exception:
        return ""


def validate_base_url(url: Any, *, live: bool = False) -> str:
    if not isinstance(url, str) or not url.strip():
        raise ValidationAppError("base_url 格式非法", details=[{"field": "base_url", "message": "必须为 http/https URL"}])
    url = url.strip()
    if len(url) > 1024:
        raise ValidationAppError("base_url 过长", details=[{"field": "base_url", "message": "最长 1024 字符"}])
    try:
        parts = urlsplit(url)
    except Exception:
        parts = None
    if parts is None or parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        raise ValidationAppError(
            "base_url 格式非法：仅支持 http/https",
            details=[{"field": "base_url", "message": "必须为 http:// 或 https:// 开头的完整 URL"}],
        )
    if parts.username or parts.password:
        raise ValidationAppError(
            "base_url 不允许内嵌凭证", details=[{"field": "base_url", "message": "请通过 username/password 字段配置"}]
        )
    if live:
        # T30 F-02 / T31 S-06: unified SSRF guard (DNS resolution of every answer, legacy IPv4
        # literals such as 127.1 / 2130706433, .localhost / .local / .internal, metadata IPs).
        # Live devices must use a public address; private/loopback targets are rejected.
        try:
            _core_validate_outbound_url(
                url, allow_local=False, allow_private=False, field="base_url",
                max_length=1024, resolve=True, message_prefix="base_url ",
            )
        except ValidationAppError as exc:
            details = exc.details
            if isinstance(details, dict) and details.get("reason") == "ssrf_blocked":
                raise ValidationAppError(
                    "live 模式禁止回环/内网/云元数据地址（SSRF 防护）",
                    details={
                        "reason": "ssrf_blocked",
                        "field": "base_url",
                        "host": details.get("host") or parts.hostname,
                    },
                ) from None
            raise ValidationAppError(
                "base_url 格式非法：仅支持 http/https",
                details=[{"field": "base_url", "message": "必须为 http:// 或 https:// 开头的完整 URL"}],
            ) from None
    return url.rstrip("/")


def _validate_ssh_host(host: Any, *, live: bool) -> str:
    if not isinstance(host, str) or not host.strip() or len(host.strip()) > 255:
        raise ValidationAppError("host 格式非法", details=[{"field": "host", "message": "必须为非空主机名或 IP（≤255）"}])
    host = host.strip()
    if any(ch.isspace() or ord(ch) < 32 for ch in host):
        raise ValidationAppError("host 格式非法", details=[{"field": "host", "message": "主机名不能包含空白或控制字符"}])
    if live:
        try:
            target = host if ":" not in host else f"[{host}]"
            _core_validate_outbound_url(
                "http://" + target, allow_local=False, allow_private=False, field="host",
                max_length=1024, resolve=True, message_prefix="host ",
            )
        except ValidationAppError as exc:
            details = exc.details
            if isinstance(details, dict) and details.get("reason") == "ssrf_blocked":
                raise ValidationAppError(
                    "live 模式禁止回环/内网/云元数据地址（SSRF 防护）",
                    details={"reason": "ssrf_blocked", "field": "host", "host": host},
                ) from None
            raise ValidationAppError("host 格式非法", details=[{"field": "host", "message": "必须为合法主机名或 IP"}]) from None
    return host


def _normalize_mapping(mapping: Any, vendor: str) -> dict[str, Any]:
    if mapping is None:
        return default_mapping(vendor)
    if not isinstance(mapping, dict):
        raise ValidationAppError("field_mapping 必须为对象", details=[{"field": "field_mapping", "message": "必须为 JSON 对象"}])
    for key, spec in mapping.items():
        if not isinstance(spec, dict):
            raise ValidationAppError(
                f"field_mapping.{key} 格式非法", details=[{"field": f"field_mapping.{key}", "message": "必须为对象"}]
            )
    return mapping


def _normalize_templates(templates: Any, vendor: str, adapter_type: str) -> dict[str, Any]:
    if templates is None:
        return default_command_templates(vendor, adapter_type)
    if not isinstance(templates, dict):
        raise ValidationAppError("command_templates 必须为对象", details=[{"field": "command_templates", "message": "必须为 JSON 对象"}])
    for key, spec in templates.items():
        if not isinstance(spec, dict):
            raise ValidationAppError(
                f"command_templates.{key} 格式非法",
                details=[{"field": f"command_templates.{key}", "message": "必须为对象"}],
            )
    return templates


def _validate_live_endpoint(adapter_type: str, base_url: str | None, host: str | None, port: int | None) -> None:
    if adapter_type == "mock":
        raise ValidationAppError(
            "adapter_type=mock 不支持 live 模式",
            details=[{"field": "adapter_type", "message": "live 模式请选择 rest/webhook/command_template/ssh_cli/netconf 适配器"}],
        )
    if adapter_type in ("ssh_cli", "netconf"):
        if not host:
            raise ValidationAppError(
                f"live {adapter_type} 设备缺少 host",
                details=[{"field": "host", "message": f"{adapter_type} live 模式必填"}],
            )
        return
    if not base_url:
        raise ValidationAppError(
            "live 设备缺少 base_url",
            details=[{"field": "base_url", "message": f"{adapter_type} live 模式必填"}],
        )


def _ensure_device_name_unique(db: Session, name: str, exclude_id: int | None = None) -> None:
    stmt = select(FirewallDevice.id).where(FirewallDevice.name == name)
    if exclude_id is not None:
        stmt = stmt.where(FirewallDevice.id != exclude_id)
    if db.scalar(stmt) is not None:
        raise ConflictError("设备名称已存在", details={"field": "name"})


def _normalize_name(value: Any, field: str = "name", max_len: int = 128) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValidationAppError(f"{field} 不能为空", details=[{"field": field, "message": "必须为非空字符串"}])
    name = value.strip()
    if len(name) > max_len:
        raise ValidationAppError(f"{field} 过长", details=[{"field": field, "message": f"最长 {max_len} 字符"}])
    return name


def _check_timeout(value: Any, low: float = 1.0, high: float = 60.0) -> float:
    try:
        val = float(value)
    except (TypeError, ValueError):
        raise ValidationAppError("timeout_seconds 格式非法", details=[{"field": "timeout_seconds", "message": "必须为数字"}])
    if val < low or val > high:
        raise ValidationAppError(
            f"timeout_seconds 必须在 {low:g}–{high:g} 之间",
            details=[{"field": "timeout_seconds", "message": f"范围 {low:g}–{high:g}"}],
        )
    return val


def create_device(db: Session, payload: dict[str, Any], *, request: Any = None, user: Any = None) -> FirewallDevice:
    name = _normalize_name(payload.get("name"))
    vendor = payload.get("vendor")
    if vendor not in FirewallVendor.ALL:
        raise ValidationAppError("未知厂商", details=[{"field": "vendor", "message": f"必须为 {', '.join(FirewallVendor.ALL)} 之一"}])
    _ensure_device_name_unique(db, name)
    adapter_type = payload.get("adapter_type") or default_adapter_type(vendor)
    if adapter_type not in ALLOWED_ADAPTER_TYPES:
        raise ValidationAppError("adapter_type 非法", details=[{"field": "adapter_type", "message": f"必须为 {', '.join(ALLOWED_ADAPTER_TYPES)} 之一"}])
    mode = payload.get("mode") or FirewallMode.SIMULATED
    if mode not in FirewallMode.ALL:
        raise ValidationAppError("mode 非法", details=[{"field": "mode", "message": "必须为 simulated 或 live"}])
    live = mode == "live"
    if live and not live_runtime_enabled(db):
        raise live_error()
    base_url = payload.get("base_url")
    if base_url not in (None, ""):
        base_url = validate_base_url(base_url, live=live)
    else:
        base_url = None
    host = payload.get("host")
    if host not in (None, ""):
        host = _validate_ssh_host(host, live=live)
    else:
        host = None
    port = payload.get("port")
    if port is not None:
        try:
            port = int(port)
        except (TypeError, ValueError):
            raise ValidationAppError("port 非法", details=[{"field": "port", "message": "必须为 1–65535 的整数"}])
        if port < 1 or port > 65535:
            raise ValidationAppError("port 非法", details=[{"field": "port", "message": "必须为 1–65535 的整数"}])
    if live:
        _validate_live_endpoint(adapter_type, base_url, host, port)
    timeout_seconds = _check_timeout(payload.get("timeout_seconds", 10.0))
    model = payload.get("model")
    if model is not None and (not isinstance(model, str) or len(model) > 128):
        raise ValidationAppError("model 非法", details=[{"field": "model", "message": "最长 128 字符"}])
    device_group = payload.get("device_group")
    if device_group is not None and (not isinstance(device_group, str) or len(device_group) > 64):
        raise ValidationAppError("device_group 非法", details=[{"field": "device_group", "message": "最长 64 字符"}])
    now = utcnow()
    device = FirewallDevice(
        name=name, vendor=vendor, model=model, adapter_type=adapter_type, mode=mode,
        is_simulated=not live, base_url=base_url, host=host, port=port,
        username=payload.get("username") or None,
        password=payload.get("password") or None,
        api_key=payload.get("api_key") or None,
        verify_tls=bool(payload.get("verify_tls", True)),
        timeout_seconds=timeout_seconds,
        field_mapping=_normalize_mapping(payload.get("field_mapping"), vendor),
        command_templates=_normalize_templates(payload.get("command_templates"), vendor, adapter_type),
        device_group=device_group or None,
        enabled=bool(payload.get("enabled", True)),
        created_at=now, updated_at=now,
    )
    db.add(device)
    db.flush()
    write_audit(db, request=request, user=user, action="response.firewall.create",
                resource_type="firewall_device", resource_id=device.id,
                detail={"name": name, "vendor": vendor, "mode": mode, "adapter_type": adapter_type, "simulated": not live})
    return device


def update_device(db: Session, device: FirewallDevice, payload: dict[str, Any], *,
                  request: Any = None, user: Any = None) -> FirewallDevice:
    if "model" in payload:
        model = payload.get("model")
        if model is not None and (not isinstance(model, str) or len(model) > 128):
            raise ValidationAppError("model 非法", details=[{"field": "model", "message": "最长 128 字符"}])
        device.model = model or None
    if "name" in payload:
        name = _normalize_name(payload.get("name"))
        _ensure_device_name_unique(db, name, exclude_id=device.id)
        device.name = name
    adapter_changed = False
    if "adapter_type" in payload and payload.get("adapter_type") is not None:
        adapter_type = payload.get("adapter_type")
        if adapter_type not in ALLOWED_ADAPTER_TYPES:
            raise ValidationAppError("adapter_type 非法", details=[{"field": "adapter_type", "message": f"必须为 {', '.join(ALLOWED_ADAPTER_TYPES)} 之一"}])
        adapter_changed = adapter_type != device.adapter_type
        device.adapter_type = adapter_type
    if "mode" in payload and payload.get("mode") is not None:
        mode = payload.get("mode")
        if mode not in FirewallMode.ALL:
            raise ValidationAppError("mode 非法", details=[{"field": "mode", "message": "必须为 simulated 或 live"}])
        if mode == "live" and not live_runtime_enabled(db):
            raise live_error()
        device.mode = mode
    live = device.mode == "live"
    if "base_url" in payload:
        base_url = payload.get("base_url")
        if base_url in (None, ""):
            device.base_url = None
        else:
            device.base_url = validate_base_url(base_url, live=live)
    if "host" in payload:
        host = payload.get("host")
        if host in (None, ""):
            device.host = None
        else:
            device.host = _validate_ssh_host(host, live=live)
    if "port" in payload:
        port = payload.get("port")
        if port is None or port == "":
            device.port = None
        else:
            try:
                port = int(port)
            except (TypeError, ValueError):
                raise ValidationAppError("port 非法", details=[{"field": "port", "message": "必须为 1–65535 的整数"}])
            if port < 1 or port > 65535:
                raise ValidationAppError("port 非法", details=[{"field": "port", "message": "必须为 1–65535 的整数"}])
            device.port = port
    if "username" in payload:
        device.username = payload.get("username") or None
    if "password" in payload:
        pwd = payload.get("password")
        device.password = (pwd or None) if pwd != "" else None
    if "api_key" in payload:
        api_key = payload.get("api_key")
        device.api_key = (api_key or None) if api_key != "" else None
    if "verify_tls" in payload and payload.get("verify_tls") is not None:
        device.verify_tls = bool(payload.get("verify_tls"))
    if "timeout_seconds" in payload and payload.get("timeout_seconds") is not None:
        device.timeout_seconds = _check_timeout(payload.get("timeout_seconds"))
    if "field_mapping" in payload and payload.get("field_mapping") is not None:
        device.field_mapping = _normalize_mapping(payload.get("field_mapping"), device.vendor)
    if "command_templates" in payload and payload.get("command_templates") is not None:
        device.command_templates = _normalize_templates(payload.get("command_templates"), device.vendor, device.adapter_type)
    elif adapter_changed:
        # Templates are protocol-shaped. Do not leave a previous REST/SSH preset attached to NETCONF or vice versa.
        device.command_templates = default_command_templates(device.vendor, device.adapter_type)
    if "device_group" in payload:
        dg = payload.get("device_group")
        if dg is not None and (not isinstance(dg, str) or len(dg) > 64):
            raise ValidationAppError("device_group 非法", details=[{"field": "device_group", "message": "最长 64 字符"}])
        device.device_group = dg or None
    if "enabled" in payload and payload.get("enabled") is not None:
        device.enabled = bool(payload.get("enabled"))
    device.is_simulated = device.mode != "live"
    if device.mode == "live":
        _validate_live_endpoint(device.adapter_type, device.base_url, device.host, device.port)
    device.updated_at = utcnow()
    db.flush()
    write_audit(db, request=request, user=user, action="response.firewall.update",
                resource_type="firewall_device", resource_id=device.id,
                detail={"name": device.name, "mode": device.mode, "adapter_type": device.adapter_type, "enabled": device.enabled})
    return device


def delete_device(db: Session, device: FirewallDevice, *, request: Any = None, user: Any = None) -> None:
    actions = db.scalar(select(func.count()).select_from(ResponseAction).where(ResponseAction.firewall_device_id == device.id)) or 0
    policies = db.scalar(select(func.count()).select_from(ResponsePolicy).where(ResponsePolicy.device_id == device.id)) or 0
    if actions or policies:
        raise AppError(
            409, "CONFLICT", "设备仍被响应动作或策略引用，无法删除",
            details={"reason": "referenced_by", "referenced_by": {"actions": int(actions), "policies": int(policies)}},
        )
    name = device.name
    db.delete(device)
    db.flush()
    write_audit(db, request=request, user=user, action="response.firewall.delete",
                resource_type="firewall_device", resource_id=name, detail={"name": name})


def batch_delete_devices(db: Session, device_ids: list[int], *, request: Any = None, user: Any = None) -> dict[str, Any]:
    ids = _dedupe_positive_ids(device_ids)
    if not ids:
        raise ValidationAppError("ids 不能为空", details=[{"field": "ids", "message": "至少包含一项"}])
    found = {d.id: d for d in db.scalars(select(FirewallDevice).where(FirewallDevice.id.in_(ids))).all()}
    deleted_ids: list[int] = []
    missing_ids: list[int] = []
    skipped: list[dict[str, Any]] = []
    for did in ids:
        device = found.get(did)
        if device is None:
            missing_ids.append(did)
            continue
        actions = db.scalar(select(func.count()).select_from(ResponseAction).where(ResponseAction.firewall_device_id == device.id)) or 0
        policies = db.scalar(select(func.count()).select_from(ResponsePolicy).where(ResponsePolicy.device_id == device.id)) or 0
        if actions or policies:
            skipped.append({"id": did, "reason": "设备仍被响应动作或策略引用，无法删除"})
            continue
        db.delete(device)
        deleted_ids.append(did)
    db.flush()
    write_audit(
        db, request=request, user=user, action="response.firewall.batch_delete",
        resource_type="firewall_device", resource_id=None,
        detail={"deleted": len(deleted_ids), "deleted_ids": deleted_ids[:100], "missing_ids": missing_ids[:100], "skipped": skipped[:50]},
    )
    db.commit()
    return {"deleted": len(deleted_ids), "deleted_ids": deleted_ids, "missing_ids": missing_ids, "skipped": skipped}


def batch_delete_policies(db: Session, policy_ids: list[int], *, request: Any = None, user: Any = None) -> dict[str, Any]:
    ids = _dedupe_positive_ids(policy_ids)
    if not ids:
        raise ValidationAppError("ids 不能为空", details=[{"field": "ids", "message": "至少包含一项"}])
    found = {p.id: p for p in db.scalars(select(ResponsePolicy).where(ResponsePolicy.id.in_(ids))).all()}
    deleted_ids: list[int] = []
    missing_ids: list[int] = []
    skipped: list[dict[str, Any]] = []
    for pid in ids:
        policy = found.get(pid)
        if policy is None:
            missing_ids.append(pid)
            continue
        active = db.scalar(
            select(func.count()).select_from(ResponseAction).where(
                ResponseAction.policy_id == policy.id,
                ResponseAction.status.in_(("pending_approval", "pending", "running")),
            )
        ) or 0
        if active:
            skipped.append({"id": pid, "reason": "策略存在未终态响应动作，无法删除"})
            continue
        for action in db.scalars(select(ResponseAction).where(ResponseAction.policy_id == policy.id)).all():
            action.policy_id = None
        db.delete(policy)
        deleted_ids.append(pid)
    db.flush()
    write_audit(
        db, request=request, user=user, action="response.policy.batch_delete",
        resource_type="response_policy", resource_id=None,
        detail={"deleted": len(deleted_ids), "deleted_ids": deleted_ids[:100], "missing_ids": missing_ids[:100], "skipped": skipped[:50]},
    )
    db.commit()
    return {"deleted": len(deleted_ids), "deleted_ids": deleted_ids, "missing_ids": missing_ids, "skipped": skipped}


def _dedupe_positive_ids(raw_ids: Any) -> list[int]:
    ids: list[int] = []
    for raw in raw_ids or []:
        try:
            value = int(raw)
        except (TypeError, ValueError):
            continue
        if value > 0 and value not in ids:
            ids.append(value)
    return ids


def test_device(db: Session, device: FirewallDevice, *, request: Any = None, user: Any = None) -> dict[str, Any]:
    simulated = bool(device.is_simulated or device.mode != "live")
    if not simulated and not live_runtime_enabled(db):
        now = utcnow()
        result = {
            "ok": False, "status": "failed", "mode": "live",
            "message": "实时响应未启用（NDR_RESPONSE_LIVE_ENABLED / response.live_enabled），已取消真实设备连接测试",
            "latency_ms": 0, "simulated": False, "checked_at": to_iso(now),
        }
    else:
        result = test_device_connection(device)
    device.last_test_at = utcnow()
    device.last_test_status = result["status"]
    device.last_test_message = (result.get("message") or "")[:1000]
    device.updated_at = utcnow()
    db.flush()
    write_audit(db, request=request, user=user, action="response.firewall.test",
                resource_type="firewall_device", resource_id=device.id,
                outcome="success" if result.get("ok") else "failure",
                detail={"name": device.name, "status": result["status"], "simulated": result["simulated"],
                        "message": result.get("message")})
    return result


# ---------------------------------------------------------------------------
# Policy helpers
# ---------------------------------------------------------------------------
def _ensure_policy_name_unique(db: Session, name: str, exclude_id: int | None = None) -> None:
    stmt = select(ResponsePolicy.id).where(ResponsePolicy.name == name)
    if exclude_id is not None:
        stmt = stmt.where(ResponsePolicy.id != exclude_id)
    if db.scalar(stmt) is not None:
        raise ConflictError("策略名称已存在", details={"field": "name"})


def _policy_device(db: Session, device_id: Any, *, require_enabled: bool = True) -> FirewallDevice:
    if device_id is None:
        raise ValidationAppError("device_id 必填", details=[{"field": "device_id", "message": "策略必须绑定响应设备"}])
    try:
        did = int(device_id)
    except (TypeError, ValueError):
        raise ValidationAppError("device_id 非法", details=[{"field": "device_id", "message": "必须为整数"}])
    device = db.get(FirewallDevice, did)
    if device is None:
        raise ValidationAppError("响应设备不存在", details=[{"field": "device_id", "message": "设备不存在"}])
    if require_enabled and not device.enabled:
        raise ValidationAppError("响应设备已停用", details=[{"field": "device_id", "message": "设备已停用"}])
    return device


def _validate_policy_fields(payload: dict[str, Any], *, partial: bool) -> dict[str, Any]:
    out: dict[str, Any] = {}
    if not partial or "conditions" in payload:
        out["conditions"] = validate_conditions(payload.get("conditions"), POLICY_FIELDS)
    if not partial or "action_type" in payload:
        action_type = payload.get("action_type")
        if action_type not in ALL_ACTIONS:
            raise ValidationAppError("action_type 非法", details=[{"field": "action_type", "message": f"必须为 {', '.join(ALL_ACTIONS)} 之一"}])
        out["action_type"] = action_type
    if not partial or "mode" in payload:
        mode = payload.get("mode") or "approval"
        if mode not in ALLOWED_POLICY_MODES:
            raise ValidationAppError("mode 非法", details=[{"field": "mode", "message": "必须为 approval/auto/dry_run 之一"}])
        out["mode"] = mode
    if not partial or "priority" in payload:
        priority = payload.get("priority", 100) if payload.get("priority") is not None else 100
        if isinstance(priority, bool) or not isinstance(priority, int):
            raise ValidationAppError("priority 非法", details=[{"field": "priority", "message": "必须为 0–1000 的整数"}])
        if priority < 0 or priority > 1000:
            raise ValidationAppError("priority 超出范围", details=[{"field": "priority", "message": "必须为 0–1000 的整数"}])
        out["priority"] = priority
    if not partial or "dry_run" in payload:
        dry_run = payload.get("dry_run")
        out["dry_run"] = True if dry_run is None else bool(dry_run)
    if not partial or "description" in payload:
        desc = payload.get("description")
        if desc is not None and (not isinstance(desc, str) or len(desc) > 2000):
            raise ValidationAppError("description 非法", details=[{"field": "description", "message": "最长 2000 字符"}])
        out["description"] = desc or None
    if not partial:
        out["enabled"] = bool(payload.get("enabled", False))
    elif "enabled" in payload and payload.get("enabled") is not None:
        out["enabled"] = bool(payload.get("enabled"))
    return out


def create_policy(db: Session, payload: dict[str, Any], *, request: Any = None, user: Any = None) -> ResponsePolicy:
    name = _normalize_name(payload.get("name"))
    _ensure_policy_name_unique(db, name)
    fields = _validate_policy_fields(payload, partial=False)
    device = _policy_device(db, payload.get("device_id"), require_enabled=True)
    if fields["mode"] == "dry_run":
        fields["dry_run"] = True
    now = utcnow()
    policy = ResponsePolicy(
        name=name, description=fields["description"], enabled=fields["enabled"], mode=fields["mode"],
        conditions=fields["conditions"], action_type=fields["action_type"], device_id=device.id,
        dry_run=fields["dry_run"], priority=fields["priority"], created_by=_user_id(user),
        created_at=now, updated_at=now,
    )
    db.add(policy)
    db.flush()
    write_audit(db, request=request, user=user, action="response.policy.create",
                resource_type="response_policy", resource_id=policy.id,
                detail={"name": name, "action_type": policy.action_type, "mode": policy.mode,
                        "device_id": policy.device_id, "enabled": policy.enabled, "dry_run": policy.dry_run})
    return policy


def update_policy(db: Session, policy: ResponsePolicy, payload: dict[str, Any], *,
                  request: Any = None, user: Any = None) -> ResponsePolicy:
    fields = _validate_policy_fields(payload, partial=True)
    if "name" in payload:
        name = _normalize_name(payload.get("name"))
        _ensure_policy_name_unique(db, name, exclude_id=policy.id)
        policy.name = name
    for key in ("description", "mode", "conditions", "action_type", "dry_run", "priority", "enabled"):
        if key in fields:
            setattr(policy, key, fields[key])
    if "device_id" in payload:
        device = _policy_device(db, payload.get("device_id"), require_enabled=True)
        policy.device_id = device.id
    if policy.mode == "dry_run":
        policy.dry_run = True
    policy.updated_at = utcnow()
    db.flush()
    write_audit(db, request=request, user=user, action="response.policy.update",
                resource_type="response_policy", resource_id=policy.id,
                detail={"name": policy.name, "action_type": policy.action_type, "mode": policy.mode,
                        "enabled": policy.enabled, "dry_run": policy.dry_run, "device_id": policy.device_id})
    return policy


def delete_policy(db: Session, policy: ResponsePolicy, *, request: Any = None, user: Any = None) -> None:
    active = db.scalar(
        select(func.count()).select_from(ResponseAction).where(
            ResponseAction.policy_id == policy.id,
            ResponseAction.status.in_(("pending_approval", "pending", "running")),
        )
    ) or 0
    if active:
        raise AppError(
            409, "CONFLICT", "策略存在未终态响应动作，无法删除",
            details={"reason": "referenced_by", "referenced_by": {"active_actions": int(active)}},
        )
    for action in db.scalars(select(ResponseAction).where(ResponseAction.policy_id == policy.id)).all():
        action.policy_id = None
    pid, pname = policy.id, policy.name
    db.delete(policy)
    db.flush()
    write_audit(db, request=request, user=user, action="response.policy.delete",
                resource_type="response_policy", resource_id=pid, detail={"name": pname})


# ---------------------------------------------------------------------------
# Target validation and self-protection
# ---------------------------------------------------------------------------
def _protected_networks(db: Session) -> list[Any]:
    networks: list[Any] = [ipaddress.ip_network("127.0.0.0/8"), ipaddress.ip_network("::1/128")]
    extra: list[str] = []
    try:
        configured = get_setting(db, "response.protected_targets", []) or []
    except Exception:
        configured = []
    if isinstance(configured, list):
        extra.extend(str(x).strip() for x in configured if str(x).strip())
    env_extra = os.environ.get("NDR_MANAGEMENT_IP", "")
    if env_extra:
        extra.extend(x.strip() for x in env_extra.split(",") if x.strip())
    http_host = str(settings.http_host or "").strip()
    if http_host and http_host not in ("0.0.0.0", "::", ""):
        extra.append(http_host)
    for raw in extra:
        try:
            networks.append(ipaddress.ip_network(raw, strict=False))
        except ValueError:
            continue
    return networks


def _local_names() -> set[str]:
    names = {"localhost", "localhost.localdomain"}
    try:
        names.add(socket.gethostname().lower())
    except Exception:  # pragma: no cover
        pass
    return names


def is_protected_target(db: Session, target_type: str, value: str) -> bool:
    if not value:
        return False
    if target_type in ("ip", "host", "asset"):
        raw = value.strip().strip("[]")
        try:
            ip = ipaddress.ip_address(raw)
        except ValueError:
            ip = None
        if ip is not None:
            if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
                ip = ip.ipv4_mapped
            for net in _protected_networks(db):
                if ip.version == net.version and ip in net:
                    return True
            return False
        if target_type in ("host", "asset") and raw.lower() in _local_names():
            return True
    return False


def _guard_protected(db: Session, action_type: str, target_type: str, target_value: str) -> None:
    if action_type in ("block_ip", "isolate_host") and is_protected_target(db, target_type, target_value):
        raise AppError(
            400, "TARGET_BLOCKED", "目标为受保护地址（回环/管理口/保护清单），禁止封禁或隔离",
            details={"reason": "protected_target", "target": target_value},
        )


def validate_target(action_type: str, target_value: str, target_type: str) -> None:
    value = target_value
    detail: list[dict[str, str]] | None = None
    if target_type == "ip":
        try:
            ipaddress.ip_address(value.strip())
        except ValueError:
            detail = [{"field": "target_value", "message": "必须为合法 IP 地址"}]
    elif target_type == "domain":
        if not DOMAIN_RE.match(value) or ".." in value or value.startswith("-"):
            detail = [{"field": "target_value", "message": "必须为合法域名（如 example.com）"}]
    elif target_type == "url":
        try:
            parts = urlsplit(value)
        except Exception:
            parts = None
        if (parts is None or parts.scheme.lower() not in ("http", "https") or not parts.hostname
                or parts.username is not None or parts.password is not None
                or len(value) > 2048
                or any((ch.isspace() or ord(ch) < 32 or ch in _URL_FORBIDDEN_CHARS) for ch in value)):
            detail = [{"field": "target_value", "message": "必须为 http/https URL，且不能包含空白、控制字符或 shell 元字符"}]
    elif target_type == "session":
        if not SESSION_RE.match(value):
            detail = [{"field": "target_value", "message": "会话标识仅允许字母、数字与 _ . : @ / -，且不超过 1024 字符"}]
    elif target_type in ("host", "asset"):
        try:
            ipaddress.ip_address(value.strip())
        except ValueError:
            if not HOSTNAME_RE.match(value):
                detail = [{"field": "target_value", "message": "必须为合法 IP、主机名或资产标识"}]
    if detail:
        raise ValidationAppError("target_value 格式非法", details=detail)


# ---------------------------------------------------------------------------
# Confirmation token helpers
# ---------------------------------------------------------------------------
def _extract_token_str(token_source: Any) -> str | None:
    if token_source is None:
        return None
    if isinstance(token_source, str):
        return token_source.strip() or None
    try:
        headers = token_source.headers
        value = headers.get("x-confirm-token")
    except Exception:
        value = None
    if not value:
        state = getattr(token_source, "state", None)
        value = getattr(state, "confirm_token", None) if state is not None else None
    return str(value).strip() if value else None


def _token_source(confirm_token: Any, request: Any) -> Any:
    """Prefer the X-Confirm-Token header (from request); fall back to a body token."""
    if request is not None:
        try:
            if request.headers.get("x-confirm-token"):
                return request
        except Exception:
            pass
    if confirm_token:
        return confirm_token
    return request


def _confirm_error(reason: str, message: str, status_code: int = 428) -> AppError:
    return AppError(status_code, "CONFIRMATION_REQUIRED", message, details={"reason": reason})


def _host_confirm_action(action_type: str) -> str:
    return "host.isolate" if action_type == "isolate_host" else "host.restore"


def _confirm_candidates(target_value: str, target_asset_id: int | None) -> list[str]:
    candidates = [target_value]
    if target_asset_id is not None and str(target_asset_id) != str(target_value):
        candidates.append(str(target_asset_id))
    return candidates


def _peek_confirm_token(db: Session, token_source: Any, action: str, candidates: list[str], user: Any) -> None:
    """Validate a confirmation token WITHOUT consuming it (for pending-approval creation)."""
    token = _extract_token_str(token_source)
    if not token:
        raise _confirm_error("missing", "缺少确认令牌（X-Confirm-Token）")
    if len(token) < 16 or len(token) > 256 or any(ch.isspace() for ch in token):
        raise _confirm_error("invalid", "确认令牌格式无效")
    row = db.scalar(select(ConfirmationToken).where(ConfirmationToken.token_hash == hash_confirm_token(token)))
    if row is None:
        raise _confirm_error("invalid", "确认令牌无效")
    if row.used_at is not None:
        raise _confirm_error("used", "确认令牌已使用")
    expires = ensure_utc(row.expires_at)
    if expires is not None and expires <= utcnow():
        raise _confirm_error("expired", "确认令牌已过期，请重新获取")
    uid = _user_id(user)
    if row.action != action or row.target not in candidates or (
        row.issued_to is not None and uid is not None and row.issued_to != uid
    ):
        raise _confirm_error("mismatch", "确认令牌与当前操作不匹配", status_code=422)


def _consume_confirm_token(db: Session, token_source: Any, action: str, candidates: list[str], user: Any) -> None:
    token = _extract_token_str(token_source)
    chosen = candidates[0]
    if token:
        row = db.scalar(select(ConfirmationToken).where(ConfirmationToken.token_hash == hash_confirm_token(token)))
        if row is not None and row.target in candidates:
            chosen = row.target
    require_confirm_token(db, token_source, action, chosen, user=user)


def _validate_host_token(db: Session, token_source: Any, action_type: str, target_value: str,
                         target_asset_id: int | None, user: Any, *, consume: bool) -> None:
    action = _host_confirm_action(action_type)
    candidates = _confirm_candidates(target_value, target_asset_id)
    if consume:
        _consume_confirm_token(db, token_source, action, candidates, user)
    else:
        _peek_confirm_token(db, token_source, action, candidates, user)


# ---------------------------------------------------------------------------
# Action creation / execution
# ---------------------------------------------------------------------------
def generate_action_uid(db: Session) -> str:
    for _ in range(20):
        uid = "RSP-" + utcnow().strftime("%Y%m%d") + "-" + uuid.uuid4().hex[:6].upper()
        if db.scalar(select(ResponseAction.id).where(ResponseAction.action_uid == uid)) is None:
            return uid
    return "RSP-" + uuid.uuid4().hex[:16].upper()  # pragma: no cover


def _publish_action(db: Session, action: ResponseAction) -> None:
    publish_after_commit(
        db, "response.updated",
        {
            "id": action.id, "action_uid": action.action_uid, "action_type": action.action_type,
            "target_value": action.target_value, "status": action.status,
            "is_simulated": bool(action.is_simulated), "dry_run": bool(action.dry_run),
        },
    )


def _next_attempt(db: Session, action_id: int) -> int:
    current = db.scalar(select(func.max(ResponseActionLog.attempt)).where(ResponseActionLog.action_id == action_id))
    return int(current or 0) + 1


def _add_log(db: Session, action: ResponseAction, *, status: str, is_simulated: bool,
             request: dict[str, Any] | None = None, response: dict[str, Any] | None = None,
             error: str | None = None, duration_ms: float | None = None) -> ResponseActionLog:
    log = ResponseActionLog(
        action_id=action.id, attempt=_next_attempt(db, action.id), status=status,
        is_simulated=bool(is_simulated), request=request or {}, response=response or {},
        error=(error or None), duration_ms=duration_ms, created_at=utcnow(),
    )
    db.add(log)
    db.flush()
    return log


def _resolve_action_device(db: Session, action: ResponseAction) -> FirewallDevice | None:
    if action.firewall_device_id is None:
        return None
    return db.get(FirewallDevice, action.firewall_device_id)


def create_action(db: Session, *, action_type: Any, target_value: Any = None, target_asset_id: Any = None,
                  target_type: Any = None, firewall_device_id: Any = None, policy_id: Any = None,
                  incident_id: Any = None, alert_id: Any = None, parameters: Any = None,
                  dry_run: bool | None = None, reason: str | None = None, confirm_token: Any = None,
                  request: Any = None, user: Any = None, policy_mode: str | None = None,
                  rollback_of_id: int | None = None, skip_token_check: bool = False,
                  max_retries: int = 3) -> ResponseAction:
    # -- action type / target type
    if action_type not in ALL_ACTIONS:
        raise ValidationAppError("action_type 非法", details=[{"field": "action_type", "message": f"必须为 {', '.join(ALL_ACTIONS)} 之一"}])
    mapped = TARGET_TYPE_BY_ACTION[action_type]
    if target_type not in (None, "") and target_type != mapped:
        raise ValidationAppError(
            "target_type 与 action_type 不匹配",
            details=[{"field": "target_type", "message": f"{action_type} 的 target_type 必须为 {mapped}"}],
        )
    # -- target asset resolution
    if target_asset_id is not None:
        try:
            target_asset_id = int(target_asset_id)
        except (TypeError, ValueError):
            raise ValidationAppError("target_asset_id 非法", details=[{"field": "target_asset_id", "message": "必须为整数"}])
    if target_value is None or (isinstance(target_value, str) and not target_value.strip()):
        if target_asset_id is None:
            raise ValidationAppError("target_value 必填", details=[{"field": "target_value", "message": "必须提供 target_value 或 target_asset_id"}])
        asset = db.get(Asset, target_asset_id)
        if asset is None or not asset.ip:
            raise ValidationAppError("目标资产不存在或缺少 IP", details=[{"field": "target_asset_id", "message": "资产不存在或无 IP"}])
        target_value = asset.ip
    if not isinstance(target_value, str):
        raise ValidationAppError("target_value 格式非法", details=[{"field": "target_value", "message": "必须为字符串"}])
    target_value = target_value.strip()
    if len(target_value) > 1024:
        raise ValidationAppError("target_value 过长", details=[{"field": "target_value", "message": "最长 1024 字符"}])
    validate_target(action_type, target_value, mapped)
    if target_asset_id is None and mapped in ("host", "asset"):
        asset = db.scalar(select(Asset).where(Asset.ip == target_value))
        if asset is not None:
            target_asset_id = asset.id
    # -- parameters
    if parameters is not None and not isinstance(parameters, dict):
        raise ValidationAppError("parameters 必须为对象", details=[{"field": "parameters", "message": "必须为 JSON 对象"}])
    params: dict[str, Any] = dict(parameters or {})
    if reason:
        params.setdefault("reason", str(reason)[:500])
    if dry_run is not None and not isinstance(dry_run, bool):
        raise ValidationAppError("dry_run 必须为布尔值", details=[{"field": "dry_run", "message": "必须为 true/false"}])
    dry_run = bool(dry_run)

    # -- device / policy
    policy: ResponsePolicy | None = None
    device: FirewallDevice | None = None
    if policy_id is not None:
        try:
            policy_id = int(policy_id)
        except (TypeError, ValueError):
            raise ValidationAppError("policy_id 非法", details=[{"field": "policy_id", "message": "必须为整数"}])
        policy = db.get(ResponsePolicy, policy_id)
        if policy is None:
            raise ValidationAppError("响应策略不存在", details=[{"field": "policy_id", "message": "策略不存在"}])
    if firewall_device_id is not None:
        try:
            firewall_device_id = int(firewall_device_id)
        except (TypeError, ValueError):
            raise ValidationAppError("firewall_device_id 非法", details=[{"field": "firewall_device_id", "message": "必须为整数"}])
        device = db.get(FirewallDevice, firewall_device_id)
        if device is None:
            raise ValidationAppError("响应设备不存在", details=[{"field": "firewall_device_id", "message": "设备不存在"}])
        if not device.enabled:
            raise ValidationAppError("响应设备已停用", details=[{"field": "firewall_device_id", "message": "设备已停用"}])
    elif policy is not None:
        if policy.device_id is None:
            raise ValidationAppError("策略未绑定响应设备", details=[{"field": "policy_id", "message": "策略未绑定设备"}])
        device = db.get(FirewallDevice, policy.device_id)
        if device is None:
            raise ValidationAppError("策略绑定的响应设备不存在", details=[{"field": "policy_id", "message": "设备不存在"}])
        if not device.enabled:
            raise ValidationAppError("策略绑定的响应设备已停用", details=[{"field": "policy_id", "message": "设备已停用"}])
        firewall_device_id = device.id
    else:
        raise ValidationAppError(
            "firewall_device_id 与 policy_id 至少提供其一",
            details=[{"field": "firewall_device_id", "message": "需指定响应设备或策略"}],
        )
    if policy_mode is None and policy is not None:
        policy_mode = policy.mode

    # -- self protection
    _guard_protected(db, action_type, mapped, target_value)

    # -- host ops gating + confirm token
    host_action = action_type in HOST_ACTIONS
    if host_action:
        if not host_ops_runtime_enabled(db):
            raise host_ops_error()

    # -- simulation & approval decision
    require_approval = bool(get_setting(db, "response.require_approval", True))
    host_enabled = host_ops_runtime_enabled(db)
    if dry_run:
        is_simulated = True
    elif host_action and host_enabled:
        is_simulated = not (_host_is_linux() and device is not None and not device.is_simulated)
    else:
        is_simulated = bool(device.is_simulated) if device is not None else True
    if dry_run:
        approval_needed = False
    elif not is_simulated:
        approval_needed = True
    elif policy_mode == "approval":
        approval_needed = True
    else:
        approval_needed = require_approval

    if host_action and not skip_token_check:
        _validate_host_token(db, _token_source(confirm_token, request), action_type,
                             target_value, target_asset_id, user, consume=not approval_needed)

    now = utcnow()
    action = ResponseAction(
        action_uid=generate_action_uid(db),
        action_type=action_type, target_type=mapped, target_value=target_value,
        target_asset_id=target_asset_id, firewall_device_id=device.id if device is not None else firewall_device_id,
        incident_id=incident_id, alert_id=alert_id, policy_id=policy.id if policy is not None else policy_id,
        status="pending_approval" if approval_needed else "pending",
        approval_status="pending" if approval_needed else "not_required",
        is_simulated=bool(is_simulated), dry_run=bool(dry_run), parameters=params, result={},
        retry_count=0, max_retries=int(max_retries), rollback_of_id=rollback_of_id,
        requested_by=_user_id(user),
        requested_by_name=_username(user) or ("系统自动" if user is None else None),
        created_at=now, updated_at=now,
    )
    db.add(action)
    db.flush()
    write_audit(
        db, request=request, user=user, action="response.action.create",
        resource_type="response_action", resource_id=action.id,
        actor_type="system" if user is None else "user",
        username=None if user is not None else "system",
        detail={"action_uid": action.action_uid, "action_type": action.action_type,
                "target_type": action.target_type, "target_value": action.target_value,
                "status": action.status, "is_simulated": action.is_simulated,
                "dry_run": action.dry_run, "device_id": action.firewall_device_id,
                "policy_id": action.policy_id, "alert_id": action.alert_id,
                "incident_id": action.incident_id, "rollback_of_id": action.rollback_of_id},
    )
    _publish_action(db, action)
    if approval_needed:
        return action
    execute_action(db, action, request=request, user=user)
    return action


def execute_action(db: Session, action: ResponseAction, *, request: Any = None, user: Any = None) -> ResponseAction:
    device = _resolve_action_device(db, action)
    simulated = bool(action.is_simulated or action.dry_run)
    if not simulated:
        if not live_runtime_enabled(db):
            raise live_error()
        if action.action_type in HOST_ACTIONS and not host_ops_runtime_enabled(db):
            raise host_ops_error()
    now = utcnow()
    action.status = "running"
    action.started_at = now
    action.finished_at = None
    action.error_message = None
    action.updated_at = now
    db.flush()

    device_problem: str | None = None
    if device is None:
        device_problem = "响应设备不存在"
    elif not device.enabled:
        device_problem = "响应设备已停用"
    elif not simulated and device.is_simulated:
        device_problem = "响应设备当前为模拟模式，无法实时执行"

    actor_type = "system" if user is None else "user"

    if device_problem is not None:
        result = {"ok": False, "simulated": simulated, "executed": False, "error": device_problem,
                  "action_type": action.action_type, "target": action.target_value}
        action.result = result
        action.status = "failed"
        action.error_message = device_problem
        action.finished_at = utcnow()
        action.updated_at = utcnow()
        _add_log(db, action, status="failed", is_simulated=simulated,
                 request={"action_type": action.action_type, "target": action.target_value},
                 response={"error": device_problem}, error=device_problem, duration_ms=0)
        db.flush()
        write_audit(db, request=request, user=user, action="response.action.execute",
                    resource_type="response_action", resource_id=action.id, outcome="failure",
                    actor_type=actor_type, username=None if user is not None else "system",
                    detail={"action_uid": action.action_uid, "error": device_problem, "simulated": simulated})
        _publish_action(db, action)
        return action

    adapter = build_adapter(device, force_simulated=simulated)
    started = time.perf_counter()
    try:
        raw = adapter.execute(action.action_type, action.target_type, action.target_value, action.parameters or {})
        if not isinstance(raw, dict):
            raw = {"ok": False, "error": "适配器返回格式非法"}
    except AdapterError as exc:
        raw = {"ok": False, "error": exc.message, "request": exc.request,
               "status_code": exc.status_code, "attempts": list(getattr(exc, "attempts", []) or [])}
    except Exception as exc:  # pragma: no cover - defensive
        logger.exception("adapter execution crashed")
        raw = {"ok": False, "error": f"适配器执行异常: {exc}"}
    duration_ms = round((time.perf_counter() - started) * 1000, 1)
    ok = bool(raw.get("ok"))
    attempts = raw.get("attempts") if isinstance(raw.get("attempts"), list) else []
    vendor = getattr(device, "vendor", "generic")
    adapter_type = getattr(device, "adapter_type", "mock")
    finish = utcnow()

    if simulated:
        message = raw.get("message") or "模拟执行成功（未下发到真实设备）"
        result: dict[str, Any] = {
            "simulated": True, "executed": False, "vendor": vendor, "adapter_type": adapter_type,
            "action_type": action.action_type, "target": action.target_value, "message": message,
        }
        if raw.get("would_request") is not None:
            result["would_request"] = raw["would_request"]
        if action.dry_run:
            result["dry_run"] = True
        if not ok:
            result["error"] = raw.get("error") or "模拟执行失败"
        log_request = {"action_type": action.action_type, "target": action.target_value, "dry_run": bool(action.dry_run)}
        log_response = {"simulated": True, "executed": False, "message": message}
        if raw.get("would_request") is not None:
            log_response["would_request"] = raw["would_request"]
        log_status = "simulated" if ok else "failed"
        error_message = None if ok else str(raw.get("error") or "模拟执行失败")[:1000]
    else:
        text = str(raw.get("response") or "")[:MAX_RESPONSE_CHARS]
        status_code = raw.get("status_code")
        if ok:
            result = {
                "ok": True, "simulated": False, "executed": True, "vendor": vendor,
                "adapter_type": adapter_type, "action_type": action.action_type,
                "target": action.target_value, "status_code": status_code,
                "response": text, "message": "已下发到真实设备", "attempts": attempts,
            }
            log_status = "success"
            error_message = None
        else:
            error_message = str(raw.get("error") or f"设备返回失败（HTTP {status_code}）")[:1000]
            result = {
                "ok": False, "simulated": False, "executed": False, "vendor": vendor,
                "adapter_type": adapter_type, "action_type": action.action_type,
                "target": action.target_value, "status_code": status_code, "attempts": attempts,
                "response": text, "error": error_message,
            }
            log_status = "failed"
        log_request = raw.get("request") if isinstance(raw.get("request"), dict) else {}
        log_response = {"status_code": status_code, "body": text, "attempts": attempts}

    action.result = result
    action.status = "success" if ok else "failed"
    action.error_message = error_message
    action.finished_at = finish
    action.updated_at = finish
    _add_log(db, action, status=log_status, is_simulated=simulated,
             request=log_request, response=log_response, error=error_message, duration_ms=duration_ms)
    db.flush()
    write_audit(
        db, request=request, user=user, action="response.action.execute",
        resource_type="response_action", resource_id=action.id,
        outcome="success" if ok else "failure", actor_type=actor_type,
        username=None if user is not None else "system",
        detail={"action_uid": action.action_uid, "action_type": action.action_type,
                "target": action.target_value, "simulated": simulated, "dry_run": bool(action.dry_run),
                "duration_ms": duration_ms, "error": error_message, "attempts": len(attempts)},
    )
    _publish_action(db, action)
    if ok and action.rollback_of_id:
        orig = db.get(ResponseAction, action.rollback_of_id)
        if orig is not None and orig.status == "success":
            orig.status = "rolled_back"
            orig.updated_at = finish
            db.flush()
            write_audit(
                db, request=request, user=user, action="response.action.rolled_back",
                resource_type="response_action", resource_id=orig.id, actor_type=actor_type,
                username=None if user is not None else "system",
                detail={"action_uid": orig.action_uid, "rollback_action_id": action.id},
            )
            _publish_action(db, orig)
    return action


def approve_action(db: Session, action: ResponseAction, *, request: Any, user: Any,
                   note: str | None = None, confirm_token: Any = None) -> ResponseAction:
    if action.status != "pending_approval":
        raise AppError(409, "CONFLICT", "仅待审批动作可执行审批", details={"reason": "not_pending_approval", "status": action.status})
    if note is not None and (not isinstance(note, str) or len(note) > 1000):
        raise ValidationAppError("note 非法", details=[{"field": "note", "message": "最长 1000 字符"}])
    if action.action_type in HOST_ACTIONS:
        if not host_ops_runtime_enabled(db):
            raise host_ops_error()
        _validate_host_token(db, _token_source(confirm_token, request), action.action_type,
                             action.target_value, action.target_asset_id, user, consume=True)
    now = utcnow()
    action.approval_status = "approved"
    action.approved_by = _user_id(user)
    action.approved_by_name = _username(user)
    action.approved_at = now
    action.status = "running"
    action.updated_at = now
    if note:
        params = dict(action.parameters or {})
        params["approval_note"] = note
        action.parameters = params
    db.flush()
    execute_action(db, action, request=request, user=user)
    write_audit(db, request=request, user=user, action="response.action.approve",
                resource_type="response_action", resource_id=action.id,
                detail={"action_uid": action.action_uid, "status": action.status,
                        "approval_status": action.approval_status, "note": note})
    return action


def reject_action(db: Session, action: ResponseAction, *, request: Any, user: Any,
                  reason: str | None = None) -> ResponseAction:
    if action.status != "pending_approval":
        raise AppError(409, "CONFLICT", "仅待审批动作可拒绝", details={"reason": "not_pending_approval", "status": action.status})
    if reason is not None and (not isinstance(reason, str) or len(reason) > 500):
        raise ValidationAppError("reason 非法", details=[{"field": "reason", "message": "最长 500 字符"}])
    now = utcnow()
    message = (reason or "审批被拒绝").strip()[:1000] or "审批被拒绝"
    action.status = "rejected"
    action.approval_status = "rejected"
    action.error_message = message
    action.approved_by = _user_id(user)
    action.approved_by_name = _username(user)
    action.approved_at = now
    action.finished_at = now
    action.updated_at = now
    _add_log(db, action, status="skipped", is_simulated=bool(action.is_simulated),
             request={"action_type": action.action_type, "target": action.target_value},
             response={"reason": "rejected", "note": reason or ""}, error=message, duration_ms=0)
    db.flush()
    write_audit(db, request=request, user=user, action="response.action.reject",
                resource_type="response_action", resource_id=action.id,
                outcome="success", detail={"action_uid": action.action_uid, "reason": message})
    _publish_action(db, action)
    return action


def cancel_action(db: Session, action: ResponseAction, *, request: Any, user: Any) -> ResponseAction:
    if action.status not in ("pending_approval", "pending"):
        raise AppError(409, "CONFLICT", "当前状态的动作不可取消", details={"reason": "not_cancellable", "status": action.status})
    role = effective_role(request, user)
    if role != "admin" and action.requested_by != _user_id(user):
        raise ForbiddenError("只有申请人或管理员可以取消动作", details={"reason": "not_requester"})
    now = utcnow()
    message = f"由 {_username(user) or '用户'} 取消"
    action.status = "cancelled"
    action.error_message = message
    action.finished_at = now
    action.updated_at = now
    _add_log(db, action, status="skipped", is_simulated=bool(action.is_simulated),
             request={"action_type": action.action_type, "target": action.target_value},
             response={"reason": "cancelled"}, error=message, duration_ms=0)
    db.flush()
    write_audit(db, request=request, user=user, action="response.action.cancel",
                resource_type="response_action", resource_id=action.id,
                detail={"action_uid": action.action_uid})
    _publish_action(db, action)
    return action


def retry_action(db: Session, action: ResponseAction, *, request: Any, user: Any,
                 confirm_token: Any = None) -> ResponseAction:
    if action.status != "failed":
        raise AppError(409, "CONFLICT", "仅失败的动作可以重试", details={"reason": "not_retryable", "status": action.status})
    if action.retry_count >= action.max_retries:
        raise AppError(409, "CONFLICT", "已达到最大重试次数", details={"reason": "max_retries_exceeded", "retry_count": action.retry_count, "max_retries": action.max_retries})
    role = effective_role(request, user)
    live = not bool(action.is_simulated)
    if live:
        if role != "admin":
            raise ForbiddenError("实时动作重试需要管理员权限", details={"reason": "admin_required"})
        if action.approval_status != "approved":
            raise AppError(409, "CONFLICT", "实时动作尚未审批通过，无法重试", details={"reason": "not_approved"})
        if action.action_type in HOST_ACTIONS:
            if not host_ops_runtime_enabled(db):
                raise host_ops_error()
            _validate_host_token(db, _token_source(confirm_token, request), action.action_type,
                                 action.target_value, action.target_asset_id, user, consume=True)
    action.retry_count = int(action.retry_count or 0) + 1
    action.error_message = None
    action.updated_at = utcnow()
    db.flush()
    write_audit(db, request=request, user=user, action="response.action.retry",
                resource_type="response_action", resource_id=action.id,
                detail={"action_uid": action.action_uid, "retry_count": action.retry_count,
                        "simulated": bool(action.is_simulated)})
    execute_action(db, action, request=request, user=user)
    return action


def rollback_action(db: Session, action: ResponseAction, *, request: Any, user: Any) -> ResponseAction:
    reverse = REVERSE_ACTIONS.get(action.action_type)
    if not reverse:
        raise AppError(409, "CONFLICT", "该动作类型不可回滚", details={"reason": "not_reversible", "action_type": action.action_type})
    role = effective_role(request, user)
    if not action.is_simulated and role != "admin":
        raise ForbiddenError("实时动作回滚需要管理员权限", details={"reason": "admin_required"})
    if action.status == "rolled_back":
        raise AppError(409, "CONFLICT", "动作已被回滚", details={"reason": "already_rolled_back"})
    existing = db.scalar(
        select(ResponseAction.id).where(
            ResponseAction.rollback_of_id == action.id, ResponseAction.status == "success"
        )
    )
    if existing is not None:
        raise AppError(409, "CONFLICT", "动作已有成功的回滚补偿", details={"reason": "already_rolled_back", "rollback_action_id": int(existing)})
    if action.status != "success":
        raise AppError(409, "CONFLICT", "仅成功状态的动作可回滚", details={"reason": "invalid_status", "status": action.status})
    if reverse in HOST_ACTIONS and not host_ops_runtime_enabled(db):
        raise host_ops_error()
    comp = create_action(
        db, action_type=reverse, target_value=action.target_value, target_asset_id=action.target_asset_id,
        target_type=action.target_type, firewall_device_id=action.firewall_device_id,
        incident_id=action.incident_id, alert_id=action.alert_id, policy_id=None,
        parameters=dict(action.parameters or {}), dry_run=bool(action.dry_run),
        request=request, user=user, rollback_of_id=action.id, skip_token_check=True,
        max_retries=int(action.max_retries or 3),
    )
    write_audit(db, request=request, user=user, action="response.action.rollback",
                resource_type="response_action", resource_id=action.id,
                detail={"action_uid": action.action_uid, "compensation_id": comp.id,
                        "compensation_status": comp.status, "compensation_type": comp.action_type})
    return comp


# ---------------------------------------------------------------------------
# Policy-driven automatic response
# ---------------------------------------------------------------------------
def alert_record(alert: Alert) -> dict[str, Any]:
    return {
        "severity": alert.severity,
        "alert_type": alert.alert_type,
        "source": alert.source,
        "engine": alert.engine,
        "src_ip": alert.src_ip,
        "dst_ip": alert.dst_ip,
        "dst_port": alert.dst_port,
        "protocol": alert.protocol,
        "kill_chain_phase": alert.kill_chain_phase,
        "mitre_tactic": alert.mitre_tactic,
        "confidence": alert.confidence,
        "ioc_id": alert.ioc_id,
        "asset_id": alert.asset_id,
    }


def resolve_policy_target(db: Session, alert: Alert, action_type: str) -> tuple[str, int | None] | None:
    if action_type in ("block_ip", "unblock_ip"):
        value = (alert.src_ip or "").strip() or (alert.dst_ip or "").strip()
        return (value, None) if value else None
    if action_type in HOST_ACTIONS:
        if alert.asset_id is not None:
            asset = db.get(Asset, alert.asset_id)
            if asset is not None and asset.ip:
                return asset.ip, asset.id
        if alert.dst_ip:
            return alert.dst_ip.strip(), alert.asset_id
        return None
    evidence = alert.evidence if isinstance(alert.evidence, dict) else {}
    keys_by_type = {
        "domain": ("domain", "fqdn", "hostname"),
        "url": ("url", "uri", "request_url"),
        "session": ("session", "session_id", "flow_id"),
    }[TARGET_TYPE_BY_ACTION[action_type]]
    for key in keys_by_type:
        value = evidence.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip(), None
    return None


def process_alert_policies(db: Session, alert_id: int, event_type: str | None = None) -> list[ResponseAction]:
    """Evaluate enabled policies for an alert; first matching policy wins."""
    # Disabled/empty policy sets are a common steady state.  Probe only ids
    # (no ORM hydration and no alert read); if there is no enabled policy there
    # is no possible action for any alert.
    has_policy = db.scalar(
        select(ResponsePolicy.id)
        .where(ResponsePolicy.enabled.is_(True))
        .order_by(ResponsePolicy.priority.asc(), ResponsePolicy.id.asc())
        .limit(1)
    )
    if has_policy is None:
        return []
    alert = db.get(Alert, int(alert_id))
    if alert is None:
        return []
    if alert.status in ("resolved", "closed", "false_positive"):
        return []
    record = alert_record(alert)
    policies = db.scalars(
        select(ResponsePolicy).where(ResponsePolicy.enabled.is_(True))
        .order_by(ResponsePolicy.priority.asc(), ResponsePolicy.id.asc())
    ).all()
    created: list[ResponseAction] = []
    for policy in policies:
        if not eval_conditions(policy.conditions, record):
            continue
        existing = db.scalar(
            select(ResponseAction.id).where(
                ResponseAction.alert_id == alert.id, ResponseAction.policy_id == policy.id
            )
        )
        if existing is not None:
            break
        resolved = resolve_policy_target(db, alert, policy.action_type)
        if resolved is None:
            continue
        target_value, target_asset_id = resolved
        dry_run = bool(policy.dry_run or policy.mode == "dry_run")
        params = {"policy_id": policy.id, "policy_name": policy.name, "alert_uid": alert.alert_uid,
                  "event_type": event_type or "alert.created"}
        try:
            action = create_action(
                db, action_type=policy.action_type, target_value=target_value,
                target_asset_id=target_asset_id, policy_id=policy.id,
                firewall_device_id=policy.device_id, alert_id=alert.id, incident_id=alert.incident_id,
                parameters=params, dry_run=dry_run, user=None, policy_mode=policy.mode,
                skip_token_check=True,
            )
        except AppError as exc:
            write_audit(db, request=None, user=None, action="response.policy.skipped",
                        resource_type="response_policy", resource_id=policy.id,
                        actor_type="system", username="system", outcome="failure",
                        detail={"alert_id": alert.id, "policy": policy.name, "reason": exc.message,
                                "code": exc.code})
            if exc.code in ("HOST_OPS_DISABLED",):
                continue
            continue
        created.append(action)
        break
    return created


def handle_alert_event(event: dict[str, Any]) -> None:
    try:
        etype = str(event.get("type") or "")
        if etype not in ("alert.created", "alert.updated"):
            return
        data = event.get("data") or {}
        alert_id = data.get("id") or data.get("alert_id")
        if alert_id is None:
            return
        with session_scope() as db:
            process_alert_policies(db, int(alert_id), event_type=etype)
    except Exception:  # pragma: no cover - background safety
        logger.exception("auto response handler failed")


# ---------------------------------------------------------------------------
# Startup hook (idempotent across repeated lifespan entries)
# ---------------------------------------------------------------------------
def install_hooks(app: Any) -> None:
    if getattr(app.state, "ndr_response_hooks_installed", False):
        return
    event_bus.subscribe("alert.created", handle_alert_event)
    event_bus.subscribe("alert.updated", handle_alert_event)
    app.state.ndr_response_hooks_installed = True
