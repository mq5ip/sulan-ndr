"""Built-in firewall vendor presets (config-driven; mappings are editable templates).

Every preset is a *template*: paths, field names and CLI commands are examples
that operators adjust to match their appliance firmware. Nothing here ever
talks to a real device on its own — devices default to simulated mode.

T37: the six domestic vendors (H3C, Huawei, DBAPPSecurity, Hillstone, Sangfor,
Qianxin) ship REST templates with per-vendor paths, request headers, body
templates and an explicit success-judgement field (JSON "code" == 0). These
templates are NOT vendor-certified: firmware versions differ, so every preset
exposes capability metadata (supported / unsupported actions, response check,
preset version, verified_on_device=False) and can be overridden per device via
field_mapping / command_templates.
"""
from __future__ import annotations

import json
from typing import Any

from app.models.enums import FirewallVendor, ResponseActionType

ALL_ACTIONS: tuple[str, ...] = tuple(ResponseActionType.ALL)
SUCCESS_CODES = [200, 201, 202, 204]
PRESET_VERSION = "2026.12"
PRESET_DISCLAIMER = (
    "内置预设为按常见北向接口风格整理的可编辑模板，非厂商官方认证；"
    "不同型号/固件版本的接口路径、鉴权方式、字段名与返回码可能不同，"
    "启用 live 前请在目标设备上测试并调整 field_mapping / command_templates。"
)

_UNSUPPORTED_SESSION_REASON = (
    "常见防火墙北向接口按 IP/域名/URL/主机维度下发黑名单，不提供按会话 ID 阻断；"
    "如需支持请自定义 field_mapping / command_templates 或改用通用预设。"
)
_UNSUPPORTED_DEFAULT_REASON = "当前适配器预设未包含该动作的模板，可通过 field_mapping / command_templates 自定义。"

_SIX_VENDORS: tuple[str, ...] = (
    FirewallVendor.HUAWEI_USG,
    FirewallVendor.SANGFOR_AF,
    FirewallVendor.QIANXIN,
    FirewallVendor.HILLSTONE,
    FirewallVendor.H3C,
    FirewallVendor.DBAPPSECURITY,
)

_SIX_RESPONSE_CHECK: dict[str, Any] = {
    "mode": "success_field",
    "field": "code",
    "value": 0,
    "fallback": "http_status",
    "success_codes": list(SUCCESS_CODES),
}

# Honest, machine-readable verification states.  A preset is never upgraded to
# real_device_verified by unit tests, local protocol stubs or simulation.
VERIFICATION_STATUS_LABELS: dict[str, str] = {
    "real_device_verified": "真实设备验证",
    "protocol_level_only": "仅协议级验证（本机回环桩，非真机）",
    "template_only": "仅模板模拟",
    "unverified": "未验证",
}
VERIFICATION_STATUS_DESCRIPTIONS: dict[str, str] = {
    "real_device_verified": "已有授权的真实厂商设备上封禁/解封闭环证据。当前无厂商预设达到该状态。",
    "protocol_level_only": "已在本机回环 HTTP 协议桩验证厂商默认 REST/Webhook 模板的渲染、业务成功判定、封禁/解封与审计闭环；不是厂商设备、官方 API 或固件兼容性认证。",
    "template_only": "仅有可编辑模板及模拟演练，未与厂商设备或本机回环协议桩验证。",
    "unverified": "未做任何验证。",
}
_PROTOCOL_EVIDENCE_REF = "tests/domains/test_response_firewall_matrix.py::test_default_preset_http_protocol_loops"
_TEMPLATE_EVIDENCE_REF = "tests/domains/test_response_vendors_6.py"

def _field(name: str, label: str, ftype: str, required: bool = False, placeholder: str | None = None, help: str | None = None) -> dict[str, Any]:
    return {
        "name": name, "label": label, "type": ftype, "required": required,
        "placeholder": placeholder, "help": help,
    }


BASE_URL_FIELD = _field("base_url", "管理地址（Base URL）", "string", False, "https://10.0.0.1", "REST/Webhook/命令模板适配器使用；live 模式必填")
HOST_FIELD = _field("host", "SSH 主机", "string", False, "10.0.0.1", "SSH CLI 适配器使用")
PORT_FIELD = _field("port", "端口", "number", False, "443", "默认端口见厂商预设")
USERNAME_FIELD = _field("username", "用户名", "string", False, "admin")
PASSWORD_FIELD = _field("password", "密码", "password", False, None, "仅保存加密/不回显")
API_KEY_FIELD = _field("api_key", "API Key", "password", False, None, "以 X-API-Key 头发送；不回显")
TLS_FIELD = _field("verify_tls", "校验 TLS 证书", "bool", False, None, "自签证书环境可关闭")

_REST_FIELDS = [BASE_URL_FIELD, USERNAME_FIELD, PASSWORD_FIELD, API_KEY_FIELD, TLS_FIELD]
_WEBHOOK_FIELDS = [BASE_URL_FIELD, API_KEY_FIELD, TLS_FIELD]
_SSH_FIELDS = [HOST_FIELD, PORT_FIELD, USERNAME_FIELD, PASSWORD_FIELD]


def _rest_mapping(prefix: str) -> dict[str, Any]:
    """Legacy generic REST mapping (kept for topsec / nsfocus / dptech)."""
    p = prefix.rstrip("/")
    return {
        "test": {"method": "GET", "path": p + "/status", "success_codes": SUCCESS_CODES},
        "block_ip": {
            "method": "POST", "path": p + "/blacklist/ip",
            "body_template": {"ip": "{{ip}}", "action": "block", "rule": "sulan-ndr-{{ip}}", "ttl": "{{ttl}}"},
            "success_codes": SUCCESS_CODES,
        },
        "unblock_ip": {"method": "DELETE", "path": p + "/blacklist/ip/{{ip}}", "success_codes": [*SUCCESS_CODES, 404]},
        "block_domain": {
            "method": "POST", "path": p + "/blacklist/domain",
            "body_template": {"domain": "{{domain}}", "action": "block", "rule": "sulan-ndr-{{domain}}"},
            "success_codes": SUCCESS_CODES,
        },
        "unblock_domain": {"method": "DELETE", "path": p + "/blacklist/domain/{{domain}}", "success_codes": [*SUCCESS_CODES, 404]},
        "block_url": {
            "method": "POST", "path": p + "/blacklist/url",
            "body_template": {"url": "{{url}}", "action": "block", "rule": "sulan-ndr-{{url}}"},
            "success_codes": SUCCESS_CODES,
        },
        "unblock_url": {
            "method": "POST", "path": p + "/blacklist/url/remove",
            "body_template": {"url": "{{url}}", "action": "unblock"},
            "success_codes": SUCCESS_CODES,
        },
        "block_session": {
            "method": "POST", "path": p + "/session/block",
            "body_template": {"session": "{{session}}", "action": "block"},
            "success_codes": SUCCESS_CODES,
        },
        "isolate_host": {
            "method": "POST", "path": p + "/host/isolate",
            "body_template": {"host": "{{host}}", "action": "isolate"},
            "success_codes": SUCCESS_CODES,
        },
        "restore_host": {
            "method": "POST", "path": p + "/host/restore",
            "body_template": {"host": "{{host}}", "action": "restore"},
            "success_codes": SUCCESS_CODES,
        },
    }


def _webhook_mapping() -> dict[str, Any]:
    return {
        "default": {
            "method": "POST",
            "body_template": {
                "action": "{{action}}", "target_type": "{{target_type}}", "target": "{{target}}",
                "rule": "sulan-ndr-{{target}}", "device": "{{device_name}}", "source": "sulan-ndr",
            },
            "success_codes": SUCCESS_CODES,
        },
        "test": {"method": "POST", "body_template": {"action": "test", "source": "sulan-ndr"}, "success_codes": SUCCESS_CODES},
    }


# ---------------------------------------------------------------------------
# T37: per-vendor REST templates for the six domestic vendors
# ---------------------------------------------------------------------------
_SIX_API: dict[str, dict[str, str]] = {
    FirewallVendor.HUAWEI_USG: {
        "prefix": "/restconf/data/huawei-usg",
        "test_path": "/status",
        "unblock": "delete",
        "intro": "华为 USG（USG6000/USG9000 系列）北向 RESTCONF 风格联动模板：POST/GET 以响应 JSON code=0 判定成功，DELETE 解封以 2xx/404 判定成功。",
    },
    FirewallVendor.SANGFOR_AF: {
        "prefix": "/api/v1/af",
        "test_path": "/status",
        "unblock": "post_remove",
        "intro": "深信服 NGAF/AF 北向 REST 风格联动模板：封禁与解封（POST /blacklist/<dim>/remove）均以响应 JSON code=0 判定成功。",
    },
    FirewallVendor.QIANXIN: {
        "prefix": "/api/v1/qianxin",
        "test_path": "/status",
        "unblock": "delete",
        "intro": "奇安信网神防火墙北向 REST 风格联动模板：POST/GET 以响应 JSON code=0 判定成功，DELETE 解封以 2xx/404 判定成功。",
    },
    FirewallVendor.HILLSTONE: {
        "prefix": "/rest/api/v1/hillstone",
        "test_path": "/status",
        "unblock": "delete",
        "intro": "山石网科 Hillstone 防火墙 REST API 风格联动模板：POST/GET 以响应 JSON code=0 判定成功，DELETE 解封以 2xx/404 判定成功。",
    },
    FirewallVendor.H3C: {
        "prefix": "/api/v1/h3c",
        "test_path": "/status",
        "unblock": "delete",
        "intro": "华三 H3C SecPath 防火墙北向 REST 风格联动模板：POST/GET 以响应 JSON code=0 判定成功，DELETE 解封以 2xx/404 判定成功。",
    },
    FirewallVendor.DBAPPSECURITY: {
        "prefix": "/api/v1/dbappsecurity",
        "test_path": "/status",
        "unblock": "post_remove",
        "intro": "安恒信息·明御防火墙北向 REST 风格联动模板：封禁与解封（POST /blacklist/<dim>/remove）均以响应 JSON code=0 判定成功。",
    },
}


def _six_spec(
    method: str,
    path: str,
    *,
    body: dict[str, Any] | None = None,
    codes: list[int] | None = None,
    success_field: str | None = None,
    success_value: Any = None,
) -> dict[str, Any]:
    spec: dict[str, Any] = {
        "method": method,
        "path": path,
        "headers": {"X-NDR-Integration": "sulan-ndr"},
    }
    if body is not None:
        spec["body_template"] = body
    if codes is not None:
        spec["success_codes"] = list(codes)
    if success_field is not None:
        spec["success_field"] = success_field
        if success_value is not None:
            spec["success_value"] = success_value
    return spec


def _six_vendor_mapping(vendor: str) -> dict[str, Any]:
    cfg = _SIX_API[vendor]
    p = cfg["prefix"].rstrip("/")
    unblock_style = cfg["unblock"]
    ok = {"success_field": "code", "success_value": 0}
    delete_codes = [*SUCCESS_CODES, 404]

    def post(path: str, body: dict[str, Any]) -> dict[str, Any]:
        return _six_spec("POST", p + path, body=body, **ok)

    def unblock(action_path: str, delete_path: str, key: str) -> dict[str, Any]:
        if unblock_style == "delete":
            return _six_spec("DELETE", p + delete_path, codes=delete_codes)
        return post(action_path, {key: "{{" + key + "}}", "action": "unblock", "source": "sulan-ndr"})

    mapping: dict[str, Any] = {}
    mapping["test"] = _six_spec("GET", p + cfg.get("test_path", "/status"), **ok)
    mapping["block_ip"] = post("/blacklist/ip", {
        "ip": "{{ip}}", "action": "block", "rule": "sulan-ndr-{{ip}}",
        "ttl": "{{ttl}}", "source": "sulan-ndr",
    })
    mapping["unblock_ip"] = unblock("/blacklist/ip/remove", "/blacklist/ip/{{ip}}", "ip")
    mapping["block_domain"] = post("/blacklist/domain", {
        "domain": "{{domain}}", "action": "block", "rule": "sulan-ndr-{{domain}}", "source": "sulan-ndr",
    })
    mapping["unblock_domain"] = unblock("/blacklist/domain/remove", "/blacklist/domain/{{domain}}", "domain")
    mapping["block_url"] = post("/blacklist/url", {
        "url": "{{url}}", "action": "block", "rule": "sulan-ndr-{{url}}", "source": "sulan-ndr",
    })
    mapping["unblock_url"] = unblock("/blacklist/url/remove", "/blacklist/url/{{url}}", "url")
    mapping["isolate_host"] = post("/host/isolate", {
        "host": "{{host}}", "action": "isolate", "source": "sulan-ndr",
    })
    mapping["restore_host"] = post("/host/restore", {
        "host": "{{host}}", "action": "restore", "source": "sulan-ndr",
    })
    return mapping


def _six_notes(vendor: str) -> str:
    intro = _SIX_API[vendor]["intro"]
    return (
        intro + " " + PRESET_DISCLAIMER
        + " 不支持动作：block_session（" + _UNSUPPORTED_SESSION_REASON + "）"
        + " isolate_host / restore_host 模板依赖设备固件的终端隔离接口或联动策略，若不支持请改用 block_ip / unblock_ip。"
    )


def _steps_from_mapping(mapping: dict[str, Any]) -> dict[str, Any]:
    """Derive command_template steps (HTTP) from a REST field mapping."""
    templates: dict[str, Any] = {}
    for action, spec in mapping.items():
        if not isinstance(spec, dict):
            continue
        step: dict[str, Any] = {"method": spec.get("method", "POST")}
        if "path" in spec:
            step["url"] = spec["path"]
        elif "url" in spec:
            step["url"] = spec["url"]
        else:
            continue
        if spec.get("headers"):
            step["headers"] = spec["headers"]
        if spec.get("body_template") is not None:
            body = spec["body_template"]
            step["body"] = body if isinstance(body, str) else json.dumps(body, ensure_ascii=False)
        if spec.get("success_codes") is not None:
            step["success_codes"] = spec["success_codes"]
        if spec.get("success_field") is not None:
            step["success_field"] = spec["success_field"]
            if spec.get("success_value") is not None:
                step["success_value"] = spec["success_value"]
        if spec.get("response_path") is not None:
            step["response_path"] = spec["response_path"]
        templates[action] = {"steps": [step]}
    return templates


def _ssh_templates(begin: str, end: str) -> dict[str, Any]:
    def cmds(*lines: str) -> dict[str, Any]:
        return {"commands": [begin, *lines, end]}

    return {
        "test_connection": {"commands": ["echo sulan-ndr"]},
        "block_ip": cmds("blacklist ip {{ip}}"),
        "unblock_ip": cmds("no blacklist ip {{ip}}"),
        "block_domain": cmds("blacklist domain {{domain}}"),
        "unblock_domain": cmds("no blacklist domain {{domain}}"),
        "block_url": cmds("blacklist url {{url}}"),
        "unblock_url": cmds("no blacklist url {{url}}"),
        "block_session": cmds("block session {{session}}"),
        "isolate_host": cmds("isolate host {{host}}"),
        "restore_host": cmds("no isolate host {{host}}"),
    }


def _derive_supported_actions(mapping: dict[str, Any]) -> list[str]:
    found = [a for a in ALL_ACTIONS if a in mapping]
    if found:
        return found
    if isinstance(mapping.get("default"), dict):
        return list(ALL_ACTIONS)
    return []


def _normalize_unsupported(items: list[Any] | None) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    for item in items or []:
        if isinstance(item, dict) and item.get("action"):
            out.append({"action": str(item["action"]), "reason": str(item.get("reason") or _UNSUPPORTED_DEFAULT_REASON)})
        elif isinstance(item, str):
            out.append({"action": item, "reason": _UNSUPPORTED_DEFAULT_REASON})
    return out


def _derive_response_check(mapping: dict[str, Any]) -> dict[str, Any]:
    for key in ("test", "block_ip", "default"):
        spec = mapping.get(key)
        if isinstance(spec, dict) and spec.get("success_field"):
            return {
                "mode": "success_field",
                "field": spec.get("success_field"),
                "value": spec.get("success_value"),
                "fallback": "http_status",
                "success_codes": list(SUCCESS_CODES),
            }
    return {"mode": "http_status", "success_codes": list(SUCCESS_CODES)}


def _netconf_templates() -> dict[str, Any]:
    """Standard NETCONF probe only; write templates are deliberately operator-editable."""
    return {"test": {"rpc": "<get/>", "retry": {"max_attempts": 2, "backoff_ms": 200}}}


def _preset(
    vendor: str,
    display_name: str,
    adapter_type: str,
    notes: str,
    default_port: int,
    config_fields: list[dict[str, Any]],
    mapping: dict[str, Any] | None = None,
    ssh_begin: str = "configure terminal",
    ssh_end: str = "end",
    *,
    supported_actions: list[str] | None = None,
    unsupported_actions: list[Any] | None = None,
    response_check: dict[str, Any] | None = None,
    docs_url: str | None = None,
    verified_on_device: bool = False,
    verification_status: str | None = None,
) -> dict[str, Any]:
    mapping = mapping or {}
    supported = list(supported_actions) if supported_actions is not None else _derive_supported_actions(mapping)
    unsupported = _normalize_unsupported(unsupported_actions)
    declared = {u["action"] for u in unsupported} | set(supported)
    for action in ALL_ACTIONS:
        if action not in declared:
            unsupported.append({"action": action, "reason": _UNSUPPORTED_DEFAULT_REASON})
    rc = dict(response_check) if response_check is not None else _derive_response_check(mapping)
    if verification_status is None:
        verification_status = "protocol_level_only"
    if verification_status not in VERIFICATION_STATUS_LABELS:
        raise ValueError(f"unknown verification status: {verification_status}")
    if verified_on_device and verification_status != "real_device_verified":
        raise ValueError("verified_on_device requires verification_status=real_device_verified")
    evidence_ref = None
    if verification_status == "protocol_level_only":
        evidence_ref = _PROTOCOL_EVIDENCE_REF
    elif verification_status == "template_only":
        evidence_ref = _TEMPLATE_EVIDENCE_REF
    verification = {
        "status": verification_status,
        "label": VERIFICATION_STATUS_LABELS[verification_status],
        "description": VERIFICATION_STATUS_DESCRIPTIONS[verification_status],
        "verified_on_device": bool(verified_on_device),
        "evidence_ref": evidence_ref,
    }
    preset: dict[str, Any] = {
        "vendor": vendor,
        "display_name": display_name,
        "adapter_type": adapter_type,
        "live_supported": True,
        "notes": notes,
        "default_port": default_port,
        "config_fields": config_fields,
        "field_mapping": mapping,
        "command_templates": _steps_from_mapping(mapping) if mapping else {},
        "ssh_templates": _ssh_templates(ssh_begin, ssh_end),
        "netconf_templates": _netconf_templates(),
        "supported_actions": supported,
        "unsupported_actions": unsupported,
        "preset_version": PRESET_VERSION,
        "verified_on_device": verified_on_device,
        "verification_status": verification_status,
        "verification": verification,
        "docs_url": docs_url,
        "response_check": rc,
    }
    preset["capabilities"] = {
        "adapter_type": adapter_type,
        "live_supported": True,
        "supported_actions": list(supported),
        "unsupported_actions": [dict(u) for u in unsupported],
        "preset_version": PRESET_VERSION,
        "verified_on_device": verified_on_device,
        "verification_status": verification_status,
        "verification": dict(verification),
        "simulation_default": True,
        "auth_fields": [f["name"] for f in config_fields],
        "response_check": dict(rc),
        "docs_url": docs_url,
    }
    return preset


VENDOR_PRESETS: dict[str, dict[str, Any]] = {
    FirewallVendor.HUAWEI_USG: _preset(
        FirewallVendor.HUAWEI_USG, "华为 USG", "rest",
        _six_notes(FirewallVendor.HUAWEI_USG),
        443, _REST_FIELDS, _six_vendor_mapping(FirewallVendor.HUAWEI_USG), "system-view", "quit",
        unsupported_actions=[{"action": "block_session", "reason": _UNSUPPORTED_SESSION_REASON}],
        response_check=_SIX_RESPONSE_CHECK,
    ),
    FirewallVendor.SANGFOR_AF: _preset(
        FirewallVendor.SANGFOR_AF, "深信服 NGAF/AF", "rest",
        _six_notes(FirewallVendor.SANGFOR_AF),
        443, _REST_FIELDS, _six_vendor_mapping(FirewallVendor.SANGFOR_AF),
        unsupported_actions=[{"action": "block_session", "reason": _UNSUPPORTED_SESSION_REASON}],
        response_check=_SIX_RESPONSE_CHECK,
    ),
    FirewallVendor.QIANXIN: _preset(
        FirewallVendor.QIANXIN, "奇安信网神", "rest",
        _six_notes(FirewallVendor.QIANXIN),
        443, _REST_FIELDS, _six_vendor_mapping(FirewallVendor.QIANXIN),
        unsupported_actions=[{"action": "block_session", "reason": _UNSUPPORTED_SESSION_REASON}],
        response_check=_SIX_RESPONSE_CHECK,
    ),
    FirewallVendor.HILLSTONE: _preset(
        FirewallVendor.HILLSTONE, "山石网科 Hillstone", "rest",
        _six_notes(FirewallVendor.HILLSTONE),
        443, _REST_FIELDS, _six_vendor_mapping(FirewallVendor.HILLSTONE),
        unsupported_actions=[{"action": "block_session", "reason": _UNSUPPORTED_SESSION_REASON}],
        response_check=_SIX_RESPONSE_CHECK,
    ),
    FirewallVendor.TOPSEC: _preset(
        FirewallVendor.TOPSEC, "天融信", "rest",
        "天融信防火墙联动接口示例。",
        443, _REST_FIELDS, _rest_mapping("/api/v1/topsec"),
    ),
    FirewallVendor.VENUSTECH: _preset(
        FirewallVendor.VENUSTECH, "启明星辰", "webhook",
        "启明星辰 Webhook 联动：POST JSON {action, target_type, target}。",
        443, _WEBHOOK_FIELDS, _webhook_mapping(),
    ),
    FirewallVendor.NSFOCUS: _preset(
        FirewallVendor.NSFOCUS, "绿盟", "rest",
        "绿盟 NSFOCUS 联动接口示例。",
        443, _REST_FIELDS, _rest_mapping("/api/v1/nsfocus"),
    ),
    FirewallVendor.H3C: _preset(
        FirewallVendor.H3C, "华三 H3C SecPath", "rest",
        _six_notes(FirewallVendor.H3C),
        443, _REST_FIELDS, _six_vendor_mapping(FirewallVendor.H3C),
        unsupported_actions=[{"action": "block_session", "reason": _UNSUPPORTED_SESSION_REASON}],
        response_check=_SIX_RESPONSE_CHECK,
    ),
    FirewallVendor.DPTECH: _preset(
        FirewallVendor.DPTECH, "迪普科技", "rest",
        "迪普科技防火墙联动接口示例。",
        443, _REST_FIELDS, _rest_mapping("/api/v1/dptech"),
    ),
    FirewallVendor.DBAPPSECURITY: _preset(
        FirewallVendor.DBAPPSECURITY, "安恒信息·明御防火墙", "rest",
        _six_notes(FirewallVendor.DBAPPSECURITY),
        443, _REST_FIELDS, _six_vendor_mapping(FirewallVendor.DBAPPSECURITY),
        unsupported_actions=[{"action": "block_session", "reason": _UNSUPPORTED_SESSION_REASON}],
        response_check=_SIX_RESPONSE_CHECK,
    ),
    FirewallVendor.GENERIC: _preset(
        FirewallVendor.GENERIC, "通用 REST/模板适配", "webhook",
        "通用 Webhook/REST 联动设备，字段映射与命令模板完全由配置驱动。",
        443, _WEBHOOK_FIELDS, _webhook_mapping(),
    ),
}

VENDOR_ORDER: tuple[str, ...] = tuple(v.value for v in FirewallVendor) if hasattr(FirewallVendor, "__members__") else FirewallVendor.ALL

_FALLBACK_PRESET = VENDOR_PRESETS[FirewallVendor.GENERIC]


def get_preset(vendor: str) -> dict[str, Any]:
    return VENDOR_PRESETS.get(vendor) or _FALLBACK_PRESET


def _deep_copy(value: Any) -> Any:
    return json.loads(json.dumps(value, ensure_ascii=False))


def public_vendor(vendor: str) -> dict[str, Any]:
    preset = get_preset(vendor)
    return {
        "vendor": preset["vendor"],
        "display_name": preset["display_name"],
        "adapter_type": preset["adapter_type"],
        "live_supported": bool(preset["live_supported"]),
        "notes": preset["notes"],
        "default_port": preset["default_port"],
        "config_fields": [dict(f) for f in preset["config_fields"]],
        "supported_actions": list(preset.get("supported_actions") or []),
        "unsupported_actions": [dict(u) for u in (preset.get("unsupported_actions") or [])],
        "preset_version": preset.get("preset_version") or PRESET_VERSION,
        "verified_on_device": bool(preset.get("verified_on_device", False)),
        "verification_status": preset.get("verification_status") or "unverified",
        "verification": _deep_copy(preset.get("verification") or {}),
        "docs_url": preset.get("docs_url"),
        "capabilities": _deep_copy(preset.get("capabilities") or {}),
        "response_check": _deep_copy(preset.get("response_check") or {}),
        "field_mapping": _deep_copy(preset.get("field_mapping") or {}),
        "command_templates": _deep_copy(preset.get("command_templates") or {}),
        "netconf_templates": _deep_copy(preset.get("netconf_templates") or {}),
    }


def list_vendors() -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for vendor in FirewallVendor.ALL:
        out.append(public_vendor(vendor))
    return out


def get_capabilities(vendor: str) -> dict[str, Any]:
    return _deep_copy(get_preset(vendor).get("capabilities") or {})


def supported_actions(vendor: str) -> list[str]:
    return list(get_preset(vendor).get("supported_actions") or [])


def unsupported_actions(vendor: str) -> list[dict[str, str]]:
    return [dict(u) for u in (get_preset(vendor).get("unsupported_actions") or [])]


def default_mapping(vendor: str) -> dict[str, Any]:
    return _deep_copy(get_preset(vendor).get("field_mapping") or {})


def default_command_templates(vendor: str, adapter_type: str) -> dict[str, Any]:
    preset = get_preset(vendor)
    if adapter_type == "ssh_cli":
        return _deep_copy(preset.get("ssh_templates") or {})
    if adapter_type == "netconf":
        return _deep_copy(preset.get("netconf_templates") or {})
    return _deep_copy(preset.get("command_templates") or {})


def verification_matrix() -> dict[str, Any]:
    """Per-vendor truth table; local protocol tests never count as device verification."""
    counts = {key: 0 for key in VERIFICATION_STATUS_LABELS}
    items: list[dict[str, Any]] = []
    for vendor in VENDOR_ORDER:
        preset = get_preset(vendor)
        status = preset.get("verification_status") or "unverified"
        counts[status] = counts.get(status, 0) + 1
        items.append({
            "vendor": vendor,
            "display_name": preset["display_name"],
            "adapter_type": preset["adapter_type"],
            "verification_status": status,
            "status_label": VERIFICATION_STATUS_LABELS[status],
            "verified_on_device": bool(preset.get("verified_on_device", False)),
            "supported_actions": list(preset.get("supported_actions") or []),
            "evidence_ref": (preset.get("verification") or {}).get("evidence_ref"),
            "scope": VERIFICATION_STATUS_DESCRIPTIONS[status],
            "docs_url": preset.get("docs_url"),
        })
    return {
        "preset_version": PRESET_VERSION,
        "disclaimer": PRESET_DISCLAIMER,
        "total": len(items),
        "counts": counts,
        "real_device_verified_count": counts["real_device_verified"],
        "status_labels": dict(VERIFICATION_STATUS_LABELS),
        "items": items,
    }


def default_adapter_type(vendor: str) -> str:
    return get_preset(vendor)["adapter_type"]
