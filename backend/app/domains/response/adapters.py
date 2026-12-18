"""Firewall adapter layer: simulated + live REST / Webhook / command template / SSH CLI / NETCONF.

Adapters never fabricate success for live devices: any connection error, HTTP
error or non-zero exit code is returned as ok=False with an error message.
"""
from __future__ import annotations

import base64
import json
import os
import shlex
import time
import uuid
import xml.etree.ElementTree as ET
from typing import Any
from urllib.parse import quote, urlsplit

import requests

from app.core import ValidationAppError
from app.core.outbound import check_outbound_url
from app.core.time import to_iso, utcnow
from .vendors import SUCCESS_CODES, default_adapter_type, default_command_templates, default_mapping, get_preset

MAX_RESPONSE_BYTES = 1024 * 1024
MAX_TEXT_CHARS = 2000
NETCONF_BASE_NS = "urn:ietf:params:netconf:base:1.0"
NETCONF_EOM = b"]]>]]>"
NETCONF_CLIENT_HELLO = (
    b'<?xml version="1.0" encoding="UTF-8"?><hello xmlns="' + NETCONF_BASE_NS.encode() + b'">'
    b'<capabilities><capability>' + NETCONF_BASE_NS.encode() + b'</capability></capabilities></hello>' + NETCONF_EOM
)


class AdapterError(Exception):
    """Adapter-level failure carrying optional request/response context."""

    def __init__(self, message: str, *, request: dict[str, Any] | None = None,
                 response: Any = None, status_code: int | None = None,
                 attempts: list[dict[str, Any]] | None = None):
        super().__init__(message)
        self.message = message
        self.request = request
        self.response = response
        self.status_code = status_code
        self.attempts = list(attempts or [])


class HttpResult:
    __slots__ = ("status_code", "text")

    def __init__(self, status_code: int, text: str):
        self.status_code = status_code
        self.text = text


def http_request(method: str, url: str, *, headers: dict[str, str] | None = None,
                 json_body: Any = None, data: str | None = None,
                 timeout: float = 10.0, verify: bool = True) -> HttpResult:
    """Perform one bounded HTTP request (module-level so tests can monkeypatch it).

    Send-time SSRF re-validation (T30 F-02) with DNS resolution; redirects are
    never followed.
    """
    check_outbound_url(url, allow_local=False, allow_private=False, field="url")
    resp = requests.request(
        method.upper(), url, headers=headers, json=json_body, data=data,
        timeout=timeout, verify=verify, allow_redirects=False, stream=True,
    )
    chunks: list[bytes] = []
    size = 0
    try:
        for chunk in resp.iter_content(8192):
            if not chunk:
                continue
            if isinstance(chunk, str):
                chunk = chunk.encode("utf-8", "replace")
            remaining = MAX_RESPONSE_BYTES - size
            if len(chunk) > remaining:
                chunks.append(chunk[:remaining])
                size = MAX_RESPONSE_BYTES
                break
            chunks.append(chunk)
            size += len(chunk)
    finally:
        resp.close()
    raw = b"".join(chunks)
    encoding = getattr(resp, "encoding", None) or "utf-8"
    try:
        text = raw.decode(encoding, errors="replace")
    except LookupError:
        text = raw.decode("utf-8", errors="replace")
    return HttpResult(resp.status_code, text)


_TMPL_RE = None


def _render_str(template: str, ctx: dict[str, Any], *, urlencode: bool = False,
                shell_quote: bool = False, xml_escape: bool = False) -> str:
    import re
    global _TMPL_RE
    if _TMPL_RE is None:
        _TMPL_RE = re.compile(r"\{\{\s*([a-zA-Z0-9_]+)\s*\}\}")

    def repl(match: Any) -> str:
        key = match.group(1)
        val = ctx.get(key, "")
        if val is None:
            val = ""
        s = str(val)
        if urlencode:
            return quote(s, safe="")
        if shell_quote:
            # T31 S-06: values interpolated into CLI command templates are
            # single-quoted for the remote shell; control characters are refused.
            if any(ord(ch) < 32 or ord(ch) == 127 for ch in s):
                raise AdapterError("命令模板参数包含控制字符，已拒绝渲染")
            return shlex.quote(s)
        if xml_escape:
            # Target values must never be able to close/open XML elements or attributes.
            if any(ord(ch) < 32 or ord(ch) == 127 for ch in s):
                raise AdapterError("NETCONF 模板参数包含控制字符，已拒绝渲染")
            return (s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
                    .replace('"', "&quot;").replace("'", "&apos;"))
        return s

    return _TMPL_RE.sub(repl, template)


def render_template(value: Any, ctx: dict[str, Any], *, urlencode: bool = False) -> Any:
    if isinstance(value, str):
        return _render_str(value, ctx, urlencode=urlencode)
    if isinstance(value, dict):
        return {k: render_template(v, ctx, urlencode=urlencode) for k, v in value.items()}
    if isinstance(value, list):
        return [render_template(v, ctx, urlencode=urlencode) for v in value]
    return value


def build_context(action_type: str, target_type: str, target: str,
                  parameters: dict[str, Any] | None = None, device: Any = None) -> dict[str, Any]:
    params = parameters or {}
    ctx: dict[str, Any] = {
        "action": action_type, "action_type": action_type,
        "target": target, "target_type": target_type,
        "device_name": getattr(device, "name", "") or "",
        "device_id": getattr(device, "id", "") or "",
        "ip": "", "domain": "", "url": "", "session": "", "host": "", "asset": "",
        "ttl": params.get("ttl", 3600),
    }
    if target_type == "ip":
        ctx["ip"] = target
    elif target_type == "domain":
        ctx["domain"] = target
    elif target_type == "url":
        ctx["url"] = target
    elif target_type == "session":
        ctx["session"] = target
    elif target_type == "host":
        ctx["host"] = target
    elif target_type == "asset":
        ctx["asset"] = target
    if params.get("ttl") is not None:
        ctx["ttl"] = params.get("ttl")
    return ctx


def _join_url(base_url: str, path: str) -> str:
    if not path:
        return base_url
    if path.startswith("http://") or path.startswith("https://"):
        return path
    return base_url.rstrip("/") + "/" + path.lstrip("/")


def _headers_for(device: Any, extra: dict[str, Any] | None = None) -> dict[str, str]:
    headers: dict[str, str] = {}
    api_key = getattr(device, "api_key", None)
    if api_key:
        headers["X-API-Key"] = str(api_key)
    username = getattr(device, "username", None)
    password = getattr(device, "password", None)
    if username and password:
        token = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
        headers.setdefault("Authorization", f"Basic {token}")
    headers["Accept"] = "application/json"
    if extra:
        for k, v in extra.items():
            headers[str(k)] = str(v)
    return headers


def _text_of(result: Any) -> str:
    text = getattr(result, "text", "")
    if text is None:
        text = ""
    if not isinstance(text, str):
        text = str(text)
    return text[:MAX_TEXT_CHARS]


_UNSET = object()
_FALSE_STRINGS = {"", "0", "false", "fail", "failed", "error", "no", "off", "none", "null"}


def _parse_json(text: Any) -> tuple[Any, bool]:
    if not isinstance(text, str) or not text.strip():
        return None, False
    try:
        return json.loads(text), True
    except Exception:
        return None, False


def _json_path(data: Any, path: Any) -> tuple[bool, Any]:
    """Resolve a dotted path (dict keys / list indexes) inside a JSON value."""
    if not path:
        return False, None
    cur = data
    for part in str(path).split("."):
        if isinstance(cur, dict):
            if part not in cur:
                return False, None
            cur = cur[part]
        elif isinstance(cur, list):
            try:
                idx = int(part)
            except (TypeError, ValueError):
                return False, None
            if idx < 0 or idx >= len(cur):
                return False, None
            cur = cur[idx]
        else:
            return False, None
    return True, cur


def _to_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        return value.strip().lower() not in _FALSE_STRINGS
    return bool(value)


def _coerce_equal(actual: Any, expected: Any) -> bool:
    if isinstance(actual, bool) or isinstance(expected, bool):
        if isinstance(actual, str) and actual.strip().lower() not in ("true", "false", "1", "0"):
            return False
        if isinstance(expected, str) and expected.strip().lower() not in ("true", "false", "1", "0"):
            return False
        return _to_bool(actual) == _to_bool(expected)
    if actual == expected:
        return True
    try:
        return float(str(actual).strip()) == float(str(expected).strip())
    except (TypeError, ValueError):
        return str(actual).strip().lower() == str(expected).strip().lower()


def _field_truthy(value: Any) -> bool:
    if value is None:
        return False
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        return value.strip().lower() not in _FALSE_STRINGS
    if isinstance(value, (list, dict)):
        return len(value) > 0
    return bool(value)


def evaluate_success(spec: Any, status_code: int, text: Any,
                     default_codes: list[int] | None = None) -> tuple[bool, str | None]:
    """Judge whether a device call succeeded without fabricating success.

    HTTP status must be in success_codes (or 2xx). When the mapping declares
    success_field, the JSON response must contain that field and (if
    success_value is given) match it; HTTP 200 alone is not accepted then.
    """
    spec = spec if isinstance(spec, dict) else {}
    codes = spec.get("success_codes")
    if codes is None:
        codes = default_codes if default_codes is not None else SUCCESS_CODES
    try:
        code_list = [int(c) for c in codes]
    except Exception:
        code_list = list(SUCCESS_CODES)
    http_ok = status_code in code_list or (200 <= status_code < 300)
    if not http_ok:
        return False, f"设备返回 HTTP {status_code}"
    field = spec.get("success_field")
    if field:
        data, parsed = _parse_json(text)
        if not parsed:
            return False, f"设备响应不是合法 JSON，无法读取成功判定字段 {field}（HTTP {status_code}），未确认设备执行成功"
        found, value = _json_path(data, field)
        if not found:
            return False, f"设备响应缺少成功判定字段 {field}（HTTP {status_code}），未确认设备执行成功"
        expected = spec.get("success_value", _UNSET)
        if expected is _UNSET or expected is None:
            ok = _field_truthy(value)
        else:
            ok = _coerce_equal(value, expected)
        if not ok:
            return False, f"设备返回业务失败（{field}={value!r}，HTTP {status_code}）"
    return True, None


def _extract_response_data(spec: Any, text: Any) -> tuple[bool, Any]:
    if not isinstance(spec, dict) or not spec.get("response_path"):
        return False, None
    data, parsed = _parse_json(text)
    if not parsed:
        return False, None
    return _json_path(data, spec["response_path"])


def _is_sensitive_header(name: Any) -> bool:
    low = str(name or "").strip().lower()
    if low in ("authorization", "proxy-authorization", "cookie", "set-cookie"):
        return True
    return any(tok in low for tok in ("token", "secret", "api-key", "api_key", "apikey", "password"))


def _safe_request_snapshot(method: str, url: str, headers: dict[str, str],
                           body: Any) -> dict[str, Any]:
    redacted = {key: ("***" if _is_sensitive_header(key) else value) for key, value in headers.items()}
    return {"method": method, "url": url, "headers": redacted, "body": body}


_DEFAULT_RETRY_STATUSES = (429, 502, 503, 504)


def _retry_policy(spec: Any) -> dict[str, Any]:
    """Bounded opt-in retry policy from an action template's `retry` object."""
    raw = spec.get("retry") if isinstance(spec, dict) else None
    if not isinstance(raw, dict):
        raw = {}
    def bounded(value: Any, default: int, low: int, high: int) -> int:
        try:
            return max(low, min(high, int(value)))
        except (TypeError, ValueError):
            return default
    statuses: list[int] = []
    raw_statuses = raw.get("retry_statuses")
    if isinstance(raw_statuses, list):
        for item in raw_statuses:
            try:
                code = int(item)
            except (TypeError, ValueError):
                continue
            if 100 <= code <= 599 and code not in statuses:
                statuses.append(code)
    if not statuses:
        statuses = list(_DEFAULT_RETRY_STATUSES)
    return {
        "max_attempts": bounded(raw.get("max_attempts", 1), 1, 1, 5),
        "backoff_ms": bounded(raw.get("backoff_ms", 0), 0, 0, 5000),
        "retry_statuses": statuses,
    }


def _retry_sleep(policy: dict[str, Any]) -> None:
    delay = int(policy.get("backoff_ms") or 0)
    if delay > 0:
        time.sleep(delay / 1000.0)


def _http_with_retry(spec: dict[str, Any], *, method: str, url: str,
                     headers: dict[str, str], json_body: Any, data: Any,
                     timeout: float, verify: bool, snapshot: dict[str, Any],
                     error_prefix: str) -> tuple[Any, int, str, bool, str | None, list[dict[str, Any]]]:
    """Send with bounded retries only for transport errors or explicit statuses.

    Business-level failures (HTTP 2xx with a failed success_field) are never
    retried. Every real send attempt is recorded, with no fabricated attempts.
    """
    policy = _retry_policy(spec)
    attempts: list[dict[str, Any]] = []
    for attempt_no in range(1, policy["max_attempts"] + 1):
        try:
            result = http_request(method, url, headers=headers, json_body=json_body,
                                  data=data, timeout=timeout, verify=verify)
        except Exception as exc:
            attempts.append({"attempt": attempt_no, "ok": False, "error": str(exc)[:500]})
            # SSRF/validation denials are deterministic and must never be retried.
            if attempt_no < policy["max_attempts"] and not isinstance(exc, ValidationAppError):
                _retry_sleep(policy)
                continue
            raise AdapterError(f"{error_prefix}: {exc}", request=snapshot, attempts=attempts) from exc
        status_code = int(getattr(result, "status_code", 0) or 0)
        text = _text_of(result)
        ok, reason = evaluate_success(spec, status_code, text)
        attempts.append({"attempt": attempt_no, "ok": ok, "status_code": status_code})
        if not ok and status_code in policy["retry_statuses"] and attempt_no < policy["max_attempts"]:
            _retry_sleep(policy)
            continue
        return result, status_code, text, ok, reason, attempts
    raise AdapterError(f"{error_prefix}: no attempt made", request=snapshot, attempts=attempts)


class BaseAdapter:
    adapter_type = "base"

    def __init__(self, device: Any):
        self.device = device

    @property
    def vendor(self) -> str:
        return getattr(self.device, "vendor", None) or "generic"

    def execute(self, action_type: str, target_type: str, target: str,
                parameters: dict[str, Any] | None = None) -> dict[str, Any]:
        raise NotImplementedError

    def test(self) -> dict[str, Any]:
        raise NotImplementedError


class SimulatedAdapter(BaseAdapter):
    """No network I/O at all; clearly marked as simulated."""

    adapter_type = "simulated"

    def _preview(self, action_type: str, target_type: str, target: str,
                 parameters: dict[str, Any] | None) -> dict[str, Any]:
        mapping = getattr(self.device, "field_mapping", None) or default_mapping(self.vendor)
        ctx = build_context(action_type, target_type, target, parameters, self.device)
        spec = mapping.get(action_type) or mapping.get("default")
        if isinstance(spec, dict):
            preview: dict[str, Any] = {"action": action_type, "target": target}
            method = spec.get("method")
            if method:
                preview["method"] = method
            if "path" in spec:
                preview["path"] = _render_str(str(spec["path"]), ctx, urlencode=True)
            if spec.get("body_template") is not None:
                preview["body"] = render_template(spec["body_template"], ctx)
            if spec.get("headers"):
                preview["headers"] = dict(spec["headers"])
            if spec.get("success_field"):
                preview["success_field"] = spec.get("success_field")
                if spec.get("success_value") is not None:
                    preview["success_value"] = spec.get("success_value")
            return preview
        for item in get_preset(self.vendor).get("unsupported_actions") or []:
            if item.get("action") == action_type:
                return {
                    "action": action_type, "target": target,
                    "adapter_type": default_adapter_type(self.vendor),
                    "supported": False, "note": item.get("reason") or "",
                }
        adapter_hint = self.adapter_type if self.adapter_type != "simulated" else default_adapter_type(self.vendor)
        return {"action": action_type, "target": target, "adapter_type": adapter_hint}

    def execute(self, action_type: str, target_type: str, target: str,
                parameters: dict[str, Any] | None = None) -> dict[str, Any]:
        return {
            "ok": True,
            "simulated": True,
            "executed": False,
            "vendor": self.vendor,
            "adapter_type": getattr(self.device, "adapter_type", "mock") or "mock",
            "action_type": action_type,
            "target": target,
            "target_type": target_type,
            "message": "模拟执行成功（未下发到真实设备）",
            "would_request": self._preview(action_type, target_type, target, parameters),
        }

    def test(self) -> dict[str, Any]:
        return {
            "ok": True, "status": "simulated", "simulated": True,
            "message": "模拟模式：未向真实设备发送网络请求（未验证真实连通性）",
        }


class RestAdapter(BaseAdapter):
    adapter_type = "rest"

    def _mapping(self) -> dict[str, Any]:
        mapping = getattr(self.device, "field_mapping", None)
        if isinstance(mapping, dict) and mapping:
            return mapping
        return default_mapping(self.vendor)

    def execute(self, action_type: str, target_type: str, target: str,
                parameters: dict[str, Any] | None = None) -> dict[str, Any]:
        base_url = (getattr(self.device, "base_url", None) or "").strip()
        if not base_url:
            raise AdapterError("REST 适配器缺少 base_url")
        mapping = self._mapping()
        spec = mapping.get(action_type)
        if not isinstance(spec, dict):
            for item in get_preset(self.vendor).get("unsupported_actions") or []:
                if item.get("action") == action_type:
                    raise AdapterError(f"厂商预设不支持动作 {action_type}：{item.get('reason') or ''}")
            raise AdapterError(f"设备字段映射缺少动作 {action_type} 的配置")
        ctx = build_context(action_type, target_type, target, parameters, self.device)
        method = str(spec.get("method", "POST")).upper()
        path = spec.get("path") or spec.get("url") or ""
        path = _render_str(str(path), ctx, urlencode=True)
        url = _join_url(base_url, path)
        headers = _headers_for(self.device, spec.get("headers") if isinstance(spec.get("headers"), dict) else None)
        body_obj = None
        data = None
        if spec.get("body_template") is not None:
            rendered = render_template(spec["body_template"], ctx)
            if isinstance(rendered, str):
                data = rendered
                headers.setdefault("Content-Type", "application/json")
            else:
                body_obj = rendered
                headers.setdefault("Content-Type", "application/json")
        if body_obj is None and data is None and method in ("POST", "PUT", "PATCH"):
            body_obj = {}
        snapshot = _safe_request_snapshot(method, url, headers, body_obj if body_obj is not None else data)
        timeout = float(getattr(self.device, "timeout_seconds", None) or 10.0)
        _result, status_code, text, ok, reason, attempts = _http_with_retry(
            spec, method=method, url=url, headers=headers, json_body=body_obj, data=data,
            timeout=timeout, verify=bool(getattr(self.device, "verify_tls", True)),
            snapshot=snapshot, error_prefix="请求设备失败",
        )
        out: dict[str, Any] = {
            "ok": ok, "status_code": status_code, "response": text,
            "request": snapshot, "attempts": attempts,
        }
        if not ok:
            out["error"] = reason or f"设备返回 HTTP {status_code}"
        found, data = _extract_response_data(spec, text)
        if found:
            out["response_data"] = data
        return out

    def test(self) -> dict[str, Any]:
        base_url = (getattr(self.device, "base_url", None) or "").strip()
        if not base_url:
            raise AdapterError("REST 适配器缺少 base_url")
        mapping = self._mapping()
        spec = mapping.get("test")
        timeout = float(getattr(self.device, "timeout_seconds", None) or 10.0)
        verify = bool(getattr(self.device, "verify_tls", True))
        body_obj = None
        data = None
        if isinstance(spec, dict):
            method = str(spec.get("method", "GET")).upper()
            path = _render_str(str(spec.get("path") or spec.get("url") or ""), {}, urlencode=True)
            url = _join_url(base_url, path)
            headers = _headers_for(self.device, spec.get("headers") if isinstance(spec.get("headers"), dict) else None)
            if spec.get("body_template") is not None:
                rendered = render_template(spec["body_template"], {})
                if isinstance(rendered, str):
                    data = rendered
                else:
                    body_obj = rendered
                headers.setdefault("Content-Type", "application/json")
        else:
            method = "GET"
            url = base_url
            headers = _headers_for(self.device)
        snapshot = _safe_request_snapshot(method, url, headers, body_obj if body_obj is not None else data)
        effective_spec = spec if isinstance(spec, dict) else {}
        _result, status_code, text, ok, reason, attempts = _http_with_retry(
            effective_spec, method=method, url=url, headers=headers, json_body=body_obj, data=data,
            timeout=timeout, verify=verify, snapshot=snapshot, error_prefix="连接设备失败",
        )
        out: dict[str, Any] = {
            "ok": ok, "status_code": status_code, "response": text, "request": snapshot, "attempts": attempts,
        }
        if not ok:
            out["error"] = reason or f"设备返回 HTTP {status_code}"
        return out


class WebhookAdapter(BaseAdapter):
    adapter_type = "webhook"

    def _mapping(self) -> dict[str, Any]:
        mapping = getattr(self.device, "field_mapping", None)
        if isinstance(mapping, dict) and mapping:
            return mapping
        return default_mapping(self.vendor)

    def _send_spec(self, spec: dict[str, Any], ctx: dict[str, Any]) -> dict[str, Any]:
        base_url = (getattr(self.device, "base_url", None) or "").strip()
        if not base_url:
            raise AdapterError("Webhook 适配器缺少 base_url")
        method = str(spec.get("method", "POST")).upper()
        url = base_url
        headers = _headers_for(self.device, spec.get("headers") if isinstance(spec.get("headers"), dict) else None)
        body_obj = None
        data = None
        if spec.get("body_template") is not None:
            rendered = render_template(spec["body_template"], ctx)
            if isinstance(rendered, str):
                data = rendered
            else:
                body_obj = rendered
        if body_obj is None and data is None:
            body_obj = {}
        headers.setdefault("Content-Type", "application/json")
        snapshot = _safe_request_snapshot(method, url, headers, body_obj if body_obj is not None else data)
        timeout = float(getattr(self.device, "timeout_seconds", None) or 10.0)
        _result, status_code, text, ok, reason, attempts = _http_with_retry(
            spec, method=method, url=url, headers=headers, json_body=body_obj, data=data,
            timeout=timeout, verify=bool(getattr(self.device, "verify_tls", True)),
            snapshot=snapshot, error_prefix="请求设备失败",
        )
        out: dict[str, Any] = {"ok": ok, "status_code": status_code, "response": text,
                               "request": snapshot, "attempts": attempts}
        if not ok:
            out["error"] = reason or f"设备返回 HTTP {status_code}"
        found, data_value = _extract_response_data(spec, text)
        if found:
            out["response_data"] = data_value
        return out

    def execute(self, action_type: str, target_type: str, target: str,
                parameters: dict[str, Any] | None = None) -> dict[str, Any]:
        mapping = self._mapping()
        spec = mapping.get(action_type) or mapping.get("default")
        if not isinstance(spec, dict):
            spec = {"method": "POST", "body_template": {"action": "{{action}}", "target": "{{target}}"}}
        ctx = build_context(action_type, target_type, target, parameters, self.device)
        return self._send_spec(spec, ctx)

    def test(self) -> dict[str, Any]:
        mapping = self._mapping()
        spec = mapping.get("test") or {"method": "POST", "body_template": {"action": "test", "source": "sulan-ndr"}}
        return self._send_spec(spec, build_context("test", "", "", None, self.device))


class CommandTemplateAdapter(BaseAdapter):
    adapter_type = "command_template"

    def _templates(self) -> dict[str, Any]:
        templates = getattr(self.device, "command_templates", None)
        if isinstance(templates, dict) and templates:
            return templates
        return default_command_templates(self.vendor, "command_template")

    def _run_steps(self, steps: list[dict[str, Any]], ctx: dict[str, Any]) -> dict[str, Any]:
        base_url = (getattr(self.device, "base_url", None) or "").strip()
        timeout = float(getattr(self.device, "timeout_seconds", None) or 10.0)
        verify = bool(getattr(self.device, "verify_tls", True))
        last: dict[str, Any] = {}
        for index, step in enumerate(steps):
            if not isinstance(step, dict):
                raise AdapterError(f"命令模板第 {index + 1} 步格式非法")
            if step.get("command") is not None or step.get("commands") is not None:
                raise AdapterError("命令模板适配器不支持 SSH 命令步骤，请改用 ssh_cli 适配器")
            method = str(step.get("method", "POST")).upper()
            raw_url = step.get("url") or step.get("path") or ""
            if not raw_url:
                raise AdapterError(f"命令模板第 {index + 1} 步缺少 url")
            raw_url = _render_str(str(raw_url), ctx, urlencode=True)
            url = _join_url(base_url, raw_url) if base_url or raw_url.startswith(("http://", "https://")) else raw_url
            headers = _headers_for(self.device, step.get("headers") if isinstance(step.get("headers"), dict) else None)
            body_obj = None
            data = None
            if step.get("body") is not None:
                rendered = render_template(step["body"], ctx)
                if isinstance(rendered, str):
                    try:
                        body_obj = json.loads(rendered)
                    except Exception:
                        data = rendered
                else:
                    body_obj = rendered
            headers.setdefault("Content-Type", "application/json")
            snapshot = _safe_request_snapshot(method, url, headers, body_obj if body_obj is not None else data)
            _result, status_code, text, ok, reason, attempts = _http_with_retry(
                step, method=method, url=url, headers=headers, json_body=body_obj, data=data,
                timeout=timeout, verify=verify, snapshot=snapshot,
                error_prefix=f"命令模板第 {index + 1} 步请求失败",
            )
            last = {"ok": ok, "status_code": status_code, "response": text,
                    "request": snapshot, "step": index + 1, "attempts": attempts}
            if not last["ok"]:
                last["error"] = f"第 {index + 1} 步{reason or ('返回 HTTP ' + str(status_code))}"
                found, data_value = _extract_response_data(step, text)
                if found:
                    last["response_data"] = data_value
                return last
            found, data_value = _extract_response_data(step, text)
            if found:
                last["response_data"] = data_value
        if not last:
            raise AdapterError("命令模板为空")
        return last

    def execute(self, action_type: str, target_type: str, target: str,
                parameters: dict[str, Any] | None = None) -> dict[str, Any]:
        templates = self._templates()
        tmpl = templates.get(action_type) or templates.get("default")
        if not isinstance(tmpl, dict):
            raise AdapterError(f"命令模板缺少动作 {action_type} 的步骤定义")
        steps = tmpl.get("steps")
        if not isinstance(steps, list) or not steps:
            raise AdapterError(f"命令模板动作 {action_type} 缺少 steps")
        ctx = build_context(action_type, target_type, target, parameters, self.device)
        return self._run_steps(steps, ctx)

    def test(self) -> dict[str, Any]:
        templates = self._templates()
        tmpl = templates.get("test") or templates.get("test_connection") or templates.get("ping")
        ctx = build_context("test", "", "", None, self.device)
        if isinstance(tmpl, dict) and isinstance(tmpl.get("steps"), list) and tmpl["steps"]:
            return self._run_steps(tmpl["steps"], ctx)
        base_url = (getattr(self.device, "base_url", None) or "").strip()
        if not base_url:
            raise AdapterError("命令模板适配器缺少 test 步骤或 base_url")
        try:
            result = http_request("GET", base_url, headers=_headers_for(self.device),
                                  timeout=float(getattr(self.device, "timeout_seconds", None) or 10.0),
                                  verify=bool(getattr(self.device, "verify_tls", True)))
        except Exception as exc:
            raise AdapterError(f"连接设备失败: {exc}") from exc
        status_code = int(getattr(result, "status_code", 0) or 0)
        text = _text_of(result)
        ok, reason = evaluate_success({}, status_code, text)
        out: dict[str, Any] = {"ok": ok, "status_code": status_code, "response": text}
        if not ok:
            out["error"] = reason or f"设备返回 HTTP {status_code}"
        return out


class SshCliAdapter(BaseAdapter):
    adapter_type = "ssh_cli"

    def _templates(self) -> dict[str, Any]:
        templates = getattr(self.device, "command_templates", None)
        if isinstance(templates, dict) and templates:
            return templates
        return default_command_templates(self.vendor, "ssh_cli")

    def _run(self, commands: list[str]) -> dict[str, Any]:
        try:
            import paramiko  # type: ignore
        except Exception as exc:  # pragma: no cover - paramiko is installed here
            raise AdapterError("paramiko 不可用，无法使用 SSH CLI 适配器") from exc
        host = (getattr(self.device, "host", None) or "").strip()
        if not host:
            raise AdapterError("SSH CLI 适配器缺少 host")
        port = int(getattr(self.device, "port", None) or 22)
        username = getattr(self.device, "username", None)
        if not username:
            raise AdapterError("SSH CLI 适配器缺少用户名")
        timeout = float(getattr(self.device, "timeout_seconds", None) or 10.0)
        client = paramiko.SSHClient()
        # T31 S-05: never trust unknown host keys. Load system / configured
        # known_hosts and reject any host whose key is missing or mismatched.
        try:
            client.load_system_host_keys()
        except Exception:
            pass
        known_hosts = os.environ.get("NDR_SSH_KNOWN_HOSTS", "").strip()
        if known_hosts:
            try:
                client.load_host_keys(os.path.expanduser(known_hosts))
            except Exception as exc:
                raise AdapterError(f"无法加载 SSH known_hosts: {known_hosts}") from exc
        client.set_missing_host_key_policy(paramiko.RejectPolicy())
        outputs: list[dict[str, Any]] = []
        try:
            client.connect(host, port=port, username=username, password=getattr(self.device, "password", None),
                           timeout=timeout, banner_timeout=timeout, auth_timeout=timeout,
                           allow_agent=False, look_for_keys=False)
            for cmd in commands:
                _stdin, stdout, stderr = client.exec_command(cmd, timeout=timeout)
                code = stdout.channel.recv_exit_status()
                out = (stdout.read() or b"").decode("utf-8", errors="replace")[:MAX_TEXT_CHARS]
                err = (stderr.read() or b"").decode("utf-8", errors="replace")[:MAX_TEXT_CHARS]
                outputs.append({"command": cmd, "exit_code": code, "stdout": out, "stderr": err})
                if code != 0:
                    last = outputs[-1]
                    return {
                        "ok": False, "status_code": code,
                        "response": (out + ("\n" + err if err else ""))[:MAX_TEXT_CHARS],
                        "error": f"命令执行失败（exit={code}）: {cmd}", "steps": outputs,
                    }
        except AdapterError:
            raise
        except Exception as exc:
            raise AdapterError(f"SSH 连接或执行失败: {exc}", request={"host": host, "port": port, "commands": commands}) from exc
        finally:
            try:
                client.close()
            except Exception:
                pass
        combined = "\n".join(o["stdout"] for o in outputs if o.get("stdout"))[:MAX_TEXT_CHARS]
        return {"ok": True, "status_code": 0, "response": combined, "steps": outputs}

    def execute(self, action_type: str, target_type: str, target: str,
                parameters: dict[str, Any] | None = None) -> dict[str, Any]:
        templates = self._templates()
        tmpl = templates.get(action_type) or templates.get("default")
        if not isinstance(tmpl, dict):
            raise AdapterError(f"SSH 命令模板缺少动作 {action_type}")
        commands = tmpl.get("commands")
        if isinstance(tmpl.get("command"), str):
            commands = [tmpl["command"]]
        if not isinstance(commands, list) or not commands:
            raise AdapterError(f"SSH 命令模板动作 {action_type} 缺少 commands")
        ctx = build_context(action_type, target_type, target, parameters, self.device)
        rendered = [_render_str(str(c), ctx, shell_quote=True) for c in commands]
        return self._run(rendered)

    def test(self) -> dict[str, Any]:
        templates = self._templates()
        tmpl = templates.get("test_connection") or templates.get("test")
        commands = ["echo sulan-ndr"]
        if isinstance(tmpl, dict):
            if isinstance(tmpl.get("commands"), list) and tmpl["commands"]:
                commands = [str(c) for c in tmpl["commands"]]
            elif isinstance(tmpl.get("command"), str):
                commands = [tmpl["command"]]
        return self._run(commands)


class NetconfAdapter(BaseAdapter):
    """NETCONF over SSH (RFC 6241, base:1.0 EOM framing) with operator RPC templates."""

    adapter_type = "netconf"

    def _templates(self) -> dict[str, Any]:
        templates = getattr(self.device, "command_templates", None)
        if isinstance(templates, dict) and templates:
            return templates
        return default_command_templates(self.vendor, "netconf")

    def _spec_for(self, action_type: str) -> dict[str, Any]:
        templates = self._templates()
        spec = templates.get(action_type) or templates.get("default")
        if not isinstance(spec, dict):
            raise AdapterError(f"NETCONF 模板缺少动作 {action_type}")
        return spec

    @staticmethod
    def _localname(tag: Any) -> str:
        return str(tag).rsplit("}", 1)[-1] if isinstance(tag, str) else ""

    @classmethod
    def _read_message(cls, channel: Any, timeout: float) -> bytes:
        buf = b""
        deadline = time.monotonic() + timeout
        while NETCONF_EOM not in buf:
            if channel.recv_ready():
                chunk = channel.recv(65536)
                if not chunk:
                    break
                buf += chunk
                if len(buf) > MAX_RESPONSE_BYTES + len(NETCONF_EOM):
                    raise AdapterError("NETCONF 响应超过大小限制")
                continue
            if channel.closed or channel.exit_status_ready():
                break
            if time.monotonic() > deadline:
                raise TimeoutError("等待 NETCONF 响应超时")
            time.sleep(0.01)
        if NETCONF_EOM not in buf:
            raise AdapterError("NETCONF 消息缺少 EOM 结束标记")
        message, _rest = buf.split(NETCONF_EOM, 1)
        return message

    @classmethod
    def _validate_server_hello(cls, raw: bytes) -> None:
        try:
            root = ET.fromstring(raw.decode("utf-8", errors="replace"))
        except ET.ParseError as exc:
            raise AdapterError(f"NETCONF 服务端 hello 不是合法 XML: {exc}") from exc
        if cls._localname(root.tag) != "hello":
            raise AdapterError("NETCONF 服务端首包不是 hello")
        capabilities = [(node.text or "").strip() for node in root.iter()
                        if cls._localname(node.tag) == "capability"]
        if NETCONF_BASE_NS not in capabilities:
            raise AdapterError("NETCONF 服务端未声明 base:1.0 能力")

    @classmethod
    def _parse_reply(cls, reply_text: str, message_id: str) -> None:
        try:
            root = ET.fromstring(reply_text)
        except ET.ParseError as exc:
            raise AdapterError(f"NETCONF rpc-reply 不是合法 XML: {exc}") from exc
        if cls._localname(root.tag) != "rpc-reply":
            raise AdapterError("NETCONF 响应不是 rpc-reply")
        if root.attrib.get("message-id") != message_id:
            raise AdapterError("NETCONF rpc-reply message-id 不匹配")
        summaries: list[str] = []
        for node in root.iter():
            if cls._localname(node.tag) != "rpc-error":
                continue
            fields: list[str] = []
            for child in list(node):
                key = cls._localname(child.tag)
                value = " ".join((child.text or "").split())[:500]
                if key and value:
                    fields.append(f"{key}={value}")
            summaries.append(", ".join(fields) if fields else "unknown rpc-error")
        if summaries:
            raise AdapterError(("NETCONF rpc-error: " + " | ".join(summaries[:5]))[:MAX_TEXT_CHARS])

    def _exchange(self, host: str, port: int, username: str, password: Any,
                  timeout: float, envelope: str) -> str:
        try:
            import paramiko  # type: ignore
        except Exception as exc:  # pragma: no cover - paramiko is installed here
            raise AdapterError("paramiko 不可用，无法使用 NETCONF 适配器") from exc
        client = paramiko.SSHClient()
        try:
            client.load_system_host_keys()
        except Exception:
            pass
        known_hosts = os.environ.get("NDR_SSH_KNOWN_HOSTS", "").strip()
        if known_hosts:
            try:
                client.load_host_keys(os.path.expanduser(known_hosts))
            except Exception as exc:
                raise AdapterError(f"无法加载 SSH known_hosts: {known_hosts}") from exc
        client.set_missing_host_key_policy(paramiko.RejectPolicy())
        channel = None
        try:
            client.connect(host, port=port, username=username, password=password,
                           timeout=timeout, banner_timeout=timeout, auth_timeout=timeout,
                           allow_agent=False, look_for_keys=False)
            transport = client.get_transport()
            if transport is None or not transport.is_active():
                raise AdapterError("SSH 传输未建立")
            channel = transport.open_session(timeout=timeout)
            channel.settimeout(timeout)
            channel.invoke_subsystem("netconf")
            channel.sendall(NETCONF_CLIENT_HELLO)
            hello = self._read_message(channel, timeout)
            self._validate_server_hello(hello)
            channel.sendall(envelope.encode("utf-8") + NETCONF_EOM)
            return self._read_message(channel, timeout).decode("utf-8", errors="replace")
        finally:
            try:
                if channel is not None:
                    channel.close()
            except Exception:
                pass
            try:
                client.close()
            except Exception:
                pass

    def _run_spec(self, spec: dict[str, Any], ctx: dict[str, Any]) -> dict[str, Any]:
        host = (getattr(self.device, "host", None) or "").strip()
        if not host:
            raise AdapterError("NETCONF 适配器缺少 host")
        try:
            port = int(getattr(self.device, "port", None) or 830)
        except (TypeError, ValueError):
            port = 830
        username = getattr(self.device, "username", None)
        if not username:
            raise AdapterError("NETCONF 适配器缺少用户名")
        timeout = float(getattr(self.device, "timeout_seconds", None) or 10.0)
        raw_rpc = spec.get("rpc")
        if not isinstance(raw_rpc, str) or not raw_rpc.strip():
            raise AdapterError("NETCONF 模板缺少 rpc")
        rpc_body = _render_str(raw_rpc, ctx, xml_escape=True).strip()
        message_id = f"sulan-{uuid.uuid4().hex}"
        envelope = (f'<rpc message-id="{message_id}" xmlns="{NETCONF_BASE_NS}">'
                    f"{rpc_body}</rpc>")
        request_info: dict[str, Any] = {
            "transport": "netconf", "host": host, "port": port,
            "subsystem": "netconf", "message_id": message_id, "rpc": rpc_body[:MAX_TEXT_CHARS],
        }
        policy = _retry_policy(spec)
        attempts: list[dict[str, Any]] = []
        for attempt_no in range(1, policy["max_attempts"] + 1):
            try:
                reply_text = self._exchange(host, port, str(username), getattr(self.device, "password", None),
                                            timeout, envelope)
            except Exception as exc:
                message = exc.message if isinstance(exc, AdapterError) else str(exc)
                attempts.append({"attempt": attempt_no, "ok": False, "error": message[:500]})
                if attempt_no < policy["max_attempts"]:
                    _retry_sleep(policy)
                    continue
                raise AdapterError(f"NETCONF 连接或执行失败: {message}", request=request_info,
                                   attempts=attempts) from exc
            out: dict[str, Any] = {
                "ok": True, "status_code": 0, "response": reply_text[:MAX_TEXT_CHARS],
                "request": request_info, "attempts": attempts,
            }
            try:
                self._parse_reply(reply_text, message_id)
            except AdapterError as exc:
                out["ok"] = False
                out["error"] = exc.message
            attempts.append({"attempt": attempt_no, "ok": bool(out["ok"]), "status_code": 0})
            return out
        raise AdapterError("NETCONF 连接或执行失败: no attempt made", request=request_info, attempts=attempts)

    def execute(self, action_type: str, target_type: str, target: str,
                parameters: dict[str, Any] | None = None) -> dict[str, Any]:
        spec = self._spec_for(action_type)
        ctx = build_context(action_type, target_type, target, parameters, self.device)
        return self._run_spec(spec, ctx)

    def test(self) -> dict[str, Any]:
        templates = self._templates()
        spec = templates.get("test") or templates.get("test_connection") or {"rpc": "<get/>"}
        if not isinstance(spec, dict):
            raise AdapterError("NETCONF test 模板格式非法")
        out = self._run_spec(spec, build_context("test", "", "", None, self.device))
        if out.get("ok"):
            out["message"] = "NETCONF 会话建立成功（SSH 子系统 netconf）"
        return out


_ADAPTERS: dict[str, type[BaseAdapter]] = {
    "mock": SimulatedAdapter,
    "simulated": SimulatedAdapter,
    "rest": RestAdapter,
    "webhook": WebhookAdapter,
    "command_template": CommandTemplateAdapter,
    "ssh_cli": SshCliAdapter,
    "netconf": NetconfAdapter,
}


def build_adapter(device: Any, *, force_simulated: bool = False) -> BaseAdapter:
    if force_simulated or getattr(device, "is_simulated", True) or getattr(device, "mode", "simulated") != "live":
        return SimulatedAdapter(device)
    adapter_type = getattr(device, "adapter_type", None) or default_adapter_type(getattr(device, "vendor", "generic"))
    cls = _ADAPTERS.get(adapter_type, RestAdapter)
    return cls(device)


def test_device_connection(device: Any) -> dict[str, Any]:
    """Run a connectivity check (simulated devices never touch the network)."""
    started = time.perf_counter()
    simulated = bool(getattr(device, "is_simulated", True) or getattr(device, "mode", "simulated") != "live")
    adapter = build_adapter(device)
    out: dict[str, Any] = {
        "ok": False, "status": "failed", "mode": "simulated" if simulated else "live",
        "message": "", "latency_ms": 0, "simulated": simulated, "checked_at": to_iso(utcnow()),
    }
    try:
        res = adapter.test()
    except AdapterError as exc:
        out["message"] = exc.message
        out["error"] = exc.message
    except Exception as exc:  # pragma: no cover - defensive
        out["message"] = f"测试异常: {exc}"
    else:
        out["simulated"] = bool(res.get("simulated", simulated))
        if res.get("ok"):
            out["ok"] = True
            out["status"] = "simulated" if out["simulated"] else "ok"
            out["message"] = res.get("message") or ("模拟模式：未向真实设备发送网络请求" if out["simulated"]
                                                    else f"连接成功（HTTP {res.get('status_code', 200)}）")
        else:
            out["message"] = res.get("error") or "设备连接测试失败"
        if res.get("status_code") is not None:
            out["status_code"] = res.get("status_code")
        if res.get("response"):
            out["response"] = str(res.get("response"))[:500]
    out["latency_ms"] = int((time.perf_counter() - started) * 1000)
    return out


def sanitize_url_for_log(url: str) -> str:
    """Drop credentials/query from a URL before logging."""
    try:
        parts = urlsplit(url)
        host = parts.hostname or ""
        return f"{parts.scheme}://{host}{parts.path}"
    except Exception:  # pragma: no cover
        return ""
