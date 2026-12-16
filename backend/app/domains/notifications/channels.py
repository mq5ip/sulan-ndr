"""Notification channel config validation, masking and outbound senders.

Supported channel types: wecom, feishu, dingtalk, webhook, email.
Every outbound HTTP request goes through the module-level http_request
function so tests can monkeypatch it (or point a channel at a local test
server).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import logging
import smtplib
import time
from dataclasses import dataclass, field
from email.message import EmailMessage
from typing import Any
from urllib.parse import quote, urlsplit

from app.core import ValidationAppError

logger = logging.getLogger("ndr.notifications")

CHANNEL_TYPES = ("wecom", "feishu", "dingtalk", "webhook", "email")
DEFAULT_EVENTS = ["alert.created", "incident.created"]
DEFAULT_MIN_SEVERITY = "high"
MAX_HTTP_RESPONSE_BYTES = 64 * 1024
SSRF_BLOCKED_HOSTS = {"localhost", "localhost.localdomain", "metadata.google.internal", "metadata.goog", "ip6-localhost", "ip6-loopback"}


# ---------------------------------------------------------------------------
# Config secrets
# ---------------------------------------------------------------------------
def is_sensitive_key(key: str) -> bool:
    k = str(key or "").lower()
    return any(marker in k for marker in ("secret", "password", "token", "api_key", "apikey"))


def mask_config(config: Any) -> dict[str, Any]:
    if not isinstance(config, dict):
        return {}
    out: dict[str, Any] = {}
    for k, v in config.items():
        if is_sensitive_key(k):
            out[k] = "***" if v not in (None, "") else v
        else:
            out[k] = v
    return out


def has_config_secret(config: Any) -> bool:
    if not isinstance(config, dict):
        return False
    return any(is_sensitive_key(k) and v not in (None, "", "***") for k, v in config.items())


def merge_config(old: Any, patch: Any) -> dict[str, Any]:
    """Shallow merge: sensitive keys omitted or masked keep their old value; empty string clears."""
    base: dict[str, Any] = dict(old) if isinstance(old, dict) else {}
    if not isinstance(patch, dict):
        return base
    for k, v in patch.items():
        if is_sensitive_key(k):
            if v is None or v == "***":
                continue
            if v == "":
                base.pop(k, None)
            else:
                base[k] = v
        else:
            if v is None:
                base.pop(k, None)
            else:
                base[k] = v
    return base


from app.core.outbound import check_outbound_url


# ---------------------------------------------------------------------------
# URL / SSRF validation
# ---------------------------------------------------------------------------
def _is_blocked_host(host: str) -> bool:
    h = (host or "").strip().strip("[]").lower()
    if not h:
        return True
    if h in SSRF_BLOCKED_HOSTS or h.endswith(".localhost"):
        return True
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return bool(ip.is_loopback or ip.is_unspecified or str(ip) == "169.254.169.254" or ip.is_link_local)


def is_private_host(host: str) -> bool:
    h = (host or "").strip().strip("[]")
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return bool(ip.is_private)


def validate_outbound_url(url: Any, field: str = "webhook_url") -> tuple[str, bool]:
    """Validate an outbound webhook URL via the shared SSRF guard.

    Returns (url, is_private_network). Loopback, private, link-local, CGNAT and
    cloud metadata targets (including legacy IPv4 literal forms and DNS answers)
    are rejected (T30 F-02 / T31 S-08). Email/SMTP hosts are validated
    separately and are not subject to this webhook rule.
    """
    from app.core.outbound import validate_outbound_url as _core_validate

    cleaned = _core_validate(
        url, allow_local=False, allow_private=False, field=field, max_length=2048,
        message_prefix=field,
    )
    host = urlsplit(cleaned).hostname or ""
    return cleaned, is_private_host(host)


# ---------------------------------------------------------------------------
# Config validation per type
# ---------------------------------------------------------------------------
def _bad(field: str, message: str) -> ValidationAppError:
    return ValidationAppError(message, details=[{"field": field, "message": message}])


def _opt_str(cfg: dict[str, Any], key: str, max_len: int = 512) -> None:
    v = cfg.get(key)
    if v is None:
        return
    if not isinstance(v, str) or len(v) > max_len:
        raise _bad(f"config.{key}", f"{key} 必须为不超过 {max_len} 字符的字符串")


def _opt_str_list(cfg: dict[str, Any], key: str, max_items: int = 50) -> None:
    v = cfg.get(key)
    if v is None:
        return
    if not isinstance(v, list) or len(v) > max_items or any(not isinstance(x, str) or len(x) > 128 for x in v):
        raise _bad(f"config.{key}", f"{key} 必须为字符串数组（最多 {max_items} 项）")


def _opt_bool(cfg: dict[str, Any], key: str) -> None:
    v = cfg.get(key)
    if v is not None and not isinstance(v, bool):
        raise _bad(f"config.{key}", f"{key} 必须为布尔值")


def validate_config(channel_type: Any, config: Any) -> tuple[dict[str, Any], bool]:
    """Validate a full channel config. Returns (config, private_network)."""
    if channel_type not in CHANNEL_TYPES:
        raise ValidationAppError(
            "通知渠道类型非法",
            details=[{"field": "type", "message": f"必须为 {', '.join(CHANNEL_TYPES)} 之一"}],
        )
    if not isinstance(config, dict):
        raise ValidationAppError("config 必须为对象", details=[{"field": "config", "message": "必须为 JSON 对象"}])
    cfg = dict(config)
    private = False
    if channel_type == "wecom":
        if not cfg.get("webhook_url"):
            raise _bad("config.webhook_url", "企业微信渠道必须配置 webhook_url")
        _, private = validate_outbound_url(cfg.get("webhook_url"), "config.webhook_url")
        _opt_str(cfg, "secret")
        _opt_str_list(cfg, "mention_mobiles")
        msg_type = cfg.get("msg_type") or "markdown"
        if msg_type not in ("markdown", "text"):
            raise _bad("config.msg_type", "msg_type 必须为 markdown 或 text")
        cfg["msg_type"] = msg_type
    elif channel_type == "feishu":
        if not cfg.get("webhook_url"):
            raise _bad("config.webhook_url", "飞书渠道必须配置 webhook_url")
        _, private = validate_outbound_url(cfg.get("webhook_url"), "config.webhook_url")
        _opt_str(cfg, "secret")
        _opt_bool(cfg, "mention_all")
    elif channel_type == "dingtalk":
        if not cfg.get("webhook_url"):
            raise _bad("config.webhook_url", "钉钉渠道必须配置 webhook_url")
        _, private = validate_outbound_url(cfg.get("webhook_url"), "config.webhook_url")
        _opt_str(cfg, "secret")
        _opt_str(cfg, "keyword")
        _opt_str_list(cfg, "at_mobiles")
        _opt_bool(cfg, "at_all")
    elif channel_type == "webhook":
        if not cfg.get("url"):
            raise _bad("config.url", "通用 Webhook 渠道必须配置 url")
        _, private = validate_outbound_url(cfg.get("url"), "config.url")
        method = str(cfg.get("method") or "POST").upper()
        if method not in ("POST", "PUT"):
            raise _bad("config.method", "method 必须为 POST 或 PUT")
        cfg["method"] = method
        headers = cfg.get("headers")
        if headers is not None:
            if not isinstance(headers, dict) or len(headers) > 50 or any(
                not isinstance(k, str) or not isinstance(v, str) for k, v in headers.items()
            ):
                raise _bad("config.headers", "headers 必须为字符串键值对象")
        tmpl = cfg.get("body_template")
        if tmpl is not None and not isinstance(tmpl, (dict, str)):
            raise _bad("config.body_template", "body_template 必须为对象或字符串")
        _opt_str(cfg, "signing_secret")
        t = cfg.get("timeout_seconds")
        if t is not None:
            if isinstance(t, bool) or not isinstance(t, (int, float)) or t < 1 or t > 30:
                raise _bad("config.timeout_seconds", "timeout_seconds 必须为 1–30 的数字")
    elif channel_type == "email":
        host = cfg.get("smtp_host")
        if not isinstance(host, str) or not host.strip() or len(host) > 255 or any(ch.isspace() for ch in host):
            raise _bad("config.smtp_host", "smtp_host 必须为非空主机名（≤255）")
        port = cfg.get("smtp_port")
        if port is None:
            port = 465 if cfg.get("use_ssl") else 25
        if isinstance(port, bool) or not isinstance(port, int) or port < 1 or port > 65535:
            raise _bad("config.smtp_port", "smtp_port 必须为 1–65535 的整数")
        cfg["smtp_port"] = port
        for key in ("username", "password", "from_addr"):
            _opt_str(cfg, key)
        if not isinstance(cfg.get("from_addr"), str) or "@" not in cfg.get("from_addr", ""):
            raise _bad("config.from_addr", "from_addr 必须为合法发件人邮箱地址")
        to_addrs = cfg.get("to_addrs")
        if isinstance(to_addrs, str):
            to_addrs = [x.strip() for x in to_addrs.split(",") if x.strip()]
            cfg["to_addrs"] = to_addrs
        if (not isinstance(to_addrs, list) or not to_addrs or len(to_addrs) > 50
                or any(not isinstance(x, str) or "@" not in x or len(x) > 254 for x in to_addrs)):
            raise _bad("config.to_addrs", "to_addrs 必须为非空收件人邮箱数组")
        _opt_bool(cfg, "use_tls")
        _opt_bool(cfg, "use_ssl")
        if cfg.get("use_tls") and cfg.get("use_ssl"):
            raise _bad("config.use_tls", "use_tls 与 use_ssl 不能同时为 true")
    return cfg, private


# ---------------------------------------------------------------------------
# HTTP helper (monkeypatchable in tests)
# ---------------------------------------------------------------------------
@dataclass
class HttpResult:
    status_code: int
    text: str = ""
    headers: dict[str, str] = field(default_factory=dict)


def http_request(method: str, url: str, *, headers: dict[str, str] | None = None,
                 json_body: Any = None, data: bytes | str | None = None,
                 timeout: float = 5.0, verify: bool = True) -> HttpResult:
    import requests

    # Send-time SSRF re-validation with DNS resolution (T30 F-02); redirects are
    # never followed. The guard is a module attribute so tests exercising a real
    # local HTTP server can inject a test seam without weakening production.
    check_outbound_url(url, allow_local=False, allow_private=False, field="webhook_url")
    resp = requests.request(
        method.upper(), url, headers=headers or {}, json=json_body, data=data,
        timeout=timeout, verify=verify, allow_redirects=False, stream=True,
    )
    chunks: list[bytes] = []
    size = 0
    try:
        for chunk in resp.iter_content(chunk_size=8192):
            if not chunk:
                continue
            remain = MAX_HTTP_RESPONSE_BYTES - size
            if remain <= 0:
                break
            chunks.append(chunk[:remain])
            size += len(chunks[-1])
    finally:
        try:
            resp.close()
        except Exception:
            pass
    text = b"".join(chunks).decode("utf-8", errors="replace")
    return HttpResult(status_code=int(resp.status_code), text=text, headers=dict(resp.headers or {}))


@dataclass
class SendResult:
    ok: bool
    status_code: int | None = None
    response_body: str = ""
    error: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {"ok": self.ok, "status_code": self.status_code,
                "response_body": self.response_body, "error": self.error}


def _with_query(url: str, params: dict[str, str]) -> str:
    query = "&".join(f"{k}={quote(str(v), safe='')}" for k, v in params.items())
    if not query:
        return url
    sep = "&" if urlsplit(url).query else "?"
    return f"{url}{sep}{query}"


def _append_keyword(text: str, keyword: Any) -> str:
    if isinstance(keyword, str) and keyword.strip() and keyword.strip() not in text:
        return f"【{keyword.strip()}】{text}"
    return text


def _parse_json(text: str) -> Any:
    try:
        return json.loads(text)
    except Exception:
        return None


def _post_raw(method: str, url: str, headers: dict[str, str], raw: bytes, timeout: float):
    try:
        return http_request(method, url, headers=headers, data=raw, timeout=timeout), None
    except Exception as exc:
        return None, f"请求失败: {type(exc).__name__}: {str(exc)[:300]}"


# ---------------------------------------------------------------------------
# Platform payload builders
# ---------------------------------------------------------------------------
def build_wecom_request(cfg: dict[str, Any], title: str, text: str) -> tuple[str, dict[str, Any]]:
    url = str(cfg["webhook_url"])
    secret = cfg.get("secret")
    if secret:
        ts = str(int(time.time() * 1000))
        string_to_sign = f"{ts}\n{secret}"
        digest = hmac.new(secret.encode("utf-8"), string_to_sign.encode("utf-8"), hashlib.sha256).digest()
        sign = base64.b64encode(digest).decode("utf-8")
        url = _with_query(url, {"timestamp": ts, "sign": sign})
    msg_type = cfg.get("msg_type") or "markdown"
    if msg_type == "text":
        content = text
        mobiles = cfg.get("mention_mobiles") or []
        if mobiles:
            content += "\n" + " ".join(f"<@{m}>" for m in mobiles)
        body: dict[str, Any] = {"msgtype": "text", "text": {"content": content}}
    else:
        body = {"msgtype": "markdown", "markdown": {"content": text}}
    return url, body


def build_dingtalk_request(cfg: dict[str, Any], title: str, text: str) -> tuple[str, dict[str, Any]]:
    url = str(cfg["webhook_url"])
    secret = cfg.get("secret")
    if secret:
        ts = str(int(round(time.time() * 1000)))
        string_to_sign = f"{ts}\n{secret}"
        digest = hmac.new(secret.encode("utf-8"), string_to_sign.encode("utf-8"), hashlib.sha256).digest()
        sign = base64.b64encode(digest).decode("utf-8")
        url = _with_query(url, {"timestamp": ts, "sign": sign})
    text = _append_keyword(text, cfg.get("keyword"))
    at_mobiles = list(cfg.get("at_mobiles") or [])
    content = text
    if at_mobiles:
        content += "\n" + " ".join(f"@{m}" for m in at_mobiles)
    body = {
        "msgtype": "markdown",
        "markdown": {"title": title or "溯澜 NDR 通知", "text": content},
        "at": {"atMobiles": at_mobiles, "isAtAll": bool(cfg.get("at_all", False))},
    }
    return url, body


def build_feishu_request(cfg: dict[str, Any], title: str, text: str) -> tuple[str, dict[str, Any]]:
    url = str(cfg["webhook_url"])
    content = _append_keyword(text, cfg.get("keyword"))
    if cfg.get("mention_all"):
        content = '<at user_id="all">所有人</at> ' + content
    body: dict[str, Any] = {"msg_type": "text", "content": {"text": content}}
    secret = cfg.get("secret")
    if secret:
        ts = str(int(time.time()))
        string_to_sign = f"{ts}\n{secret}"
        digest = hmac.new(string_to_sign.encode("utf-8"), digestmod=hashlib.sha256).digest()
        body["timestamp"] = ts
        body["sign"] = base64.b64encode(digest).decode("utf-8")
    return url, body


def _render_str(template: str, ctx: dict[str, Any]) -> str:
    out = template
    for key, value in ctx.items():
        token = "{{" + key + "}}"
        if token in out:
            if isinstance(value, dict):
                out = out.replace(token, json.dumps(value, ensure_ascii=False))
            else:
                out = out.replace(token, "" if value is None else str(value))
    return out


def _render_obj(obj: Any, ctx: dict[str, Any]) -> Any:
    if isinstance(obj, str):
        return _render_str(obj, ctx)
    if isinstance(obj, list):
        return [_render_obj(x, ctx) for x in obj]
    if isinstance(obj, dict):
        return {k: _render_obj(v, ctx) for k, v in obj.items()}
    return obj


def build_webhook_request(cfg: dict[str, Any], title: str, text: str,
                          payload: dict[str, Any] | None = None) -> tuple[str, str, dict[str, str], bytes]:
    url = str(cfg["url"])
    method = str(cfg.get("method") or "POST").upper()
    headers = {"Content-Type": "application/json; charset=utf-8", "User-Agent": "Sulan-NDR/1.0"}
    for k, v in (cfg.get("headers") or {}).items():
        headers[str(k)] = str(v)
    context = {
        "title": title or "",
        "text": text or "",
        "severity": str((payload or {}).get("severity") or ""),
        "event_type": str((payload or {}).get("event_type") or ""),
        "summary": str((payload or {}).get("summary") or (payload or {}).get("description") or text or ""),
        "payload": payload or {},
    }
    tmpl = cfg.get("body_template")
    if isinstance(tmpl, dict):
        body_obj = _render_obj(tmpl, context)
    elif isinstance(tmpl, str) and tmpl.strip():
        body_obj = _render_str(tmpl, context)
    else:
        body_obj = {"title": title, "text": text, "payload": payload or {}}
    if isinstance(body_obj, str):
        raw = body_obj.encode("utf-8")
        headers.setdefault("Content-Type", "text/plain; charset=utf-8")
    else:
        raw = json.dumps(body_obj, ensure_ascii=False).encode("utf-8")
    secret = cfg.get("signing_secret")
    if secret:
        ts = str(int(time.time()))
        sig = hmac.new(str(secret).encode("utf-8"), ts.encode("utf-8") + b"." + raw, hashlib.sha256).hexdigest()
        headers["X-NDR-Signature"] = f"sha256={sig}"
        headers["X-NDR-Timestamp"] = ts
    return url, method, headers, raw


def _platform_ok(result: HttpResult) -> tuple[bool, str | None]:
    if result.status_code < 200 or result.status_code >= 300:
        return False, f"HTTP {result.status_code}: {result.text[:300]}"
    data = _parse_json(result.text)
    if isinstance(data, dict):
        for key in ("errcode", "code", "StatusCode", "status_code"):
            if key in data:
                raw_code = data.get(key)
                try:
                    code = int(raw_code)
                except (TypeError, ValueError):
                    code = None
                if code != 0:
                    msg = data.get("errmsg") or data.get("msg") or data.get("StatusMessage") or result.text[:300]
                    return False, f"平台返回错误码 {raw_code}: {str(msg)[:300]}"
                break
    return True, None


def _post_json(method: str, url: str, body: Any, timeout: float,
               headers: dict[str, str] | None = None) -> tuple[HttpResult | None, str | None]:
    hdrs = {"Content-Type": "application/json; charset=utf-8", "User-Agent": "Sulan-NDR/1.0"}
    if headers:
        hdrs.update(headers)
    try:
        return http_request(method, url, headers=hdrs, json_body=body, timeout=timeout), None
    except Exception as exc:
        return None, f"请求失败: {type(exc).__name__}: {str(exc)[:300]}"


def _send_webhook_family(channel_type: str, cfg: dict[str, Any], title: str, text: str,
                         payload: dict[str, Any] | None = None) -> SendResult:
    timeout = float(cfg.get("timeout_seconds") or 5)
    if channel_type == "wecom":
        url, body = build_wecom_request(cfg, title, text)
    elif channel_type == "dingtalk":
        url, body = build_dingtalk_request(cfg, title, text)
    elif channel_type == "feishu":
        url, body = build_feishu_request(cfg, title, text)
    else:
        url, method, headers, raw = build_webhook_request(cfg, title, text, payload)
        result, err = _post_raw(method, url, headers, raw, timeout)
        if result is None:
            return SendResult(ok=False, error=err)
        if 200 <= result.status_code < 300:
            return SendResult(ok=True, status_code=result.status_code, response_body=result.text)
        return SendResult(ok=False, status_code=result.status_code, response_body=result.text,
                          error=f"HTTP {result.status_code}: {result.text[:300]}")
    result, err = _post_json("POST", url, body, timeout)
    if result is None:
        return SendResult(ok=False, error=err)
    ok, error = _platform_ok(result)
    return SendResult(ok=ok, status_code=result.status_code, response_body=result.text, error=error)


def _send_email(cfg: dict[str, Any], title: str, text: str) -> SendResult:
    host = str(cfg["smtp_host"])
    port = int(cfg.get("smtp_port") or 25)
    timeout = float(cfg.get("timeout_seconds") or 10)
    use_ssl = bool(cfg.get("use_ssl"))
    use_tls = bool(cfg.get("use_tls"))
    from_addr = str(cfg["from_addr"])
    to_addrs = [str(x) for x in (cfg.get("to_addrs") or [])]
    msg = EmailMessage()
    msg["Subject"] = title or "溯澜 NDR 通知"
    msg["From"] = from_addr
    msg["To"] = ", ".join(to_addrs)
    msg.set_content(text or "")
    server: Any = None
    try:
        if use_ssl:
            server = smtplib.SMTP_SSL(host, port, timeout=timeout)
        else:
            server = smtplib.SMTP(host, port, timeout=timeout)
        if use_tls and not use_ssl:
            server.ehlo()
            server.starttls()
            server.ehlo()
        username = cfg.get("username")
        if username:
            server.login(str(username), str(cfg.get("password") or ""))
        server.send_message(msg, from_addr=from_addr, to_addrs=to_addrs)
        try:
            server.quit()
        except Exception:
            pass
        return SendResult(ok=True, status_code=None, response_body="smtp accepted")
    except Exception as exc:
        if server is not None:
            try:
                server.close()
            except Exception:
                pass
        return SendResult(ok=False, error=f"SMTP 发送失败: {type(exc).__name__}: {str(exc)[:300]}")


def send_channel(channel_type: str, config: dict[str, Any], title: str, text: str,
                 payload: dict[str, Any] | None = None) -> SendResult:
    """Send one message through a channel. Never raises for network errors."""
    if channel_type not in CHANNEL_TYPES:
        return SendResult(ok=False, error=f"不支持的通知渠道类型: {channel_type}")
    cfg = config if isinstance(config, dict) else {}
    try:
        if channel_type == "email":
            return _send_email(cfg, title, text)
        return _send_webhook_family(channel_type, cfg, title, text, payload)
    except Exception as exc:  # pragma: no cover - defensive
        logger.exception("channel send crashed")
        return SendResult(ok=False, error=f"发送异常: {type(exc).__name__}: {str(exc)[:300]}")


def test_message(channel_type: str) -> tuple[str, str]:
    title = "【溯澜 NDR】通知渠道测试"
    text = "这是一条来自溯澜 NDR 的测试消息。收到即表示通知渠道配置有效。"
    return title, text