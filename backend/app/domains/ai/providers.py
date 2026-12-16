"""AI provider transport layer.

Implements the OpenAI-compatible chat-completions client with SSRF guards,
secret encryption, retry/timeout/rate-limit handling and a thin module-level
HTTP seam (http_request) so tests can monkeypatch all network I/O.

No real network requests are made at import time.
"""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import logging
import threading
import time
from collections import deque
from dataclasses import dataclass
from typing import Any, Iterator
from urllib.parse import urlsplit

import requests

from app.core import get_setting, settings, to_iso, utcnow
from app.core.errors import ValidationAppError

logger = logging.getLogger("ndr.ai.providers")

MAX_RESPONSE_BYTES = 2 * 1024 * 1024
KEY_PREFIX = "enc:v1:"
DEFAULT_TIMEOUT = 30.0
MAX_TIMEOUT = 120.0
MAX_RETRIES = 4
_NL = chr(10)

_BLOCKED_HOSTNAMES = {
    "metadata.google.internal",
    "metadata.goog",
    "metadata",
    "instance-data",
    "metadata.azure.internal",
}
_METADATA_IPS = {
    ipaddress.ip_address("169.254.169.254"),
    ipaddress.ip_address("100.100.100.200"),
    ipaddress.ip_address("fd00:ec2::254"),
}
_BLOCKED_NETWORKS_V4 = (ipaddress.ip_network("169.254.0.0/16"),)
_BLOCKED_NETWORKS_V6 = (ipaddress.ip_network("fe80::/10"),)


class ProviderCallError(Exception):
    """Raised when a remote provider call cannot be completed."""

    def __init__(self, reason: str, message: str = ""):
        self.reason = reason
        self.message = message or reason
        super().__init__(self.message)


# ---------------------------------------------------------------------------
# SSRF validation
# ---------------------------------------------------------------------------
def _normalize_ip(ip):
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def _ip_is_blocked(ip) -> bool:
    ip = _normalize_ip(ip)
    if ip in _METADATA_IPS:
        return True
    if ip.is_unspecified or ip.is_link_local or ip.is_multicast or ip.is_reserved:
        return True
    if ip.version == 4 and any(ip in net for net in _BLOCKED_NETWORKS_V4):
        return True
    if ip.version == 6 and any(ip in net for net in _BLOCKED_NETWORKS_V6):
        return True
    return False


_LOOPBACK_HOST_ALIASES = {
    "localhost": "127.0.0.1",
    "localhost.localdomain": "127.0.0.1",
    "ip6-localhost": "127.0.0.1",
    "ip6-loopback": "127.0.0.1",
}


def _is_ipv6_loopback_literal(host: str) -> bool:
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    return isinstance(ip, ipaddress.IPv6Address) and ip.is_loopback


def _rewrite_loopback_url(url: Any, *, include_ipv6_literal: bool) -> Any:
    """Replace explicit loopback hosts with the IPv4 loopback literal.

    Only applied when allow_local=True was explicitly requested. URLs with
    userinfo or an invalid port are returned unchanged so the shared outbound
    guard reports the original error. The shared guard flags the IPv6 loopback
    literal ::1 as reserved before its loopback check, so for validation and
    localhost aliases we substitute 127.0.0.1; actual requests to an explicit
    [::1] literal keep the original URL (see _alias_loopback_url).
    """
    if not isinstance(url, str):
        return url
    value = url.strip()
    if not value:
        return url
    try:
        parts = urlsplit(value)
    except Exception:
        return url
    hostname = parts.hostname
    if not hostname or parts.username is not None or parts.password is not None:
        return url
    host = hostname.lower().rstrip(".")
    replacement = _LOOPBACK_HOST_ALIASES.get(host)
    if replacement is None:
        if include_ipv6_literal and _is_ipv6_loopback_literal(hostname):
            replacement = "127.0.0.1"
        else:
            return url
    try:
        port = parts.port
    except ValueError:
        return url
    netloc = replacement if port is None else f"{replacement}:{port}"
    return parts._replace(netloc=netloc).geturl()


def _alias_loopback_url(url: Any) -> Any:
    """URL actually requested: well-known localhost aliases -> 127.0.0.1."""
    return _rewrite_loopback_url(url, include_ipv6_literal=False)


def _loopback_target_url(url: Any) -> Any:
    """URL used for outbound validation when allow_local=True."""
    return _rewrite_loopback_url(url, include_ipv6_literal=True)


def validate_outbound_url(
    url: Any,
    *,
    allow_local: bool = False,
    allow_private: bool = False,
    field: str = "base_url",
    max_length: int = 512,
) -> str:
    """Validate an outbound provider URL via the shared SSRF guard (T30 F-02).

    - only http/https (no embedded credentials), no redirects followed
    - Cloud metadata, link-local, multicast, unspecified and reserved ranges
      are always rejected, regardless of the allow flags.
    - loopback is unlocked only by allow_local=True (localhost aliases are
      normalized to literal loopback before validation).
    - RFC1918 / ULA / CGNAT (100.64.0.0/10) private ranges are unlocked only
      by allow_private=True; allow_private never unlocks loopback.
    - DNS answers are resolved and every answer is checked.
    """
    from app.core.outbound import validate_outbound_url as _core_validate

    target = _loopback_target_url(url) if allow_local else url
    result = _core_validate(
        target,
        allow_local=allow_local,
        allow_private=allow_private,
        field=field,
        max_length=max_length,
        message_prefix="服务地址",
    )
    return url.strip() if isinstance(url, str) else result


# ---------------------------------------------------------------------------
# API key encryption at rest (keystream XOR, opaque enc:v1: prefix)
# ---------------------------------------------------------------------------
def _secret_key() -> bytes:
    base = str(getattr(settings, "secret_key", "") or "sulan-ndr")
    return hashlib.sha256((base + "|ndr-ai-provider-key").encode("utf-8")).digest()


def _xor(data: bytes, key: bytes) -> bytes:
    stream = bytearray()
    counter = 0
    while len(stream) < len(data):
        stream.extend(hashlib.sha256(key + counter.to_bytes(4, "big")).digest())
        counter += 1
    return bytes(a ^ b for a, b in zip(data, stream[: len(data)]))


def encrypt_secret(plain: str | None) -> str | None:
    if not plain:
        return None
    raw = str(plain).encode("utf-8")
    return KEY_PREFIX + base64.urlsafe_b64encode(_xor(raw, _secret_key())).decode("ascii")


def decrypt_secret(stored: str | None) -> str | None:
    if not stored:
        return None
    text = str(stored)
    if not text.startswith(KEY_PREFIX):
        # legacy / plaintext value
        return text
    try:
        raw = base64.urlsafe_b64decode(text[len(KEY_PREFIX):].encode("ascii"))
        return _xor(raw, _secret_key()).decode("utf-8")
    except Exception:
        return None


# ---------------------------------------------------------------------------
# HTTP seam
# ---------------------------------------------------------------------------
class HttpResp:
    """Minimal HTTP response wrapper used as the single network seam."""

    def __init__(
        self,
        status_code: int,
        text: str = "",
        headers: dict | None = None,
        lines: list[str] | None = None,
        raw: Any = None,
    ):
        self.status_code = int(status_code)
        self.text = text or ""
        self.headers = headers or {}
        self.lines = lines
        self.raw = raw

    def iter_lines(self) -> Iterator[str]:
        if self.lines is not None:
            for line in self.lines:
                yield line.decode("utf-8", "replace") if isinstance(line, (bytes, bytearray)) else str(line)
            return
        if self.raw is not None:
            for line in self.raw.iter_lines(decode_unicode=True):
                if line is None:
                    continue
                yield line if isinstance(line, str) else line.decode("utf-8", "replace")

    def close(self) -> None:
        if self.raw is not None:
            try:
                self.raw.close()
            except Exception:
                pass


def http_request(
    method: str,
    url: str,
    *,
    headers: dict | None = None,
    json_body: Any = None,
    timeout: float = DEFAULT_TIMEOUT,
    stream: bool = False,
    allow_local: bool = False,
    allow_private: bool = False,
) -> HttpResp:
    """Perform one HTTP request. Tests monkeypatch this function."""
    from app.core.outbound import check_outbound_url

    # Send-time SSRF re-validation with DNS resolution (T30 F-02); redirects
    # are never followed (a 3xx response is surfaced as an error by callers).
    validation_url = _loopback_target_url(url) if allow_local else url
    send_url = _alias_loopback_url(url) if allow_local else url
    check_outbound_url(
        validation_url,
        allow_local=allow_local,
        allow_private=allow_private,
        field="base_url",
    )
    resp = requests.request(
        method,
        send_url,
        headers=headers or {},
        json=json_body,
        timeout=timeout,
        stream=True,
        allow_redirects=False,
    )
    if stream and 200 <= resp.status_code < 300:
        return HttpResp(resp.status_code, "", dict(resp.headers or {}), raw=resp)
    chunks: list[bytes] = []
    total = 0
    try:
        for chunk in resp.iter_content(chunk_size=8192):
            if not chunk:
                continue
            if isinstance(chunk, str):
                chunk = chunk.encode("utf-8")
            take = chunk[: MAX_RESPONSE_BYTES - total]
            chunks.append(take)
            total += len(take)
            if total >= MAX_RESPONSE_BYTES:
                break
    finally:
        try:
            resp.close()
        except Exception:
            pass
    text = b"".join(chunks).decode("utf-8", "replace")
    return HttpResp(resp.status_code, text, dict(resp.headers or {}))


# ---------------------------------------------------------------------------
# Rate limiting (per-process sliding window)
# ---------------------------------------------------------------------------
_rate_lock = threading.Lock()
_rate_windows: dict[Any, deque] = {}


def reset_rate_limits() -> None:
    with _rate_lock:
        _rate_windows.clear()


def _acquire_rate(provider: Any, now: float | None = None) -> None:
    try:
        rpm = int(provider.rate_limit_per_minute or 0)
    except (TypeError, ValueError):
        rpm = 0
    if rpm <= 0:
        return
    now = time.time() if now is None else now
    key = provider.id if getattr(provider, "id", None) is not None else id(provider)
    with _rate_lock:
        dq = _rate_windows.setdefault(key, deque())
        while dq and now - dq[0] >= 60.0:
            dq.popleft()
        if len(dq) >= rpm:
            raise ProviderCallError("rate_limited", f"模型调用超过速率限制（{rpm} 次/分钟），已触发本地降级")
        dq.append(now)


# ---------------------------------------------------------------------------
# Availability / resolution
# ---------------------------------------------------------------------------
@dataclass
class Resolved:
    provider: Any = None
    mode: str = "fallback"  # remote | local | fallback
    use_fallback: bool = True
    reason: str | None = None


@dataclass
class CompletionResult:
    content: str
    prompt_tokens: int
    completion_tokens: int
    total_tokens: int
    model: str | None
    latency_ms: float
    usage_reported: bool = False


def provider_available(provider: Any) -> bool:
    if provider is None or not provider.enabled:
        return False
    if (provider.provider_type or "") == "local":
        return True
    if (provider.provider_type or "") != "openai_compatible":
        return False
    cfg = provider.config if isinstance(provider.config, dict) else {}
    if not provider.base_url or not provider.model:
        return False
    if not provider.api_key and not (cfg.get("allow_local") or cfg.get("allow_private")):
        return False
    return True


def provider_label(provider: Any, fallback: bool = False, max_len: int = 32) -> str:
    if fallback or provider is None:
        return "fallback"
    if (provider.provider_type or "") == "local":
        return "local"
    return (provider.name or "provider")[:max_len]


def resolve_provider(db: Any, preferred_name: str | None = None) -> Resolved:
    if not bool(get_setting(db, "ai.enabled", True)):
        return Resolved(None, "fallback", True, "ai_disabled")
    from sqlalchemy import select

    from app.models.ai import AiProvider

    providers = list(
        db.execute(select(AiProvider).where(AiProvider.enabled.is_(True)).order_by(AiProvider.id.asc())).scalars().all()
    )
    if not providers:
        return Resolved(None, "fallback", True, "no_provider")
    ordered = sorted(providers, key=lambda p: (0 if p.is_default else 1, p.id or 0))
    pick = None
    if preferred_name:
        for p in ordered:
            if p.name == preferred_name and provider_available(p):
                pick = p
                break
    if pick is None:
        for p in ordered:
            if p.is_default and provider_available(p):
                pick = p
                break
    if pick is None:
        for p in ordered:
            if provider_available(p):
                pick = p
                break
    if pick is None:
        return Resolved(None, "fallback", True, "provider_unavailable")
    if (pick.provider_type or "") == "local":
        return Resolved(pick, "local", False, None)
    return Resolved(pick, "remote", False, None)


def effective_privacy(db: Any, provider: Any) -> bool:
    global_flag = bool(get_setting(db, "ai.privacy_mode", True))
    if provider is None:
        return global_flag
    return global_flag and bool(provider.privacy_mode)


# ---------------------------------------------------------------------------
# Request building / parsing
# ---------------------------------------------------------------------------
def estimate_tokens(text: Any) -> int:
    if not text:
        return 0
    s = str(text)
    return max(1, (len(s) + 3) // 4)


def build_completions_url(
    base_url: str | None,
    config: dict | None = None,
    *,
    allow_local: bool | None = None,
    allow_private: bool | None = None,
) -> str:
    cfg = config if isinstance(config, dict) else {}
    if allow_local is None:
        allow_local = bool(cfg.get("allow_local"))
    if allow_private is None:
        allow_private = bool(cfg.get("allow_private"))
    base = (base_url or "").strip().rstrip("/")
    path = cfg.get("completions_path")
    if isinstance(path, str) and path.strip():
        p = path.strip()
        if p.lower().startswith(("http://", "https://")):
            return validate_outbound_url(
                p, allow_local=allow_local, allow_private=allow_private, field="config.completions_path"
            )
        if not p.startswith("/"):
            p = "/" + p
        if base.endswith("/v1") and p.startswith("/v1/"):
            return validate_outbound_url(
                base[:-3] + p, allow_local=allow_local, allow_private=allow_private, field="base_url"
            )
        if not base:
            raise ValidationAppError("模型服务地址（base_url）未配置", details={"reason": "invalid_url", "field": "base_url"})
        return validate_outbound_url(base + p, allow_local=allow_local, allow_private=allow_private, field="base_url")
    if not base:
        raise ValidationAppError("模型服务地址（base_url）未配置", details={"reason": "invalid_url", "field": "base_url"})
    suffix = "/chat/completions" if base.endswith("/v1") else "/v1/chat/completions"
    return validate_outbound_url(base + suffix, allow_local=allow_local, allow_private=allow_private, field="base_url")


def _headers_for(provider: Any) -> dict:
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    key = decrypt_secret(getattr(provider, "api_key", None))
    if key:
        headers["Authorization"] = f"Bearer {key}"
    cfg = provider.config if isinstance(provider.config, dict) else {}
    extra = cfg.get("extra_headers")
    if isinstance(extra, dict):
        for k, v in extra.items():
            if isinstance(k, str) and k and isinstance(v, (str, int, float)):
                headers[k] = str(v)
    return headers


def _build_payload(provider: Any, messages: list, *, stream: bool, max_tokens: int | None, temperature: float | None) -> dict:
    cfg = provider.config if isinstance(provider.config, dict) else {}
    payload: dict[str, Any] = {
        "model": provider.model,
        "messages": messages,
        "temperature": float(provider.temperature if temperature is None else temperature),
        "max_tokens": int(max_tokens if max_tokens is not None else (provider.max_tokens or 2048)),
        "stream": bool(stream),
    }
    extra_body = cfg.get("extra_body")
    if isinstance(extra_body, dict):
        for k, v in extra_body.items():
            if k not in ("messages", "model"):
                payload[k] = v
    return payload


def _timeout_for(provider: Any, cap: float | None = None) -> float:
    try:
        t = float(provider.timeout_seconds or DEFAULT_TIMEOUT)
    except (TypeError, ValueError):
        t = DEFAULT_TIMEOUT
    limit = MAX_TIMEOUT if cap is None else min(MAX_TIMEOUT, float(cap))
    return max(1.0, min(t, limit))


def _max_attempts(provider: Any) -> int:
    try:
        retries = int(provider.max_retries or 0)
    except (TypeError, ValueError):
        retries = 0
    retries = max(0, min(retries, 3))
    return 1 + retries


def _backoff(attempt: int) -> float:
    return min(0.2 * (2 ** (attempt - 1)), 1.0)


def _int_or_none(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return max(0, int(value))
    except (TypeError, ValueError):
        return None


def parse_message_content(data: Any) -> str:
    if not isinstance(data, dict):
        return ""
    choices = data.get("choices")
    if not isinstance(choices, list) or not choices:
        return ""
    first = choices[0] if isinstance(choices[0], dict) else {}
    msg = first.get("message") if isinstance(first.get("message"), dict) else {}
    content = msg.get("content")
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: list[str] = []
        for item in content:
            if isinstance(item, str):
                parts.append(item)
            elif isinstance(item, dict) and isinstance(item.get("text"), str):
                parts.append(item["text"])
        return "".join(parts)
    return ""


def _finish_usage(usage: dict, messages: list, content: str) -> tuple[int, int, int]:
    prompt_tokens = _int_or_none(usage.get("prompt_tokens"))
    completion_tokens = _int_or_none(usage.get("completion_tokens"))
    total_tokens = _int_or_none(usage.get("total_tokens"))
    if prompt_tokens is None:
        prompt_tokens = estimate_tokens(_NL.join(str(m.get("content", "")) for m in messages))
    if completion_tokens is None:
        completion_tokens = estimate_tokens(content)
    if total_tokens is None:
        total_tokens = prompt_tokens + completion_tokens
    return prompt_tokens, completion_tokens, total_tokens


def call_provider(
    provider: Any,
    messages: list,
    *,
    max_tokens: int | None = None,
    temperature: float | None = None,
) -> CompletionResult:
    """Call an OpenAI-compatible provider (non-streaming). Raises ProviderCallError."""
    if provider is None:
        raise ProviderCallError("no_provider", "未配置可用的 AI Provider")
    if (provider.provider_type or "") == "local":
        raise ProviderCallError("local_provider", "local Provider 由本地规则引擎执行")
    try:
        url = build_completions_url(provider.base_url, provider.config)
    except Exception as exc:
        raise ProviderCallError("invalid_url", f"模型服务地址不合法: {exc}")
    _acquire_rate(provider)
    payload = _build_payload(provider, messages, stream=False, max_tokens=max_tokens, temperature=temperature)
    headers = _headers_for(provider)
    cfg = provider.config if isinstance(provider.config, dict) else {}
    timeout = _timeout_for(provider)
    attempts = _max_attempts(provider)
    last_err = ProviderCallError("unknown", "模型调用失败")
    for attempt in range(1, attempts + 1):
        started = time.monotonic()
        try:
            resp = http_request(
                "POST",
                url,
                headers=headers,
                json_body=payload,
                timeout=timeout,
                stream=False,
                allow_local=bool(cfg.get("allow_local")),
                allow_private=bool(cfg.get("allow_private")),
            )
        except Exception as exc:
            last_err = ProviderCallError("network_error", f"模型服务网络请求失败: {type(exc).__name__}: {exc}")
            if attempt < attempts:
                time.sleep(_backoff(attempt))
                continue
            raise last_err
        status = int(getattr(resp, "status_code", 0) or 0)
        body = getattr(resp, "text", "") or ""
        if status < 200 or status >= 300:
            snippet = body[:200].replace(_NL, " ")
            if status in (401, 403):
                raise ProviderCallError("unauthorized", f"模型服务鉴权失败（HTTP {status}）")
            if status in (400, 404, 405, 422):
                raise ProviderCallError("http_client_error", f"模型服务返回 HTTP {status}: {snippet}")
            last_err = ProviderCallError(
                "http_5xx" if status >= 500 else "http_error",
                f"模型服务返回 HTTP {status}: {snippet}",
            )
            if attempt < attempts:
                time.sleep(_backoff(attempt))
                continue
            raise last_err
        try:
            data = json.loads(body) if body else {}
        except Exception:
            last_err = ProviderCallError("parse_error", "模型服务返回内容不是合法 JSON")
            if attempt < attempts:
                time.sleep(_backoff(attempt))
                continue
            raise last_err
        content = parse_message_content(data)
        if not content.strip():
            last_err = ProviderCallError("empty_response", "模型服务返回内容为空")
            if attempt < attempts:
                time.sleep(_backoff(attempt))
                continue
            raise last_err
        usage = data.get("usage") if isinstance(data.get("usage"), dict) else {}
        prompt_tokens, completion_tokens, total_tokens = _finish_usage(usage, messages, content)
        return CompletionResult(
            content=content.strip(),
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            total_tokens=total_tokens,
            model=(data.get("model") if isinstance(data.get("model"), str) else None) or provider.model,
            latency_ms=round((time.monotonic() - started) * 1000, 1),
            usage_reported=bool(usage),
        )
    raise last_err


def stream_provider(
    provider: Any,
    messages: list,
    *,
    max_tokens: int | None = None,
    temperature: float | None = None,
) -> Iterator[tuple[str, Any]]:
    """Stream an OpenAI-compatible completion.

    Yields ("delta", text) events and finally ("done", {...}). Raises
    ProviderCallError when the call fails before meaningful output, or when
    the stream breaks mid-way (callers keep the deltas already received).
    """
    if provider is None:
        raise ProviderCallError("no_provider", "未配置可用的 AI Provider")
    if (provider.provider_type or "") == "local":
        raise ProviderCallError("local_provider", "local Provider 由本地规则引擎执行")
    try:
        url = build_completions_url(provider.base_url, provider.config)
    except Exception as exc:
        raise ProviderCallError("invalid_url", f"模型服务地址不合法: {exc}")
    _acquire_rate(provider)
    payload = _build_payload(provider, messages, stream=True, max_tokens=max_tokens, temperature=temperature)
    headers = _headers_for(provider)
    cfg = provider.config if isinstance(provider.config, dict) else {}
    timeout = _timeout_for(provider)
    attempts = _max_attempts(provider)
    last_err = ProviderCallError("unknown", "模型流式调用失败")
    started = time.monotonic()
    for attempt in range(1, attempts + 1):
        resp = None
        try:
            try:
                resp = http_request(
                    "POST",
                    url,
                    headers=headers,
                    json_body=payload,
                    timeout=timeout,
                    stream=True,
                    allow_local=bool(cfg.get("allow_local")),
                    allow_private=bool(cfg.get("allow_private")),
                )
            except Exception as exc:
                last_err = ProviderCallError("network_error", f"模型服务网络请求失败: {type(exc).__name__}: {exc}")
                if attempt < attempts:
                    time.sleep(_backoff(attempt))
                    continue
                raise last_err
            status = int(getattr(resp, "status_code", 0) or 0)
            if status < 200 or status >= 300:
                body = getattr(resp, "text", "") or ""
                snippet = body[:200].replace(_NL, " ")
                if status in (401, 403):
                    raise ProviderCallError("unauthorized", f"模型服务鉴权失败（HTTP {status}）")
                if status in (400, 404, 405, 422):
                    raise ProviderCallError("http_client_error", f"模型服务返回 HTTP {status}: {snippet}")
                last_err = ProviderCallError(
                    "http_5xx" if status >= 500 else "http_error",
                    f"模型服务返回 HTTP {status}: {snippet}",
                )
                if attempt < attempts:
                    time.sleep(_backoff(attempt))
                    continue
                raise last_err
            content_parts: list[str] = []
            usage: dict = {}
            model_name = provider.model
            try:
                for raw_line in resp.iter_lines():
                    if raw_line is None:
                        continue
                    if isinstance(raw_line, (bytes, bytearray)):
                        line = raw_line.decode("utf-8", "replace")
                    else:
                        line = str(raw_line)
                    line = line.strip()
                    if not line or line.startswith(":"):
                        continue
                    if not line.startswith("data:"):
                        continue
                    data_str = line[5:].strip()
                    if data_str == "[DONE]":
                        break
                    try:
                        obj = json.loads(data_str)
                    except Exception:
                        continue
                    if not isinstance(obj, dict):
                        continue
                    if isinstance(obj.get("model"), str) and obj.get("model"):
                        model_name = obj["model"]
                    if isinstance(obj.get("usage"), dict) and obj["usage"]:
                        usage = obj["usage"]
                    choices = obj.get("choices")
                    if isinstance(choices, list) and choices:
                        first = choices[0] if isinstance(choices[0], dict) else {}
                        delta = first.get("delta") if isinstance(first.get("delta"), dict) else {}
                        piece = delta.get("content")
                        if piece is None:
                            msg = first.get("message") if isinstance(first.get("message"), dict) else {}
                            piece = msg.get("content")
                        if piece is None and first.get("text"):
                            piece = first.get("text")
                        if isinstance(piece, list):
                            piece = "".join(
                                str(x.get("text", "")) if isinstance(x, dict) else str(x) for x in piece
                            )
                        if piece:
                            text_piece = str(piece)
                            content_parts.append(text_piece)
                            yield ("delta", text_piece)
            except ProviderCallError:
                raise
            except Exception as exc:
                partial = "".join(content_parts)
                hint = f"（已接收 {len(partial)} 字符）" if partial else ""
                raise ProviderCallError("stream_error", f"模型流式响应中断: {type(exc).__name__}: {exc}{hint}")
            content = "".join(content_parts)
            if not content.strip():
                last_err = ProviderCallError("empty_response", "模型流式响应为空")
                if attempt < attempts:
                    time.sleep(_backoff(attempt))
                    continue
                raise last_err
            prompt_tokens, completion_tokens, total_tokens = _finish_usage(usage, messages, content)
            yield (
                "done",
                {
                    "content": content,
                    "provider": provider.name,
                    "model": model_name or provider.model,
                    "prompt_tokens": prompt_tokens,
                    "completion_tokens": completion_tokens,
                    "total_tokens": total_tokens,
                    "latency_ms": round((time.monotonic() - started) * 1000, 1),
                    "usage_reported": bool(usage),
                    "truncated": False,
                },
            )
            return
        finally:
            if resp is not None:
                try:
                    resp.close()
                except Exception:
                    pass


def test_provider_connection(provider: Any) -> dict:
    """Perform a minimal connectivity test and return a normalized result dict."""
    checked_at = to_iso(utcnow())
    base_result = {
        "ok": False,
        "status": "failed",
        "message": "",
        "latency_ms": 0.0,
        "model": getattr(provider, "model", None),
        "checked_at": checked_at,
    }
    ptype = getattr(provider, "provider_type", None) or ""
    if ptype == "local":
        base_result.update({
            "ok": True,
            "status": "local",
            "message": "本地规则引擎已就绪，无需外部连接",
            "model": getattr(provider, "model", None) or "local-rules",
        })
        return base_result
    if ptype != "openai_compatible":
        base_result["message"] = f"不支持的 Provider 类型: {ptype}"
        return base_result
    cfg = provider.config if isinstance(provider.config, dict) else {}
    if not provider.base_url:
        base_result["message"] = "未配置 base_url"
        return base_result
    if not provider.model:
        base_result["message"] = "未配置 model"
        return base_result
    if not provider.api_key and not (cfg.get("allow_local") or cfg.get("allow_private")):
        base_result["message"] = "未配置 api_key（若为本地/内网模型服务，请在 config 中设置 allow_local=true（回环）或 allow_private=true（私网））"
        return base_result
    started = time.monotonic()
    try:
        result = call_provider(
            provider,
            [{"role": "user", "content": "ping"}],
            max_tokens=16,
            temperature=0.0,
        )
    except ProviderCallError as exc:
        base_result.update({
            "message": str(exc)[:500],
            "latency_ms": round((time.monotonic() - started) * 1000, 1),
        })
        return base_result
    except Exception as exc:  # pragma: no cover - defensive
        base_result.update({
            "message": f"连接测试异常: {type(exc).__name__}: {exc}"[:500],
            "latency_ms": round((time.monotonic() - started) * 1000, 1),
        })
        return base_result
    base_result.update({
        "ok": True,
        "status": "ok",
        "message": "模型服务连接正常",
        "latency_ms": result.latency_ms,
        "model": result.model or provider.model,
    })
    return base_result
