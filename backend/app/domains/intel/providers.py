"""Threat-intelligence provider adapters (ThreatBook / OTX / URLhaus / generic)."""
from __future__ import annotations

import copy
import json
import threading
import time
from collections import deque
from typing import Any
from urllib.parse import quote

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core import (
    AppError,
    ConflictError,
    NotFoundError,
    ValidationAppError,
    to_iso,
    utcnow,
    write_audit,
)
from app.models import IntelCache, IntelProvider

from .normalize import infer_ioc_type

PROVIDER_TYPES: tuple[str, ...] = ("threatbook", "otx", "abuse_ch", "generic")
DEFAULT_BASE_URLS: dict[str, str] = {
    "threatbook": "https://api.threatbook.cn",
    "otx": "https://otx.alienvault.com",
    "abuse_ch": "https://urlhaus-api.abuse.ch",
}
REQUIRES_API_KEY: tuple[str, ...] = ("threatbook", "otx", "abuse_ch")
MAX_RAW_BYTES = 32 * 1024
_SECRET_KEY_HINTS = ("authorization", "api_key", "apikey", "token", "secret", "cookie", "password")
MASK = "***"


class ProviderError(Exception):
    """A provider request failed (network, auth, rate limit, bad payload...)."""

    def __init__(self, message: str, *, code: str = "provider_error", status_code: int | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.code = code
        self.status_code = status_code


# ---------------------------------------------------------------------------
# HTTP transport (single seam for tests / offline mocking)
# ---------------------------------------------------------------------------
def http_request(
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    params: dict[str, Any] | None = None,
    json_body: Any = None,
    form_body: dict[str, Any] | None = None,
    timeout: float = 10.0,
) -> tuple[int, Any]:
    """Perform an HTTP request and return (status_code, parsed_json_or_text).

    Send-time SSRF re-validation (T30 F-02 / T31 S-07) and redirects are never
    followed: a 3xx answer raises ProviderError(code='redirect_blocked').
    """
    import httpx

    from app.core.outbound import check_outbound_url

    check_outbound_url(url, allow_local=False, allow_private=False, field="url")
    with httpx.Client(timeout=timeout, follow_redirects=False) as client:
        response = client.request(
            method.upper(),
            url,
            headers=headers,
            params=params,
            json=json_body if form_body is None else None,
            data=form_body,
        )
        if 300 <= response.status_code < 400:
            raise ProviderError(
                f"提供方返回重定向响应 (HTTP {response.status_code})，已拒绝跟随（SSRF 防护）",
                code="redirect_blocked",
                status_code=response.status_code,
            )
        try:
            data: Any = response.json()
        except Exception:  # noqa: BLE001
            data = response.text
        return response.status_code, data


# ---------------------------------------------------------------------------
# Rate limiting (in-memory, per provider)
# ---------------------------------------------------------------------------
_RATE_LOCK = threading.Lock()
_RATE_BUCKETS: dict[int, deque] = {}


def reset_rate_limits() -> None:
    with _RATE_LOCK:
        _RATE_BUCKETS.clear()


def _rate_acquire(provider_id: int, limit: int) -> None:
    if not limit or limit <= 0:
        return
    now = time.monotonic()
    with _RATE_LOCK:
        bucket = _RATE_BUCKETS.setdefault(provider_id, deque())
        while bucket and now - bucket[0] > 60.0:
            bucket.popleft()
        if len(bucket) >= limit:
            raise ProviderError("rate_limited: 超出提供方每分钟请求上限", code="rate_limited")
        bucket.append(now)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def normalize_verdict(value: Any) -> str:
    if isinstance(value, bool):
        return "malicious" if value else "benign"
    if isinstance(value, (int, float)):
        if value >= 70:
            return "malicious"
        if value >= 40:
            return "suspicious"
        if value >= 0:
            return "benign"
        return "unknown"
    text = str(value or "").strip().lower()
    if text in ("malicious", "malware", "bad", "black", "c2", "true", "1", "high", "danger", "infected", "phishing"):
        return "malicious"
    if text in ("suspicious", "warn", "warning", "medium", "gray", "grey", "pua", "potentially_unwanted"):
        return "suspicious"
    if text in ("benign", "clean", "good", "safe", "false", "0", "low", "white", "ok", "harmless", "no"):
        return "benign"
    return "unknown"


def trim_raw(raw: Any, limit: int = MAX_RAW_BYTES) -> Any:
    try:
        if isinstance(raw, (dict, list)):
            text = json.dumps(raw, ensure_ascii=False, default=str)
            if len(text.encode("utf-8")) <= limit:
                return raw
            return {"_truncated": True, "preview": text[: limit // 2]}
        text = str(raw)
        if len(text.encode("utf-8")) <= limit:
            return {"text": text}
        return {"_truncated": True, "preview": text[: limit // 2]}
    except Exception:  # noqa: BLE001
        return {"_truncated": True, "preview": str(raw)[:2000]}


def _dig(data: Any, path: str | None, default: Any = None) -> Any:
    if not path:
        return default
    current = data
    for part in str(path).split("."):
        if current is None:
            return default
        if isinstance(current, dict):
            if part not in current:
                return default
            current = current[part]
        elif isinstance(current, (list, tuple)):
            try:
                current = current[int(part)]
            except (ValueError, IndexError):
                return default
        else:
            return default
    return current if current is not None else default


def _score(value: Any) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    if number != number:
        return None
    if 0 < number <= 1 and isinstance(value, float):
        number = number * 100.0
    return round(max(0.0, min(100.0, number)), 2)


def _tags(value: Any) -> list[str]:
    out: list[str] = []
    if value is None:
        return out
    if isinstance(value, str):
        items = [t.strip() for t in value.replace(";", ",").split(",")]
    elif isinstance(value, (list, tuple, set)):
        items = [str(t).strip() for t in value]
    else:
        items = [str(value).strip()]
    for item in items:
        if item and item not in out:
            out.append(item[:64])
        if len(out) >= 20:
            break
    return out


def _first_str(values: list[Any]) -> str | None:
    for v in values:
        if isinstance(v, str) and v.strip():
            return v.strip()
    return None


def _result(
    verdict: str,
    score: float | None,
    threat_type: str | None = None,
    description: str | None = None,
    tags: list[str] | None = None,
    raw: Any = None,
    last_seen: str | None = None,
) -> dict[str, Any]:
    return {
        "verdict": normalize_verdict(verdict),
        "score": _score(score),
        "threat_type": (threat_type or None),
        "description": (description or None),
        "tags": _tags(tags or []),
        "raw": trim_raw(raw),
        "last_seen": last_seen,
    }


# ---------------------------------------------------------------------------
# ThreatBook
# ---------------------------------------------------------------------------
_TB_PATHS = {
    "ip": ("/v3/scene/ip_reputation", "resource"),
    "domain": ("/v3/scene/domain_reputation", "resource"),
    "sha256": ("/v3/file/reputation", "resource"),
    "md5": ("/v3/file/reputation", "resource"),
    "sha1": ("/v3/file/reputation", "resource"),
}


def query_threatbook(provider: IntelProvider, indicator: str, indicator_type: str, timeout: float) -> dict[str, Any]:
    if indicator_type not in _TB_PATHS:
        raise ProviderError(f"ThreatBook 不支持指标类型 {indicator_type}", code="unsupported_indicator")
    path, _ = _TB_PATHS[indicator_type]
    base = (provider.base_url or DEFAULT_BASE_URLS["threatbook"]).rstrip("/")
    url = base + path
    params = {"apikey": provider.api_key or "", "resource": indicator}
    try:
        status, data = http_request("GET", url, params=params, timeout=timeout)
    except Exception as exc:  # noqa: BLE001
        raise ProviderError(f"ThreatBook 请求失败: {type(exc).__name__}: {exc}", code="network_error")
    if status in (401, 403):
        raise ProviderError(f"ThreatBook 鉴权失败 (HTTP {status})", code="auth_error", status_code=status)
    if status == 429:
        raise ProviderError("ThreatBook 请求限流 (HTTP 429)", code="rate_limited", status_code=status)
    if status < 200 or status >= 300:
        raise ProviderError(f"ThreatBook 返回 HTTP {status}", code="http_error", status_code=status)
    if not isinstance(data, dict):
        raise ProviderError("ThreatBook 返回非 JSON 数据", code="bad_response")
    code = data.get("response_code")
    if code not in (0, "0", None):
        msg = data.get("verbose_msg") or data.get("message") or f"response_code={code}"
        raise ProviderError(f"ThreatBook 错误 {code}: {msg}", code="provider_error")
    payload = data.get("data")
    if isinstance(payload, dict):
        inner = payload.get(indicator)
        if isinstance(inner, dict):
            payload = inner
        elif len(payload) == 1:
            only = next(iter(payload.values()))
            if isinstance(only, dict):
                payload = only
    if not isinstance(payload, dict):
        payload = {}
    severity = str(payload.get("severity") or "").strip().lower()
    is_mal = payload.get("is_malicious")
    mal_flag = is_mal is True or str(is_mal).strip().lower() in ("true", "1")
    if mal_flag or severity in ("malicious", "high", "black", "malware", "c2", "botnet", "phishing"):
        verdict = "malicious"
    elif severity in ("suspicious", "medium", "orange", "warn", "warning", "gray", "grey"):
        verdict = "suspicious"
    elif severity in ("clean", "benign", "low", "white", "safe", "normal", "info"):
        verdict = "benign"
    elif is_mal is False or str(is_mal).strip().lower() in ("false", "0"):
        verdict = "benign"
    else:
        verdict = "unknown"
    confidence_level = str(payload.get("confidence_level") or "").strip().lower()
    score = _score(payload.get("threat_score") or payload.get("score"))
    if score is None:
        if verdict == "malicious":
            score = {"high": 90.0, "medium": 75.0, "low": 60.0}.get(confidence_level, 80.0)
        elif verdict == "suspicious":
            score = {"high": 70.0, "medium": 55.0, "low": 40.0}.get(confidence_level, 50.0)
        elif verdict == "benign":
            score = 0.0
    intel = payload.get("intelligences")
    tags: list[Any] = []
    if isinstance(intel, list):
        for item in intel:
            if isinstance(item, str):
                tags.append(item)
            elif isinstance(item, dict):
                tags.append(item.get("name") or item.get("category") or item.get("tag"))
    if isinstance(payload.get("tags"), list):
        tags.extend(payload["tags"])
    threat_type = _first_str([payload.get("threat_type"), payload.get("family"), *(t for t in tags if isinstance(t, str))]) or ("malware" if verdict in ("malicious", "suspicious") else None)
    judgments = payload.get("judgments")
    desc_parts: list[str] = []
    if isinstance(judgments, list):
        desc_parts.extend(str(j) for j in judgments if j)
    elif isinstance(judgments, str) and judgments:
        desc_parts.append(judgments)
    for key in ("description", "detail", "permalink"):
        val = payload.get(key)
        if isinstance(val, str) and val and val not in desc_parts:
            desc_parts.append(val)
    description = "; ".join(desc_parts[:3]) or f"ThreatBook severity={severity or 'unknown'} confidence={confidence_level or 'unknown'}"
    last_seen = _first_str([payload.get("update_time"), payload.get("modify_time")])
    return _result(verdict, score, threat_type, description, tags, data, last_seen)


# ---------------------------------------------------------------------------
# AlienVault OTX
# ---------------------------------------------------------------------------
def query_otx(provider: IntelProvider, indicator: str, indicator_type: str, timeout: float) -> dict[str, Any]:
    sections = {
        "ip": "IPv4",
        "domain": "domain",
        "md5": "file",
        "sha1": "file",
        "sha256": "file",
        "url": "url",
    }
    if indicator_type not in sections:
        raise ProviderError(f"OTX 不支持指标类型 {indicator_type}", code="unsupported_indicator")
    if indicator_type == "ip" and ":" in indicator:
        sections["ip"] = "IPv6"
    base = (provider.base_url or DEFAULT_BASE_URLS["otx"]).rstrip("/")
    url = f"{base}/api/v1/indicators/{sections[indicator_type]}/{quote(indicator, safe='')}/general"
    headers = {"X-OTX-API-KEY": provider.api_key or "", "Accept": "application/json"}
    try:
        status, data = http_request("GET", url, headers=headers, timeout=timeout)
    except Exception as exc:  # noqa: BLE001
        raise ProviderError(f"OTX 请求失败: {type(exc).__name__}: {exc}", code="network_error")
    if status in (401, 403):
        raise ProviderError(f"OTX 鉴权失败 (HTTP {status})", code="auth_error", status_code=status)
    if status == 429:
        raise ProviderError("OTX 请求限流 (HTTP 429)", code="rate_limited", status_code=status)
    if status < 200 or status >= 300:
        raise ProviderError(f"OTX 返回 HTTP {status}", code="http_error", status_code=status)
    if not isinstance(data, dict):
        raise ProviderError("OTX 返回非 JSON 数据", code="bad_response")
    pulse_info = data.get("pulse_info") if isinstance(data.get("pulse_info"), dict) else {}
    pulses = pulse_info.get("pulses") if isinstance(pulse_info.get("pulses"), list) else []
    count = pulse_info.get("count")
    if not isinstance(count, int):
        count = len(pulses)
    validation = data.get("validation") if isinstance(data.get("validation"), list) else []
    tags: list[Any] = []
    pulse_names: list[str] = []
    last_seen = None
    for pulse in pulses[:20]:
        if not isinstance(pulse, dict):
            continue
        if pulse.get("name"):
            pulse_names.append(str(pulse["name"]))
        if isinstance(pulse.get("tags"), list):
            tags.extend(pulse["tags"])
        for key in ("modified", "created"):
            val = pulse.get(key)
            if isinstance(val, str) and (last_seen is None or val > last_seen):
                last_seen = val
    for v in validation[:20]:
        if isinstance(v, dict):
            if v.get("name"):
                tags.append(v.get("name"))
            if v.get("source"):
                tags.append(v.get("source"))
    if count > 0:
        verdict = "malicious"
        score = min(100.0, 60.0 + 5.0 * count)
    elif validation:
        verdict = "malicious"
        score = 75.0
    else:
        verdict = "unknown"
        score = None
    threat_type = "malware" if verdict == "malicious" else None
    clean_tags = _tags(tags)
    if clean_tags:
        threat_type = clean_tags[0] if verdict == "malicious" else threat_type
    desc_parts = []
    if count:
        desc_parts.append(f"OTX 关联 {count} 个情报脉冲")
    if pulse_names:
        desc_parts.append("; ".join(pulse_names[:3]))
    if validation:
        desc_parts.append(f"{len(validation)} 条 AV 验证记录")
    description = "; ".join(desc_parts) or "OTX 未发现关联情报"
    return _result(verdict, score, threat_type, description, clean_tags, data, last_seen)


# ---------------------------------------------------------------------------
# abuse.ch URLhaus
# ---------------------------------------------------------------------------
def query_abuse_ch(provider: IntelProvider, indicator: str, indicator_type: str, timeout: float) -> dict[str, Any]:
    base = (provider.base_url or DEFAULT_BASE_URLS["abuse_ch"]).rstrip("/")
    headers = {"Accept": "application/json"}
    if provider.api_key:
        headers["Auth-Key"] = provider.api_key
    if indicator_type == "url":
        url = f"{base}/v1/url/"
        form = {"url": indicator}
    elif indicator_type in ("sha256", "md5"):
        url = f"{base}/v1/payload/"
        form = {"payload": indicator}
    elif indicator_type == "domain":
        url = f"{base}/v1/host/"
        form = {"host": indicator}
    else:
        raise ProviderError(f"URLhaus 不支持指标类型 {indicator_type}", code="unsupported_indicator")
    try:
        status, data = http_request("POST", url, headers=headers, form_body=form, timeout=timeout)
    except Exception as exc:  # noqa: BLE001
        raise ProviderError(f"URLhaus 请求失败: {type(exc).__name__}: {exc}", code="network_error")
    if status in (401, 403):
        raise ProviderError(f"URLhaus 鉴权失败 (HTTP {status})", code="auth_error", status_code=status)
    if status == 429:
        raise ProviderError("URLhaus 请求限流 (HTTP 429)", code="rate_limited", status_code=status)
    if status < 200 or status >= 300:
        raise ProviderError(f"URLhaus 返回 HTTP {status}", code="http_error", status_code=status)
    if not isinstance(data, dict):
        raise ProviderError("URLhaus 返回非 JSON 数据", code="bad_response")
    query_status = str(data.get("query_status") or "").strip().lower()
    if query_status in ("no_results", "not_found", "no_result"):
        return _result("unknown", None, None, "URLhaus 未收录该指标", [], data)
    if query_status not in ("ok", "is_listed", ""):
        raise ProviderError(f"URLhaus 查询失败: {query_status}", code="provider_error")
    entries = data.get("urls") or data.get("payloads") or []
    count = len(entries) if isinstance(entries, list) else 0
    if query_status == "" and count == 0:
        return _result("unknown", None, None, "URLhaus 未返回结果", [], data)
    tags: list[Any] = []
    if isinstance(data.get("tags"), list):
        tags.extend(data["tags"])
    for key in ("signature", "threat", "malware"):
        if data.get(key):
            tags.append(data[key])
    for entry in (entries[:10] if isinstance(entries, list) else []):
        if isinstance(entry, dict):
            if entry.get("tags") and isinstance(entry["tags"], list):
                tags.extend(entry["tags"])
            if entry.get("signature"):
                tags.append(entry["signature"])
            if entry.get("threat"):
                tags.append(entry["threat"])
    threat_type = _first_str([data.get("threat"), data.get("signature"), data.get("malware")]) or "malware"
    description = f"URLhaus 已收录（{count or '多'} 条记录）"
    if data.get("urlhaus_reference"):
        description += f"：{data['urlhaus_reference']}"
    return _result("malicious", 85.0, threat_type, description, tags, data, data.get("date_added"))


# ---------------------------------------------------------------------------
# Generic configurable provider
# ---------------------------------------------------------------------------
def query_generic(provider: IntelProvider, indicator: str, indicator_type: str, timeout: float) -> dict[str, Any]:
    config = provider.config if isinstance(provider.config, dict) else {}
    base = (provider.base_url or "").rstrip("/")
    template = config.get("url_template")
    if template:
        url = str(template)
        if url.startswith("/") and base:
            url = base + url
        elif "://" not in url:
            url = (base + "/" + url.lstrip("/")) if base else url
    elif base:
        url = base + "/{indicator}"
    else:
        raise ProviderError("generic 提供方缺少 base_url 或 config.url_template", code="bad_config")
    has_placeholder = "{indicator}" in url or "{indicator_type}" in url
    url = url.replace("{indicator}", quote(indicator, safe="")).replace("{indicator_type}", quote(indicator_type, safe=""))
    method = str(config.get("method") or "GET").upper()
    if method not in ("GET", "POST"):
        raise ProviderError("generic 提供方 method 仅支持 GET/POST", code="bad_config")
    headers = {"Accept": "application/json"}
    cfg_headers = config.get("headers")
    if isinstance(cfg_headers, dict):
        headers.update({str(k): str(v) for k, v in cfg_headers.items()})
    lower_keys = {k.lower() for k in headers}
    if provider.api_key:
        hdr = str(config.get("api_key_header") or "X-API-Key")
        if "authorization" not in lower_keys and hdr.lower() not in lower_keys:
            headers[hdr] = provider.api_key
    params = None
    json_body = None
    if method == "GET":
        if not has_placeholder:
            params = {"indicator": indicator, "indicator_type": indicator_type}
    else:
        json_body = {"indicator": indicator, "indicator_type": indicator_type}
    try:
        status, data = http_request(method, url, headers=headers, params=params, json_body=json_body, timeout=timeout)
    except Exception as exc:  # noqa: BLE001
        raise ProviderError(f"generic 提供方请求失败: {type(exc).__name__}: {exc}", code="network_error")
    if status in (401, 403):
        raise ProviderError(f"generic 提供方鉴权失败 (HTTP {status})", code="auth_error", status_code=status)
    if status == 429:
        raise ProviderError("generic 提供方请求限流 (HTTP 429)", code="rate_limited", status_code=status)
    if status < 200 or status >= 300:
        raise ProviderError(f"generic 提供方返回 HTTP {status}", code="http_error", status_code=status)
    paths = config.get("json_paths") if isinstance(config.get("json_paths"), dict) else {}
    verdict_path = paths.get("verdict") or "verdict"
    raw_verdict = _dig(data, verdict_path)
    if raw_verdict is None:
        raise ProviderError(
            f"generic 响应缺少 verdict 字段（json_paths.verdict={verdict_path}）",
            code="bad_response",
        )
    verdict = normalize_verdict(raw_verdict)
    score = _score(_dig(data, paths.get("score") or "score"))
    threat_type = _dig(data, paths.get("threat_type") or "threat_type")
    description = _dig(data, paths.get("description") or "description")
    tags_val = _dig(data, paths.get("tags") or "tags")
    last_seen = _dig(data, paths.get("last_seen") or "last_seen")
    return _result(
        verdict,
        score,
        str(threat_type) if threat_type is not None else None,
        str(description) if description is not None else None,
        _tags(tags_val),
        data,
        str(last_seen) if last_seen is not None else None,
    )


_ADAPTERS = {
    "threatbook": query_threatbook,
    "otx": query_otx,
    "abuse_ch": query_abuse_ch,
    "generic": query_generic,
}


def query_provider(provider: IntelProvider, indicator: str, indicator_type: str, *, timeout: float | None = None) -> dict[str, Any]:
    """Query one provider (no cache, rate-limited). Raises ProviderError on failure."""
    adapter = _ADAPTERS.get(provider.provider)
    if adapter is None:
        raise ProviderError(f"未知的提供方类型: {provider.provider}", code="bad_config")
    _rate_acquire(provider.id or 0, int(provider.rate_limit_per_minute or 0))
    t0 = time.monotonic()
    result = adapter(provider, indicator, indicator_type, float(timeout or provider.timeout_seconds or 10.0))
    result["latency_ms"] = round((time.monotonic() - t0) * 1000.0, 1)
    return result


# ---------------------------------------------------------------------------
# Provider CRUD
# ---------------------------------------------------------------------------
def _mask_secret(value: Any) -> Any:
    if value is None or value == "":
        return value
    return MASK


def _mask_config(config: Any) -> Any:
    if not isinstance(config, dict):
        return config
    out = copy.deepcopy(config)
    for section in ("headers",):
        if isinstance(out.get(section), dict):
            for key in list(out[section].keys()):
                if any(h in str(key).lower() for h in _SECRET_KEY_HINTS):
                    out[section][key] = MASK
    for key in list(out.keys()):
        if any(h in str(key).lower() for h in _SECRET_KEY_HINTS) and isinstance(out[key], str):
            out[key] = MASK
    return out


def _restore_masked(old: Any, new: Any) -> Any:
    if isinstance(new, dict) and isinstance(old, dict):
        out = {}
        for key, value in new.items():
            if value == MASK and key in old:
                out[key] = copy.deepcopy(old[key])
            else:
                out[key] = _restore_masked(old.get(key), value)
        return out
    if isinstance(new, list) and isinstance(old, list):
        return [_restore_masked(old[i] if i < len(old) else None, v) for i, v in enumerate(new)]
    return copy.deepcopy(new)


def provider_to_dict(provider: IntelProvider) -> dict[str, Any]:
    has_key = bool(provider.api_key)
    return {
        "id": provider.id,
        "name": provider.name,
        "provider": provider.provider,
        "enabled": bool(provider.enabled),
        "api_key": MASK if has_key else None,
        "has_api_key": has_key,
        "base_url": provider.base_url,
        "timeout_seconds": provider.timeout_seconds,
        "rate_limit_per_minute": provider.rate_limit_per_minute,
        "cache_ttl_seconds": provider.cache_ttl_seconds,
        "config": _mask_config(provider.config or {}),
        "last_checked_at": to_iso(provider.last_checked_at) if provider.last_checked_at else None,
        "last_status": provider.last_status,
        "last_error": provider.last_error,
        "created_at": to_iso(provider.created_at) if provider.created_at else None,
        "updated_at": to_iso(provider.updated_at) if provider.updated_at else None,
    }


def list_providers(db: Session) -> dict[str, Any]:
    rows = db.scalars(select(IntelProvider).order_by(IntelProvider.id.asc())).all()
    return {"items": [provider_to_dict(p) for p in rows], "total": len(rows)}


def get_provider(db: Session, provider_id: int) -> IntelProvider:
    provider = db.get(IntelProvider, provider_id)
    if provider is None:
        raise NotFoundError("情报提供方不存在", details={"id": provider_id})
    return provider


def _validate_base_url(value: Any) -> str | None:
    if value is None or str(value).strip() == "":
        return None
    text = str(value).strip().rstrip("/")
    from app.core.outbound import validate_outbound_url as _core_validate

    try:
        text = _core_validate(
            text, allow_local=False, allow_private=False, field="base_url",
            max_length=512, message_prefix="base_url ",
        ).rstrip("/")
    except ValidationAppError as exc:
        raise ValidationAppError(exc.message, details=[{"field": "base_url", "message": exc.message}]) from None
    return text


def _validate_generic_config(config: Any) -> dict[str, Any]:
    if config is None:
        return {}
    if not isinstance(config, dict):
        raise ValidationAppError("config 必须为对象", details=[{"field": "config", "message": "必须为对象"}])
    out = copy.deepcopy(config)
    if "url_template" in out and out["url_template"] is not None:
        if not isinstance(out["url_template"], str) or not out["url_template"].strip():
            raise ValidationAppError("config.url_template 必须为非空字符串", details=[{"field": "config.url_template", "message": "必须为非空字符串"}])
        tpl = out["url_template"].strip()
        if len(tpl) > 1024:
            raise ValidationAppError("config.url_template 过长", details=[{"field": "config.url_template", "message": "最长 1024 字符"}])
        if "://" in tpl or tpl.startswith("//"):
            # Absolute template: validate the scheme/host part (replace placeholders
            # with a harmless sample token first; DNS is resolved when configured).
            sample = tpl.replace("{indicator_type}", "ip").replace("{indicator}", "example.invalid")
            from app.core.outbound import validate_outbound_url as _core_validate

            try:
                _core_validate(
                    sample, allow_local=False, allow_private=False, field="config.url_template",
                    max_length=2048, message_prefix="config.url_template ",
                )
            except ValidationAppError as exc:
                raise ValidationAppError(exc.message, details=[{"field": "config.url_template", "message": exc.message}]) from None
        out["url_template"] = tpl
    method = out.get("method")
    if method is not None:
        if not isinstance(method, str) or method.upper() not in ("GET", "POST"):
            raise ValidationAppError("config.method 仅支持 GET/POST", details=[{"field": "config.method", "message": "仅支持 GET/POST"}])
        out["method"] = method.upper()
    headers = out.get("headers")
    if headers is not None:
        if not isinstance(headers, dict) or any(not isinstance(k, str) or not isinstance(v, (str, int, float)) for k, v in headers.items()):
            raise ValidationAppError("config.headers 必须为字符串键值对象", details=[{"field": "config.headers", "message": "必须为字符串键值对象"}])
        out["headers"] = {str(k): str(v) for k, v in headers.items()}
    paths = out.get("json_paths")
    if paths is not None:
        if not isinstance(paths, dict) or any(not isinstance(k, str) or not isinstance(v, str) for k, v in paths.items()):
            raise ValidationAppError("config.json_paths 必须为字符串键值对象", details=[{"field": "config.json_paths", "message": "必须为字符串键值对象"}])
        out["json_paths"] = {str(k): str(v) for k, v in paths.items()}
    if out.get("test_indicator") is not None and not isinstance(out["test_indicator"], str):
        raise ValidationAppError("config.test_indicator 必须为字符串", details=[{"field": "config.test_indicator", "message": "必须为字符串"}])
    return out


def _validate_provider_fields(
    provider_type: str,
    *,
    api_key: Any,
    base_url: Any,
    timeout_seconds: Any,
    rate_limit_per_minute: Any,
    cache_ttl_seconds: Any,
    config: Any,
    creating: bool,
) -> dict[str, Any]:
    errors: list[dict[str, str]] = []
    out: dict[str, Any] = {}
    if provider_type not in PROVIDER_TYPES:
        raise ValidationAppError(
            f"provider 必须为 {', '.join(PROVIDER_TYPES)} 之一",
            details=[{"field": "provider", "message": f"支持 {', '.join(PROVIDER_TYPES)}"}],
        )
    if api_key is None:
        out["api_key"] = None
    else:
        out["api_key"] = str(api_key).strip() or None
    if out["api_key"] is None and creating and provider_type in REQUIRES_API_KEY:
        errors.append({"field": "api_key", "message": f"{provider_type} 提供方必须配置 api_key"})
    if len(out.get("api_key") or "") > 512:
        errors.append({"field": "api_key", "message": "最长 512 字符"})
    try:
        out["base_url"] = _validate_base_url(base_url)
    except ValidationAppError as exc:
        errors.append({"field": "base_url", "message": exc.message})
        out["base_url"] = None
    if timeout_seconds is not None:
        try:
            t = float(timeout_seconds)
        except (TypeError, ValueError):
            errors.append({"field": "timeout_seconds", "message": "必须为数字"})
        else:
            if t < 1 or t > 30:
                errors.append({"field": "timeout_seconds", "message": "必须在 1-30 之间"})
            out["timeout_seconds"] = t
    if rate_limit_per_minute is not None:
        if isinstance(rate_limit_per_minute, bool) or not isinstance(rate_limit_per_minute, int) or rate_limit_per_minute < 1 or rate_limit_per_minute > 600:
            errors.append({"field": "rate_limit_per_minute", "message": "必须为 1-600 的整数"})
        else:
            out["rate_limit_per_minute"] = rate_limit_per_minute
    if cache_ttl_seconds is not None:
        if isinstance(cache_ttl_seconds, bool) or not isinstance(cache_ttl_seconds, int) or cache_ttl_seconds < 0 or cache_ttl_seconds > 86400:
            errors.append({"field": "cache_ttl_seconds", "message": "必须为 0-86400 的整数"})
        else:
            out["cache_ttl_seconds"] = cache_ttl_seconds
    try:
        if provider_type == "generic":
            out["config"] = _validate_generic_config(config)
        else:
            if config is not None and not isinstance(config, dict):
                raise ValidationAppError("config 必须为对象", details=[{"field": "config", "message": "必须为对象"}])
            out["config"] = copy.deepcopy(config) if isinstance(config, dict) else {}
    except ValidationAppError as exc:
        errors.append({"field": "config", "message": exc.message})
    if creating and provider_type == "generic":
        cfg = out.get("config") or {}
        if not out.get("base_url") and not cfg.get("url_template"):
            errors.append({"field": "base_url", "message": "generic 提供方必须配置 base_url 或 config.url_template"})
    if errors:
        raise ValidationAppError("提供方配置校验失败", details={"errors": errors})
    return out


def create_provider(
    db: Session,
    payload: dict[str, Any],
    *,
    user: Any = None,
    request: Any = None,
) -> IntelProvider:
    name = str(payload.get("name") or "").strip()
    if not name or len(name) > 64:
        raise ValidationAppError("name 必填且长度不超过 64", details=[{"field": "name", "message": "必填，最长 64 字符"}])
    if db.scalar(select(IntelProvider).where(IntelProvider.name == name)) is not None:
        raise ConflictError("提供方名称已存在", details={"name": name})
    provider_type = str(payload.get("provider") or "").strip().lower()
    fields = _validate_provider_fields(
        provider_type,
        api_key=payload.get("api_key"),
        base_url=payload.get("base_url"),
        timeout_seconds=payload.get("timeout_seconds", 10.0),
        rate_limit_per_minute=payload.get("rate_limit_per_minute", 30),
        cache_ttl_seconds=payload.get("cache_ttl_seconds", 3600),
        config=payload.get("config"),
        creating=True,
    )
    enabled = payload.get("enabled", True)
    if not isinstance(enabled, bool):
        raise ValidationAppError("enabled 必须为布尔值", details=[{"field": "enabled", "message": "必须为布尔值"}])
    provider = IntelProvider(
        name=name,
        provider=provider_type,
        enabled=enabled,
        api_key=fields.get("api_key"),
        base_url=fields.get("base_url"),
        timeout_seconds=fields.get("timeout_seconds", 10.0),
        rate_limit_per_minute=fields.get("rate_limit_per_minute", 30),
        cache_ttl_seconds=fields.get("cache_ttl_seconds", 3600),
        config=fields.get("config") or {},
    )
    db.add(provider)
    db.flush()
    write_audit(
        db,
        request=request,
        user=user,
        action="intel.provider.create",
        resource_type="intel_provider",
        resource_id=provider.id,
        detail={"name": name, "provider": provider_type, "enabled": enabled, "has_api_key": bool(provider.api_key)},
    )
    db.commit()
    db.refresh(provider)
    return provider


def patch_provider(
    db: Session,
    provider: IntelProvider,
    payload: dict[str, Any],
    *,
    user: Any = None,
    request: Any = None,
) -> IntelProvider:
    changed: list[str] = []
    provider_type = provider.provider
    if "provider" in payload and payload.get("provider") is not None:
        new_type = str(payload["provider"]).strip().lower()
        if new_type != provider_type:
            raise ValidationAppError("provider 类型不可修改", details=[{"field": "provider", "message": "不可修改"}])
    if "name" in payload and payload.get("name") is not None:
        new_name = str(payload["name"]).strip()
        if not new_name or len(new_name) > 64:
            raise ValidationAppError("name 必填且长度不超过 64", details=[{"field": "name", "message": "必填，最长 64 字符"}])
        if new_name != provider.name:
            dup = db.scalar(select(IntelProvider).where(IntelProvider.name == new_name, IntelProvider.id != provider.id))
            if dup is not None:
                raise ConflictError("提供方名称已存在", details={"name": new_name})
            provider.name = new_name
            changed.append("name")
    api_key = payload.get("api_key") if "api_key" in payload else (provider.api_key if provider.api_key else None)
    if api_key == MASK:
        api_key = provider.api_key
    base_url = payload.get("base_url") if "base_url" in payload else provider.base_url
    timeout_seconds = payload.get("timeout_seconds") if "timeout_seconds" in payload else provider.timeout_seconds
    rate_limit = payload.get("rate_limit_per_minute") if "rate_limit_per_minute" in payload else provider.rate_limit_per_minute
    cache_ttl = payload.get("cache_ttl_seconds") if "cache_ttl_seconds" in payload else provider.cache_ttl_seconds
    if "config" in payload:
        incoming = payload.get("config")
        config = _restore_masked(provider.config or {}, incoming) if incoming is not None else {}
    else:
        config = provider.config
    fields = _validate_provider_fields(
        provider_type,
        api_key=api_key,
        base_url=base_url,
        timeout_seconds=timeout_seconds,
        rate_limit_per_minute=rate_limit,
        cache_ttl_seconds=cache_ttl,
        config=config,
        creating=False,
    )
    for key in ("api_key", "base_url", "timeout_seconds", "rate_limit_per_minute", "cache_ttl_seconds", "config"):
        if key in payload or key in fields:
            setattr(provider, key, fields.get(key))
            changed.append(key)
    if "enabled" in payload:
        if not isinstance(payload["enabled"], bool):
            raise ValidationAppError("enabled 必须为布尔值", details=[{"field": "enabled", "message": "必须为布尔值"}])
        provider.enabled = payload["enabled"]
        changed.append("enabled")
    provider.updated_at = utcnow()
    db.flush()
    write_audit(
        db,
        request=request,
        user=user,
        action="intel.provider.update",
        resource_type="intel_provider",
        resource_id=provider.id,
        detail={"fields": sorted(set(changed))},
    )
    db.commit()
    db.refresh(provider)
    return provider


def delete_provider(
    db: Session,
    provider: IntelProvider,
    *,
    user: Any = None,
    request: Any = None,
) -> None:
    from sqlalchemy import delete as sa_delete

    pid = provider.id
    name = provider.name
    db.execute(sa_delete(IntelCache).where(IntelCache.provider == name))
    db.delete(provider)
    db.flush()
    write_audit(
        db,
        request=request,
        user=user,
        action="intel.provider.delete",
        resource_type="intel_provider",
        resource_id=pid,
        detail={"name": name},
    )
    db.commit()


def test_provider(
    db: Session,
    provider: IntelProvider,
    *,
    user: Any = None,
    request: Any = None,
) -> dict[str, Any]:
    checked_at = utcnow()
    config = provider.config if isinstance(provider.config, dict) else {}
    indicator = str(config.get("test_indicator") or "8.8.8.8")
    indicator_type = infer_ioc_type(indicator, allow_ja3=True) or "ip"
    result: dict[str, Any] = {"ok": False, "status": "failed", "message": "", "latency_ms": 0.0, "checked_at": to_iso(checked_at)}
    if not provider.enabled:
        result["status"] = "disabled"
        result["message"] = "提供方已禁用"
    elif provider.provider == "generic":
        cfg_url = config.get("url_template")
        if not provider.base_url and not cfg_url:
            result["status"] = "failed"
            result["message"] = "generic 提供方缺少 base_url 或 config.url_template"
        else:
            result.update(_do_test(provider, indicator, indicator_type))
    else:
        result.update(_do_test(provider, indicator, indicator_type))
    provider.last_checked_at = checked_at
    provider.last_status = result["status"]
    provider.last_error = None if result["ok"] else (result["message"] or "unknown")[:2000]
    db.flush()
    write_audit(
        db,
        request=request,
        user=user,
        action="intel.provider.test",
        resource_type="intel_provider",
        resource_id=provider.id,
        outcome="success" if result["ok"] else "failure",
        detail={"status": result["status"], "ok": result["ok"], "latency_ms": result["latency_ms"]},
    )
    db.commit()
    return result


def _do_test(provider: IntelProvider, indicator: str, indicator_type: str) -> dict[str, Any]:
    t0 = time.monotonic()
    try:
        res = query_provider(provider, indicator, indicator_type)
    except ProviderError as exc:
        return {
            "ok": False,
            "status": "failed",
            "message": exc.message,
            "latency_ms": round((time.monotonic() - t0) * 1000.0, 1),
        }
    except Exception as exc:  # noqa: BLE001
        return {
            "ok": False,
            "status": "failed",
            "message": f"{type(exc).__name__}: {exc}",
            "latency_ms": round((time.monotonic() - t0) * 1000.0, 1),
        }
    latency = res.get("latency_ms") or round((time.monotonic() - t0) * 1000.0, 1)
    return {
        "ok": True,
        "status": "ok",
        "message": f"连接正常：{res.get('verdict')} (score={res.get('score')})",
        "latency_ms": latency,
    }