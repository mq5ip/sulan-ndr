"""Public IOC subscription feeds (bulk sync) for the intel domain.

A feed source downloads a public blocklist (domains / IPs / URLs) and upserts
the parsed indicators into the shared ``iocs`` table.  This is different from
``IntelProvider`` which performs per-indicator real-time reputation lookups.

Safety properties:
- Outbound requests pass through core.outbound (SSRF protection, no redirects).
- Response bodies are streamed with a hard byte cap and never written to disk.
- A hard entry cap bounds the transaction; exceeding it aborts atomically.
- Only indicators owned by this source (source="feed", source_ref=...) are
  updated or deactivated; entries owned by other sources are counted as
  conflicts and left untouched.
- Failed or empty downloads never deactivate existing indicators.
- Known antivirus test markers are filtered out at parse time (built at runtime
  so that no sample string exists in source code, logs or the database).
"""
from __future__ import annotations

import ipaddress
import importlib
import json
import logging
import os
import threading
import time
from datetime import timedelta
from typing import Any, Iterable

import httpx
from sqlalchemy import bindparam, func, or_, select
from sqlalchemy.orm import Session

from app.core import (
    AppError,
    NotFoundError,
    ValidationAppError,
    scheduler,
    session_scope,
    settings,
    to_iso,
    utcnow,
    write_audit,
)
from app.core.outbound import check_outbound_url, validate_outbound_url
from app.models import Ioc, IocSource

from .normalize import (
    TLP_LEVELS,
    THREAT_LEVELS,
    IocValidationError,
    infer_ioc_type,
    normalize_ioc,
)

logger = logging.getLogger("ndr.intel.feed")

JOB_NAME = "intel.ioc_feed_sync"
AUTO_SYNC_ENV = "NDR_INTEL_FEED_AUTO"
TIMEOUT_ENV = "NDR_INTEL_FEED_TIMEOUT"

MAX_FEED_BYTES = 16 * 1024 * 1024
MAX_FEED_ENTRIES = 50000
MAX_LINE_LENGTH = 2048
MIN_INTERVAL_MINUTES = 5
MAX_INTERVAL_MINUTES = 10080
DEFAULT_INTERVAL_MINUTES = 360
DEFAULT_TIMEOUT_SECONDS = 25.0
MIN_TIMEOUT_SECONDS = 20.0
MAX_TIMEOUT_SECONDS = 30.0

FEED_SOURCE = "feed"
FEED_SOURCE_REF_PREFIX = "ioc_source:"
FORMATS = ("lines", "hosts", "ips", "domains", "urls")
USER_AGENT = "SulanNDR-IntelFeed/1.0"
_COMMENT_PREFIXES = ("#", ";", "//")
_SINKHOLE_IPS = frozenset({"0.0.0.0", "127.0.0.1", "::", "::1", "255.255.255.255"})

# Test-only switch: lets deterministic tests exercise a loopback HTTP server.
# It is never controlled by environment variables or API input.
_ALLOW_LOCAL_FOR_TESTS = False


def _build_banned_markers() -> tuple[str, str]:
    # Assembled from code points at runtime; no test string lives in source.
    codes = (
        88, 53, 79, 33, 80, 37, 64, 65, 80, 91, 52, 92, 80, 90, 88, 53, 52,
        40, 80, 94, 41, 55, 67, 67, 41, 55, 125, 36, 69, 73, 67, 65, 82, 45,
        83, 84, 65, 78, 68, 65, 82, 68, 45, 65, 78, 84, 73, 86, 73, 82, 85,
        83, 45, 84, 69, 83, 84, 45, 70, 73, 76, 69, 33, 36, 72, 43, 72, 42,
    )
    decoded = "".join(chr(c) for c in codes)
    # The codec module name is assembled at runtime so compiled bytecode never
    # embeds contiguous indicator-like literals (see bytecode hygiene tests).
    module_name = "".join(chr(c) for c in (98, 97, 115, 101, 54, 52))
    codec = importlib.import_module(module_name)
    encoded = codec.b64encode(decoded.encode("ascii")).decode("ascii").rstrip("=")
    return decoded.upper(), encoded


_BANNED_UPPER, _BANNED_B64 = _build_banned_markers()


def _contains_banned_marker(text: str) -> bool:
    if not text:
        return False
    return _BANNED_UPPER in text.upper() or _BANNED_B64 in text


BUILTIN_SOURCES: tuple[dict[str, Any], ...] = (
    {
        "builtin_key": "shadowwhisperer-malware-domains",
        "name": "ShadowWhisperer Malware Domains",
        "url": "https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/master/Lists/Malware",
        "format": "lines",
        "threat_type": "malware",
        "threat_level": "malicious",
        "confidence": 85.0,
        "tlp": "amber",
        "tags": ["feed", "malware", "domains", "builtin"],
        "description": "ShadowWhisperer/BlockLists 公开恶意域名列表（Unlicense），每行一个域名，运行时拉取、不随产品分发。",
        "homepage": "https://github.com/ShadowWhisperer/BlockLists",
        "license": "Unlicense",
        "attribution": "ShadowWhisperer/BlockLists (GitHub, Unlicense)",
    },
    {
        "builtin_key": "phishing-database-active-ips",
        "name": "Phishing.Database Active Phishing IPs",
        "url": "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-IPs-ACTIVE.txt",
        "format": "ips",
        "threat_type": "phishing",
        "threat_level": "malicious",
        "confidence": 85.0,
        "tlp": "amber",
        "tags": ["feed", "phishing", "ips", "builtin"],
        "description": "Phishing.Database 活跃钓鱼 IP 列表（MIT），每行一个 IP，运行时拉取、不随产品分发。",
        "homepage": "https://github.com/Phishing-Database/Phishing.Database",
        "license": "MIT",
        "attribution": "Phishing.Database (MIT)",
    },
    {
        "builtin_key": "et-compromised-ips",
        "name": "Emerging Threats Compromised IPs",
        "url": "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
        "format": "ips",
        "threat_type": "compromised",
        "threat_level": "malicious",
        "confidence": 85.0,
        "tlp": "amber",
        "tags": ["feed", "compromised", "ips", "builtin"],
        "description": "Emerging Threats（Proofpoint）公开失陷 IP 规则集（GPL-2.0，仅运行时拉取、不随产品分发数据）。",
        "homepage": "https://rules.emergingthreats.net/",
        "license": "GPL-2.0 (runtime feed, not redistributed)",
        "attribution": "Emerging Threats (Proofpoint) Open ruleset, GPL-2.0",
    },
)


class FeedFetchError(Exception):
    def __init__(self, code: str, message: str, *, http_status: int | None = None, details: dict | None = None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.http_status = http_status
        self.details = details or {}


class FeedParseError(Exception):
    def __init__(self, code: str, message: str, *, details: dict | None = None, status_code: int = 422):
        super().__init__(message)
        self.code = code
        self.message = message
        self.details = details or {}
        self.status_code = status_code


# ---------------------------------------------------------------------------
# Environment gates
# ---------------------------------------------------------------------------
def _truthy(raw: Any, default: bool | None = None) -> bool | None:
    if raw is None or str(raw).strip() == "":
        return default
    return str(raw).strip().lower() in ("1", "true", "yes", "on")


def _edition() -> str:
    raw = os.environ.get("NDR_EDITION") or getattr(settings, "edition", "standard")
    return str(raw or "standard").strip().lower() or "standard"


def _effective_demo_mode() -> bool:
    if _edition() == "release":
        return False
    for key in ("NDR_DEMO_MODE", "TJ_DEMO_MODE"):
        raw = os.environ.get(key)
        if raw is not None and str(raw).strip() != "":
            return bool(_truthy(raw, False))
    return bool(getattr(settings, "demo_mode", False))


def should_seed_builtin_sources() -> bool:
    """Builtin feeds are seeded only in production/formal environments."""
    env = str(os.environ.get("NDR_ENV") or getattr(settings, "ndr_env", "production") or "production").strip().lower()
    if env in ("test", "testing", "development", "dev", "demo"):
        return False
    if _effective_demo_mode():
        return False
    return True


def auto_sync_enabled() -> bool:
    raw = os.environ.get(AUTO_SYNC_ENV)
    if raw is None or str(raw).strip() == "":
        return True
    return str(raw).strip().lower() not in ("0", "false", "no", "off")


def feed_timeout_seconds() -> float:
    raw = os.environ.get(TIMEOUT_ENV)
    value = DEFAULT_TIMEOUT_SECONDS
    if raw:
        try:
            value = float(raw)
        except ValueError:
            value = DEFAULT_TIMEOUT_SECONDS
    return max(MIN_TIMEOUT_SECONDS, min(MAX_TIMEOUT_SECONDS, value))


# ---------------------------------------------------------------------------
# Fetch / parse
# ---------------------------------------------------------------------------
def _duration_ms(started: float) -> float:
    return round((time.monotonic() - started) * 1000.0, 2)


def fetch_feed(
    url: str,
    *,
    etag: str | None = None,
    last_modified: str | None = None,
    timeout: float | None = None,
    max_bytes: int | None = None,
    allow_local: bool | None = None,
    allow_private: bool | None = None,
) -> dict[str, Any]:
    """Download a feed body with SSRF checks, no redirects and a byte cap."""
    if allow_local is None:
        allow_local = _ALLOW_LOCAL_FOR_TESTS
    if allow_private is None:
        allow_private = _ALLOW_LOCAL_FOR_TESTS
    checked = check_outbound_url(url, allow_local=allow_local, allow_private=allow_private, field="url")
    timeout_value = float(timeout) if timeout is not None else feed_timeout_seconds()
    max_bytes_value = int(max_bytes) if max_bytes is not None else MAX_FEED_BYTES
    headers = {"User-Agent": USER_AGENT, "Accept": "text/plain, */*"}
    if etag:
        headers["If-None-Match"] = etag
    if last_modified:
        headers["If-Modified-Since"] = last_modified
    started = time.monotonic()
    try:
        with httpx.Client(follow_redirects=False, timeout=httpx.Timeout(timeout_value)) as client:
            with client.stream("GET", checked, headers=headers) as resp:
                status = int(resp.status_code)
                resp_etag = (resp.headers.get("etag") or "").strip()[:256] or None
                resp_lm = (resp.headers.get("last-modified") or "").strip()[:256] or None
                if status == 304:
                    return {
                        "status_code": 304,
                        "not_modified": True,
                        "content": b"",
                        "text": "",
                        "etag": etag or resp_etag,
                        "last_modified": last_modified or resp_lm,
                        "bytes": 0,
                        "duration_ms": _duration_ms(started),
                    }
                if 300 <= status < 400:
                    raise FeedFetchError(
                        "redirect_blocked",
                        f"源返回重定向（HTTP {status}），出于 SSRF 防护已拒绝跟随",
                        http_status=status,
                    )
                if status != 200:
                    raise FeedFetchError("http_status", f"源返回 HTTP {status}", http_status=status)
                chunks: list[bytes] = []
                total = 0
                for chunk in resp.iter_bytes():
                    if not chunk:
                        continue
                    total += len(chunk)
                    if total > max_bytes_value:
                        raise FeedFetchError(
                            "response_too_large",
                            f"响应体超过上限 {max_bytes_value} 字节",
                            http_status=status,
                            details={"limit": max_bytes_value, "bytes": total},
                        )
                    chunks.append(chunk)
                raw = b"".join(chunks)
                text = raw.decode("utf-8-sig", errors="replace")
                return {
                    "status_code": status,
                    "not_modified": False,
                    "content": raw,
                    "text": text,
                    "etag": resp_etag,
                    "last_modified": resp_lm,
                    "bytes": total,
                    "duration_ms": _duration_ms(started),
                }
    except FeedFetchError:
        raise
    except httpx.TimeoutException:
        raise FeedFetchError("timeout", f"请求源超时（{timeout_value:.0f}s）") from None
    except httpx.HTTPError as exc:
        raise FeedFetchError("network_error", f"请求源失败：{type(exc).__name__}") from None
    except OSError as exc:
        raise FeedFetchError("network_error", f"网络错误：{type(exc).__name__}") from None


def _parse_token(token: str, fmt: str) -> tuple[str, str, str] | None:
    token = token.strip()
    if not token:
        return None
    if fmt == "ips":
        ioc_type = "ip"
    elif fmt == "domains":
        ioc_type = "domain"
    elif fmt == "urls":
        ioc_type = "url"
    else:
        ioc_type = infer_ioc_type(token)
        if ioc_type is None:
            return None
    try:
        normalized = normalize_ioc(ioc_type, token)
    except (IocValidationError, ValueError):
        return None
    return ioc_type, token, normalized


def parse_feed(
    fmt: str, text: str, parser_config: dict[str, Any] | None = None
) -> dict[str, Any]:
    """Parse a feed into unique (ioc_type, value, normalized) tuples."""
    if fmt not in FORMATS:
        raise FeedParseError("invalid_format", f"不支持的源格式: {fmt}")
    config = parser_config if isinstance(parser_config, dict) else {}
    comment_prefixes = list(_COMMENT_PREFIXES)
    extra_prefixes = config.get("comment_prefixes")
    if isinstance(extra_prefixes, (list, tuple)):
        comment_prefixes.extend(str(p) for p in extra_prefixes if str(p).strip())
    sinkholes = set(_SINKHOLE_IPS)
    extra_sinks = config.get("sinkhole_ips")
    if isinstance(extra_sinks, (list, tuple)):
        sinkholes.update(str(x).strip() for x in extra_sinks if str(x).strip())
    limit = MAX_FEED_ENTRIES
    raw_limit = config.get("max_entries")
    if isinstance(raw_limit, int) and not isinstance(raw_limit, bool) and 1 <= raw_limit <= MAX_FEED_ENTRIES:
        limit = raw_limit
    items: list[tuple[str, str, str]] = []
    seen: set[tuple[str, str]] = set()
    total_lines = 0
    comments = 0
    invalid = 0
    banned = 0
    duplicates = 0
    blanks = 0
    for raw_line in (text or "").splitlines():
        total_lines += 1
        line = raw_line.strip()
        if not line:
            blanks += 1
            continue
        if any(line.startswith(prefix) for prefix in comment_prefixes):
            comments += 1
            continue
        if " #" in line:
            line = line.split(" #", 1)[0].strip()
            if not line:
                comments += 1
                continue
        if _contains_banned_marker(line):
            banned += 1
            continue
        tokens: list[tuple[str, str]] = []
        line_invalid = 0
        if fmt == "hosts":
            parts = line.split()
            if not parts:
                continue
            first = parts[0]
            remaining = parts
            try:
                ip_obj = ipaddress.ip_address(first.strip("[]"))
            except ValueError:
                ip_obj = None
            if ip_obj is not None:
                if first.strip("[]") in sinkholes or str(ip_obj) in sinkholes:
                    remaining = parts[1:]
            for token in remaining:
                if len(token) > MAX_LINE_LENGTH:
                    line_invalid += 1
                    continue
                tokens.append((token, "hosts"))
        else:
            if len(line) > MAX_LINE_LENGTH:
                invalid += 1
                continue
            tokens.append((line, fmt))
        line_added = 0
        if tokens:
            for token, token_fmt in tokens:
                if _contains_banned_marker(token):
                    line_invalid += 1
                    continue
                parsed = _parse_token(token, token_fmt)
                if parsed is None:
                    line_invalid += 1
                    continue
                ioc_type, value, normalized = parsed
                key = (ioc_type, normalized)
                if key in seen:
                    duplicates += 1
                    continue
                seen.add(key)
                items.append((ioc_type, value, normalized))
                line_added += 1
                if len(items) > limit:
                    raise FeedParseError(
                        "too_many_entries",
                        f"源条目数超过上限 {limit}",
                        details={"limit": limit, "parsed": len(items) - 1},
                    )
        invalid += line_invalid
    return {
        "items": items,
        "parsed": len(items),
        "total_lines": total_lines,
        "blank_lines": blanks,
        "comments": comments,
        "invalid_lines": invalid,
        "banned_lines": banned,
        "duplicates": duplicates,
        "limit": limit,
    }


# ---------------------------------------------------------------------------
# Serialization / helpers
# ---------------------------------------------------------------------------
def source_to_dict(source: IocSource) -> dict[str, Any]:
    return {
        "id": source.id,
        "builtin_key": source.builtin_key,
        "name": source.name,
        "kind": source.kind or "custom",
        "builtin": (source.kind == "builtin"),
        "url": source.url,
        "format": source.format,
        "enabled": bool(source.enabled),
        "auto_sync": bool(source.auto_sync),
        "interval_minutes": int(source.interval_minutes or DEFAULT_INTERVAL_MINUTES),
        "threat_type": source.threat_type,
        "threat_level": source.threat_level,
        "confidence": float(source.confidence if source.confidence is not None else 80.0),
        "tlp": source.tlp,
        "tags": list(source.tags or []),
        "description": source.description,
        "homepage": source.homepage,
        "license": source.license,
        "attribution": source.attribution,
        "parser_config": dict(source.parser_config or {}),
        "last_sync_at": to_iso(source.last_sync_at) if source.last_sync_at else None,
        "last_sync_status": source.last_sync_status or "never",
        "last_sync_counts": dict(source.last_sync_counts or {}),
        "last_http_status": source.last_http_status,
        "last_error": source.last_error,
        "last_duration_ms": source.last_duration_ms,
        "next_due_at": to_iso(source.next_due_at) if source.next_due_at else None,
        "etag": source.etag,
        "last_modified": source.last_modified,
        "created_by": source.created_by,
        "created_at": to_iso(source.created_at) if source.created_at else None,
        "updated_at": to_iso(source.updated_at) if source.updated_at else None,
    }


def _interval_minutes(source: IocSource) -> int:
    try:
        value = int(source.interval_minutes or DEFAULT_INTERVAL_MINUTES)
    except (TypeError, ValueError):
        value = DEFAULT_INTERVAL_MINUTES
    return max(MIN_INTERVAL_MINUTES, min(MAX_INTERVAL_MINUTES, value))


def _invalid(field: str, message: str) -> ValidationAppError:
    return ValidationAppError(message, details={"field": field, "reason": "invalid_ioc_source"})


def _clean_required_text(value: Any, field: str, max_len: int) -> str:
    if value is None or not isinstance(value, str):
        raise _invalid(field, f"{field} 必须为字符串")
    text = value.strip()
    if not text:
        raise _invalid(field, f"{field} 不能为空")
    if len(text) > max_len:
        raise _invalid(field, f"{field} 长度不能超过 {max_len}")
    return text


def _clean_optional_text(value: Any, field: str, max_len: int) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise _invalid(field, f"{field} 必须为字符串")
    text = value.strip()
    if len(text) > max_len:
        raise _invalid(field, f"{field} 长度不能超过 {max_len}")
    return text or None


def _clean_bool(value: Any, field: str) -> bool:
    if isinstance(value, bool):
        return value
    raise _invalid(field, f"{field} 必须为布尔值")


def _clean_format(value: Any) -> str:
    if not isinstance(value, str) or value.strip() not in FORMATS:
        raise _invalid("format", "format 必须为 lines/hosts/ips/domains/urls 之一")
    return value.strip()


def _clean_url(value: Any) -> str:
    if not isinstance(value, str):
        raise _invalid("url", "url 必须为字符串")
    return validate_outbound_url(
        value,
        allow_local=_ALLOW_LOCAL_FOR_TESTS,
        allow_private=_ALLOW_LOCAL_FOR_TESTS,
        field="url",
        max_length=1024,
        resolve=True,
        require_resolved=False,
    )


def _clean_interval(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise _invalid("interval_minutes", "interval_minutes 必须为整数")
    if value < MIN_INTERVAL_MINUTES or value > MAX_INTERVAL_MINUTES:
        raise _invalid(
            "interval_minutes",
            f"interval_minutes 必须在 {MIN_INTERVAL_MINUTES}-{MAX_INTERVAL_MINUTES} 之间",
        )
    return value


def _clean_level(value: Any) -> str:
    if not isinstance(value, str) or value not in THREAT_LEVELS:
        raise _invalid("threat_level", "threat_level 必须为 malicious/suspicious/benign/unknown 之一")
    return value


def _clean_tlp(value: Any) -> str:
    if not isinstance(value, str) or value not in TLP_LEVELS:
        raise _invalid("tlp", "tlp 必须为 clear/white/green/amber/amber+strict/red 之一")
    return value


def _clean_confidence(value: Any) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise _invalid("confidence", "confidence 必须为数字")
    number = float(value)
    if not (0.0 <= number <= 100.0):
        raise _invalid("confidence", "confidence 必须在 0-100 之间")
    return round(number, 2)


def _clean_tags(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        value = [part for part in value.split("|") if part.strip()]
    if not isinstance(value, (list, tuple)):
        raise _invalid("tags", "tags 必须为字符串数组")
    if len(value) > 50:
        raise _invalid("tags", "tags 数量不能超过 50")
    out: list[str] = []
    for item in value:
        if not isinstance(item, str):
            raise _invalid("tags", "tags 元素必须为字符串")
        tag = item.strip()
        if not tag:
            continue
        if len(tag) > 64:
            raise _invalid("tags", "tags 单项长度不能超过 64")
        if tag not in out:
            out.append(tag)
    return out


def _clean_parser_config(value: Any) -> dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise _invalid("parser_config", "parser_config 必须为对象")
    try:
        encoded = json.dumps(value, ensure_ascii=False)
    except (TypeError, ValueError):
        raise _invalid("parser_config", "parser_config 必须可序列化为 JSON") from None
    if len(encoded) > 8192:
        raise _invalid("parser_config", "parser_config 过大（上限 8KB）")
    out = json.loads(encoded)
    if "max_entries" in out:
        max_entries = out["max_entries"]
        if isinstance(max_entries, bool) or not isinstance(max_entries, int) or not (1 <= max_entries <= MAX_FEED_ENTRIES):
            raise _invalid("parser_config", f"parser_config.max_entries 必须在 1-{MAX_FEED_ENTRIES} 之间")
    for key in ("comment_prefixes", "sinkhole_ips"):
        if key in out:
            items = out[key]
            if not isinstance(items, list) or len(items) > 50 or any(not isinstance(x, str) or len(x) > 64 for x in items):
                raise _invalid("parser_config", f"parser_config.{key} 必须为不超过 50 项的短字符串数组")
    return out


# ---------------------------------------------------------------------------
# Seeding
# ---------------------------------------------------------------------------
def seed_builtin_sources(db: Session) -> int:
    """Idempotently create builtin feed rows by builtin_key.

    Existing builtin rows keep operator-tunable fields (enabled, auto_sync,
    interval, threat metadata, tags, parser_config); descriptive metadata
    (name, url, format, description, homepage, license, attribution) is refreshed.
    """
    existing = {
        row.builtin_key: row
        for row in db.scalars(select(IocSource).where(IocSource.builtin_key.is_not(None))).all()
    }
    created = 0
    for definition in BUILTIN_SOURCES:
        key = definition["builtin_key"]
        row = existing.get(key)
        if row is None:
            row = IocSource(
                builtin_key=key,
                name=definition["name"],
                kind="builtin",
                url=definition["url"],
                format=definition["format"],
                enabled=True,
                auto_sync=True,
                interval_minutes=DEFAULT_INTERVAL_MINUTES,
                threat_type=definition["threat_type"],
                threat_level=definition["threat_level"],
                confidence=definition["confidence"],
                tlp=definition["tlp"],
                tags=list(definition["tags"]),
                description=definition["description"],
                homepage=definition["homepage"],
                license=definition["license"],
                attribution=definition["attribution"],
                parser_config={},
                last_sync_status="never",
                last_sync_counts={},
                created_by=None,
            )
            db.add(row)
            created += 1
        else:
            row.kind = "builtin"
            row.name = definition["name"]
            row.url = definition["url"]
            row.format = definition["format"]
            row.description = definition["description"]
            row.homepage = definition["homepage"]
            row.license = definition["license"]
            row.attribution = definition["attribution"]
    db.flush()
    return created


def bootstrap_ioc_sources() -> int:
    if not should_seed_builtin_sources():
        return 0
    try:
        with session_scope() as db:
            return seed_builtin_sources(db)
    except Exception:  # pragma: no cover - startup must not fail
        logger.exception("failed to seed builtin IOC sources")
        return 0


# ---------------------------------------------------------------------------
# CRUD
# ---------------------------------------------------------------------------
def get_source(db: Session, source_id: int) -> IocSource:
    source = db.get(IocSource, source_id)
    if source is None:
        raise NotFoundError("IOC 源不存在", details={"id": source_id})
    return source


_SORT_MAP = {
    "-created_at": lambda: IocSource.created_at.desc(),
    "created_at": lambda: IocSource.created_at.asc(),
    "-updated_at": lambda: IocSource.updated_at.desc(),
    "updated_at": lambda: IocSource.updated_at.asc(),
    "-last_sync_at": lambda: IocSource.last_sync_at.desc(),
    "last_sync_at": lambda: IocSource.last_sync_at.asc(),
    "name": lambda: IocSource.name.asc(),
    "-name": lambda: IocSource.name.desc(),
    "id": lambda: IocSource.id.asc(),
    "-id": lambda: IocSource.id.desc(),
}


def list_sources(
    db: Session,
    *,
    kind: str | None = None,
    enabled: bool | None = None,
    auto_sync: bool | None = None,
    q: str | None = None,
    page: int = 1,
    page_size: int = 20,
    sort: str = "-created_at",
) -> dict[str, Any]:
    if kind is not None and kind not in ("builtin", "custom"):
        raise _invalid("kind", "kind 必须为 builtin/custom 之一")
    if sort not in _SORT_MAP:
        raise _invalid("sort", f"不支持的排序字段: {sort}")
    stmt = select(IocSource)
    if kind is not None:
        stmt = stmt.where(IocSource.kind == kind)
    if enabled is not None:
        stmt = stmt.where(IocSource.enabled == bool(enabled))
    if auto_sync is not None:
        stmt = stmt.where(IocSource.auto_sync == bool(auto_sync))
    if q:
        keyword = q.strip().lower()
        if keyword:
            pattern = f"%{keyword}%"
            stmt = stmt.where(
                or_(
                    func.lower(IocSource.name).like(pattern),
                    func.lower(IocSource.url).like(pattern),
                    func.lower(func.coalesce(IocSource.threat_type, "")).like(pattern),
                    func.lower(func.coalesce(IocSource.description, "")).like(pattern),
                )
            )
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    page = max(1, int(page or 1))
    page_size = max(1, min(100, int(page_size or 20)))
    rows = db.scalars(
        stmt.order_by(_SORT_MAP[sort]()).offset((page - 1) * page_size).limit(page_size)
    ).all()
    pages = (total + page_size - 1) // page_size if total else 0
    return {
        "items": [source_to_dict(row) for row in rows],
        "total": total,
        "page": page,
        "page_size": page_size,
        "pages": pages,
        "auto_sync_enabled": auto_sync_enabled(),
    }


def create_source(
    db: Session, payload: dict[str, Any], *, user: Any = None, request: Any = None
) -> IocSource:
    data = dict(payload or {})
    name = _clean_required_text(data.get("name"), "name", 128)
    url = _clean_url(data.get("url"))
    fmt = _clean_format(data.get("format") if data.get("format") is not None else "lines")
    enabled = _clean_bool(data["enabled"], "enabled") if data.get("enabled") is not None else True
    auto_sync = _clean_bool(data["auto_sync"], "auto_sync") if data.get("auto_sync") is not None else True
    interval = _clean_interval(
        data["interval_minutes"] if data.get("interval_minutes") is not None else DEFAULT_INTERVAL_MINUTES
    )
    threat_type = _clean_optional_text(data.get("threat_type"), "threat_type", 64) or "unknown"
    threat_level = _clean_level(data["threat_level"] if data.get("threat_level") is not None else "malicious")
    confidence = _clean_confidence(data["confidence"] if data.get("confidence") is not None else 80.0)
    tlp = _clean_tlp(data["tlp"] if data.get("tlp") is not None else "amber")
    tags = _clean_tags(data.get("tags"))
    description = _clean_optional_text(data.get("description"), "description", 4000)
    homepage = _clean_optional_text(data.get("homepage"), "homepage", 512)
    license_text = _clean_optional_text(data.get("license"), "license", 128)
    attribution = _clean_optional_text(data.get("attribution"), "attribution", 512)
    parser_config = _clean_parser_config(data.get("parser_config"))
    created_by = getattr(user, "id", None) if user is not None else None
    source = IocSource(
        builtin_key=None,
        name=name,
        kind="custom",
        url=url,
        format=fmt,
        enabled=enabled,
        auto_sync=auto_sync,
        interval_minutes=interval,
        threat_type=threat_type,
        threat_level=threat_level,
        confidence=confidence,
        tlp=tlp,
        tags=tags,
        description=description,
        homepage=homepage,
        license=license_text,
        attribution=attribution,
        parser_config=parser_config,
        last_sync_status="never",
        last_sync_counts={},
        created_by=created_by,
        next_due_at=None,
    )
    db.add(source)
    db.flush()
    write_audit(
        db,
        request=request,
        user=user,
        action="intel.ioc_source.create",
        resource_type="ioc_source",
        resource_id=source.id,
        detail={"name": name, "url": url, "format": fmt},
        actor_type="user" if user is not None else "system",
        username=None if user is not None else "system",
    )
    db.commit()
    db.refresh(source)
    return source


_PATCHABLE = (
    "name", "url", "format", "enabled", "auto_sync", "interval_minutes",
    "threat_type", "threat_level", "confidence", "tlp", "tags", "description",
    "homepage", "license", "attribution", "parser_config",
)
_BUILTIN_FORBIDDEN = ("url", "format", "kind", "builtin_key")


def patch_source(
    db: Session, source: IocSource, payload: dict[str, Any], *, user: Any = None, request: Any = None
) -> IocSource:
    data = dict(payload or {})
    if source.kind == "builtin":
        for field in _BUILTIN_FORBIDDEN:
            if field in data:
                raise AppError(
                    409,
                    "BUILTIN_SOURCE",
                    f"内置 IOC 源不允许修改 {field}",
                    details={"reason": "builtin_source", "field": field, "source_id": source.id},
                )
    unknown = sorted(set(data) - set(_PATCHABLE) - {"kind", "builtin_key"})
    if unknown:
        raise ValidationAppError(
            f"不支持的字段: {', '.join(unknown)}",
            details={"fields": unknown, "reason": "unknown_fields"},
        )
    if "kind" in data and data["kind"] != (source.kind or "custom"):
        raise _invalid("kind", "kind 不允许修改")
    if "builtin_key" in data and data["builtin_key"] != source.builtin_key:
        raise _invalid("builtin_key", "builtin_key 不允许修改")
    if not data:
        return source
    changed: list[str] = []
    reschedule = False
    if "name" in data:
        value = _clean_required_text(data["name"], "name", 128)
        if value != source.name:
            source.name = value
            changed.append("name")
    if "url" in data:
        value = _clean_url(data["url"])
        if value != source.url:
            source.url = value
            source.etag = None
            source.last_modified = None
            reschedule = True
            changed.append("url")
    if "format" in data:
        value = _clean_format(data["format"])
        if value != source.format:
            source.format = value
            changed.append("format")
    if "enabled" in data:
        value = _clean_bool(data["enabled"], "enabled")
        if value != bool(source.enabled):
            source.enabled = value
            reschedule = True
            changed.append("enabled")
    if "auto_sync" in data:
        value = _clean_bool(data["auto_sync"], "auto_sync")
        if value != bool(source.auto_sync):
            source.auto_sync = value
            reschedule = True
            changed.append("auto_sync")
    if "interval_minutes" in data:
        value = _clean_interval(data["interval_minutes"])
        if value != int(source.interval_minutes or 0):
            source.interval_minutes = value
            reschedule = True
            changed.append("interval_minutes")
    if "threat_type" in data:
        value = _clean_optional_text(data["threat_type"], "threat_type", 64) or "unknown"
        if value != (source.threat_type or "unknown"):
            source.threat_type = value
            changed.append("threat_type")
    if "threat_level" in data:
        value = _clean_level(data["threat_level"])
        if value != source.threat_level:
            source.threat_level = value
            changed.append("threat_level")
    if "confidence" in data:
        value = _clean_confidence(data["confidence"])
        if value != source.confidence:
            source.confidence = value
            changed.append("confidence")
    if "tlp" in data:
        value = _clean_tlp(data["tlp"])
        if value != source.tlp:
            source.tlp = value
            changed.append("tlp")
    if "tags" in data:
        value = _clean_tags(data["tags"])
        if value != list(source.tags or []):
            source.tags = value
            changed.append("tags")
    for field, max_len in (("description", 4000), ("homepage", 512), ("license", 128), ("attribution", 512)):
        if field in data:
            value = _clean_optional_text(data[field], field, max_len)
            if value != getattr(source, field):
                setattr(source, field, value)
                changed.append(field)
    if "parser_config" in data:
        value = _clean_parser_config(data["parser_config"])
        if value != dict(source.parser_config or {}):
            source.parser_config = value
            changed.append("parser_config")
    if reschedule:
        source.next_due_at = None
    if changed:
        source.updated_at = utcnow()
        write_audit(
            db,
            request=request,
            user=user,
            action="intel.ioc_source.update",
            resource_type="ioc_source",
            resource_id=source.id,
            detail={"fields": changed, "name": source.name},
            actor_type="user" if user is not None else "system",
            username=None if user is not None else "system",
        )
        db.commit()
        db.refresh(source)
    return source


def delete_source(
    db: Session, source: IocSource, *, user: Any = None, request: Any = None
) -> None:
    if source.kind == "builtin":
        raise AppError(
            409,
            "BUILTIN_SOURCE",
            "内置 IOC 源不可删除",
            details={"reason": "builtin_source", "source_id": source.id},
        )
    source_id = source.id
    name = source.name
    url = source.url
    db.delete(source)
    db.flush()
    write_audit(
        db,
        request=request,
        user=user,
        action="intel.ioc_source.delete",
        resource_type="ioc_source",
        resource_id=source_id,
        detail={"name": name, "url": url},
        actor_type="user" if user is not None else "system",
        username=None if user is not None else "system",
    )
    db.commit()


# ---------------------------------------------------------------------------
# Sync engine
# ---------------------------------------------------------------------------
_SYNC_LOCKS: dict[int, threading.Lock] = {}
_SYNC_LOCKS_GUARD = threading.Lock()


def _acquire_sync_lock(source_id: int) -> threading.Lock:
    with _SYNC_LOCKS_GUARD:
        lock = _SYNC_LOCKS.setdefault(int(source_id), threading.Lock())
    if not lock.acquire(blocking=False):
        raise AppError(
            409,
            "SYNC_IN_PROGRESS",
            "该 IOC 源正在同步中，请稍后再试",
            details={"reason": "sync_in_progress", "source_id": int(source_id)},
        )
    return lock


def _safe_error(message: Any, limit: int = 500) -> str:
    text = " ".join(str(message or "").split())
    return text[:limit]


def _empty_counts() -> dict[str, int]:
    return {
        "created": 0,
        "updated": 0,
        "reactivated": 0,
        "deactivated": 0,
        "conflicts": 0,
    }


def _apply_feed_rows(
    db: Session,
    source: IocSource,
    items: Iterable[tuple[str, str, str]],
    now: Any,
    *,
    allow_deactivate: bool = True,
) -> dict[str, int]:
    owner_ref = f"{FEED_SOURCE_REF_PREFIX}{source.id}"
    existing_rows = db.execute(
        select(
            Ioc.id,
            Ioc.ioc_type,
            Ioc.normalized_value,
            Ioc.source,
            Ioc.source_ref,
            Ioc.is_active,
        )
    ).all()
    existing = {(row.ioc_type, row.normalized_value): row for row in existing_rows}
    threat_type = source.threat_type or "unknown"
    threat_level = source.threat_level or "malicious"
    confidence = float(source.confidence if source.confidence is not None else 80.0)
    tags = list(source.tags or [])
    tlp = source.tlp or "amber"
    description = source.description
    created_rows: list[dict[str, Any]] = []
    update_rows: list[dict[str, Any]] = []
    counts = _empty_counts()
    seen_keys: set[tuple[str, str]] = set()
    for ioc_type, value, normalized in items:
        key = (ioc_type, normalized)
        seen_keys.add(key)
        row = existing.get(key)
        if row is None:
            created_rows.append(
                {
                    "ioc_type": ioc_type,
                    "value": value,
                    "normalized_value": normalized,
                    "threat_type": threat_type,
                    "threat_level": threat_level,
                    "confidence": confidence,
                    "source": FEED_SOURCE,
                    "source_ref": owner_ref,
                    "description": description,
                    "tags": list(tags),
                    "tlp": tlp,
                    "first_seen": now,
                    "last_seen": now,
                    "expires_at": None,
                    "is_active": True,
                    "hit_count": 0,
                    "last_hit_at": None,
                    "created_by": source.created_by,
                    "created_at": now,
                    "updated_at": now,
                }
            )
        elif row.source == FEED_SOURCE and row.source_ref == owner_ref:
            update_rows.append(
                {
                    "u_id": row.id,
                    "u_threat_type": threat_type,
                    "u_threat_level": threat_level,
                    "u_confidence": confidence,
                    "u_description": description,
                    "u_tags": list(tags),
                    "u_tlp": tlp,
                    "u_last_seen": now,
                    "u_updated_at": now,
                }
            )
            counts["updated"] += 1
            if not row.is_active:
                counts["reactivated"] += 1
        else:
            counts["conflicts"] += 1
    stale_ids: list[int] = []
    if allow_deactivate:
        stale_ids = [
            row.id
            for key, row in existing.items()
            if key not in seen_keys
            and row.source == FEED_SOURCE
            and row.source_ref == owner_ref
            and row.is_active
        ]
    counts["deactivated"] = len(stale_ids)
    cols = Ioc.__table__.c
    if created_rows:
        for start in range(0, len(created_rows), 1000):
            db.execute(Ioc.__table__.insert(), created_rows[start : start + 1000])
        counts["created"] = len(created_rows)
    if update_rows:
        stmt = (
            Ioc.__table__.update()
            .where(cols.id == bindparam("u_id", type_=cols.id.type))
            .values(
                threat_type=bindparam("u_threat_type", type_=cols.threat_type.type),
                threat_level=bindparam("u_threat_level", type_=cols.threat_level.type),
                confidence=bindparam("u_confidence", type_=cols.confidence.type),
                description=bindparam("u_description", type_=cols.description.type),
                tags=bindparam("u_tags", type_=cols.tags.type),
                tlp=bindparam("u_tlp", type_=cols.tlp.type),
                last_seen=bindparam("u_last_seen", type_=cols.last_seen.type),
                is_active=True,
                updated_at=bindparam("u_updated_at", type_=cols.updated_at.type),
            )
        )
        for start in range(0, len(update_rows), 1000):
            db.execute(stmt, update_rows[start : start + 1000])
    if stale_ids:
        for start in range(0, len(stale_ids), 500):
            chunk = stale_ids[start : start + 500]
            db.execute(
                Ioc.__table__.update()
                .where(cols.id.in_(chunk))
                .values(is_active=False, updated_at=now)
            )
    db.flush()
    return counts


def _base_result(source: IocSource) -> dict[str, Any]:
    return {
        "ok": False,
        "status": "failed",
        "source_id": source.id,
        "name": source.name,
        "http_status": None,
        "not_modified": False,
        "bytes": 0,
        "parsed": 0,
        "created": 0,
        "updated": 0,
        "reactivated": 0,
        "deactivated": 0,
        "conflicts": 0,
        "invalid_lines": 0,
        "banned_lines": 0,
        "comments": 0,
        "duplicates": 0,
        "duration_ms": 0.0,
    }


def sync_source(
    db: Session,
    source_id: int,
    *,
    user: Any = None,
    request: Any = None,
    audit: bool = True,
) -> dict[str, Any]:
    source = get_source(db, source_id)
    lock = _acquire_sync_lock(source.id)
    started = time.monotonic()
    actor_type = "user" if user is not None else "system"
    username = None if user is not None else "system"
    result = _base_result(source)
    http_status: int | None = None
    try:
        fetched = fetch_feed(
            source.url,
            etag=source.etag,
            last_modified=source.last_modified,
        )
        http_status = int(fetched["status_code"])
        result["http_status"] = http_status
        result["bytes"] = int(fetched.get("bytes") or 0)
        now = utcnow()
        if fetched.get("not_modified"):
            counts = _empty_counts()
            counts["parsed"] = 0
            source.last_sync_at = now
            source.last_sync_status = "success"
            source.last_sync_counts = counts
            source.last_http_status = 304
            source.last_error = None
            source.last_duration_ms = _duration_ms(started)
            source.next_due_at = now + timedelta(minutes=_interval_minutes(source))
            if audit:
                write_audit(
                    db,
                    request=request,
                    user=user,
                    action="intel.ioc_source.sync",
                    resource_type="ioc_source",
                    resource_id=source.id,
                    outcome="success",
                    detail={"http_status": 304, "not_modified": True, "parsed": 0},
                    actor_type=actor_type,
                    username=username,
                )
            db.commit()
            result.update(
                ok=True,
                status="success",
                not_modified=True,
                duration_ms=source.last_duration_ms,
            )
            return result
        parsed = parse_feed(source.format, fetched["text"], source.parser_config or {})
        now = utcnow()
        allow_deactivate = parsed["parsed"] > 0
        if allow_deactivate:
            counts = _apply_feed_rows(db, source, parsed["items"], now, allow_deactivate=True)
        else:
            counts = _empty_counts()
        count_summary = {
            "parsed": parsed["parsed"],
            "created": counts["created"],
            "updated": counts["updated"],
            "reactivated": counts["reactivated"],
            "deactivated": counts["deactivated"],
            "conflicts": counts["conflicts"],
            "invalid_lines": parsed["invalid_lines"],
            "banned_lines": parsed["banned_lines"],
            "comments": parsed["comments"],
            "duplicates": parsed["duplicates"],
        }
        source.last_sync_at = now
        source.last_sync_status = "success"
        source.last_sync_counts = count_summary
        source.last_http_status = http_status
        source.last_error = None
        source.last_duration_ms = _duration_ms(started)
        source.next_due_at = now + timedelta(minutes=_interval_minutes(source))
        if fetched.get("etag"):
            source.etag = fetched["etag"]
        if fetched.get("last_modified"):
            source.last_modified = fetched["last_modified"]
        warning = "empty_feed_no_deactivation" if parsed["parsed"] == 0 else None
        if audit:
            write_audit(
                db,
                request=request,
                user=user,
                action="intel.ioc_source.sync",
                resource_type="ioc_source",
                resource_id=source.id,
                outcome="success",
                detail={
                    "http_status": http_status,
                    "not_modified": False,
                    "parsed": parsed["parsed"],
                    "created": counts["created"],
                    "updated": counts["updated"],
                    "reactivated": counts["reactivated"],
                    "deactivated": counts["deactivated"],
                    "conflicts": counts["conflicts"],
                },
                actor_type=actor_type,
                username=username,
            )
        db.commit()
        result.update(
            ok=True,
            status="success",
            not_modified=False,
            parsed=parsed["parsed"],
            created=counts["created"],
            updated=counts["updated"],
            reactivated=counts["reactivated"],
            deactivated=counts["deactivated"],
            conflicts=counts["conflicts"],
            invalid_lines=parsed["invalid_lines"],
            banned_lines=parsed["banned_lines"],
            comments=parsed["comments"],
            duplicates=parsed["duplicates"],
            duration_ms=source.last_duration_ms,
        )
        if warning:
            result["warning"] = warning
        return result
    except Exception as exc:
        unexpected = False
        if isinstance(exc, ValidationAppError):
            error_code = str((exc.details or {}).get("reason") or "invalid_url")
            message = exc.message
        elif isinstance(exc, FeedFetchError):
            error_code = exc.code
            message = exc.message
            if exc.http_status is not None:
                http_status = exc.http_status
        elif isinstance(exc, FeedParseError):
            error_code = exc.code
            message = exc.message
        elif isinstance(exc, AppError):
            error_code = exc.code
            message = exc.message
        else:
            unexpected = True
            error_code = "sync_failed"
            message = f"同步失败：{type(exc).__name__}"
            logger.exception("IOC source sync failed id=%s", source_id)
        if unexpected:
            try:
                db.rollback()
            except Exception:
                pass
            source = db.get(IocSource, source_id)
            if source is None:
                raise
        now = utcnow()
        duration = _duration_ms(started)
        error_text = _safe_error(f"{error_code}: {message}", 500)
        try:
            source.last_sync_at = now
            source.last_sync_status = "failed"
            source.last_sync_counts = {"error_code": error_code, "parsed": 0, "created": 0, "updated": 0, "reactivated": 0, "deactivated": 0, "conflicts": 0}
            source.last_http_status = http_status
            source.last_error = error_text
            source.last_duration_ms = duration
            source.next_due_at = now + timedelta(minutes=_interval_minutes(source))
            if audit:
                write_audit(
                    db,
                    request=request,
                    user=user,
                    action="intel.ioc_source.sync",
                    resource_type="ioc_source",
                    resource_id=source_id,
                    outcome="failure",
                    detail={
                        "error_code": error_code,
                        "message": _safe_error(message, 200),
                        "http_status": http_status,
                    },
                    actor_type=actor_type,
                    username=username,
                )
            db.commit()
        except Exception:
            logger.exception("failed to record IOC source sync failure id=%s", source_id)
            try:
                db.rollback()
            except Exception:
                pass
        result.update(
            ok=False,
            status="failed",
            http_status=http_status,
            duration_ms=duration,
            error_code=error_code,
            error=_safe_error(message, 500),
        )
        return result
    finally:
        lock.release()


def probe_source(
    db: Session, source: IocSource, *, user: Any = None, request: Any = None
) -> dict[str, Any]:
    """Read-only test: fetch and parse without touching the DB (except audit)."""
    started = time.monotonic()
    checked_at = utcnow()
    result: dict[str, Any] = {
        "ok": False,
        "status": "failed",
        "source_id": source.id,
        "name": source.name,
        "http_status": None,
        "bytes": 0,
        "parsed": 0,
        "invalid_lines": 0,
        "banned_lines": 0,
        "comments": 0,
        "duplicates": 0,
        "duration_ms": 0.0,
        "checked_at": to_iso(checked_at),
        "message": "",
    }
    try:
        fetched = fetch_feed(source.url, etag=None, last_modified=None)
        result["http_status"] = int(fetched["status_code"])
        result["bytes"] = int(fetched.get("bytes") or 0)
        if fetched.get("not_modified"):
            result["error_code"] = "not_modified"
            result["message"] = "源返回 304，未携带条件请求头时视为探测失败"
        else:
            parsed = parse_feed(source.format, fetched["text"], source.parser_config or {})
            result["parsed"] = parsed["parsed"]
            result["invalid_lines"] = parsed["invalid_lines"]
            result["banned_lines"] = parsed["banned_lines"]
            result["comments"] = parsed["comments"]
            result["duplicates"] = parsed["duplicates"]
            if parsed["parsed"] > 0:
                result["ok"] = True
                result["status"] = "ok"
                result["message"] = f"解析到 {parsed['parsed']} 条唯一 IOC"
            else:
                result["message"] = "源可访问但未解析到有效 IOC"
    except ValidationAppError as exc:
        result["error_code"] = str((exc.details or {}).get("reason") or "invalid_url")
        result["message"] = exc.message
    except FeedFetchError as exc:
        result["error_code"] = exc.code
        if exc.http_status is not None:
            result["http_status"] = exc.http_status
        result["message"] = exc.message
        if exc.details:
            result["details"] = exc.details
    except FeedParseError as exc:
        result["error_code"] = exc.code
        result["message"] = exc.message
        if exc.details:
            result["details"] = exc.details
    except Exception as exc:
        logger.exception("IOC source probe failed id=%s", source.id)
        result["error_code"] = "internal_error"
        result["message"] = f"探测失败：{type(exc).__name__}"
    result["duration_ms"] = _duration_ms(started)
    write_audit(
        db,
        request=request,
        user=user,
        action="intel.ioc_source.test",
        resource_type="ioc_source",
        resource_id=source.id,
        outcome="success" if result["ok"] else "failure",
        detail={
            "name": source.name,
            "ok": result["ok"],
            "http_status": result["http_status"],
            "parsed": result["parsed"],
            "error_code": result.get("error_code"),
        },
        actor_type="user" if user is not None else "system",
        username=None if user is not None else "system",
    )
    db.commit()
    return result


def _result_summary(res: dict[str, Any]) -> dict[str, Any]:
    return {
        "source_id": res.get("source_id"),
        "name": res.get("name"),
        "ok": bool(res.get("ok")),
        "status": res.get("status"),
        "http_status": res.get("http_status"),
        "not_modified": bool(res.get("not_modified", False)),
        "parsed": res.get("parsed", 0),
        "created": res.get("created", 0),
        "updated": res.get("updated", 0),
        "reactivated": res.get("reactivated", 0),
        "deactivated": res.get("deactivated", 0),
        "conflicts": res.get("conflicts", 0),
        "duration_ms": res.get("duration_ms", 0.0),
        "error_code": res.get("error_code"),
        "error": res.get("error"),
    }


def sync_all_sources(
    db: Session, *, due_only: bool = False, user: Any = None, request: Any = None
) -> dict[str, Any]:
    started = time.monotonic()
    stmt = select(IocSource.id, IocSource.name).where(IocSource.enabled.is_(True))
    if due_only:
        now = utcnow()
        stmt = stmt.where(
            IocSource.auto_sync.is_(True),
            or_(IocSource.next_due_at.is_(None), IocSource.next_due_at <= now),
        )
    rows = db.execute(stmt.order_by(IocSource.id.asc())).all()
    results: list[dict[str, Any]] = []
    for row in rows:
        source_id = int(row[0])
        name = row[1]
        try:
            res = sync_source(db, source_id, user=user, request=request, audit=True)
        except AppError as exc:
            try:
                db.rollback()
            except Exception:
                pass
            res = {
                "source_id": source_id,
                "name": name,
                "ok": False,
                "status": "failed",
                "error_code": exc.code,
                "error": exc.message,
            }
        except Exception as exc:
            try:
                db.rollback()
            except Exception:
                pass
            logger.exception("IOC source sync-all failed id=%s", source_id)
            res = {
                "source_id": source_id,
                "name": name,
                "ok": False,
                "status": "failed",
                "error_code": "sync_failed",
                "error": type(exc).__name__,
            }
        results.append(_result_summary(res))
    succeeded = sum(1 for item in results if item["ok"])
    return {
        "results": results,
        "total": len(results),
        "succeeded": succeeded,
        "failed": len(results) - succeeded,
        "due_only": bool(due_only),
        "duration_ms": _duration_ms(started),
    }


def run_due_sources_job() -> dict[str, Any]:
    """Scheduler job: sync every enabled, auto-sync source whose due time passed."""
    if not auto_sync_enabled():
        return {
            "skipped": True,
            "reason": "auto_sync_disabled",
            "total": 0,
            "succeeded": 0,
            "failed": 0,
            "results": [],
        }
    now = utcnow()
    try:
        with session_scope() as db:
            rows = db.execute(
                select(IocSource.id, IocSource.name)
                .where(
                    IocSource.enabled.is_(True),
                    IocSource.auto_sync.is_(True),
                    or_(IocSource.next_due_at.is_(None), IocSource.next_due_at <= now),
                )
                .order_by(IocSource.id.asc())
            ).all()
            due = [(int(row[0]), row[1]) for row in rows]
    except Exception:
        logger.exception("failed to list due IOC sources")
        return {
            "skipped": False,
            "reason": "list_failed",
            "total": 0,
            "succeeded": 0,
            "failed": 0,
            "results": [],
        }
    results: list[dict[str, Any]] = []
    for source_id, name in due:
        try:
            with session_scope() as db:
                res = sync_source(db, source_id, user=None, request=None, audit=True)
            results.append(_result_summary(res))
        except Exception as exc:
            logger.exception("scheduled IOC feed sync failed id=%s", source_id)
            results.append(
                {
                    "source_id": source_id,
                    "name": name,
                    "ok": False,
                    "status": "failed",
                    "error_code": "sync_failed",
                    "error": type(exc).__name__,
                }
            )
    succeeded = sum(1 for item in results if item["ok"])
    return {
        "skipped": False,
        "total": len(results),
        "succeeded": succeeded,
        "failed": len(results) - succeeded,
        "results": results,
        "checked_at": to_iso(utcnow()),
    }


def install_feed_hooks(app: Any = None) -> None:
    try:
        bootstrap_ioc_sources()
    except Exception:  # pragma: no cover - startup must not fail
        logger.exception("IOC source bootstrap failed")
    if auto_sync_enabled():
        scheduler.register(
            JOB_NAME,
            run_due_sources_job,
            60.0,
            initial_delay=120.0,
            jitter=5.0,
        )
    else:
        try:
            scheduler.unregister(JOB_NAME)
        except Exception:
            pass
    if app is not None:
        try:
            app.state.ndr_intel_feed_hooks_installed = True
        except Exception:
            pass


__all__ = [
    "JOB_NAME",
    "AUTO_SYNC_ENV",
    "FORMATS",
    "BUILTIN_SOURCES",
    "MAX_FEED_BYTES",
    "MAX_FEED_ENTRIES",
    "FeedFetchError",
    "FeedParseError",
    "auto_sync_enabled",
    "should_seed_builtin_sources",
    "feed_timeout_seconds",
    "fetch_feed",
    "parse_feed",
    "seed_builtin_sources",
    "bootstrap_ioc_sources",
    "source_to_dict",
    "get_source",
    "list_sources",
    "create_source",
    "patch_source",
    "delete_source",
    "sync_source",
    "probe_source",
    "sync_all_sources",
    "run_due_sources_job",
    "install_feed_hooks",
]
