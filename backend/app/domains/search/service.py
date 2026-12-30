"""Full-traffic retrospective search service (/search).

One unified retrieval layer over flows, DNS, TLS, recovered files, logs,
alerts and IOCs. Every group is queried independently: a failing group never
breaks the whole "scope=all" response (it is reported via "degraded" and
"groups.<name>.error").
"""
from __future__ import annotations

import base64
import concurrent.futures as _futures
import csv
import io
import ipaddress
import json
import logging
import math
import os
import re
import time
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Iterator, Sequence

from sqlalchemy import String, case, cast, func, literal, or_, select, true, union_all
from sqlalchemy.orm import Session, aliased
from sqlalchemy.sql import visitors
from sqlalchemy.sql.elements import ColumnElement

from app.core import (
    SEVERITY_RANK,
    AppError,
    ConflictError,
    ForbiddenError,
    NotFoundError,
    PageParams,
    ValidationAppError,
    ensure_utc,
    page_response,
    parse_datetime,
    to_iso,
    utcnow,
    write_audit,
)
from app.domains.capture.schemas import dns_to_dict, file_to_dict, flow_to_dict, tls_to_dict
from app.models.alert import Alert
from app.models.auth import User
from app.models.intel import Ioc
from app.models.log import LogEntry
from app.models.system import SavedSearch
from app.models.traffic import DnsRecord, Flow, RecoveredFile, TlsSession

from .schemas import (
    SavedSearchCreate,
    SavedSearchUpdate,
    alert_summary,
    ioc_summary,
    log_summary,
    saved_search_to_dict,
)

logger = logging.getLogger("ndr.search")

SCOPES: tuple[str, ...] = ("flows", "dns", "tls", "files", "logs", "alerts", "iocs")
DEFAULT_PER_GROUP = 5
MAX_PER_GROUP = 20
MAX_Q_LENGTH = 200
DEFAULT_MAX_DAYS = 90
DEFAULT_HOURS = 24
MAX_EXPORT_ROWS = 50000
FACET_LIMIT = 10

# Search latency guards (t-search-perf).  The production host keeps ~77M flows
# per 24h window and ~2M alerts; an unbounded ILIKE / COUNT(*) over that data
# takes minutes and starves the DB pool.  Every scope now runs under a bounded
# statement_timeout, keyword scans on the two huge tables only inspect the most
# recent N rows (materialised once), and totals are capped so the API can still
# answer quickly and flag a lower-bound/truncated result.
SEARCH_SCOPE_TIMEOUT_MS = 5000
SEARCH_ALL_BUDGET_MS = 10000
SEARCH_EXPORT_TIMEOUT_MS = 15000
# v2.0.18: real host has ~287 flows/s and ~28k alerts/h; 50k/30k windows took
# 0.5-5s under load and caused 503s.  Smaller bounded windows keep p95 low and
# are flagged via window_truncated/total_is_lower_bound.
FLOW_KEYWORD_WINDOW = 30000
ALERT_KEYWORD_WINDOW = 20000
DEFAULT_COUNT_CAP = 10000
SMALL_SCOPE_COUNT_CAP = 20000
IOC_COUNT_CAP = 50000
MAX_IP_EXPANSION = 1024
# Index-branch union is only worth it for a handful of addresses; larger CIDRs
# (e.g. /24 = 256 addresses) use the bounded recent-window scan instead.
MAX_IP_UNION_VALUES = 8
# scope=all runs independent per-scope queries concurrently on separate
# sessions so wall time is max(scope) rather than sum(scope).  Set
# NDR_SEARCH_PARALLEL=0 to force the legacy sequential path.
SEARCH_PARALLEL_WORKERS = 4
SEARCH_PARALLEL_ENABLED = True

_IPV4_FULL_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
_IPV4_PREFIX3_RE = re.compile(r"^(?:\d{1,3}\.){2}\d{1,3}$")

_MODELS: dict[str, Any] = {
    "flows": Flow,
    "dns": DnsRecord,
    "tls": TlsSession,
    "files": RecoveredFile,
    "logs": LogEntry,
    "alerts": Alert,
    "iocs": Ioc,
}

_LIKE_ESCAPE = chr(92)
_MODIFIER_RE = re.compile(r"^(ip|domain|hash|file|user):(.+)$", re.IGNORECASE)
_RCODE_NAMES = {
    "noerror": "0",
    "formerr": "1",
    "servfail": "2",
    "nxdomain": "3",
    "notimp": "4",
    "refused": "5",
}


# ---------------------------------------------------------------------------
# Filters / time range / query parsing
# ---------------------------------------------------------------------------


@dataclass
class SearchFilters:
    q: str | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    ip: str | None = None
    src_port: int | None = None
    dst_port: int | None = None
    port: int | None = None
    protocol: str | None = None
    app_protocol: str | None = None
    direction: str | None = None
    asset_id: int | None = None
    severity: str | None = None
    status: str | None = None
    alert_type: str | None = None
    source: str | None = None
    ioc_type: str | None = None
    threat_type: str | None = None
    file_type: str | None = None
    mime_type: str | None = None
    sni: str | None = None
    query_type: str | None = None
    dns_rcode: str | None = None
    ja3: str | None = None
    user_name: str | None = None
    host: str | None = None
    log_type: str | None = None
    filename: str | None = None
    has_file: bool | None = None
    min_bytes: int | None = None
    max_bytes: int | None = None


def resolve_scope(scope: str | None) -> list[str]:
    """Return the ordered scope list to query ('all'/empty -> every scope)."""
    text = (scope or "").strip().lower()
    if not text or text == "all":
        return list(SCOPES)
    parts = [p.strip() for p in text.split(",") if p.strip()]
    if not parts or "all" in parts:
        return list(SCOPES)
    unknown = [p for p in parts if p not in SCOPES]
    if unknown:
        raise ValidationAppError(
            "scope 参数非法",
            details={"field": "scope", "allowed": ["all", *SCOPES], "invalid": unknown},
        )
    wanted = set(parts)
    return [s for s in SCOPES if s in wanted]


def resolve_single_scope(scope: str | None) -> str:
    """Resolve a scope that must name exactly one data category."""
    text = (scope or "").strip().lower()
    if text in SCOPES:
        return text
    raise ValidationAppError(
        "scope 必须为单个数据类别（flows|dns|tls|files|logs|alerts|iocs）",
        details={"field": "scope", "allowed": list(SCOPES), "reason": "scope_required"},
    )


def resolve_time_range(
    start: Any = None,
    end: Any = None,
    *,
    default_hours: int = DEFAULT_HOURS,
    max_days: int = DEFAULT_MAX_DAYS,
    now: datetime | None = None,
) -> tuple[datetime, datetime]:
    """Resolve optional start/end into a validated UTC range (start inclusive, end exclusive)."""
    now_dt = ensure_utc(now) or utcnow()
    start_dt = parse_datetime(start, "start") if start not in (None, "") else None
    end_dt = parse_datetime(end, "end") if end not in (None, "") else None
    if end_dt is None:
        end_dt = now_dt
    if start_dt is None:
        start_dt = end_dt - timedelta(hours=default_hours)
    if start_dt >= end_dt:
        raise ValidationAppError(
            "start 必须早于 end",
            details={"field": "start", "reason": "invalid_time_range"},
        )
    if max_days and (end_dt - start_dt) > timedelta(days=max_days):
        raise AppError(
            422,
            "VALIDATION_ERROR",
            f"时间范围不得超过 {max_days} 天",
            details={
                "reason": "time_range_too_large",
                "field": "end",
                "max_days": max_days,
            },
        )
    return start_dt, end_dt


def parse_query(q: str | None) -> list[tuple[str, str]]:
    """Split q into AND tokens: ('text', word) or ('ip'|'domain'|'hash'|'file'|'user', value)."""
    text = (q or "").strip()
    if not text:
        return []
    if len(text) > MAX_Q_LENGTH:
        raise ValidationAppError(
            f"q 长度不得超过 {MAX_Q_LENGTH} 个字符",
            details={"field": "q", "max_length": MAX_Q_LENGTH},
        )
    tokens: list[tuple[str, str]] = []
    for raw in text.split():
        match = _MODIFIER_RE.match(raw)
        if match:
            value = match.group(2).strip()
            if value:
                tokens.append((match.group(1).lower(), value))
                continue
        tokens.append(("text", raw))
    return tokens


# ---------------------------------------------------------------------------
# Column sets for keyword matching
# ---------------------------------------------------------------------------


def _j(col: Any) -> Any:
    return cast(col, String)


def _text_columns(scope: str) -> list[Any]:
    if scope == "flows":
        return [Flow.src_ip, Flow.dst_ip, Flow.app_protocol, _j(Flow.http), _j(Flow.meta)]
    if scope == "dns":
        return [DnsRecord.query_name, _j(DnsRecord.answers), DnsRecord.src_ip]
    if scope == "tls":
        return [TlsSession.sni, TlsSession.cert_subject, TlsSession.cert_issuer, TlsSession.ja3]
    if scope == "files":
        return [
            RecoveredFile.filename,
            RecoveredFile.sha256,
            RecoveredFile.md5,
            RecoveredFile.mime_type,
            RecoveredFile.source_url,
        ]
    if scope == "logs":
        return [LogEntry.message, LogEntry.host, LogEntry.user_name, LogEntry.raw]
    if scope == "alerts":
        return [Alert.title, Alert.description, Alert.src_ip, Alert.dst_ip, cast(Alert.rule_id, String)]
    return [Ioc.value, Ioc.normalized_value, Ioc.threat_type, Ioc.description]


def _modifier_columns(scope: str, modifier: str) -> list[Any] | None:
    table: dict[str, dict[str, list[Any]]] = {
        "flows": {
            "ip": [Flow.src_ip, Flow.dst_ip],
            "domain": [_j(Flow.http), _j(Flow.meta)],
            "hash": [_j(Flow.http), _j(Flow.meta)],
            "file": [_j(Flow.http), _j(Flow.meta)],
            "user": [_j(Flow.http), _j(Flow.meta)],
        },
        "dns": {
            "ip": [DnsRecord.src_ip, DnsRecord.dst_ip, _j(DnsRecord.answers)],
            "domain": [DnsRecord.query_name, _j(DnsRecord.answers)],
            "hash": [_j(DnsRecord.answers)],
            "file": [_j(DnsRecord.answers)],
            "user": [DnsRecord.query_name],
        },
        "tls": {
            "ip": [TlsSession.src_ip, TlsSession.dst_ip],
            "domain": [TlsSession.sni, TlsSession.cert_subject, TlsSession.cert_issuer],
            "hash": [TlsSession.ja3, TlsSession.ja4, TlsSession.cert_sha256],
            "file": [TlsSession.cert_subject, TlsSession.sni],
            "user": [TlsSession.cert_subject],
        },
        "files": {
            "ip": [RecoveredFile.source_ip, RecoveredFile.dest_ip],
            "domain": [RecoveredFile.source_url, RecoveredFile.filename],
            "hash": [RecoveredFile.sha256, RecoveredFile.md5, RecoveredFile.sha1],
            "file": [RecoveredFile.filename, RecoveredFile.mime_type, RecoveredFile.source_url],
            "user": [RecoveredFile.filename, RecoveredFile.source_url],
        },
        "logs": {
            "ip": [LogEntry.src_ip, LogEntry.dst_ip],
            "domain": [LogEntry.host, LogEntry.message, LogEntry.raw],
            "hash": [LogEntry.message, LogEntry.raw],
            "file": [LogEntry.message, LogEntry.raw],
            "user": [LogEntry.user_name],
        },
        "alerts": {
            "ip": [Alert.src_ip, Alert.dst_ip],
            "domain": [Alert.title, Alert.description],
            "hash": [Alert.title, Alert.description],
            "file": [Alert.title, Alert.description],
            "user": [Alert.description, Alert.title],
        },
        "iocs": {
            "ip": [Ioc.value, Ioc.normalized_value],
            "domain": [Ioc.value, Ioc.normalized_value, Ioc.description],
            "hash": [Ioc.value, Ioc.normalized_value],
            "file": [Ioc.value, Ioc.description],
            "user": [Ioc.description],
        },
    }
    return table.get(scope, {}).get(modifier)


def _escape_like(value: str) -> str:
    esc = _LIKE_ESCAPE
    return value.replace(esc, esc * 2).replace("%", esc + "%").replace("_", esc + "_")


def _like_any(columns: Sequence[Any], value: str) -> Any:
    pattern = "%" + _escape_like(str(value)) + "%"
    return or_(
        *[cast(col, String).ilike(pattern, escape=_LIKE_ESCAPE) for col in columns]
    )


def _ci_eq(col: Any, value: Any) -> Any:
    return func.lower(cast(col, String)) == str(value).strip().lower()


def _rcode_value(value: str) -> str:
    text = str(value).strip()
    return _RCODE_NAMES.get(text.lower(), text)


# ---------------------------------------------------------------------------
# SQL conditions per scope
# ---------------------------------------------------------------------------


def _structured_conditions(
    scope: str, f: SearchFilters, *, skip_ip: bool = False, skip_like: bool = False
) -> list[Any]:
    conds: list[Any] = []
    if scope == "flows":
        if f.src_ip:
            conds.append(Flow.src_ip == f.src_ip)
        if f.dst_ip:
            conds.append(Flow.dst_ip == f.dst_ip)
        if f.ip and not skip_ip:
            conds.append(or_(Flow.src_ip == f.ip, Flow.dst_ip == f.ip))
        if f.src_port is not None:
            conds.append(Flow.src_port == f.src_port)
        if f.dst_port is not None:
            conds.append(Flow.dst_port == f.dst_port)
        if f.port is not None:
            conds.append(or_(Flow.src_port == f.port, Flow.dst_port == f.port))
        if f.protocol:
            conds.append(_ci_eq(Flow.protocol, f.protocol))
        if f.app_protocol:
            conds.append(_ci_eq(Flow.app_protocol, f.app_protocol))
        if f.direction:
            conds.append(_ci_eq(Flow.direction, f.direction))
        if f.asset_id is not None:
            conds.append(or_(Flow.src_asset_id == f.asset_id, Flow.dst_asset_id == f.asset_id))
        if f.sni and not skip_like:
            conds.append(_like_any([Flow.meta], f.sni))
        if f.has_file is not None:
            has_sub = select(RecoveredFile.id).where(RecoveredFile.flow_id == Flow.id).exists()
            conds.append(has_sub if f.has_file else ~has_sub)
        if f.min_bytes is not None:
            conds.append(Flow.bytes_total >= f.min_bytes)
        if f.max_bytes is not None:
            conds.append(Flow.bytes_total <= f.max_bytes)
    elif scope == "dns":
        if f.src_ip:
            conds.append(DnsRecord.src_ip == f.src_ip)
        if f.dst_ip:
            conds.append(DnsRecord.dst_ip == f.dst_ip)
        if f.ip:
            conds.append(or_(DnsRecord.src_ip == f.ip, DnsRecord.dst_ip == f.ip))
        if f.src_port is not None:
            conds.append(DnsRecord.src_port == f.src_port)
        if f.dst_port is not None:
            conds.append(DnsRecord.dst_port == f.dst_port)
        if f.port is not None:
            conds.append(or_(DnsRecord.src_port == f.port, DnsRecord.dst_port == f.port))
        if f.asset_id is not None:
            conds.append(DnsRecord.asset_id == f.asset_id)
        if f.query_type:
            conds.append(_ci_eq(DnsRecord.query_type, f.query_type))
        if f.dns_rcode:
            conds.append(_ci_eq(DnsRecord.response_code, _rcode_value(f.dns_rcode)))
        if f.min_bytes is not None:
            conds.append(DnsRecord.response_size >= f.min_bytes)
        if f.max_bytes is not None:
            conds.append(DnsRecord.response_size <= f.max_bytes)
    elif scope == "tls":
        if f.src_ip:
            conds.append(TlsSession.src_ip == f.src_ip)
        if f.dst_ip:
            conds.append(TlsSession.dst_ip == f.dst_ip)
        if f.ip:
            conds.append(or_(TlsSession.src_ip == f.ip, TlsSession.dst_ip == f.ip))
        if f.src_port is not None:
            conds.append(TlsSession.src_port == f.src_port)
        if f.dst_port is not None:
            conds.append(TlsSession.dst_port == f.dst_port)
        if f.port is not None:
            conds.append(or_(TlsSession.src_port == f.port, TlsSession.dst_port == f.port))
        if f.asset_id is not None:
            conds.append(TlsSession.asset_id == f.asset_id)
        if f.sni and not skip_like:
            conds.append(_like_any([TlsSession.sni], f.sni))
        if f.ja3 and not skip_like:
            conds.append(_like_any([TlsSession.ja3], f.ja3))
        if f.min_bytes is not None:
            conds.append((TlsSession.client_bytes + TlsSession.server_bytes) >= f.min_bytes)
        if f.max_bytes is not None:
            conds.append((TlsSession.client_bytes + TlsSession.server_bytes) <= f.max_bytes)
    elif scope == "files":
        if f.src_ip:
            conds.append(RecoveredFile.source_ip == f.src_ip)
        if f.dst_ip:
            conds.append(RecoveredFile.dest_ip == f.dst_ip)
        if f.ip:
            conds.append(or_(RecoveredFile.source_ip == f.ip, RecoveredFile.dest_ip == f.ip))
        if f.direction:
            conds.append(_ci_eq(RecoveredFile.direction, f.direction))
        if f.file_type:
            conds.append(_ci_eq(RecoveredFile.file_type, f.file_type))
        if f.mime_type and not skip_like:
            conds.append(_like_any([RecoveredFile.mime_type], f.mime_type))
        if f.filename and not skip_like:
            conds.append(_like_any([RecoveredFile.filename], f.filename))
        if f.severity:
            conds.append(_ci_eq(RecoveredFile.av_verdict, f.severity))
        if f.min_bytes is not None:
            conds.append(RecoveredFile.size_bytes >= f.min_bytes)
        if f.max_bytes is not None:
            conds.append(RecoveredFile.size_bytes <= f.max_bytes)
    elif scope == "logs":
        if f.src_ip:
            conds.append(LogEntry.src_ip == f.src_ip)
        if f.dst_ip:
            conds.append(LogEntry.dst_ip == f.dst_ip)
        if f.ip:
            conds.append(or_(LogEntry.src_ip == f.ip, LogEntry.dst_ip == f.ip))
        if f.src_port is not None:
            conds.append(LogEntry.src_port == f.src_port)
        if f.dst_port is not None:
            conds.append(LogEntry.dst_port == f.dst_port)
        if f.port is not None:
            conds.append(or_(LogEntry.src_port == f.port, LogEntry.dst_port == f.port))
        if f.asset_id is not None:
            conds.append(or_(LogEntry.src_asset_id == f.asset_id, LogEntry.dst_asset_id == f.asset_id))
        if f.severity:
            conds.append(_ci_eq(LogEntry.severity, f.severity))
        if f.source:
            src_text = str(f.source).strip()
            src_cond = _ci_eq(LogEntry.source_name, src_text)
            if src_text.isdigit():
                src_cond = or_(src_cond, LogEntry.source_id == int(src_text))
            conds.append(src_cond)
        if f.host and not skip_like:
            conds.append(_like_any([LogEntry.host], f.host))
        if f.user_name and not skip_like:
            conds.append(_like_any([LogEntry.user_name], f.user_name))
        if f.log_type:
            conds.append(_ci_eq(LogEntry.log_type, f.log_type))
    elif scope == "alerts":
        if f.src_ip:
            conds.append(Alert.src_ip == f.src_ip)
        if f.dst_ip:
            conds.append(Alert.dst_ip == f.dst_ip)
        if f.ip and not skip_ip:
            conds.append(or_(Alert.src_ip == f.ip, Alert.dst_ip == f.ip))
        if f.src_port is not None:
            conds.append(Alert.src_port == f.src_port)
        if f.dst_port is not None:
            conds.append(Alert.dst_port == f.dst_port)
        if f.port is not None:
            conds.append(or_(Alert.src_port == f.port, Alert.dst_port == f.port))
        if f.protocol:
            conds.append(_ci_eq(Alert.protocol, f.protocol))
        if f.app_protocol:
            conds.append(_ci_eq(Alert.app_protocol, f.app_protocol))
        if f.asset_id is not None:
            conds.append(Alert.asset_id == f.asset_id)
        if f.severity:
            conds.append(_ci_eq(Alert.severity, f.severity))
        if f.status:
            conds.append(_ci_eq(Alert.status, f.status))
        if f.alert_type:
            conds.append(_ci_eq(Alert.alert_type, f.alert_type))
        if f.source:
            conds.append(_ci_eq(Alert.source, f.source))
    else:  # iocs
        if f.ip:
            conds.append(or_(Ioc.value == f.ip, Ioc.normalized_value == f.ip))
        if f.ioc_type:
            conds.append(_ci_eq(Ioc.ioc_type, f.ioc_type))
        if f.threat_type:
            conds.append(_ci_eq(Ioc.threat_type, f.threat_type))
        if f.severity:
            conds.append(_ci_eq(Ioc.threat_level, f.severity))
        if f.file_type:
            conds.append(_ci_eq(Ioc.ioc_type, f.file_type))
    return conds


def _keyword_conditions(scope: str, tokens: Sequence[tuple[str, str]]) -> list[Any]:
    conds: list[Any] = []
    for kind, value in tokens:
        if kind == "text":
            columns = _text_columns(scope)
        else:
            columns = _modifier_columns(scope, kind) or _text_columns(scope)
        conds.append(_like_any(columns, value))
    return conds


def _base_scope_conditions(
    scope: str,
    filters: SearchFilters,
    start: datetime,
    end: datetime,
    *,
    skip_ip: bool = False,
) -> list[Any]:
    """Time window + structured filters (no keyword tokens)."""
    conds: list[Any] = []
    if scope == "flows":
        conds.extend([Flow.start_time >= start, Flow.start_time < end])
    elif scope == "dns":
        conds.extend([DnsRecord.query_time >= start, DnsRecord.query_time < end])
    elif scope == "tls":
        conds.extend([TlsSession.handshake_time >= start, TlsSession.handshake_time < end])
    elif scope == "files":
        conds.extend([RecoveredFile.first_seen >= start, RecoveredFile.first_seen < end])
    elif scope == "logs":
        conds.extend([LogEntry.event_time >= start, LogEntry.event_time < end])
    elif scope == "alerts":
        conds.extend([Alert.first_seen >= start, Alert.first_seen < end])
    # iocs: not constrained by the time window (contract)
    conds.extend(_structured_conditions(scope, filters, skip_ip=skip_ip))
    return conds


def scope_conditions(
    scope: str,
    filters: SearchFilters,
    start: datetime,
    end: datetime,
    tokens: Sequence[tuple[str, str]],
) -> list[Any]:
    conds = _base_scope_conditions(scope, filters, start, end)
    conds.extend(_keyword_conditions(scope, tokens))
    return conds


# ---------------------------------------------------------------------------
# Sorting
# ---------------------------------------------------------------------------


def _time_col(scope: str) -> Any:
    return {
        "flows": Flow.start_time,
        "dns": DnsRecord.query_time,
        "tls": TlsSession.handshake_time,
        "files": RecoveredFile.first_seen,
        "logs": LogEntry.event_time,
        "alerts": Alert.first_seen,
        "iocs": Ioc.last_seen,
    }[scope]


def _id_col(scope: str) -> Any:
    return _MODELS[scope].id


def order_by_for(scope: str, sort: str | None) -> list[Any]:
    """Translate the sort token into ORDER BY clauses; unsupported sorts fall back to time."""
    key = (sort or "-time").strip().lower()
    descending = key.startswith("-")
    name = key[1:] if key.startswith("-") else key
    tcol = _time_col(scope)
    idcol = _id_col(scope)
    default = [tcol.desc(), idcol.desc()]

    if name in ("", "time", "start_time", "timestamp"):
        return [tcol.desc(), idcol.desc()] if descending else [tcol.asc(), idcol.asc()]
    if name == "bytes":
        bcol: Any = None
        if scope == "flows":
            bcol = Flow.bytes_total
        elif scope == "files":
            bcol = RecoveredFile.size_bytes
        elif scope == "dns":
            bcol = DnsRecord.response_size
        elif scope == "tls":
            bcol = TlsSession.client_bytes + TlsSession.server_bytes
        if bcol is not None:
            return [bcol.desc(), idcol.desc()] if descending else [bcol.asc(), idcol.asc()]
        return default
    if name == "risk_score":
        if scope == "flows":
            return (
                [Flow.risk_score.desc(), idcol.desc()]
                if descending
                else [Flow.risk_score.asc(), idcol.asc()]
            )
        return default
    if name == "severity":
        col = {"alerts": Alert.severity, "logs": LogEntry.severity, "iocs": Ioc.threat_level}.get(scope)
        if col is not None:
            rank = case(SEVERITY_RANK, value=func.lower(col), else_=-1)
            if descending:
                return [rank.desc(), tcol.desc(), idcol.desc()]
            return [rank.asc(), tcol.asc(), idcol.asc()]
        return default
    if name == "alert_count" and scope == "flows":
        return (
            [Flow.alert_count.desc(), idcol.desc()]
            if descending
            else [Flow.alert_count.asc(), idcol.asc()]
        )
    return default


# ---------------------------------------------------------------------------
# Query execution
# ---------------------------------------------------------------------------


def serialize_item(scope: str, row: Any) -> dict[str, Any]:
    if scope == "flows":
        return flow_to_dict(row, include_meta=True)
    if scope == "dns":
        return dns_to_dict(row)
    if scope == "tls":
        return tls_to_dict(row)
    if scope == "files":
        return file_to_dict(row)
    if scope == "logs":
        return log_summary(row)
    if scope == "alerts":
        return alert_summary(row)
    return ioc_summary(row)


class ScopeTimeoutError(RuntimeError):
    """Raised when a single scope exceeds its bounded statement timeout."""


@dataclass
class ScopeSearchResult:
    rows: list[Any]
    total: int
    total_is_lower_bound: bool = False
    scanned_rows: int | None = None
    window_truncated: bool = False


@dataclass
class _IpSpec:
    raw: str
    values: tuple[str, ...] | None = None
    prefix: str | None = None


@dataclass
class _ScopeQueryPlan:
    scope: str
    model: Any
    mode: str  # "direct" | "window" | "ip_union"
    base_conds: list[Any]  # time + structured + all IP spec conditions
    branch_base_conds: list[Any]  # time + structured (no IP spec conditions)
    outer_conds: list[Any]  # keyword conditions only
    ip_specs: list[_IpSpec]
    keyword_tokens: list[tuple[str, str]]
    order: list[Any]
    count_cap: int
    window_cap: int
    time_desc: bool = True
    spec: _IpSpec | None = None


_HEAVY_SCOPES = ("flows", "alerts")
_WINDOW_CAPS: dict[str, int] = {
    "flows": FLOW_KEYWORD_WINDOW,
    "alerts": ALERT_KEYWORD_WINDOW,
    "dns": 30000,
    "tls": 30000,
    "files": 30000,
    "logs": 30000,
    "iocs": 50000,
}
_COUNT_CAPS: dict[str, int] = {
    "flows": DEFAULT_COUNT_CAP,
    "alerts": DEFAULT_COUNT_CAP,
    "dns": SMALL_SCOPE_COUNT_CAP,
    "tls": SMALL_SCOPE_COUNT_CAP,
    "files": SMALL_SCOPE_COUNT_CAP,
    "logs": SMALL_SCOPE_COUNT_CAP,
    "iocs": IOC_COUNT_CAP,
}
_IP_COUNT_CAPS: dict[str, int] = {"flows": 1000}
_FACET_WINDOW_CAPS: dict[str, int] = {
    "flows": FLOW_KEYWORD_WINDOW,
    "alerts": ALERT_KEYWORD_WINDOW,
    "dns": 30000,
    "tls": 30000,
    "files": 30000,
    "logs": 30000,
    "iocs": 50000,
}
# Only flows get the IP/CIDR fast path: for alerts the keyword semantics also
# cover title/description/rule_id, and the bounded 50k window is already fast.
_IP_COLUMNS: dict[str, tuple[Any, Any]] = {
    "flows": (Flow.src_ip, Flow.dst_ip),
}


def _is_query_timeout(exc: BaseException) -> bool:
    orig = getattr(exc, "orig", None)
    sqlstate = getattr(orig, "sqlstate", None) or getattr(exc, "pgcode", None)
    if sqlstate == "57014":
        return True
    text_value = str(exc).lower()
    return "statement timeout" in text_value or "canceling statement due to" in text_value


@contextmanager
def _statement_timeout(db: Session, timeout_ms: int) -> Iterator[None]:
    """Bound one scope statement with a PostgreSQL savepoint-local timeout.

    Implemented on the raw psycopg connection so the extra SAVEPOINT/SET LOCAL
    statements do not show up as application SQL in query-count tests and so a
    timeout can be rolled back to the savepoint while keeping the SQLAlchemy
    session usable for the next scope in ``scope=all``.
    """
    raw = None
    previous: str | None = None
    if timeout_ms and timeout_ms > 0:
        try:
            bind = db.get_bind()
            if bind is not None and bind.dialect.name == "postgresql":
                raw = db.connection().connection.driver_connection
        except Exception:  # pragma: no cover - defensive
            raw = None
    if raw is None or not hasattr(raw, "execute"):
        yield
        return
    try:
        previous = str(raw.execute("SHOW statement_timeout").fetchone()[0])
        raw.execute("SAVEPOINT ndr_search_sp")
        # SET does not accept bind parameters; timeout_ms is a validated int.
        raw.execute(f"SET LOCAL statement_timeout = '{int(timeout_ms)}ms'")
    except Exception:  # pragma: no cover - defensive
        try:
            raw.execute("ROLLBACK TO SAVEPOINT ndr_search_sp")
            raw.execute("RELEASE SAVEPOINT ndr_search_sp")
        except Exception:
            pass
        yield
        return
    try:
        yield
    except BaseException as exc:
        try:
            raw.execute("ROLLBACK TO SAVEPOINT ndr_search_sp")
            raw.execute("RELEASE SAVEPOINT ndr_search_sp")
        except Exception:  # pragma: no cover - defensive
            pass
        if _is_query_timeout(exc):
            raise ScopeTimeoutError(
                f"检索超时（超过 {int(timeout_ms)} ms），请缩小时间范围或增加过滤条件"
            ) from exc
        raise
    else:
        try:
            raw.execute("SELECT set_config('statement_timeout', %s, true)", (previous,))
            raw.execute("RELEASE SAVEPOINT ndr_search_sp")
        except Exception:  # pragma: no cover - defensive
            pass


def _as_clause(elem: Any) -> Any:
    """Return the SQL clause element for an ORM attribute or expression."""
    if isinstance(elem, ColumnElement):
        return elem
    getter = getattr(elem, "__clause_element__", None)
    if callable(getter):
        try:
            return getter()
        except Exception:  # pragma: no cover - defensive
            return None
    return None


def _remap_expr(expr: Any, model: Any, source: Any) -> Any:
    """Rewrite columns of ``model`` inside ``expr`` to columns of a CTE/subquery."""
    table_name = model.__tablename__
    colmap: dict[str, Any] = {}
    for col in source.c:
        for key in (getattr(col, "key", None), getattr(col, "name", None)):
            if key and key not in colmap:
                colmap[key] = col

    def _replace(elem: Any) -> Any:
        clause = _as_clause(elem)
        if clause is None:
            return None
        elem_table = getattr(clause, "table", None)
        if elem_table is None or getattr(elem_table, "name", None) != table_name:
            return None
        key = getattr(clause, "key", None) or getattr(clause, "name", None)
        return colmap.get(key) if key else None

    return visitors.replacement_traverse(expr, {}, _replace)


def _remap_exprs(exprs: Sequence[Any], model: Any, source: Any) -> list[Any]:
    return [_remap_expr(expr, model, source) for expr in exprs]


def _collect_model_keys(exprs: Sequence[Any], model: Any) -> set[str]:
    """Return column keys of ``model`` referenced by the given ORM expressions."""
    table_name = model.__tablename__
    keys: set[str] = set()
    for expr in exprs:
        for elem in visitors.iterate(expr):
            clause = _as_clause(elem)
            if clause is None:
                continue
            elem_table = getattr(clause, "table", None)
            if elem_table is None or getattr(elem_table, "name", None) != table_name:
                continue
            key = getattr(clause, "key", None) or getattr(clause, "name", None)
            if key:
                keys.add(key)
    return keys


def _remap_expr_to_alias(expr: Any, model: Any, entity: Any) -> Any:
    table_name = model.__tablename__

    def _replace(elem: Any) -> Any:
        clause = _as_clause(elem)
        if clause is None:
            return None
        elem_table = getattr(clause, "table", None)
        if elem_table is None or getattr(elem_table, "name", None) != table_name:
            return None
        key = getattr(clause, "key", None) or getattr(clause, "name", None)
        return getattr(entity, key, None) if key else None

    return visitors.replacement_traverse(expr, {}, _replace)


def _parse_ip_spec(
    value: str, *, allow_prefix: bool = True, allow_cidr: bool = True
) -> _IpSpec | None:
    text_value = (value or "").strip()
    if not text_value or len(text_value) > 64:
        return None
    if "/" in text_value:
        if not allow_cidr:
            return None
        try:
            network = ipaddress.ip_network(text_value, strict=False)
        except ValueError:
            return None
        if network.version != 4:
            return None
        if network.num_addresses <= MAX_IP_EXPANSION:
            return _IpSpec(raw=text_value, values=tuple(str(addr) for addr in network))
        if network.prefixlen > 0 and network.prefixlen % 8 == 0:
            octets = str(network.network_address).split(".")[: network.prefixlen // 8]
            return _IpSpec(raw=text_value, prefix=".".join(octets) + ".")
        return None
    try:
        address = ipaddress.ip_address(text_value)
    except ValueError:
        address = None
    if address is not None:
        if address.version != 4:
            return None
        return _IpSpec(raw=text_value, values=(str(address),))
    if allow_prefix and _IPV4_PREFIX3_RE.match(text_value):
        parts = text_value.split(".")
        if all(0 <= int(part) <= 255 for part in parts):
            base = ".".join(parts) + "."
            return _IpSpec(raw=text_value, values=tuple(f"{base}{i}" for i in range(256)))
    return None


def _parse_tokens_for_ip(
    tokens: Sequence[tuple[str, str]],
) -> tuple[list[_IpSpec], list[tuple[str, str]]]:
    """Split tokens into IP/CIDR address specs and remaining keywords.

    Explicit ``ip:`` tokens accept any IP/prefix/CIDR form. Plain text tokens
    only take the indexed fast path when they are a full IPv4 address or a
    valid IPv4 CIDR: other text keeps the original substring semantics across
    every keyword column (http/metadata included) via the bounded window scan.
    """
    ip_specs: list[_IpSpec] = []
    keyword_tokens: list[tuple[str, str]] = []
    for kind, value in tokens:
        if kind == "ip":
            spec = _parse_ip_spec(value, allow_prefix=True)
            if spec is not None:
                ip_specs.append(spec)
                continue
        elif kind == "text":
            if "/" in value:
                spec = _parse_ip_spec(value, allow_prefix=False)
            elif _IPV4_FULL_RE.match(value):
                spec = _parse_ip_spec(value, allow_prefix=False)
            else:
                spec = None
            if spec is not None:
                ip_specs.append(spec)
                continue
        keyword_tokens.append((kind, value))
    return ip_specs, keyword_tokens


def _ip_spec_condition(model: Any, scope: str, spec: _IpSpec) -> Any:
    columns = _IP_COLUMNS.get(scope)
    if columns is None:
        return None
    src_col, dst_col = columns
    if spec.values:
        if len(spec.values) == 1:
            value = spec.values[0]
            return or_(src_col == value, dst_col == value)
        return or_(src_col.in_(spec.values), dst_col.in_(spec.values))
    if spec.prefix:
        pattern = spec.prefix + "%"
        return or_(src_col.like(pattern), dst_col.like(pattern))
    return None


def _ip_branch_conditions(
    model: Any,
    scope: str,
    base_conds: Sequence[Any],
    spec: _IpSpec,
) -> tuple[list[Any], list[Any]]:
    """Split OR(src,dst) into two disjoint sargable branches for index scans."""
    src_col, dst_col = _IP_COLUMNS[scope]
    if spec.values:
        if len(spec.values) == 1:
            value = spec.values[0]
            src_match = src_col == value
            dst_match = dst_col == value
        else:
            src_match = src_col.in_(spec.values)
            dst_match = dst_col.in_(spec.values)
    else:
        pattern = (spec.prefix or "") + "%"
        src_match = src_col.like(pattern)
        dst_match = dst_col.like(pattern)
    branch_src = [*base_conds, src_match]
    branch_dst = [*base_conds, dst_match, or_(src_col.is_(None), ~src_match)]
    return branch_src, branch_dst


def _build_plan(
    scope: str,
    filters: SearchFilters,
    start: datetime,
    end: datetime,
    tokens: Sequence[tuple[str, str]],
    sort: str | None,
) -> _ScopeQueryPlan:
    model = _MODELS[scope]
    ip_specs: list[_IpSpec] = []
    keyword_tokens: list[tuple[str, str]] = []
    skip_ip = False
    if scope in _IP_COLUMNS:
        ip_specs, keyword_tokens = _parse_tokens_for_ip(tokens)
        if filters.ip:
            filter_spec = _parse_ip_spec(filters.ip, allow_prefix=False, allow_cidr=False)
            if filter_spec is not None:
                ip_specs.append(filter_spec)
                skip_ip = True
    else:
        keyword_tokens = list(tokens)
    branch_base_conds = _base_scope_conditions(scope, filters, start, end, skip_ip=skip_ip)
    base_conds = list(branch_base_conds)
    ip_conds: list[Any] = []
    for spec in ip_specs:
        cond = _ip_spec_condition(model, scope, spec)
        if cond is not None:
            ip_conds.append(cond)
            base_conds.append(cond)
    outer_conds = _keyword_conditions(scope, keyword_tokens)
    order = order_by_for(scope, sort)
    count_cap = _COUNT_CAPS.get(scope, DEFAULT_COUNT_CAP)
    window_cap = _WINDOW_CAPS.get(scope, FLOW_KEYWORD_WINDOW)
    if (
        scope in _IP_COLUMNS
        and not keyword_tokens
        and len(ip_specs) == 1
        and ip_specs[0].values is not None
        and len(ip_specs[0].values) <= MAX_IP_UNION_VALUES
    ):
        return _ScopeQueryPlan(
            scope=scope,
            model=model,
            mode="ip_union",
            base_conds=base_conds,
            branch_base_conds=branch_base_conds,
            outer_conds=outer_conds,
            ip_specs=ip_specs,
            keyword_tokens=keyword_tokens,
            order=order,
            count_cap=_IP_COUNT_CAPS.get(scope, count_cap),
            window_cap=window_cap,
            spec=ip_specs[0],
        )
    # Keyword scans (and wide /8 /16 CIDR prefix filters that cannot use an
    # IN-list) never run unbounded ILIKE over an arbitrary window: the most
    # recent N rows are materialised once (narrow columns only, no JSON blobs)
    # and queried for both total and page in one pass. Small datasets are fully
    # covered (exact); huge windows are flagged via
    # window_truncated/total_is_lower_bound.
    has_wide_prefix = any(spec.prefix is not None for spec in ip_specs)
    has_large_ip_list = any(
        spec.values is not None and len(spec.values) > MAX_IP_UNION_VALUES for spec in ip_specs
    )
    if keyword_tokens or len(ip_specs) > 1 or has_wide_prefix or has_large_ip_list:
        # Window mode materialises the newest N rows of the time range FIRST
        # (index scan on time) and applies keyword + IP filters on that narrow
        # CTE.  Large CIDR IN-lists or wide prefix conditions inside the CTE
        # would force a full-window index scan/sort and time out on 77M rows.
        return _ScopeQueryPlan(
            scope=scope,
            model=model,
            mode="window",
            base_conds=branch_base_conds,
            branch_base_conds=branch_base_conds,
            outer_conds=[*outer_conds, *ip_conds],
            ip_specs=ip_specs,
            keyword_tokens=keyword_tokens,
            order=order,
            count_cap=count_cap,
            window_cap=window_cap,
        )
    return _ScopeQueryPlan(
        scope=scope,
        model=model,
        mode="direct",
        base_conds=base_conds,
        branch_base_conds=branch_base_conds,
        outer_conds=outer_conds,
        ip_specs=ip_specs,
        keyword_tokens=keyword_tokens,
        order=order,
        count_cap=count_cap,
        window_cap=window_cap,
    )


def _page_and_stats(
    model: Any,
    page_sq: Any,
    order_exprs: Sequence[Any],
    total_sq: Any,
    extra_stats: Sequence[tuple[str, Any]] = (),
) -> Any:
    """Combine page rows and one-row stats into a single statement.

    A LEFT JOIN against a one-row stats subquery plus an anchor keeps the row
    count/total available even when the page is empty (past the end / no match),
    avoiding a second COUNT query.
    """
    page_alias = aliased(model, page_sq)
    labels = [("__scope_total", total_sq), *extra_stats]
    stats = select(*[expr.label(name) for name, expr in labels]).subquery("scope_stats")
    outer_order = [_remap_expr_to_alias(expr, model, page_alias) for expr in order_exprs]
    stat_cols = [stats.c[name] for name, _ in labels]
    return (
        select(page_alias, *stat_cols)
        .select_from(stats.outerjoin(page_sq, true()))
        .order_by(*outer_order)
    )


def _rows_from_combined(
    result: Sequence[Any], *, scanned_index: int | None = None
) -> tuple[list[Any], int, int | None]:
    rows: list[Any] = []
    total = 0
    scanned: int | None = None
    for row in result:
        total = int(row[1] or 0)
        if scanned_index is not None:
            scanned = int(row[scanned_index] or 0)
        if row[0] is not None:
            rows.append(row[0])
    return rows, total, scanned


def _execute_direct(db: Session, plan: _ScopeQueryPlan, limit: int, offset: int) -> ScopeSearchResult:
    model = plan.model
    conds = [*plan.base_conds, *plan.outer_conds]
    total_sq = (
        select(func.count())
        .select_from(
            select(model.id).where(*conds).limit(plan.count_cap + 1).subquery()
        )
        .scalar_subquery()
    )
    page_sq = (
        select(model)
        .where(*conds)
        .order_by(*plan.order)
        .limit(limit)
        .offset(offset)
        .subquery("scope_page")
    )
    stmt = _page_and_stats(model, page_sq, plan.order, total_sq)
    result = list(db.execute(stmt))
    rows, total, _ = _rows_from_combined(result)
    return ScopeSearchResult(
        rows=rows,
        total=total,
        total_is_lower_bound=total > plan.count_cap,
    )


def _ip_count(db: Session, plan: _ScopeQueryPlan, cap: int) -> int:
    """Bounded count over the two disjoint IP branches (both index-backed)."""
    model = plan.model
    if plan.spec is None:  # pragma: no cover - defensive
        return 0
    branch_src, branch_dst = _ip_branch_conditions(
        model, plan.scope, plan.branch_base_conds, plan.spec
    )
    ids_src = select(model.id).where(*branch_src).limit(cap + 1)
    ids_dst = select(model.id).where(*branch_dst).limit(cap + 1)
    ids_union = union_all(ids_src, ids_dst).subquery("ip_union_ids")
    stmt = select(func.count()).select_from(
        select(ids_union.c.id).limit(cap + 1).subquery()
    )
    return int(db.execute(stmt).scalar_one() or 0)


def _ip_union_page(
    db: Session, plan: _ScopeQueryPlan, limit: int, offset: int, cap: int
) -> list[Any]:
    """Index-driven page for rare IPs (each branch matches few rows)."""
    model = plan.model
    if plan.spec is None:  # pragma: no cover - defensive
        return []
    branch_src, branch_dst = _ip_branch_conditions(
        model, plan.scope, plan.branch_base_conds, plan.spec
    )
    branch_limit = max(limit + offset, limit)
    rows_src = select(model).where(*branch_src).order_by(*plan.order).limit(branch_limit)
    rows_dst = select(model).where(*branch_dst).order_by(*plan.order).limit(branch_limit)
    row_union = union_all(rows_src, rows_dst).subquery("ip_union")
    stmt = (
        select(aliased(model, row_union))
        .order_by(*_remap_exprs(plan.order, model, row_union))
        .limit(limit)
        .offset(offset)
    )
    return [row[0] for row in db.execute(stmt)]


def _ip_direct_page(db: Session, plan: _ScopeQueryPlan, limit: int, offset: int) -> list[Any]:
    """Time-index-driven page for common IPs/subnets (dense matches)."""
    model = plan.model
    conds = [*plan.base_conds, *plan.outer_conds]
    stmt = select(model).where(*conds).order_by(*plan.order).limit(limit).offset(offset)
    return [row[0] for row in db.execute(stmt)]


@contextmanager
def _attempt_timeout(db: Session, timeout_ms: int) -> Iterator[None]:
    """Nested savepoint attempt used for adaptive IP page selection."""
    with _statement_timeout(db, timeout_ms):
        yield


def _execute_ip_union(db: Session, plan: _ScopeQueryPlan, limit: int, offset: int) -> ScopeSearchResult:
    cap = plan.count_cap
    total = _ip_count(db, plan, cap)
    if total > cap:
        # Dense match set: the (time,id) index finds the newest page quickly.
        try:
            with _attempt_timeout(db, 1500):
                rows = _ip_direct_page(db, plan, limit, offset)
            return ScopeSearchResult(rows=rows, total=total, total_is_lower_bound=True)
        except ScopeTimeoutError:
            rows = _ip_union_page(db, plan, limit, offset, cap)
            return ScopeSearchResult(rows=rows, total=total, total_is_lower_bound=True)
    rows = _ip_union_page(db, plan, limit, offset, cap)
    return ScopeSearchResult(rows=rows, total=total, total_is_lower_bound=False)


def _window_cte(
    plan: _ScopeQueryPlan,
    *,
    cap: int | None = None,
    extra_keys: Sequence[str] = (),
) -> Any:
    """Materialise the most recent ``cap + 1`` rows once as narrow columns.

    Only the primary key, the window time column, and columns referenced by the
    outer conditions / sort / facet fields are carried into the CTE.  The
    previous shape materialised whole ORM rows (including large JSON ``http`` /
    ``metadata`` blobs) which on the 77M-row flows hypertable needed seconds per
    request and pushed keyword searches into statement timeouts under host load.

    ``__rn`` (1-based, time DESC / id DESC) lets outer queries hard-cap the
    visible window at exactly ``cap`` rows while a single ``count(*)`` over the
    CTE detects whether the time window contains more rows than the cap.
    """
    model = plan.model
    limit_rows = int(cap if cap is not None else plan.window_cap)
    order = order_by_for(plan.scope, "-time")
    time_key = getattr(_time_col(plan.scope), "key", None) or "id"
    needed = set(extra_keys) | {"id", time_key}
    needed |= _collect_model_keys([*plan.outer_conds, *plan.order], model)
    columns: list[Any] = []
    for key in sorted(needed):
        if key == "metadata":
            attr = model.__table__.c.get("metadata")
            if attr is not None:
                columns.append(attr.label("metadata"))
            continue
        attr = getattr(model, key, None)
        if attr is not None and hasattr(attr, "label"):
            columns.append(attr.label(key))
    rn = func.row_number().over(order_by=order).label("__rn")
    base = select(*columns, rn).where(*plan.base_conds)
    return (
        base.order_by(*order)
        .limit(limit_rows + 1)
        .cte("recent_scope")
        .prefix_with("MATERIALIZED")
    )


def _matched_ids_cte(recent: Any, model: Any, outer_conds: Sequence[Any], order: Sequence[Any]) -> Any:
    """Filter the narrow recent-window CTE once, ranking + counting in one pass."""
    remapped_conds = _remap_exprs(outer_conds, model, recent)
    remapped_order = _remap_exprs(order, model, recent)
    return (
        select(
            recent.c.id.label("id"),
            func.row_number().over(order_by=remapped_order).label("__page_rn"),
            func.count().over().label("__matched_total"),
        )
        .select_from(recent)
        .where(*remapped_conds)
        .cte("matched_scope")
        .prefix_with("MATERIALIZED")
    )


def _execute_window(db: Session, plan: _ScopeQueryPlan, limit: int, offset: int) -> ScopeSearchResult:
    model = plan.model
    recent = _window_cte(plan)
    in_window = recent.c.__rn <= plan.window_cap
    outer_conds = [in_window, *plan.outer_conds]
    matched = _matched_ids_cte(recent, model, outer_conds, plan.order)
    total_sq = select(
        func.least(func.coalesce(func.max(matched.c.__matched_total), 0), plan.count_cap + 1)
    ).scalar_subquery()
    scanned_sq = select(func.count()).select_from(recent).scalar_subquery()
    page_ids = (
        select(matched.c.id.label("id"), matched.c.__page_rn.label("__page_rn"))
        .where(
            matched.c.__page_rn > offset,
            matched.c.__page_rn <= offset + limit,
        )
        .subquery("page_ids")
    )
    page_sq = (
        select(model)
        .join(page_ids, page_ids.c.id == model.id)
        .order_by(page_ids.c.__page_rn)
        .subquery("scope_page")
    )
    stmt = _page_and_stats(
        model,
        page_sq,
        plan.order,
        total_sq,
        extra_stats=[("__scope_scanned", scanned_sq)],
    )
    result = list(db.execute(stmt))
    rows, total, scanned = _rows_from_combined(result, scanned_index=2)
    scanned_value = int(scanned or 0)
    window_truncated = scanned_value > plan.window_cap
    return ScopeSearchResult(
        rows=rows,
        total=total,
        total_is_lower_bound=window_truncated or total > plan.count_cap,
        scanned_rows=min(scanned_value, plan.window_cap),
        window_truncated=window_truncated,
    )


def _run_scope_meta(
    db: Session,
    scope: str,
    filters: SearchFilters,
    start: datetime,
    end: datetime,
    tokens: Sequence[tuple[str, str]],
    *,
    limit: int,
    offset: int = 0,
    sort: str | None = None,
    timeout_ms: int | None = None,
) -> ScopeSearchResult:
    plan = _build_plan(scope, filters, start, end, tokens, sort)
    ms = SEARCH_SCOPE_TIMEOUT_MS if timeout_ms is None else int(timeout_ms)
    with _statement_timeout(db, ms):
        if plan.mode == "ip_union":
            return _execute_ip_union(db, plan, limit, offset)
        if plan.mode == "window":
            return _execute_window(db, plan, limit, offset)
        return _execute_direct(db, plan, limit, offset)


def _run_scope(
    db: Session,
    scope: str,
    filters: SearchFilters,
    start: datetime,
    end: datetime,
    tokens: Sequence[tuple[str, str]],
    *,
    limit: int,
    offset: int = 0,
    sort: str | None = None,
) -> tuple[list[Any], int]:
    result = _run_scope_meta(
        db,
        scope,
        filters,
        start,
        end,
        tokens,
        limit=limit,
        offset=offset,
        sort=sort,
    )
    return result.rows, result.total


def _short_error(exc: BaseException) -> str:
    if _is_query_timeout(exc):
        return "检索超时，请缩小时间范围或增加过滤条件"
    text_value = str(exc) or type(exc).__name__
    return text_value[:200]


def encode_cursor(offset: int) -> str:
    raw = json.dumps({"o": int(offset)}, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def decode_cursor(token: str) -> int:
    text = (token or "").strip()
    if not text or len(text) > 512:
        raise ValidationAppError("cursor 非法", details={"field": "cursor"})
    try:
        padded = text + "=" * (-len(text) % 4)
        data = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
        offset = int(data["o"])
        if offset < 0:
            raise ValueError("negative offset")
    except Exception:
        raise ValidationAppError("cursor 非法", details={"field": "cursor"}) from None
    return offset


def _scope_timeout_error(exc: ScopeTimeoutError) -> AppError:
    return AppError(
        503,
        "SERVICE_UNAVAILABLE",
        str(exc) or "检索超时，请缩小时间范围或增加过滤条件",
        details={"reason": "search_timeout"},
    )


def _search_parallel_enabled() -> bool:
    raw = os.environ.get("NDR_SEARCH_PARALLEL")
    if raw is not None and raw.strip():
        return raw.strip().lower() in ("1", "true", "yes", "on")
    return bool(SEARCH_PARALLEL_ENABLED)


def _empty_group(error: str | None = None, *, timeout: bool = False) -> dict[str, Any]:
    group: dict[str, Any] = {
        "total": 0,
        "items": [],
        "total_is_lower_bound": False,
        "scanned_rows": 0,
        "window_truncated": False,
    }
    if error is not None:
        group["error"] = error
    return group


def _run_group_payload(
    db: Session,
    scope: str,
    filters: SearchFilters,
    start: datetime,
    end: datetime,
    tokens: Sequence[tuple[str, str]],
    *,
    limit: int,
    timeout_ms: int,
) -> dict[str, Any]:
    """Run one scope and return its serialized group payload (own error isolation)."""
    try:
        result = _run_scope_meta(
            db,
            scope,
            filters,
            start,
            end,
            tokens,
            limit=limit,
            offset=0,
            sort="-time",
            timeout_ms=timeout_ms,
        )
        return {
            "total": result.total,
            "items": [serialize_item(scope, row) for row in result.rows],
            "total_is_lower_bound": result.total_is_lower_bound,
            "scanned_rows": result.scanned_rows,
            "window_truncated": result.window_truncated,
        }
    except Exception as exc:  # noqa: BLE001 - one failing group must not break the response
        if isinstance(exc, ScopeTimeoutError):
            logger.warning("search group %s timed out (%s)", scope, _short_error(exc))
        else:
            logger.exception("search group %s failed", scope)
        try:
            db.rollback()
        except Exception:  # pragma: no cover - defensive
            pass
        return _empty_group(_short_error(exc))


def _run_group_isolated(
    scope: str,
    filters: SearchFilters,
    start: datetime,
    end: datetime,
    tokens: Sequence[tuple[str, str]],
    *,
    limit: int,
    timeout_ms: int,
) -> dict[str, Any]:
    from app.core.db import SessionLocal

    worker_db = SessionLocal()
    try:
        return _run_group_payload(
            worker_db, scope, filters, start, end, tokens, limit=limit, timeout_ms=timeout_ms
        )
    finally:
        try:
            worker_db.close()
        except Exception:  # pragma: no cover - defensive
            pass


def search_all(
    db: Session,
    scopes: Sequence[str],
    filters: SearchFilters,
    start: datetime,
    end: datetime,
    tokens: Sequence[tuple[str, str]],
    *,
    per_group: int = DEFAULT_PER_GROUP,
) -> dict[str, Any]:
    started = time.perf_counter()
    deadline = started + SEARCH_ALL_BUDGET_MS / 1000.0
    per_group = max(1, min(int(per_group or DEFAULT_PER_GROUP), MAX_PER_GROUP))
    groups: dict[str, Any] = {}
    degraded = False
    total = 0
    any_lower_bound = False
    if len(scopes) > 1 and _search_parallel_enabled():
        workers = max(1, min(SEARCH_PARALLEL_WORKERS, len(scopes)))
        pool = _futures.ThreadPoolExecutor(max_workers=workers, thread_name_prefix="ndr-search")
        try:
            pending = {
                scope: pool.submit(
                    _run_group_isolated,
                    scope,
                    filters,
                    start,
                    end,
                    tokens,
                    limit=per_group,
                    timeout_ms=SEARCH_SCOPE_TIMEOUT_MS,
                )
                for scope in scopes
            }
            for scope in scopes:
                remaining_ms = int((deadline - time.perf_counter()) * 1000)
                if remaining_ms <= 25:
                    groups[scope] = _empty_group("检索总耗时超出预算，请缩小时间范围或增加过滤条件")
                    degraded = True
                    continue
                try:
                    payload = pending[scope].result(timeout=remaining_ms / 1000.0)
                except _futures.TimeoutError:
                    logger.warning("search group %s exceeded the overall budget", scope)
                    groups[scope] = _empty_group("检索总耗时超出预算，请缩小时间范围或增加过滤条件")
                    degraded = True
                    continue
                except Exception as exc:  # noqa: BLE001 - defensive; worker already isolates
                    groups[scope] = _empty_group(_short_error(exc))
                    degraded = True
                    continue
                groups[scope] = payload
                if "error" in payload:
                    degraded = True
                    continue
                total += int(payload.get("total") or 0)
                any_lower_bound = any_lower_bound or bool(payload.get("total_is_lower_bound"))
        finally:
            try:
                pool.shutdown(wait=False, cancel_futures=True)
            except Exception:  # pragma: no cover - Python <3.9 fallback
                pool.shutdown(wait=False)
    else:
        for scope in scopes:
            remaining_ms = int((deadline - time.perf_counter()) * 1000)
            if remaining_ms <= 25:
                groups[scope] = _empty_group("检索总耗时超出预算，请缩小时间范围或增加过滤条件")
                degraded = True
                continue
            payload = _run_group_payload(
                db,
                scope,
                filters,
                start,
                end,
                tokens,
                limit=per_group,
                timeout_ms=min(SEARCH_SCOPE_TIMEOUT_MS, remaining_ms),
            )
            groups[scope] = payload
            if "error" in payload:
                degraded = True
                continue
            total += int(payload.get("total") or 0)
            any_lower_bound = any_lower_bound or bool(payload.get("total_is_lower_bound"))
    took = int((time.perf_counter() - started) * 1000)
    label = "all" if tuple(scopes) == SCOPES else ",".join(scopes)
    return {
        "scope": label,
        "query": filters.q or "",
        "start": to_iso(start),
        "end": to_iso(end),
        "total": total,
        "total_is_lower_bound": any_lower_bound,
        "took_ms": took,
        "groups": groups,
        "degraded": degraded,
    }


def search_single(
    db: Session,
    scope: str,
    filters: SearchFilters,
    start: datetime,
    end: datetime,
    tokens: Sequence[tuple[str, str]],
    *,
    page: int = 1,
    page_size: int = 20,
    sort: str | None = None,
    cursor: str | None = None,
) -> dict[str, Any]:
    started = time.perf_counter()
    page = max(1, int(page))
    page_size = max(1, min(int(page_size), 200))
    offset = (page - 1) * page_size
    cursor_in: str | None = None
    if cursor:
        offset = decode_cursor(cursor)
        page = offset // page_size + 1
        cursor_in = cursor
    try:
        result = _run_scope_meta(
            db,
            scope,
            filters,
            start,
            end,
            tokens,
            limit=page_size,
            offset=offset,
            sort=sort,
        )
    except ScopeTimeoutError as exc:
        raise _scope_timeout_error(exc) from exc
    rows, total = result.rows, result.total
    items = [serialize_item(scope, row) for row in rows]
    took = int((time.perf_counter() - started) * 1000)
    pages = math.ceil(total / page_size) if total > 0 else 0
    end_offset = offset + len(items)
    next_cursor = encode_cursor(end_offset) if (items and end_offset < total) else None
    prev_cursor = encode_cursor(max(0, offset - page_size)) if offset > 0 else None
    return {
        "scope": scope,
        "query": filters.q or "",
        "start": to_iso(start),
        "end": to_iso(end),
        "total": total,
        "total_is_lower_bound": result.total_is_lower_bound,
        "scanned_rows": result.scanned_rows,
        "window_truncated": result.window_truncated,
        "page": page,
        "page_size": page_size,
        "pages": pages,
        "took_ms": took,
        "items": items,
        "degraded": False,
        "cursor": cursor_in,
        "next_cursor": next_cursor,
        "prev_cursor": prev_cursor,
    }


# ---------------------------------------------------------------------------
# Facets
# ---------------------------------------------------------------------------


def _facet_fields(scope: str) -> list[tuple[str, Any]]:
    if scope == "flows":
        return [
            ("app_protocol", Flow.app_protocol),
            ("protocol", Flow.protocol),
            ("direction", Flow.direction),
            ("src_ip", Flow.src_ip),
            ("dst_ip", Flow.dst_ip),
            ("dst_port", Flow.dst_port),
        ]
    if scope == "dns":
        return [
            ("query_type", DnsRecord.query_type),
            ("response_code", DnsRecord.response_code),
            ("query_name", DnsRecord.query_name),
            ("src_ip", DnsRecord.src_ip),
        ]
    if scope == "tls":
        return [
            ("sni", TlsSession.sni),
            ("tls_version", TlsSession.tls_version),
            ("cipher_suite", TlsSession.cipher_suite),
            ("ja3", TlsSession.ja3),
            ("dst_ip", TlsSession.dst_ip),
        ]
    if scope == "files":
        return [
            ("file_type", RecoveredFile.file_type),
            ("mime_type", RecoveredFile.mime_type),
            ("av_verdict", RecoveredFile.av_verdict),
            ("source_protocol", RecoveredFile.source_protocol),
            ("direction", RecoveredFile.direction),
        ]
    if scope == "logs":
        return [
            ("severity", LogEntry.severity),
            ("log_type", LogEntry.log_type),
            ("source_name", LogEntry.source_name),
            ("host", LogEntry.host),
            ("action", LogEntry.action),
        ]
    if scope == "alerts":
        return [
            ("severity", Alert.severity),
            ("status", Alert.status),
            ("alert_type", Alert.alert_type),
            ("source", Alert.source),
            ("engine", Alert.engine),
        ]
    return [
        ("ioc_type", Ioc.ioc_type),
        ("threat_level", Ioc.threat_level),
        ("threat_type", Ioc.threat_type),
        ("source", Ioc.source),
        ("tlp", Ioc.tlp),
    ]


def _facet_value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, datetime):
        return to_iso(value) or ""
    return str(value)


def _facet_arms(base: Any, fields: Sequence[tuple[str, Any]]) -> list[Any]:
    arms = []
    for idx, (_name, col) in enumerate(fields):
        bcol = base.c[col.name]
        btext = cast(bcol, String)
        arms.append(
            select(
                literal(idx).label("dim"),
                btext.label("value_text"),
                func.count().label("n"),
            )
            .where(bcol.isnot(None), btext != "")
            .group_by(btext)
        )
    return arms


def _facet_statement(base: Any, fields: Sequence[tuple[str, Any]]) -> Any:
    counts = union_all(*_facet_arms(base, fields)).subquery("facet_counts")
    ranked = (
        select(
            counts.c.dim,
            counts.c.value_text,
            counts.c.n,
            func.row_number()
            .over(
                partition_by=counts.c.dim,
                order_by=(counts.c.n.desc(), counts.c.value_text.asc()),
            )
            .label("rn"),
        )
        .subquery("facet_ranked")
    )
    return (
        select(ranked.c.dim, ranked.c.value_text, ranked.c.n)
        .where(ranked.c.rn <= FACET_LIMIT)
        .order_by(ranked.c.dim, ranked.c.rn)
    )


def _facet_collect(rows: Sequence[Any], fields: Sequence[tuple[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    out: dict[str, list[dict[str, Any]]] = {name: [] for name, _ in fields}
    for dim, value, count in rows:
        out[fields[int(dim)][0]].append({"value": _facet_value(value), "count": int(count)})
    return out


def _facet_top_rows(
    db: Session,
    model: Any,
    fields: Sequence[tuple[str, Any]],
    conds: Sequence[Any],
) -> dict[str, list[dict[str, Any]]]:
    """Top-N per facet field from ONE SQL statement.

    The original shape issued one GROUP BY per field: for flows that meant six
    independent passes over the whole window (7M rows) plus six sorts. Here the
    filtered facet columns are materialised once in a CTE (referenced once per
    field, so PostgreSQL materialises it instead of re-scanning the
    table), every field aggregates over that copy in a UNION ALL arm, and
    ROW_NUMBER() keeps the top FACET_LIMIT per field with the exact previous
    ordering: count DESC, CAST(col AS TEXT) ASC.

    Values are returned as their text form (cast in SQL); _facet_value renders
    the same strings the previous code produced for every facet column
    (strings and integer dst_port).
    """
    columns = [col for _, col in fields]
    base = select(*columns).select_from(model).where(*conds).cte("facet_base")
    stmt = _facet_statement(base, fields)
    return _facet_collect(db.execute(stmt).all(), fields)


def _facet_top_rows_windowed(
    db: Session,
    model: Any,
    scope: str,
    fields: Sequence[tuple[str, Any]],
    base_conds: Sequence[Any],
    outer_conds: Sequence[Any],
    *,
    cap: int,
) -> tuple[dict[str, list[dict[str, Any]]], int, bool]:
    """Bounded facet computation over the most recent ``cap + 1`` rows.

    On the 77M-row flows hypertable an unbounded facet aggregation over 24h
    can run for minutes.  The recent-row CTE is materialised once and reused by
    every UNION ALL arm; ``scanned_rows > cap`` flags a truncated (sampled)
    facet result.
    """
    columns = [col for _, col in fields]
    facet_plan = _ScopeQueryPlan(
        scope=scope,
        model=model,
        mode="window",
        base_conds=list(base_conds),
        branch_base_conds=list(base_conds),
        outer_conds=list(outer_conds),
        ip_specs=[],
        keyword_tokens=[],
        order=order_by_for(scope, "-time"),
        count_cap=cap,
        window_cap=cap,
    )
    recent = _window_cte(
        facet_plan, cap=cap, extra_keys=[getattr(col, "key", "") for _, col in fields]
    )
    remapped_cols = _remap_exprs(columns, model, recent)
    remapped = [recent.c.__rn <= cap, *_remap_exprs(outer_conds, model, recent)]
    base = (
        select(*remapped_cols)
        .select_from(recent)
        .where(*remapped)
        .cte("facet_base")
    )
    ranked_sq = _facet_statement(base, fields).subquery("facet_rows")
    scanned_sq = select(func.count()).select_from(recent).scalar_subquery()
    stats = select(scanned_sq.label("__facet_scanned")).subquery("facet_stats")
    stmt = (
        select(
            ranked_sq.c.dim,
            ranked_sq.c.value_text,
            ranked_sq.c.n,
            stats.c.__facet_scanned,
        )
        .select_from(stats.outerjoin(ranked_sq, true()))
        .order_by(ranked_sq.c.dim, ranked_sq.c.n.desc(), ranked_sq.c.value_text.asc())
    )
    result = list(db.execute(stmt).all())
    facet_rows = [row[:3] for row in result if row[0] is not None]
    scanned = int(result[0][3] or 0) if result else 0
    return _facet_collect(facet_rows, fields), min(scanned, cap), scanned > cap


def search_facets(
    db: Session,
    scopes: Sequence[str],
    filters: SearchFilters,
    start: datetime,
    end: datetime,
    tokens: Sequence[tuple[str, str]],
    *,
    scope_label: str = "all",
) -> dict[str, Any]:
    started = time.perf_counter()
    deadline = started + SEARCH_ALL_BUDGET_MS / 1000.0
    facets: dict[str, Any] = {}
    degraded = False
    truncated_scopes: list[str] = []
    scanned_rows: dict[str, int] = {}
    for scope in scopes:
        remaining_ms = int((deadline - time.perf_counter()) * 1000)
        if remaining_ms <= 25:
            facets[scope] = {"error": "检索总耗时超出预算，请缩小时间范围或增加过滤条件"}
            degraded = True
            continue
        try:
            model = _MODELS[scope]
            plan = _build_plan(scope, filters, start, end, tokens, "-time")
            with _statement_timeout(db, min(SEARCH_SCOPE_TIMEOUT_MS, remaining_ms)):
                cap = _FACET_WINDOW_CAPS.get(scope, 30000)
                result, scanned, truncated = _facet_top_rows_windowed(
                    db,
                    model,
                    scope,
                    _facet_fields(scope),
                    plan.base_conds,
                    plan.outer_conds,
                    cap=cap,
                )
                scanned_rows[scope] = scanned
                if truncated:
                    truncated_scopes.append(scope)
            facets[scope] = result
        except Exception as exc:  # noqa: BLE001
            if isinstance(exc, ScopeTimeoutError):
                logger.warning("search facets %s timed out (%s)", scope, _short_error(exc))
            else:
                logger.exception("search facets %s failed", scope)
            try:
                db.rollback()
            except Exception:  # pragma: no cover - defensive
                pass
            facets[scope] = {"error": _short_error(exc)}
            degraded = True
    took = int((time.perf_counter() - started) * 1000)
    return {
        "scope": scope_label,
        "query": filters.q or "",
        "start": to_iso(start),
        "end": to_iso(end),
        "took_ms": took,
        "facets": facets,
        "degraded": degraded,
        "truncated_scopes": truncated_scopes,
        "scanned_rows": scanned_rows,
    }


# ---------------------------------------------------------------------------
# CSV export
# ---------------------------------------------------------------------------


EXPORT_COLUMNS: dict[str, list[str]] = {
    "flows": [
        "id", "flow_key", "src_ip", "src_port", "dst_ip", "dst_port", "protocol",
        "app_protocol", "direction", "start_time", "end_time", "duration_ms",
        "packets_total", "bytes_total", "src_asset_id", "dst_asset_id",
        "risk_score", "alert_count",
    ],
    "dns": [
        "id", "flow_id", "query_time", "src_ip", "src_port", "dst_ip", "dst_port",
        "query_name", "query_type", "response_code", "answers", "ttl",
        "response_size", "latency_ms", "asset_id", "threat_flags",
    ],
    "tls": [
        "id", "flow_id", "handshake_time", "src_ip", "src_port", "dst_ip", "dst_port",
        "sni", "tls_version", "cipher_suite", "ja3", "ja3s", "ja4", "ja4s",
        "cert_subject", "cert_issuer", "cert_is_self_signed", "cert_is_expired",
        "risk_flags", "asset_id",
    ],
    "files": [
        "id", "flow_id", "first_seen", "filename", "size_bytes", "md5", "sha1",
        "sha256", "mime_type", "file_type", "source_protocol", "source_url",
        "source_ip", "dest_ip", "av_verdict", "av_signature", "malware_family",
        "quarantined",
    ],
    "logs": [
        "id", "event_time", "received_at", "source_name", "host", "severity",
        "src_ip", "dst_ip", "src_port", "dst_port", "user_name", "action",
        "log_type", "message", "parse_status", "format",
    ],
    "alerts": [
        "id", "alert_uid", "title", "severity", "status", "source", "engine",
        "alert_type", "rule_id", "src_ip", "src_port", "dst_ip", "dst_port",
        "protocol", "app_protocol", "asset_id", "incident_id", "flow_id",
        "first_seen", "last_seen", "hit_count", "confidence",
    ],
    "iocs": [
        "id", "ioc_type", "value", "normalized_value", "threat_type", "threat_level",
        "confidence", "source", "first_seen", "last_seen", "is_active", "hit_count",
        "last_hit_at", "tlp",
    ],
}


def _csv_cell(value: Any) -> Any:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, datetime):
        return to_iso(value) or ""
    if isinstance(value, (list, dict)):
        return json.dumps(value, ensure_ascii=False, default=str)
    return value


def _safe_csv_cell(value: Any) -> Any:
    """Neutralise spreadsheet formula injection for text cells starting with = + - @."""
    if isinstance(value, str) and value[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return value


def _export_too_large() -> AppError:
    return AppError(
        422,
        "VALIDATION_ERROR",
        f"结果超过导出上限 {MAX_EXPORT_ROWS} 行，请缩小检索范围",
        details={
            "reason": "export_too_large",
            "limit": MAX_EXPORT_ROWS,
            "total": MAX_EXPORT_ROWS + 1,
            "total_is_lower_bound": True,
        },
    )


def export_search(
    db: Session,
    *,
    scope: str | None,
    filters: SearchFilters,
    tokens: Sequence[tuple[str, str]],
    start: datetime,
    end: datetime,
    sort: str | None = None,
    request: Any = None,
    user: Any = None,
) -> dict[str, Any]:
    scope = resolve_single_scope(scope)
    model = _MODELS[scope]
    plan = _build_plan(scope, filters, start, end, tokens, sort)
    try:
        with _statement_timeout(db, SEARCH_EXPORT_TIMEOUT_MS):
            if plan.mode == "window":
                recent = _window_cte(plan)
                in_window = recent.c.__rn <= plan.window_cap
                matched = _matched_ids_cte(
                    recent, model, [in_window, *plan.outer_conds], plan.order
                )
                total_sq = select(
                    func.least(
                        func.coalesce(func.max(matched.c.__matched_total), 0),
                        MAX_EXPORT_ROWS + 1,
                    )
                ).scalar_subquery()
                if int(db.execute(select(total_sq)).scalar_one() or 0) > MAX_EXPORT_ROWS:
                    raise _export_too_large()
                stmt = (
                    select(model)
                    .join(matched, matched.c.id == model.id)
                    .order_by(*_remap_exprs(plan.order, model, matched))
                    .limit(MAX_EXPORT_ROWS)
                )
            else:
                conds = [*plan.base_conds, *plan.outer_conds]
                count_sq = (
                    select(func.count())
                    .select_from(
                        select(model.id).where(*conds).limit(MAX_EXPORT_ROWS + 1).subquery()
                    )
                    .scalar_subquery()
                )
                if int(db.execute(select(count_sq)).scalar_one() or 0) > MAX_EXPORT_ROWS:
                    raise _export_too_large()
                stmt = (
                    select(model)
                    .where(*conds)
                    .order_by(*plan.order)
                    .limit(MAX_EXPORT_ROWS)
                )
            rows = list(db.execute(stmt).scalars().all())
    except ScopeTimeoutError as exc:
        raise _scope_timeout_error(exc) from exc
    columns = EXPORT_COLUMNS[scope]
    buf = io.StringIO(newline="")
    writer = csv.writer(buf, lineterminator=chr(10))
    writer.writerow(columns)
    for row in rows:
        item = serialize_item(scope, row)
        writer.writerow([_safe_csv_cell(_csv_cell(item.get(col))) for col in columns])
    content = buf.getvalue().encode("utf-8")
    stamp = utcnow().strftime("%Y%m%dT%H%M%SZ")
    filename = f"search_{scope}_{stamp}.csv"
    write_audit(
        db,
        request=request,
        user=user,
        action="search.export",
        resource_type="search",
        resource_id=None,
        detail={"scope": scope, "query": filters.q or "", "rows": len(rows), "filename": filename},
    )
    db.commit()
    return {
        "content": content,
        "media_type": "text/csv; charset=utf-8",
        "filename": filename,
        "rows": len(rows),
    }


# ---------------------------------------------------------------------------
# Saved searches
# ---------------------------------------------------------------------------


def _username_of(db: Session, user_id: Any) -> str | None:
    if not user_id:
        return None
    user = db.get(User, user_id)
    return getattr(user, "username", None) if user is not None else None


def _is_owner(user: Any, row: SavedSearch) -> bool:
    uid = getattr(user, "id", None)
    return uid is not None and row.user_id == uid


def _is_admin(user: Any) -> bool:
    return getattr(user, "role", None) == "admin"


def list_saved(
    db: Session,
    user: Any,
    *,
    q: str | None = None,
    is_shared: bool | None = None,
    mine: bool | None = None,
    page: int = 1,
    page_size: int = 20,
) -> dict[str, Any]:
    uid = getattr(user, "id", None)
    conds: list[Any] = []
    if mine:
        conds.append(SavedSearch.user_id == uid)
    else:
        conds.append(or_(SavedSearch.user_id == uid, SavedSearch.is_shared.is_(True)))
    if is_shared is not None:
        conds.append(SavedSearch.is_shared.is_(True if is_shared else False))
    if q and q.strip():
        pattern = "%" + _escape_like(q.strip()) + "%"
        conds.append(
            or_(
                SavedSearch.name.ilike(pattern, escape=_LIKE_ESCAPE),
                SavedSearch.description.ilike(pattern, escape=_LIKE_ESCAPE),
            )
        )
    total = int(
        db.execute(select(func.count()).select_from(SavedSearch).where(*conds)).scalar_one() or 0
    )
    stmt = (
        select(SavedSearch, User.username)
        .outerjoin(User, SavedSearch.user_id == User.id)
        .where(*conds)
        .order_by(SavedSearch.updated_at.desc(), SavedSearch.id.desc())
        .limit(page_size)
        .offset((page - 1) * page_size)
    )
    rows = db.execute(stmt).all()
    items = [saved_search_to_dict(row[0], row[1]) for row in rows]
    return page_response(items, total, page, page_size)


def create_saved(
    db: Session,
    payload: SavedSearchCreate,
    *,
    request: Any = None,
    user: Any = None,
) -> dict[str, Any]:
    uid = getattr(user, "id", None)
    existing = db.execute(
        select(SavedSearch).where(SavedSearch.user_id == uid, SavedSearch.name == payload.name)
    ).scalars().first()
    if existing is not None:
        raise ConflictError("同名保存的搜索已存在", details={"existing_id": existing.id})
    row = SavedSearch(
        name=payload.name,
        description=payload.description,
        query=dict(payload.query or {}),
        user_id=uid,
        is_shared=bool(payload.is_shared),
    )
    db.add(row)
    db.flush()
    write_audit(
        db,
        request=request,
        user=user,
        action="search.saved.create",
        resource_type="saved_search",
        resource_id=row.id,
        detail={"name": row.name, "is_shared": row.is_shared},
    )
    db.commit()
    db.refresh(row)
    return saved_search_to_dict(row, _username_of(db, row.user_id))


def get_saved(db: Session, saved_id: int, user: Any) -> dict[str, Any]:
    row = db.get(SavedSearch, saved_id)
    if row is None or not (_is_owner(user, row) or bool(row.is_shared)):
        raise NotFoundError("保存的搜索不存在")
    return saved_search_to_dict(row, _username_of(db, row.user_id))


def _authorize_saved_change(db: Session, saved_id: int, user: Any) -> SavedSearch:
    row = db.get(SavedSearch, saved_id)
    if row is None:
        raise NotFoundError("保存的搜索不存在")
    if _is_owner(user, row) or _is_admin(user):
        return row
    if not bool(row.is_shared):
        raise NotFoundError("保存的搜索不存在")
    raise ForbiddenError("只有创建者或管理员可以修改该保存的搜索")


def update_saved(
    db: Session,
    saved_id: int,
    payload: SavedSearchUpdate,
    *,
    request: Any = None,
    user: Any = None,
) -> dict[str, Any]:
    row = _authorize_saved_change(db, saved_id, user)
    data = payload.model_dump(exclude_unset=True)
    changed: list[str] = []
    if data.get("name") is not None:
        new_name = str(data["name"]).strip()
        if not new_name:
            raise ValidationAppError("name 不能为空", details={"field": "name"})
        dup = db.execute(
            select(SavedSearch).where(
                SavedSearch.user_id == row.user_id,
                SavedSearch.name == new_name,
                SavedSearch.id != row.id,
            )
        ).scalars().first()
        if dup is not None:
            raise ConflictError("同名保存的搜索已存在", details={"existing_id": dup.id})
        row.name = new_name
        changed.append("name")
    if "description" in data:
        row.description = data["description"]
        changed.append("description")
    if data.get("query") is not None:
        row.query = dict(data["query"])
        changed.append("query")
    if data.get("is_shared") is not None:
        row.is_shared = bool(data["is_shared"])
        changed.append("is_shared")
    db.flush()
    write_audit(
        db,
        request=request,
        user=user,
        action="search.saved.update",
        resource_type="saved_search",
        resource_id=row.id,
        detail={"name": row.name, "changed": changed},
    )
    db.commit()
    db.refresh(row)
    return saved_search_to_dict(row, _username_of(db, row.user_id))


def delete_saved(
    db: Session,
    saved_id: int,
    *,
    request: Any = None,
    user: Any = None,
) -> None:
    row = _authorize_saved_change(db, saved_id, user)
    name = row.name
    db.delete(row)
    write_audit(
        db,
        request=request,
        user=user,
        action="search.saved.delete",
        resource_type="saved_search",
        resource_id=saved_id,
        detail={"name": name},
    )
    db.commit()
