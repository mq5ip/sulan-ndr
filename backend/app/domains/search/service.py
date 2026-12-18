"""Full-traffic retrospective search service (/search).

One unified retrieval layer over flows, DNS, TLS, recovered files, logs,
alerts and IOCs. Every group is queried independently: a failing group never
breaks the whole "scope=all" response (it is reported via "degraded" and
"groups.<name>.error").
"""
from __future__ import annotations

import base64
import csv
import io
import json
import logging
import math
import re
import time
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Sequence

from sqlalchemy import String, case, cast, func, literal, or_, select, union_all
from sqlalchemy.orm import Session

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


def _structured_conditions(scope: str, f: SearchFilters) -> list[Any]:
    conds: list[Any] = []
    if scope == "flows":
        if f.src_ip:
            conds.append(Flow.src_ip == f.src_ip)
        if f.dst_ip:
            conds.append(Flow.dst_ip == f.dst_ip)
        if f.ip:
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
        if f.sni:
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
        if f.sni:
            conds.append(_like_any([TlsSession.sni], f.sni))
        if f.ja3:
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
        if f.mime_type:
            conds.append(_like_any([RecoveredFile.mime_type], f.mime_type))
        if f.filename:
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
        if f.host:
            conds.append(_like_any([LogEntry.host], f.host))
        if f.user_name:
            conds.append(_like_any([LogEntry.user_name], f.user_name))
        if f.log_type:
            conds.append(_ci_eq(LogEntry.log_type, f.log_type))
    elif scope == "alerts":
        if f.src_ip:
            conds.append(Alert.src_ip == f.src_ip)
        if f.dst_ip:
            conds.append(Alert.dst_ip == f.dst_ip)
        if f.ip:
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


def scope_conditions(
    scope: str,
    filters: SearchFilters,
    start: datetime,
    end: datetime,
    tokens: Sequence[tuple[str, str]],
) -> list[Any]:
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
    conds.extend(_structured_conditions(scope, filters))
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
    model = _MODELS[scope]
    conds = scope_conditions(scope, filters, start, end, tokens)
    # Total via an uncorrelated scalar subquery instead of COUNT(*) OVER ().
    # The window form makes SQLite evaluate a window over every matching row
    # (6.97M flows for a 24h window) *before* LIMIT can stop; the scalar form is
    # computed once (index-only for the common time-window case) while the page
    # itself is read from the (time,id) index with LIMIT/OFFSET. Same value:
    # the total of all filtered rows, independent of page.
    total_sq = select(func.count()).select_from(model).where(*conds).scalar_subquery()
    stmt = (
        select(model, total_sq.label("__scope_total"))
        .where(*conds)
        .order_by(*order_by_for(scope, sort))
        .limit(limit)
        .offset(offset)
    )
    result = list(db.execute(stmt))
    if result:
        rows = [row[0] for row in result]
        total = int(result[0][1] or 0)
        return rows, total
    if offset:
        total = int(
            db.execute(select(func.count()).select_from(model).where(*conds)).scalar_one() or 0
        )
        return [], total
    return [], 0


def _short_error(exc: BaseException) -> str:
    text = str(exc) or type(exc).__name__
    return text[:200]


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
    per_group = max(1, min(int(per_group or DEFAULT_PER_GROUP), MAX_PER_GROUP))
    groups: dict[str, Any] = {}
    degraded = False
    total = 0
    for scope in scopes:
        try:
            rows, count = _run_scope(
                db, scope, filters, start, end, tokens, limit=per_group, offset=0, sort="-time"
            )
            groups[scope] = {
                "total": count,
                "items": [serialize_item(scope, row) for row in rows],
            }
            total += count
        except Exception as exc:  # noqa: BLE001 - one failing group must not break the response
            logger.exception("search group %s failed", scope)
            try:
                db.rollback()
            except Exception:  # pragma: no cover - defensive
                pass
            groups[scope] = {"total": 0, "items": [], "error": _short_error(exc)}
            degraded = True
    took = int((time.perf_counter() - started) * 1000)
    label = "all" if tuple(scopes) == SCOPES else ",".join(scopes)
    return {
        "scope": label,
        "query": filters.q or "",
        "start": to_iso(start),
        "end": to_iso(end),
        "total": total,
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
    rows, total = _run_scope(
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
    field, so SQLite/PostgreSQL materialise it instead of re-scanning the
    table), every field aggregates over that copy in a UNION ALL arm, and
    ROW_NUMBER() keeps the top FACET_LIMIT per field with the exact previous
    ordering: count DESC, CAST(col AS TEXT) ASC.

    Values are returned as their text form (cast in SQL); _facet_value renders
    the same strings the previous code produced for every facet column
    (strings and integer dst_port).
    """
    columns = [col for _, col in fields]
    base = select(*columns).select_from(model).where(*conds).cte("facet_base")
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
    counts = union_all(*arms).subquery("facet_counts")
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
    stmt = (
        select(ranked.c.dim, ranked.c.value_text, ranked.c.n)
        .where(ranked.c.rn <= FACET_LIMIT)
        .order_by(ranked.c.dim, ranked.c.rn)
    )
    out: dict[str, list[dict[str, Any]]] = {name: [] for name, _ in fields}
    for dim, value, count in db.execute(stmt).all():
        out[fields[int(dim)][0]].append({"value": _facet_value(value), "count": int(count)})
    return out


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
    facets: dict[str, Any] = {}
    degraded = False
    for scope in scopes:
        try:
            model = _MODELS[scope]
            conds = scope_conditions(scope, filters, start, end, tokens)
            result = _facet_top_rows(db, model, _facet_fields(scope), conds)
            facets[scope] = result
        except Exception as exc:  # noqa: BLE001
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
    conds = scope_conditions(scope, filters, start, end, tokens)
    total = int(
        db.execute(select(func.count()).select_from(model).where(*conds)).scalar_one() or 0
    )
    if total > MAX_EXPORT_ROWS:
        raise AppError(
            422,
            "VALIDATION_ERROR",
            f"结果共 {total} 行，超过导出上限 {MAX_EXPORT_ROWS} 行，请缩小检索范围",
            details={"reason": "export_too_large", "limit": MAX_EXPORT_ROWS, "total": total},
        )
    stmt = select(model).where(*conds).order_by(*order_by_for(scope, sort)).limit(MAX_EXPORT_ROWS)
    rows = list(db.execute(stmt).scalars().all())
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
