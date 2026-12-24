"""Detection service: engine status, summary, IDS run, AV scanning and app identification."""
from __future__ import annotations

import logging
import json
import time
import contextvars
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from types import MappingProxyType, SimpleNamespace
from typing import Any, Iterable, Optional

from sqlalchemy import func, inspect as sa_inspect, select, text
from sqlalchemy.orm.attributes import set_committed_value

from app.core import (
    AppError,
    ConflictError,
    NotFoundError,
    SEVERITY_RANK,
    SessionLocal,
    ValidationAppError,
    get_setting,
    settings,
    to_iso,
    update_settings,
    upsert_alert,
    utcnow,
)
from app.core.db import merge_jsonb_columns
from app.models.alert import Alert
from app.domains.incidents.mitre import infer_mitre
from app.models.signature import AppSignature, AvSignature, IdsRule
from app.models.system import SystemSetting
from app.models.traffic import Flow, RecoveredFile

from . import app_engine, av_engine, ids_engine, prepared_cache
from .ids_engine import ScanContext

logger = logging.getLogger("ndr.detection")

# t50: fixed text for set-based app annotations.  Keeping the statement shape
# independent of batch size lets psycopg reuse its prepared statement and the
# server reuse one plan; all row data is still a single typed bind input.
#
# The time-window predicates on flows.start_time are required for correctness
# and liveness on TimescaleDB hypertables: without a start_time bound the
# planner targets *every* chunk (including compressed chunks) and any UPDATE
# touching a compressed chunk decompresses that whole chunk.  The default
# timescaledb.max_tuples_decompressed_per_dml_transaction=100000 then fails the
# statement for chunks with >100k rows (live DB: 195,349 rows in the 12-16
# chunk), which previously spammed "async app annotation persistence failed"
# logs and eventually filled the disk.  The bound also excludes chunks older
# than the window from the plan entirely, so updates only touch recent,
# uncompressed chunks.  Callers that only pass (id, result) keep working: the
# default window is generous (APP_PERSIST_WINDOW_HOURS) and rows outside it are
# stale flows that retention will drop anyway.
APP_PERSIST_WINDOW_HOURS = 24

_APP_PERSIST_GUARDED_SQL = text(
    """
    UPDATE flows
       SET metadata = CAST(CAST(flows.metadata AS JSONB) || app_updates.patch AS JSON)
      FROM jsonb_to_recordset(CAST(:payload AS JSONB))
           AS app_updates(id INTEGER, patch JSONB, guard BOOLEAN)
     WHERE flows.id = app_updates.id
       AND flows.start_time >= now() - INTERVAL '24 hours'
       AND (
           app_updates.guard IS FALSE
           OR ((CAST(flows.metadata AS JSONB) -> 'app_identification') - 'identified_at')
              IS DISTINCT FROM
              ((app_updates.patch -> 'app_identification') - 'identified_at')
       )
    """
)

_APP_PERSIST_PLAIN_SQL = text(
    """
    UPDATE flows
       SET metadata = CAST(CAST(flows.metadata AS JSONB) || app_updates.patch AS JSON)
      FROM jsonb_to_recordset(CAST(:payload AS JSONB))
           AS app_updates(id INTEGER, patch JSONB)
     WHERE flows.id = app_updates.id
       AND flows.start_time >= now() - INTERVAL '24 hours'
    """
)

# Small sample reads on Windows spend most of their time in per-open filesystem
# latency.  Reading independent, immutable sample bytes concurrently preserves
# the exact hash algorithm while bounding worker and memory use.  Only hashing
# is offloaded; ORM changes and alert writes remain on the caller's thread.
_AV_HASH_POOL_STATE: dict[str, Any] = {"pool": None}
_AV_HASH_POOL_LOCK = threading.Lock()


def _av_hash_pool() -> ThreadPoolExecutor:
    pool = _AV_HASH_POOL_STATE["pool"]
    if pool is None:
        with _AV_HASH_POOL_LOCK:
            pool = _AV_HASH_POOL_STATE["pool"]
            if pool is None:
                pool = ThreadPoolExecutor(max_workers=8, thread_name_prefix="ndr-av-hash")
                _AV_HASH_POOL_STATE["pool"] = pool
    return pool


def prefetch_record_hashes(records: Iterable[Any]) -> dict[int, Any]:
    """Return per-record hashes (or the OSError) for the ambient AV batch."""
    items: list[tuple[int, str]] = []
    result: dict[int, Any] = {}
    for record in records:
        try:
            path = _resolve_record_path(record)
            if not path.is_file():
                continue
            items.append((int(record.id), str(path)))
        except (OSError, AppError) as exc:
            result[int(record.id)] = exc
    if not items:
        return result
    paths = [path for _, path in items]
    if len(items) == 1:
        values = []
        try:
            values.append(av_engine.file_hashes(paths[0]))
        except OSError as exc:
            values.append(exc)
    else:
        def _one(path: str):
            try:
                return av_engine.file_hashes(path)
            except OSError as exc:
                return exc
        values = list(_av_hash_pool().map(_one, paths))
    for (rid, _), value in zip(items, values):
        result[rid] = value
    return result


class _FrozenDict(dict):
    """JSON-shaped dict accepted by isinstance checks, but immutable to callers."""

    __slots__ = ()

    @staticmethod
    def _immutable(*_args, **_kwargs):
        raise TypeError("prepared detection snapshots are immutable")

    __setitem__ = __delitem__ = clear = pop = popitem = setdefault = update = _immutable

    def __ior__(self, _other):
        return self._immutable()


def _freeze_value(value: Any) -> Any:
    """Recursively make rule JSON containers immutable; datetimes/scalars stay."""
    if isinstance(value, dict):
        return _FrozenDict({key: _freeze_value(item) for key, item in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(_freeze_value(item) for item in value)
    if isinstance(value, (set, frozenset)):
        return frozenset(_freeze_value(item) for item in value)
    return value


class _FrozenNamespace:
    """Read-only attribute row without __dict__; shared safely across batches."""

    __slots__ = ("_fields",)

    def __init__(self, **values):
        object.__setattr__(self, "_fields", MappingProxyType({key: _freeze_value(value) for key, value in values.items()}))

    def __getattr__(self, name: str) -> Any:
        try:
            return self._fields[name]
        except KeyError:
            raise AttributeError(name) from None

    def __setattr__(self, _name: str, _value: Any) -> None:
        raise AttributeError("prepared detection snapshots are immutable")

    def __delattr__(self, _name: str) -> None:
        raise AttributeError("prepared detection snapshots are immutable")

_ENGINE_DEFS: list[dict[str, Any]] = [
    {
        "name": "ids",
        "display_name": "入侵检测（IDS）特征引擎",
        "category": "signature",
        "description": "基于多模式匹配的 HTTP/DNS/TLS/通用载荷规则检测，覆盖 SQL 注入、XSS、命令执行、路径穿越、WebShell、漏洞利用、恶意 UA、木马通信、扫描与暴力破解。",
        "notes": None,
    },
    {
        "name": "av",
        "display_name": "病毒特征（AV）检测引擎",
        "category": "signature",
        "description": "对捕获文件计算 MD5/SHA1/SHA256 并执行字节、字符串与静态启发式特征匹配（不执行样本）。",
        "notes": None,
    },
    {
        "name": "app",
        "display_name": "应用特征（应用识别）引擎",
        "category": "signature",
        "description": "依据流量元数据（HTTP Host/UA/Server、TLS SNI/JA3、DNS 域名与应用协议）匹配应用指纹库，识别应用类型与风险；仅匹配已解析元数据，不解密载荷、不执行样本。",
        "notes": None,
    },
    {
        "name": "behavior",
        "display_name": "行为分析引擎",
        "category": "behavior",
        "description": "基于流量行为基线的异常行为分析（由行为分析域提供）。",
        "notes": "引擎域尚未接入，当前为占位状态",
    },
    {
        "name": "anomaly",
        "display_name": "异常检测引擎",
        "category": "behavior",
        "description": "流量统计与协议异常检测（由异常检测域提供）。",
        "notes": "引擎域尚未接入，当前为占位状态",
    },
    {
        "name": "intel",
        "display_name": "威胁情报引擎",
        "category": "intel",
        "description": "IOC 情报匹配（由威胁情报域提供）。",
        "notes": "引擎域尚未接入，当前为占位状态",
    },
    {
        "name": "sandbox",
        "display_name": "沙箱分析引擎",
        "category": "sandbox",
        "description": "样本静态与模拟分析（由沙箱域提供，不执行真实样本）。",
        "notes": "引擎域尚未接入，当前为占位状态",
    },
]

_ENGINE_NAMES = [d["name"] for d in _ENGINE_DEFS]
_DEFAULT_ENGINES = {name: True for name in _ENGINE_NAMES}
_PATCHABLE_ENGINES = ("ids", "av", "app")

_RISK_BY_SEVERITY = {"info": 10.0, "low": 25.0, "medium": 50.0, "high": 75.0, "critical": 95.0}


def _engine_config(db) -> dict:
    cfg = get_setting(db, "detection.engines", dict(_DEFAULT_ENGINES)) or {}
    out = dict(_DEFAULT_ENGINES)
    if isinstance(cfg, dict):
        for k in _ENGINE_NAMES:
            if k in cfg:
                out[k] = bool(cfg[k])
    return out


@dataclass
class DetectionBatchContext:
    """Plain rule/config snapshot scoped to one drained capture batch.

    Batch paths may reuse a content-validated prepared payload from
    prepared_cache (t56); each call returns a fresh context whose mutable
    per-batch fields (dedup window settings) start empty. Single-event/
    fallback calls keep the original fresh-query semantics and opt out.
    """

    engine_config: dict
    ids_rules: Optional[list] = None
    ids_prepared: Optional[list] = None
    app_rules: Optional[list] = None
    app_prepared: Optional[list] = None
    av_signatures: Optional[list] = None
    app_version: Optional[str] = None
    dedup_window_seconds: Optional[int] = None
    dedup_window_setting: Optional[int] = None


# The IDS batch context is deliberately detached: one drained dispatch batch
# shares it across three short transactions.  Keep every attribute read by
# prepare_scan_rules/alert_kwargs as plain Python values so commit expiry or
# session close can never trigger a lazy load.
_IDS_RULE_SNAPSHOT_FIELDS = (
    "id", "sid", "name", "description", "category", "severity", "enabled",
    "action", "protocol", "pattern_type", "pattern", "match", "cve",
    "mitre_tactic", "mitre_technique", "kill_chain_phase", "alert_type",
    "confidence", "tags", "references", "is_builtin", "source", "version",
    "created_by",
)


def _snapshot_ids_rule(rule: IdsRule) -> _FrozenNamespace:
    return _FrozenNamespace(**{field: getattr(rule, field) for field in _IDS_RULE_SNAPSHOT_FIELDS})


# App/AV snapshots include every column so a cached plain projection never
# relies on an ORM instance after prepare returns or its Session closes.
_APP_RULE_SNAPSHOT_FIELDS = (
    "id", "app_id", "name", "description", "category", "protocol", "severity",
    "enabled", "confidence", "match", "tags", "is_builtin", "source", "version",
    "created_by", "created_at", "updated_at",
)
_AV_SIGNATURE_SNAPSHOT_FIELDS = (
    "id", "signature_id", "name", "description", "malware_family", "severity",
    "enabled", "match_type", "pattern", "pattern_encoding", "offset",
    "case_sensitive", "min_file_size", "max_file_size", "file_types",
    "alert_type", "confidence", "tags", "is_builtin", "source", "version",
    "created_by", "created_at", "updated_at",
)


def _snapshot_app_rule(rule: AppSignature) -> _FrozenNamespace:
    return _FrozenNamespace(**{field: getattr(rule, field) for field in _APP_RULE_SNAPSHOT_FIELDS})


def _snapshot_av_signature(signature: AvSignature) -> _FrozenNamespace:
    return _FrozenNamespace(**{field: getattr(signature, field) for field in _AV_SIGNATURE_SNAPSHOT_FIELDS})


def _plain_signature_rows(db, model, order_by):
    """Select columns directly: no ORM hydration or identity-map refresh ambiguity."""
    rows = db.execute(
        select(*model.__table__.c).where(model.enabled == True).order_by(order_by.asc())  # noqa: E712
    ).all()
    return tuple(_FrozenNamespace(**row._mapping) for row in rows)


def _load_prepared_kind(db, kind: str):
    """Build only plain, read-only inputs for one cache kind (no Session state)."""
    if kind == "ids":
        rules = _plain_signature_rows(db, IdsRule, IdsRule.sid)
        return rules, tuple(ids_engine.prepare_scan_rules(rules))
    if kind == "app":
        rules = _plain_signature_rows(db, AppSignature, AppSignature.app_id)
        prepared = tuple(app_engine.prepare_scan_rules(rules))
        # Scalar column read bypasses any stale ORM SystemSetting identity too.
        value = db.scalar(
            select(SystemSetting.__table__.c.value).where(SystemSetting.key == "signature.app_version")
        )
        version = "0.0.0" if value is None else str(value)
        return rules, prepared, version
    if kind == "av":
        return _plain_signature_rows(db, AvSignature, AvSignature.signature_id)
    raise ValueError("unknown prepared-context kind: %r" % (kind,))


def prepare_batch_context(
    db,
    *,
    ids: bool = False,
    app: bool = False,
    av: bool = False,
    cache: bool = False,
    engine_config: Optional[dict] = None,
) -> DetectionBatchContext:
    """Load enabled rules/signatures once for a batch, preserving query order.

    cache=True is for the drained-batch paths only: each kind is checked against
    the database content token before reuse. The shared cached rows/prepared
    matchers are deeply immutable; each context gets fresh outer lists and
    dedup-window fields. Direct/fallback callers also get immutable rows from
    their own fresh queries. Neither path shares mutable rule state or dedup
    lookups between batches.
    """
    # A drained detection batch reads detection.engines once and passes that
    # same value to the flow/DNS/TLS/app/AV phase preparations.  Direct and
    # fallback callers keep the original fresh-read behaviour.
    if engine_config is not None:
        ctx = DetectionBatchContext(engine_config=dict(engine_config))
    else:
        ctx = DetectionBatchContext(engine_config=_engine_config(db))
    use_cache = bool(cache and prepared_cache.supported(db))
    if ids:
        if ctx.engine_config.get("ids", True):
            if use_cache:
                rules, prepared = prepared_cache.acquire(db, "ids", lambda: _load_prepared_kind(db, "ids"))
                ctx.ids_rules = list(rules)
                ctx.ids_prepared = list(prepared) if prepared else None
            else:
                rows = db.scalars(select(IdsRule).where(IdsRule.enabled == True).order_by(IdsRule.sid.asc())).all()  # noqa: E712
                ctx.ids_rules = [_snapshot_ids_rule(rule) for rule in rows]
                if ctx.ids_rules:
                    ctx.ids_prepared = ids_engine.prepare_scan_rules(ctx.ids_rules)
        else:
            ctx.ids_rules = []
    if app:
        if ctx.engine_config.get("app", True):
            if use_cache:
                rules, prepared, version = prepared_cache.acquire(db, "app", lambda: _load_prepared_kind(db, "app"))
                ctx.app_rules = list(rules)
                ctx.app_prepared = list(prepared)
                ctx.app_version = version
            else:
                from app.domains.signatures.package_service import get_version_setting
                rows = db.scalars(select(AppSignature).where(AppSignature.enabled == True).order_by(AppSignature.app_id.asc())).all()  # noqa: E712
                ctx.app_rules = [_snapshot_app_rule(rule) for rule in rows]
                ctx.app_version = get_version_setting(db, "app")
                ctx.app_prepared = app_engine.prepare_scan_rules(ctx.app_rules)
        else:
            ctx.app_rules = []
            ctx.app_version = "0.0.0"
            ctx.app_prepared = []
    if av:
        if ctx.engine_config.get("av", True):
            if use_cache:
                signatures = prepared_cache.acquire(db, "av", lambda: _load_prepared_kind(db, "av"))
                ctx.av_signatures = list(signatures)
            else:
                rows = db.scalars(select(AvSignature).where(AvSignature.enabled == True).order_by(AvSignature.signature_id.asc())).all()  # noqa: E712
                ctx.av_signatures = [_snapshot_av_signature(row) for row in rows]
        else:
            ctx.av_signatures = []
    return ctx


def _batch_dedup_window(db, ctx: Optional[DetectionBatchContext]) -> int:
    if ctx is not None and ctx.dedup_window_seconds is not None:
        return ctx.dedup_window_seconds
    window_raw = get_setting(db, "detection.dedup_window_seconds", 300)
    try:
        window = int(window_raw)
    except Exception:  # noqa: BLE001
        window = 300
    if ctx is not None:
        # Preserve the raw value for core.alerts.upsert_alert: zero/negative
        # disables its dedup lookup, while alert_kwargs uses the normalized
        # positive window below for its time bucket.
        ctx.dedup_window_setting = window
    if window <= 0:
        window = 300
    if ctx is not None:
        ctx.dedup_window_seconds = window
    return window


def _enabled_count(db, name: str) -> Optional[int]:
    if name == "ids":
        return int(db.scalar(select(func.count()).select_from(IdsRule).where(IdsRule.enabled == True)) or 0)  # noqa: E712
    if name == "av":
        return int(db.scalar(select(func.count()).select_from(AvSignature).where(AvSignature.enabled == True)) or 0)  # noqa: E712
    if name == "app":
        return int(db.scalar(select(func.count()).select_from(AppSignature).where(AppSignature.enabled == True)) or 0)  # noqa: E712
    return None


def _engine_item(defn: dict, cfg: dict, db) -> dict:
    name = defn["name"]
    enabled = bool(cfg.get(name, True))
    if name in _PATCHABLE_ENGINES:
        status = "ready" if enabled else "disabled"
        item = {
            "name": name,
            "display_name": defn["display_name"],
            "category": defn["category"],
            "enabled": enabled,
            "status": status,
            "description": defn["description"],
            "rules_count": _enabled_count(db, name),
            "notes": defn.get("notes"),
        }
    else:
        status = "degraded" if enabled else "disabled"
        item = {
            "name": name,
            "display_name": defn["display_name"],
            "category": defn["category"],
            "enabled": enabled,
            "status": status,
            "description": defn["description"],
            "notes": defn.get("notes") if enabled else "引擎已在设置中停用",
        }
    return item


def list_engines(db) -> list[dict]:
    cfg = _engine_config(db)
    return [_engine_item(d, cfg, db) for d in _ENGINE_DEFS]


def get_engine(db, name: str) -> dict:
    for d in _ENGINE_DEFS:
        if d["name"] == name:
            return _engine_item(d, _engine_config(db), db)
    raise NotFoundError("引擎不存在", code="ENGINE_NOT_FOUND")


def set_engine_enabled(db, name: str, enabled: bool, *, user=None) -> dict:
    name = (name or "").strip().lower()
    if name not in _ENGINE_NAMES:
        raise NotFoundError("引擎不存在", code="ENGINE_NOT_FOUND")
    if name not in _PATCHABLE_ENGINES:
        raise ValidationAppError(
            "仅 ids/av/app 签名引擎可以通过该接口启停",
            details=[{"field": "name", "message": "引擎 " + name + " 不支持通过该接口启停"}],
        )
    cfg = _engine_config(db)
    cfg[name] = bool(enabled)
    update_settings(db, [{"key": "detection.engines", "value": cfg}], user=user)
    for d in _ENGINE_DEFS:
        if d["name"] == name:
            return _engine_item(d, cfg, db)
    raise NotFoundError("引擎不存在", code="ENGINE_NOT_FOUND")


def _engine_status(db) -> dict:
    cfg = _engine_config(db)
    default = _DEFAULT_ENGINES
    return {
        "ids": {"enabled": bool(cfg.get("ids", True)), "status": "ready" if cfg.get("ids", True) else "disabled"},
        "av": {"enabled": bool(cfg.get("av", True)), "status": "ready" if cfg.get("av", True) else "disabled"},
        "app": {"enabled": bool(cfg.get("app", True)), "status": "ready" if cfg.get("app", True) else "disabled"},
        "behavior": {"enabled": bool(cfg.get("behavior", default["behavior"])), "status": "degraded" if cfg.get("behavior", True) else "disabled"},
        "anomaly": {"enabled": bool(cfg.get("anomaly", default["anomaly"])), "status": "degraded" if cfg.get("anomaly", True) else "disabled"},
        "intel": {"enabled": bool(cfg.get("intel", default["intel"])), "status": "degraded" if cfg.get("intel", True) else "disabled"},
        "sandbox": {"enabled": bool(cfg.get("sandbox", default["sandbox"])), "status": "degraded" if cfg.get("sandbox", True) else "disabled"},
    }


def summary(db) -> dict:
    from app.domains.signatures.package_service import get_version_setting

    rule_total = int(db.scalar(select(func.count()).select_from(IdsRule)) or 0)
    rule_enabled = int(db.scalar(select(func.count()).select_from(IdsRule).where(IdsRule.enabled == True)) or 0)  # noqa: E712
    rule_builtin = int(db.scalar(select(func.count()).select_from(IdsRule).where(IdsRule.is_builtin == True)) or 0)  # noqa: E712
    sig_total = int(db.scalar(select(func.count()).select_from(AvSignature)) or 0)
    sig_enabled = int(db.scalar(select(func.count()).select_from(AvSignature).where(AvSignature.enabled == True)) or 0)  # noqa: E712
    sig_builtin = int(db.scalar(select(func.count()).select_from(AvSignature).where(AvSignature.is_builtin == True)) or 0)  # noqa: E712
    app_total = int(db.scalar(select(func.count()).select_from(AppSignature)) or 0)
    app_enabled = int(db.scalar(select(func.count()).select_from(AppSignature).where(AppSignature.enabled == True)) or 0)  # noqa: E712
    app_builtin = int(db.scalar(select(func.count()).select_from(AppSignature).where(AppSignature.is_builtin == True)) or 0)  # noqa: E712
    files_total = int(db.scalar(select(func.count()).select_from(RecoveredFile)) or 0)
    by_verdict: dict[str, int] = {}
    for verdict, count in db.execute(select(RecoveredFile.av_verdict, func.count()).group_by(RecoveredFile.av_verdict)).all():
        by_verdict[str(verdict or "unknown")] = int(count or 0)
    unknown = int(by_verdict.get("unknown", 0))
    malicious = int(by_verdict.get("malicious", 0))
    suspicious = int(by_verdict.get("suspicious", 0))
    clean = int(by_verdict.get("clean", 0))
    last_scan = db.scalar(select(func.max(Alert.created_at)).where(Alert.source == "av"))
    if last_scan is not None and getattr(last_scan, "tzinfo", None) is None:
        last_scan = last_scan.replace(tzinfo=timezone.utc)
    return {
        "ids_rules": {
            "total": rule_total,
            "enabled": rule_enabled,
            "builtin": rule_builtin,
            "custom": rule_total - rule_builtin,
        },
        "av_signatures": {
            "total": sig_total,
            "enabled": sig_enabled,
            "builtin": sig_builtin,
            "custom": sig_total - sig_builtin,
        },
        "app_signatures": {
            "total": app_total,
            "enabled": app_enabled,
            "builtin": app_builtin,
            "custom": app_total - app_builtin,
        },
        "engines": list_engines(db),
        "files": {
            "total": files_total,
            "scanned": max(0, files_total - unknown),
            "malicious": malicious,
            "suspicious": suspicious,
            "clean": clean,
            "unknown": unknown,
            "unscanned": unknown,
        },
        "last_scan_at": to_iso(last_scan) if last_scan is not None else None,
        "signature_version": {
            "ids": get_version_setting(db, "ips"),
            "av": get_version_setting(db, "av"),
            "app": get_version_setting(db, "app"),
        },
    }


# ---------------------------------------------------------------------------
# Application identification (metadata-only, non-alerting)
# ---------------------------------------------------------------------------
def identify_apps(
    db,
    *,
    flow=None,
    dns_records: Optional[Iterable[Any]] = None,
    tls_sessions: Optional[Iterable[Any]] = None,
    now: Optional[datetime] = None,
    batch_context: Optional[DetectionBatchContext] = None,
    persist: bool = True,
) -> dict:
    """Match enabled AppSignature rules against flow metadata and store the result.

    The result is written to flow.meta["app_identification"].  A persistent ORM
    flow is updated with a JSONB concatenation (merge_jsonb_columns) so only
    this annotation key is replaced: concurrent writers that already merged
    other metadata keys (for example probe metadata) are preserved instead of
    being overwritten by a stale full-document ORM assignment.  Other flow-like
    objects still receive
    the in-memory annotation.  This is an identification annotation, not an
    alert; callers own the transaction.  When the app engine is disabled the
    existing metadata is left untouched.
    """
    cfg = batch_context.engine_config if batch_context is not None else _engine_config(db)
    if not cfg.get("app", True):
        return {"engine": "app", "status": "disabled", "rules_count": 0, "matched_count": 0, "matches": []}
    from app.domains.signatures.package_service import get_version_setting

    if batch_context is not None:
        rules = batch_context.app_rules
    else:
        rules = list(
            db.scalars(
                select(AppSignature).where(AppSignature.enabled == True).order_by(AppSignature.app_id.asc())  # noqa: E712
            ).all()
        )
    ctx = app_engine.build_context(flow=flow, dns_records=dns_records, tls_sessions=tls_sessions)
    if batch_context is not None and batch_context.app_prepared is not None:
        matches = app_engine.scan_prepared_rules(batch_context.app_prepared, ctx)
    else:
        matches = app_engine.scan_rules(rules, ctx)
    result = {
        "engine": "app",
        "status": "matched" if matches else "no_match",
        "signature_version": (batch_context.app_version if batch_context is not None else get_version_setting(db, "app")),
        "identified_at": to_iso(now or utcnow()),
        "rules_count": len(rules),
        "matched_count": len(matches),
        "primary": matches[0].to_dict() if matches else None,
        "matches": [m.to_dict() for m in matches],
        "observed": {"protocols": sorted(ctx.protocols), "dst_ports": sorted(ctx.dst_ports)},
    }
    if flow is None:
        return result
    if not persist:
        # Batch callers write the collected annotations in one set-based
        # statement (persist_app_annotations) after all rules have run.
        return result
    if isinstance(flow, dict):
        meta = flow.get("meta")
        new_meta = dict(meta) if isinstance(meta, dict) else {}
        new_meta["app_identification"] = result
        flow["meta"] = new_meta
    else:
        meta = getattr(flow, "meta", None)
        new_meta = dict(meta) if isinstance(meta, dict) else {}
        new_meta["app_identification"] = result
        state = sa_inspect(flow, raiseerr=False)
        is_persistent_flow = (
            isinstance(flow, Flow)
            and state is not None
            and state.persistent
            and state.session is db
            and getattr(flow, "id", None) is not None
        )
        if is_persistent_flow:
            # Persist only our key in one UPDATE.  PostgreSQL evaluates the
            # JSONB concatenation against the latest committed row while
            # holding the row lock, so keys added to metadata by a concurrent
            # writer survive even if this ORM object was loaded before it.
            db.flush()  # keep any unrelated pending ORM values, without writing meta
            updated = merge_jsonb_columns(
                db, Flow, flow.id, {"app_identification": result},
                time_column=Flow.start_time, time_value=getattr(flow, "start_time", None),
            )
            if updated:
                # Clear the ORM's stale snapshot; the next read sees DB keys.
                set_committed_value(flow, "meta", new_meta)
                db.expire(flow, ["meta"])
                return result
        setattr(flow, "meta", new_meta)
    return result


# r20: the batch orchestrator already holds the hydrated Flow annotations it
# used during identification.  Pass them through a ContextVar instead of
# changing persist_app_annotations' two-argument call contract (existing
# fallback hooks monkeypatch that exact signature).
_APP_PERSIST_SNAPSHOT: contextvars.ContextVar[Optional[dict[int, Any]]] = contextvars.ContextVar(
    "ndr_app_persist_snapshot", default=None
)


def _annotation_without_timestamp(result: Any) -> Any:
    """Comparison view of an app result; identified_at changes on every scan."""
    if not isinstance(result, dict):
        return result
    return {key: value for key, value in result.items() if key != "identified_at"}


def persist_app_annotations(db, updates: Iterable[tuple[int, dict]]) -> int:
    """Merge a drained batch's app results into flows with one UPDATE (t29).

    Each patch still uses PostgreSQL JSONB concatenation against the latest
    row version, so keys owned by other concurrent writers survive.  Repeating
    a flow id in one batch keeps the last result, matching sequential calls.

    r20: a stable flow need not be rewritten forever.  When the stored
    ``app_identification`` differs from the new result only in the volatile
    ``identified_at`` timestamp, skip that row inside the same UPDATE.  All
    other keys (matches/version/observed/status) must compare equal exactly;
    the database predicate also sees concurrent committed row versions.
    """
    latest: dict[int, dict] = {}
    for flow_id, result in updates:
        if flow_id is not None:
            latest[int(flow_id)] = result
    if not latest:
        return 0
    snapshot = _APP_PERSIST_SNAPSHOT.get()
    rows = []
    for flow_id, result in latest.items():
        if snapshot is None:
            # Standalone callers have no prefetched snapshot.  Guard every row
            # against the database's current annotation in the same UPDATE;
            # no extra SELECT and no optimistic decision on stale Python data.
            guard = isinstance(result, dict)
        elif (
            isinstance(snapshot.get(flow_id), dict)
            and isinstance(result, dict)
            and _annotation_without_timestamp(snapshot.get(flow_id)) == _annotation_without_timestamp(result)
        ):
            # Optimistic guard: skip only if the database row still carries the
            # same semantic annotation this decision was based on.
            guard = True
        else:
            # The prefetched snapshot says there is no annotation yet or it
            # really changed: update unconditionally, exactly like pre-r20.
            guard = False
        rows.append((flow_id, {"app_identification": result}, guard))
    guarded = any(guard for _, _, guard in rows)
    if guarded:
        payload = [
            {"id": flow_id, "patch": patch_value, "guard": guard}
            for flow_id, patch_value, guard in rows
        ]
        statement = _APP_PERSIST_GUARDED_SQL
    else:
        # First/real-change batches never evaluate the annotation comparison.
        payload = [
            {"id": flow_id, "patch": patch_value}
            for flow_id, patch_value, _ in rows
        ]
        statement = _APP_PERSIST_PLAIN_SQL
    encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    return int(db.execute(statement, {"payload": encoded}).rowcount or 0)


# ---------------------------------------------------------------------------
# IDS execution
# ---------------------------------------------------------------------------
def run_ids(
    db,
    *,
    flow=None,
    dns_records: Optional[Iterable[Any]] = None,
    tls_sessions: Optional[Iterable[Any]] = None,
    batch_context: Optional[DetectionBatchContext] = None,
) -> tuple[list[ids_engine.RuleMatch], int, int]:
    """Run enabled IDS rules over the supplied records. Returns (matches, created, updated)."""
    cfg = batch_context.engine_config if batch_context is not None else _engine_config(db)
    if not cfg.get("ids", True):
        return [], 0, 0
    if batch_context is not None:
        rules = batch_context.ids_rules
    else:
        rules = list(db.scalars(select(IdsRule).where(IdsRule.enabled == True).order_by(IdsRule.sid.asc())).all())  # noqa: E712
    if not rules:
        return [], 0, 0
    flow_obj = flow
    dns_list = [r for r in (dns_records or []) if r is not None]
    tls_list = [t for t in (tls_sessions or []) if t is not None]
    if flow_obj is None and not dns_list and not tls_list:
        return [], 0, 0
    ctx: ScanContext = ids_engine.build_context(flow=flow_obj, dns_records=dns_list, tls_sessions=tls_list)
    if batch_context is not None and batch_context.ids_prepared is not None:
        matches = ids_engine.scan_prepared_rules(batch_context.ids_prepared, ctx)
    else:
        matches = ids_engine.scan_rules(rules, ctx)
    if not matches:
        return [], 0, 0
    window = _batch_dedup_window(db, batch_context)
    now = utcnow()
    created_count = 0
    updated_count = 0
    top_rank = -1
    for match in matches:
        kwargs = ids_engine.alert_kwargs(match.rule, match, ctx, now=now, window_seconds=window)
        if batch_context is not None and batch_context.dedup_window_setting is not None:
            # Supply the already-read batch snapshot so upsert_alert does not
            # issue the same settings SELECT once per match.
            kwargs["dedup_window_seconds"] = batch_context.dedup_window_setting
        alert, created = upsert_alert(db, **kwargs)
        if created:
            created_count += 1
        else:
            updated_count += 1
        rank = SEVERITY_RANK.get(str(kwargs.get("severity", "medium")), 0)
        if rank > top_rank:
            top_rank = rank
    # bump flow counters when the flow is a persistent ORM object
    try:
        if flow_obj is not None and hasattr(flow_obj, "_sa_instance_state"):
            if created_count:
                flow_obj.alert_count = int(getattr(flow_obj, "alert_count", 0) or 0) + created_count
            if top_rank >= 0:
                top_sev = "medium"
                for name, r in SEVERITY_RANK.items():
                    if r == top_rank:
                        top_sev = name
                risk = _RISK_BY_SEVERITY.get(top_sev, 50.0)
                cur = float(getattr(flow_obj, "risk_score", 0.0) or 0.0)
                if risk > cur:
                    flow_obj.risk_score = risk
    except Exception:  # noqa: BLE001
        logger.debug("failed to update flow counters", exc_info=True)
    return matches, created_count, updated_count


# ---------------------------------------------------------------------------
# AV scanning
# ---------------------------------------------------------------------------
def _resolve_record_path(record: Any) -> Path:
    raw = getattr(record, "storage_path", None)
    if not raw:
        raise AppError(409, "FILE_UNAVAILABLE", "样本文件缺少存储路径")
    p = Path(str(raw))
    if not p.is_absolute():
        p = Path(settings.data_dir) / p
    return p


def _verdict_for(severity: str) -> str:
    return "malicious" if str(severity).lower() in ("high", "critical") else "suspicious"


def scan_record(
    db, record: Any, *, signatures: Optional[list] = None, now: Optional[datetime] = None,
    prefetched_hashes: Any = None,
) -> dict:
    """Scan one recovered file. Updates the record, upserts alerts (no commit)."""
    now = now or utcnow()
    path = _resolve_record_path(record)
    if not path.is_file():
        raise AppError(409, "FILE_UNAVAILABLE", "样本文件在磁盘上不存在或已被清理", details={"file_id": getattr(record, "id", None)})
    if signatures is None:
        signatures = list(db.scalars(select(AvSignature).where(AvSignature.enabled == True).order_by(AvSignature.signature_id.asc())).all())  # noqa: E712
    if prefetched_hashes is not None:
        if isinstance(prefetched_hashes, OSError):
            raise AppError(409, "FILE_UNAVAILABLE", "样本文件无法读取: " + str(prefetched_hashes)) from prefetched_hashes
        if isinstance(prefetched_hashes, AppError):
            raise prefetched_hashes
        hashes = prefetched_hashes
    else:
        try:
            hashes = av_engine.file_hashes(str(path))
        except OSError as exc:
            raise AppError(409, "FILE_UNAVAILABLE", "样本文件无法读取: " + str(exc)) from exc
    filename = str(getattr(record, "filename", None) or path.name)
    file_type = getattr(record, "file_type", None) or getattr(record, "extension", None)
    matches = av_engine.scan_signatures(
        signatures, path=str(path), hashes=hashes, filename=filename, file_type=file_type
    )
    sha256 = hashes["sha256"]
    matched_out: list[dict] = []
    alerts_created: list[dict] = []
    new_count = 0
    updated_count = 0
    top_sev = None
    top_sig = None
    top_match = None
    for m in matches:
        sig = m.signature
        sev = str(getattr(sig, "severity", "high") or "high").lower()
        if top_sev is None or SEVERITY_RANK.get(sev, 0) > SEVERITY_RANK.get(top_sev, 0):
            top_sev = sev
            top_sig = sig
            top_match = m
        evidence: dict = {
            "file_id": getattr(record, "id", None),
            "filename": filename,
            "sha256": sha256,
            "signature_id": getattr(sig, "signature_id", None),
            "signature_name": getattr(sig, "name", None),
            "malware_family": getattr(sig, "malware_family", None),
            "match_type": m.match_type,
            "offset": m.offset,
        }
        for k, v in (m.evidence or {}).items():
            if v is not None:
                evidence[k] = v
        evidence["matched_hex"] = evidence.get("matched_hex") or _evidence_hex(sig, m, hashes)
        if evidence.get("truncated_scan"):
            evidence["truncated"] = True
        matched_out.append(
            {
                "signature_id": getattr(sig, "signature_id", None),
                "name": getattr(sig, "name", None),
                "malware_family": getattr(sig, "malware_family", None),
                "severity": sev,
                "match_type": m.match_type,
                "evidence": evidence,
            }
        )
        try:
            conf = float(getattr(sig, "confidence", 80.0) if getattr(sig, "confidence", None) is not None else 80.0)
        except Exception:  # noqa: BLE001
            conf = 80.0
        family = getattr(sig, "malware_family", None)
        title = "[AV] " + ("恶意文件 " + filename + " 命中 " + str(getattr(sig, "name", "特征"))) if True else ""
        desc = "捕获文件 " + filename + " (sha256=" + sha256 + ") 命中病毒特征 " + str(getattr(sig, "signature_id", ""))
        if family:
            desc += "，家族 " + str(family)
        dedup_key = ("av:%s:%s" % (getattr(sig, "signature_id", ""), sha256))[:128]
        tags = ["av", "malware"]
        for t in list(getattr(sig, "tags", None) or []):
            if isinstance(t, str) and t and t not in tags:
                tags.append(t)
        alert_type = (str(getattr(sig, "alert_type", None) or "malware"))[:64]
        # AV signatures do not carry ATT&CK columns; derive them once from
        # the same deterministic rules the incident read path uses.
        derived_tactic, derived_technique = infer_mitre(
            alert_type=alert_type,
            title=title,
            description=desc,
            tags=tags,
            evidence=evidence,
        )
        alert, created = upsert_alert(
            db,
            title=title[:255],
            description=desc[:4000],
            source="av",
            engine="av",
            alert_type=alert_type,
            severity=sev,
            confidence=conf,
            mitre_tactic=derived_tactic,
            mitre_technique=derived_technique,
            av_signature_id=str(getattr(sig, "signature_id", ""))[:64],
            file_id=getattr(record, "id", None),
            flow_id=getattr(record, "flow_id", None),
            probe_id=getattr(record, "probe_id", None),
            src_ip=getattr(record, "source_ip", None),
            dst_ip=getattr(record, "dest_ip", None),
            dedup_key=dedup_key,
            evidence=evidence,
            tags=tags,
        )
        if created:
            new_count += 1
        else:
            updated_count += 1
        if created:
            alerts_created.append({"id": alert.id, "alert_title": alert.title, "alert_uid": alert.alert_uid, "created": True})

    if matches and top_sig is not None:
        verdict = _verdict_for(top_sev or "high")
        record.av_verdict = verdict
        record.av_signature = str(getattr(top_sig, "signature_id", ""))[:255]
        family = getattr(top_sig, "malware_family", None)
        if family:
            record.malware_family = str(family)[:128]
    else:
        verdict = "clean"
        cur = str(getattr(record, "av_verdict", None) or "unknown")
        if cur in ("unknown", "clean", ""):
            record.av_verdict = "clean"
        else:
            record.av_verdict = cur
        verdict = "clean"
    return {
        "file_id": getattr(record, "id", None),
        "filename": filename,
        "sha256": sha256,
        "verdict": verdict,
        "av_verdict": getattr(record, "av_verdict", verdict),
        "matched": matched_out,
        "alerts_created": alerts_created,
        "scanned_at": to_iso(now),
        "_alerts_new": new_count,
        "_alerts_updated": updated_count,
    }


def _evidence_hex(sig: Any, m: av_engine.AVMatch, hashes: dict) -> str:
    mtype = m.match_type
    if mtype == "hash_md5":
        return str(hashes.get("md5", ""))
    if mtype == "hash_sha1":
        return str(hashes.get("sha1", ""))
    if mtype == "hash_sha256":
        return str(hashes.get("sha256", ""))
    ev = dict(m.evidence)
    for k in ("matched_hex", "hash", "marker", "markers", "heuristic", "entropy", "sample_bytes"):
        if k in ev and ev[k] is not None:
            return json_short(ev[k])
    try:
        raw = av_engine._pattern_bytes(sig)  # noqa: SLF001
        return raw[:64].hex()
    except Exception:  # noqa: BLE001
        return ""


def json_short(value: Any, limit: int = 250) -> str:
    if isinstance(value, str):
        return value[:limit]
    try:
        import json
        return json.dumps(value, ensure_ascii=False, default=str)[:limit]
    except Exception:  # noqa: BLE001
        return str(value)[:limit]


def rescan(
    db,
    *,
    scope: str = "all",
    since: Optional[datetime] = None,
    limit: Optional[int] = None,
    file_ids: Optional[list[int]] = None,
) -> dict:
    started = time.monotonic()
    limit_n = int(limit) if limit else 500
    if limit_n < 1:
        limit_n = 1
    if limit_n > 5000:
        limit_n = 5000
    stmt = select(RecoveredFile)
    if file_ids:
        stmt = stmt.where(RecoveredFile.id.in_([int(x) for x in file_ids]))
    elif scope == "unscanned":
        stmt = stmt.where(RecoveredFile.av_verdict == "unknown")
    elif scope == "since":
        if since is None:
            raise ValidationAppError("scope=since 时必须提供 since", details=[{"field": "since", "message": "缺少时间"}])
        stmt = stmt.where(RecoveredFile.first_seen >= since)
    stmt = stmt.order_by(RecoveredFile.id.asc()).limit(limit_n)
    records = list(db.scalars(stmt).all())
    scanned = 0
    alerts_created = 0
    updated = 0
    skipped = 0
    failed = 0
    for record in records:
        try:
            result = scan_record(db, record)
            scanned += 1
            alerts_created += int(result.get("_alerts_new", 0))
            updated += int(result.get("_alerts_updated", 0))
        except AppError as exc:
            if exc.code == "FILE_UNAVAILABLE":
                skipped += 1
            else:
                failed += 1
                logger.warning("rescan file %s failed: %s", getattr(record, "id", None), exc.message)
        except Exception:  # noqa: BLE001
            failed += 1
            db.rollback()
            logger.exception("rescan file %s failed", getattr(record, "id", None))
    try:
        db.commit()
    except Exception:  # noqa: BLE001
        db.rollback()
        raise
    duration_ms = int((time.monotonic() - started) * 1000)
    return {
        "scanned": scanned,
        "alerts_created": alerts_created,
        "updated": updated,
        "skipped": skipped,
        "failed": failed,
        "duration_ms": duration_ms,
    }


def resolve_active_file(db, file_id: int) -> RecoveredFile:
    record = db.get(RecoveredFile, int(file_id))
    if record is None:
        raise NotFoundError("文件记录不存在", code="FILE_NOT_FOUND", details={"file_id": file_id})
    return record
