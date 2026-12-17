"""Analytics service layer: detector state, configuration validation, execution and stats."""
from __future__ import annotations

import copy
import logging
import threading
import time
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core import (
    NotFoundError,
    ValidationAppError,
    get_setting,
    session_scope,
    to_iso,
    upsert_alert,
    update_settings,
    utcnow,
    write_audit,
)
from app.core.db import is_locked_error
from app.models import Alert

from . import detectors as detector_impl
from .detectors import RUN_TIMEOUT_SECONDS
from .registry import SPECS, DetectorSpec, all_specs, get_spec

logger = logging.getLogger("ndr.analytics")

_LOCK_RETRY_ATTEMPTS = 3
_LOCK_RETRY_BASE_DELAY = 0.15

DETECTORS_SETTING_KEY = "analytics.detectors"
ENGINES_SETTING_KEY = "detection.engines"

# MITRE ATT&CK tactic ids keyed by technique prefix (longest prefix wins).
_TECHNIQUE_TACTICS: dict[str, str] = {
    "T1046": "TA0007",
    "T1018": "TA0007",
    "T1110": "TA0006",
    "T1071.004": "TA0011",
    "T1071": "TA0011",
    "T1568.002": "TA0011",
    "T1572": "TA0011",
    "T1090.003": "TA0011",
    "T1573": "TA0011",
    "T1041": "TA0010",
    "T1021": "TA0008",
}


def mitre_tactic_for(technique: str | None) -> str | None:
    if not technique:
        return None
    if technique in _TECHNIQUE_TACTICS:
        return _TECHNIQUE_TACTICS[technique]
    base = technique.split(".")[0]
    return _TECHNIQUE_TACTICS.get(base)


# ---------------------------------------------------------------------------
# Runtime state (per-process)
# ---------------------------------------------------------------------------
_RUNTIME_LOCK = threading.Lock()
_LAST_RUN: dict[str, datetime] = {}
_LAST_ALERT: dict[str, datetime] = {}
_LAST_SCAN: dict[str, dict[str, Any]] = {}
_RUN_GUARD = threading.Lock()


def _record_run(name: str, *, produced_alert: bool) -> None:
    now = utcnow()
    with _RUNTIME_LOCK:
        _LAST_RUN[name] = now
        if produced_alert:
            _LAST_ALERT[name] = now


def runtime_snapshot() -> dict[str, Any]:
    with _RUNTIME_LOCK:
        return {
            "last_run": dict(_LAST_RUN),
            "last_alert": dict(_LAST_ALERT),
            "last_scan": dict(_LAST_SCAN),
        }


def reset_runtime_state() -> None:
    with _RUNTIME_LOCK:
        _LAST_RUN.clear()
        _LAST_ALERT.clear()
        _LAST_SCAN.clear()


# ---------------------------------------------------------------------------
# Configuration helpers
# ---------------------------------------------------------------------------
def _type_ok(expected: str, value: Any) -> bool:
    if expected == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected == "boolean":
        return isinstance(value, bool)
    if expected == "string":
        return isinstance(value, str)
    if expected == "array":
        return isinstance(value, list)
    if expected == "object":
        return isinstance(value, dict)
    return True


def _validate_value(field: str, schema: dict[str, Any], value: Any, errors: list[dict[str, str]]) -> None:
    expected = schema.get("type")
    if expected and not _type_ok(expected, value):
        errors.append({"field": field, "message": f"类型应为 {expected}"})
        return
    if expected in ("integer", "number"):
        lo, hi = schema.get("minimum"), schema.get("maximum")
        if lo is not None and value < lo:
            errors.append({"field": field, "message": f"不能小于 {lo}"})
        if hi is not None and value > hi:
            errors.append({"field": field, "message": f"不能大于 {hi}"})
    elif expected == "string":
        enum = schema.get("enum")
        if enum is not None and value not in enum:
            errors.append({"field": field, "message": f"取值必须是 {enum} 之一"})
        max_length = schema.get("maxLength")
        if max_length is not None and len(value) > max_length:
            errors.append({"field": field, "message": f"长度不能超过 {max_length}"})
    elif expected == "array":
        item_schema = schema.get("items") or {}
        max_items = schema.get("maxItems")
        if max_items is not None and len(value) > max_items:
            errors.append({"field": field, "message": f"最多包含 {max_items} 项"})
        for idx, item in enumerate(value):
            if item_schema.get("type") == "integer":
                if not isinstance(item, int) or isinstance(item, bool):
                    errors.append({"field": f"{field}[{idx}]", "message": "类型应为 integer"})
                    continue
                lo, hi = item_schema.get("minimum"), item_schema.get("maximum")
                if lo is not None and item < lo:
                    errors.append({"field": f"{field}[{idx}]", "message": f"不能小于 {lo}"})
                if hi is not None and item > hi:
                    errors.append({"field": f"{field}[{idx}]", "message": f"不能大于 {hi}"})
            elif item_schema.get("type") == "string":
                if not isinstance(item, str):
                    errors.append({"field": f"{field}[{idx}]", "message": "类型应为 string"})
                elif item_schema.get("maxLength") is not None and len(item) > item_schema["maxLength"]:
                    errors.append({"field": f"{field}[{idx}]", "message": "字符串过长"})


def merge_config(spec: DetectorSpec, stored: Any) -> dict[str, Any]:
    cfg = copy.deepcopy(spec.defaults)
    if isinstance(stored, dict):
        allowed = spec.schema.get("properties", {})
        for key, value in stored.items():
            if key in allowed:
                cfg[key] = value
    return cfg


def validate_patch_config(spec: DetectorSpec, incoming: Any) -> dict[str, Any]:
    if not isinstance(incoming, dict) or not incoming:
        raise ValidationAppError(
            "config 必须是非空对象",
            details={"detector": spec.name, "errors": [{"field": "config", "message": "必须是非空对象"}]},
        )
    allowed = spec.schema.get("properties", {})
    errors: list[dict[str, str]] = []
    for key, value in incoming.items():
        if key not in allowed:
            errors.append({"field": str(key), "message": "不支持的配置项"})
            continue
        _validate_value(str(key), allowed[key], value, errors)
    if errors:
        raise ValidationAppError(
            "检测器配置校验失败",
            details={"detector": spec.name, "errors": errors},
        )
    return copy.deepcopy(incoming)


def get_detector_states(db: Session) -> dict[str, dict[str, Any]]:
    raw = get_setting(db, DETECTORS_SETTING_KEY, {}) or {}
    if not isinstance(raw, dict):
        raw = {}
    states: dict[str, dict[str, Any]] = {}
    for spec in all_specs():
        entry = raw.get(spec.name) if isinstance(raw.get(spec.name), dict) else {}
        enabled = entry.get("enabled", True)
        states[spec.name] = {
            "enabled": bool(enabled),
            "config": merge_config(spec, entry.get("config")),
        }
    return states


def get_engine_flags(db: Session) -> dict[str, bool]:
    engines = get_setting(db, ENGINES_SETTING_KEY, {}) or {}
    if not isinstance(engines, dict):
        engines = {}
    return {
        "behavior": bool(engines.get("behavior", True)),
        "anomaly": bool(engines.get("anomaly", True)),
    }


def _engine_enabled(spec: DetectorSpec, flags: dict[str, bool]) -> bool:
    return bool(flags.get(spec.category, True))


# ---------------------------------------------------------------------------
# Detector listing
# ---------------------------------------------------------------------------
def _alert_aggregates(db: Session, names: list[str]) -> tuple[dict[str, int], dict[str, datetime]]:
    now = utcnow()
    since = now - timedelta(hours=24)
    counts: dict[str, int] = {}
    last_seen: dict[str, datetime] = {}
    if not names:
        return counts, last_seen
    rows = db.execute(
        select(Alert.alert_type, func.count())
        .where(
            Alert.alert_type.in_(names),
            Alert.source.in_(("behavior", "anomaly")),
            Alert.last_seen >= since,
        )
        .group_by(Alert.alert_type)
    ).all()
    for alert_type, count in rows:
        if alert_type:
            counts[alert_type] = int(count)
    rows = db.execute(
        select(Alert.alert_type, func.max(Alert.last_seen))
        .where(Alert.alert_type.in_(names), Alert.source.in_(("behavior", "anomaly")))
        .group_by(Alert.alert_type)
    ).all()
    for alert_type, ts in rows:
        if alert_type and ts is not None:
            last_seen[alert_type] = ts
    return counts, last_seen


def list_detectors(db: Session) -> dict[str, Any]:
    states = get_detector_states(db)
    flags = get_engine_flags(db)
    specs = all_specs()
    counts, db_last = _alert_aggregates(db, [s.name for s in specs])
    snap = runtime_snapshot()
    items: list[dict[str, Any]] = []
    for spec in specs:
        state = states[spec.name]
        last_run = snap["last_run"].get(spec.name)
        last_alert = snap["last_alert"].get(spec.name) or db_last.get(spec.name)
        item = spec.to_public()
        item.update(
            {
                "enabled": state["enabled"],
                "config": state["config"],
                "last_run_at": to_iso(last_run) if last_run else None,
                "last_alert_at": to_iso(last_alert) if last_alert else None,
                "alerts_24h": counts.get(spec.name, 0),
                "builtin": True,
            }
        )
        items.append(item)
    return {
        "items": items,
        "engine_enabled": bool(flags["behavior"] or flags["anomaly"]),
        "engines": flags,
    }


def get_detector_detail(db: Session, name: str) -> dict[str, Any]:
    data = list_detectors(db)
    for item in data["items"]:
        if item["name"] == name:
            return item
    raise NotFoundError("检测器不存在", details={"name": name})


def patch_detector(
    db: Session,
    name: str,
    *,
    enabled: Any = None,
    config: Any = None,
    user: Any = None,
    request: Any = None,
) -> dict[str, Any]:
    spec = get_spec(name)
    if spec is None:
        raise NotFoundError("检测器不存在", details={"name": name})
    if enabled is not None and not isinstance(enabled, bool):
        raise ValidationAppError(
            "enabled 必须为布尔值",
            details={"errors": [{"field": "enabled", "message": "类型应为 boolean"}]},
        )
    if enabled is None and config is None:
        raise ValidationAppError(
            "至少提供 enabled 或 config 之一",
            details={"errors": [{"field": "body", "message": "至少提供 enabled 或 config 之一"}]},
        )
    states = get_detector_states(db)
    current = states[name]
    patch = validate_patch_config(spec, config) if config is not None else {}
    for key, value in patch.items():
        current["config"][key] = value
    new_enabled = current["enabled"] if enabled is None else bool(enabled)
    raw = get_setting(db, DETECTORS_SETTING_KEY, {}) or {}
    raw = copy.deepcopy(raw) if isinstance(raw, dict) else {}
    raw[name] = {"enabled": new_enabled, "config": current["config"]}
    update_settings(db, [{"key": DETECTORS_SETTING_KEY, "value": raw}], user=user)
    write_audit(
        db,
        request=request,
        user=user,
        action="analytics.detector.update",
        resource_type="analytics_detector",
        resource_id=name,
        detail={"enabled": new_enabled, "config_keys": sorted(patch.keys())},
    )
    db.commit()
    detail = get_detector_detail(db, name)
    detail["enabled"] = new_enabled
    detail["config"] = current["config"]
    return detail


# ---------------------------------------------------------------------------
# Running detectors
# ---------------------------------------------------------------------------
def _resolve_window(start: datetime | None, end: datetime | None, now: datetime) -> tuple[datetime, datetime]:
    if start is None and end is None:
        end = now
        start = now - timedelta(hours=1)
    elif start is not None and end is None:
        end = now if now > start else start + timedelta(hours=1)
    elif end is not None and start is None:
        start = end - timedelta(hours=1)
    assert start is not None and end is not None
    if start > end:
        raise ValidationAppError(
            "start 不能晚于 end",
            details={"errors": [{"field": "start", "message": "start 不能晚于 end"}]},
        )
    return start, end


def _emit_alerts(db: Session, spec: DetectorSpec, alerts: list[Any]) -> tuple[int, int]:
    created = 0
    updated = 0
    tactic = mitre_tactic_for(spec.mitre_technique)
    for spec_alert in alerts:
        _alert, is_new = upsert_alert(
            db,
            title=spec_alert.title,
            source=spec.category,
            severity=spec_alert.severity,
            engine=spec.category,
            alert_type=spec.name,
            description=spec_alert.description,
            dedup_key=spec_alert.dedup_key,
            confidence=spec_alert.confidence,
            evidence=copy.deepcopy(spec_alert.evidence),
            tags=list(spec_alert.tags or ()),
            mitre_tactic=tactic,
            mitre_technique=spec.mitre_technique,
            kill_chain_phase=spec.kill_chain_phase,
            **(spec_alert.fields or {}),
        )
        if is_new:
            created += 1
        else:
            updated += 1
    return created, updated


def _normalise_limit(limit: Any) -> int:
    try:
        value = int(limit)
    except (TypeError, ValueError):
        raise ValidationAppError(
            "limit 必须为整数",
            details={"errors": [{"field": "limit", "message": "必须为整数"}]},
        )
    if value < 1:
        raise ValidationAppError(
            "limit 必须大于 0",
            details={"errors": [{"field": "limit", "message": "必须大于 0"}]},
        )
    return min(value, 50000)


def run_one(
    db: Session,
    name: str,
    *,
    start: datetime | None = None,
    end: datetime | None = None,
    limit: Any = 5000,
    user: Any = None,
    request: Any = None,
    audit: bool = True,
) -> dict[str, Any]:
    spec = get_spec(name)
    if spec is None:
        raise NotFoundError("检测器不存在", details={"name": name})
    states = get_detector_states(db)
    cfg = states[name]["config"]
    limit_n = _normalise_limit(limit)
    for attempt in range(_LOCK_RETRY_ATTEMPTS):
        now = utcnow()
        win_start, win_end = _resolve_window(start, end, now)
        started_at = utcnow()
        t0 = time.monotonic()
        deadline = t0 + RUN_TIMEOUT_SECONDS
        try:
            result = detector_impl.run_detector(db, name, cfg, win_start, win_end, limit_n, deadline)
            created, updated = _emit_alerts(db, spec, result.alerts)
            duration_ms = round((time.monotonic() - t0) * 1000.0, 1)
            finished_at = utcnow()
            if audit:
                write_audit(
                    db,
                    request=request,
                    user=user,
                    action="analytics.detector.run",
                    resource_type="analytics_detector",
                    resource_id=name,
                    detail={
                        "scanned": result.scanned,
                        "alerts_created": created,
                        "alerts_updated": updated,
                        "duration_ms": duration_ms,
                        "truncated": result.truncated,
                    },
                    actor_type="user" if user is not None else "system",
                )
            db.commit()
            break
        except Exception as exc:
            db.rollback()
            if is_locked_error(exc) and attempt < _LOCK_RETRY_ATTEMPTS - 1:
                logger.warning("detector %s hit database lock, retrying (%s/%s)", name, attempt + 1, _LOCK_RETRY_ATTEMPTS)
                time.sleep(_LOCK_RETRY_BASE_DELAY * (attempt + 1))
                continue
            raise
    _record_run(name, produced_alert=(created + updated) > 0)
    with _RUNTIME_LOCK:
        _LAST_SCAN[name] = {
            "scanned": result.scanned,
            "alerts_created": created,
            "alerts_updated": updated,
            "duration_ms": duration_ms,
            "truncated": result.truncated,
            "window": {"start": to_iso(win_start), "end": to_iso(win_end)},
        }
    return {
        "detector": name,
        "scanned": result.scanned,
        "alerts_created": created,
        "alerts_updated": updated,
        "duration_ms": duration_ms,
        "started_at": to_iso(started_at),
        "finished_at": to_iso(finished_at),
        "window": {"start": to_iso(win_start), "end": to_iso(win_end)},
        "truncated": bool(result.truncated),
    }


def run_all(
    db: Session,
    *,
    start: datetime | None = None,
    end: datetime | None = None,
    names: list[str] | None = None,
    limit: Any = 5000,
    user: Any = None,
    request: Any = None,
    respect_enabled: bool = True,
    audit: bool = True,
) -> dict[str, Any]:
    limit_n = _normalise_limit(limit)
    now = utcnow()
    win_start, win_end = _resolve_window(start, end, now)
    states = get_detector_states(db)
    flags = get_engine_flags(db)
    results: list[dict[str, Any]] = []
    total_alerts = 0
    t_all = time.monotonic()
    candidates: list[str] = []
    if names:
        for name in names:
            if get_spec(name) is None:
                results.append(
                    {
                        "detector": name,
                        "scanned": 0,
                        "alerts_created": 0,
                        "alerts_updated": 0,
                        "duration_ms": 0.0,
                        "error": "unknown_detector",
                    }
                )
            else:
                candidates.append(name)
    else:
        for spec in all_specs():
            if not states[spec.name]["enabled"]:
                continue
            if respect_enabled and not _engine_enabled(spec, flags):
                continue
            candidates.append(spec.name)
    for name in candidates:
        spec = get_spec(name)
        assert spec is not None
        t0 = time.monotonic()
        succeeded = False
        for attempt in range(_LOCK_RETRY_ATTEMPTS):
            try:
                cfg = states[name]["config"]
                deadline = time.monotonic() + RUN_TIMEOUT_SECONDS
                res = detector_impl.run_detector(db, name, cfg, win_start, win_end, limit_n, deadline)
                created, updated = _emit_alerts(db, spec, res.alerts)
                # Commit per detector: short write transactions keep the live
                # capture/audit writers from racing a long read->write upgrade.
                db.commit()
                succeeded = True
                break
            except Exception as exc:  # noqa: BLE001 - isolate per-detector failures
                db.rollback()
                if is_locked_error(exc) and attempt < _LOCK_RETRY_ATTEMPTS - 1:
                    logger.warning("detector %s hit database lock, retrying (%s/%s)", name, attempt + 1, _LOCK_RETRY_ATTEMPTS)
                    time.sleep(_LOCK_RETRY_BASE_DELAY * (attempt + 1))
                    continue
                logger.exception("detector %s failed", name)
                duration_ms = round((time.monotonic() - t0) * 1000.0, 1)
                results.append(
                    {
                        "detector": name,
                        "scanned": 0,
                        "alerts_created": 0,
                        "alerts_updated": 0,
                        "duration_ms": duration_ms,
                        "error": f"{type(exc).__name__}: {exc}",
                    }
                )
                break
        if not succeeded:
            continue
        duration_ms = round((time.monotonic() - t0) * 1000.0, 1)
        total_alerts += created
        _record_run(name, produced_alert=(created + updated) > 0)
        with _RUNTIME_LOCK:
            _LAST_SCAN[name] = {
                "scanned": res.scanned,
                "alerts_created": created,
                "alerts_updated": updated,
                "duration_ms": duration_ms,
                "truncated": res.truncated,
                "window": {"start": to_iso(win_start), "end": to_iso(win_end)},
            }
        results.append(
            {
                "detector": name,
                "scanned": res.scanned,
                "alerts_created": created,
                "alerts_updated": updated,
                "duration_ms": duration_ms,
                "truncated": bool(res.truncated),
            }
        )
    total_duration = round((time.monotonic() - t_all) * 1000.0, 1)
    if audit:
        for attempt in range(_LOCK_RETRY_ATTEMPTS):
            try:
                write_audit(
                    db,
                    request=request,
                    user=user,
                    action="analytics.run",
                    resource_type="analytics",
                    resource_id="detectors",
                    detail={
                        "detectors": [r["detector"] for r in results],
                        "alerts_created": total_alerts,
                        "duration_ms": total_duration,
                        "window": {"start": to_iso(win_start), "end": to_iso(win_end)},
                    },
                    actor_type="user" if user is not None else "system",
                )
                db.commit()
                break
            except Exception as exc:  # noqa: BLE001 - audit must not fail the run
                db.rollback()
                if is_locked_error(exc) and attempt < _LOCK_RETRY_ATTEMPTS - 1:
                    time.sleep(_LOCK_RETRY_BASE_DELAY * (attempt + 1))
                    continue
                logger.warning("analytics.run audit failed: %s", exc)
                break
    else:
        db.commit()
    return {
        "results": results,
        "alerts_created": total_alerts,
        "duration_ms": total_duration,
        "window": {"start": to_iso(win_start), "end": to_iso(win_end)},
    }


# ---------------------------------------------------------------------------
# Stats
# ---------------------------------------------------------------------------
def analytics_stats(db: Session) -> dict[str, Any]:
    states = get_detector_states(db)
    specs = all_specs()
    total = len(specs)
    enabled = sum(1 for s in states.values() if s["enabled"])
    now = utcnow()
    since = now - timedelta(hours=24)
    rows = db.execute(
        select(Alert.engine, Alert.alert_type, func.count())
        .where(Alert.last_seen >= since, Alert.source.in_(("behavior", "anomaly")))
        .group_by(Alert.engine, Alert.alert_type)
    ).all()
    by_detector: list[dict[str, Any]] = []
    for _engine, alert_type, count in rows:
        spec = SPECS.get(alert_type)
        if spec is None:
            continue
        by_detector.append({"engine": spec.category, "detector": alert_type, "count": int(count)})
    by_detector.sort(key=lambda r: (-r["count"], r["detector"]))
    snap = runtime_snapshot()
    last_run = max(snap["last_run"].values()) if snap["last_run"] else None
    last_alert = max(snap["last_alert"].values()) if snap["last_alert"] else None
    if last_alert is None:
        last_alert = db.scalar(
            select(func.max(Alert.last_seen)).where(Alert.source.in_(("behavior", "anomaly")))
        )
    flags = get_engine_flags(db)
    return {
        "detectors": {"total": total, "enabled": enabled},
        "alerts_24h_by_detector": by_detector,
        "last_run_at": to_iso(last_run) if last_run else None,
        "last_alert_at": to_iso(last_alert) if last_alert else None,
        "engines": flags,
    }


# ---------------------------------------------------------------------------
# Scheduler job
# ---------------------------------------------------------------------------
def run_enabled_detectors_job() -> None:
    """Periodic job: run all enabled detectors over the last 60 seconds."""
    if not _RUN_GUARD.acquire(blocking=False):
        logger.info("analytics detector job skipped: previous run still active")
        return
    try:
        with session_scope() as db:
            now = utcnow()
            run_all(
                db,
                start=now - timedelta(seconds=60),
                end=now,
                user=None,
                request=None,
                respect_enabled=True,
                audit=True,
            )
    except Exception:  # noqa: BLE001
        logger.exception("analytics detector job failed")
    finally:
        _RUN_GUARD.release()
