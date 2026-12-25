"""SOC dashboard aggregation service.

All endpoints share a window resolver (window in 5m|15m|30m|1h|6h|24h|7d|30d or explicit
start/end up to 90 days), a short-TTL result cache keyed on a light DB stamp,
and read-only aggregation over alerts / incidents / flows / assets / iocs /
files / probes / attack chains.  Every function degrades gracefully on an
empty database and never raises for missing rows.
"""
from __future__ import annotations

import copy
import hashlib
import ipaddress
import json
import logging
import os
import threading
import time
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import Integer, String, and_, bindparam, case, cast, func, literal, or_, select, text, union_all
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from app.core import (
    SEVERITY_RANK,
    AppError,
    ValidationAppError,
    cache_store,
    ensure_utc,
    parse_datetime,
    to_iso,
    utcnow,
)
from app.models.alert import Alert
from app.models.asset import Asset
from app.models.distributed import ProbeNode
from app.models.incident import AttackChain, AttackChainEdge, AttackChainNode, Incident
from app.models.intel import Ioc
from app.models.traffic import Flow, RecoveredFile

from app.domains.incidents.chain import KILL_CHAIN_ORDER, phase_label
from app.domains.dashboards import long_snapshots
from app.domains.incidents.schemas import (
    alert_to_dict,
    edge_to_dict,
    incident_summary,
    node_to_dict,
)
from app.domains.system import geoip

logger = logging.getLogger(__name__)

WINDOW_SECONDS: dict[str, int] = {
    "5m": 300,
    "15m": 900,
    "30m": 1800,
    "1h": 3600,
    "6h": 21600,
    "24h": 86400,
    "7d": 604800,
    "30d": 2592000,
}
DEFAULT_WINDOW = "realtime"
REALTIME_WINDOW = "realtime"
REALTIME_WINDOW_SECONDS = 60
REALTIME_BUCKET_SECONDS = 5
REALTIME_REFRESH_AFTER_MS = 3000
MAX_RANGE_DAYS = 90
WINDOW_SECONDS[REALTIME_WINDOW] = REALTIME_WINDOW_SECONDS
WINDOW_BUCKET_SECONDS: dict[str, int] = {
    "5m": 15,
    "15m": 30,
    "30m": 60,
    "1h": 300,
    "6h": 300,
    "24h": 3600,
    "7d": 21600,
    "30d": 86400,
    REALTIME_WINDOW: REALTIME_BUCKET_SECONDS,
}
OPEN_ALERT_STATUSES = ("new", "acknowledged", "investigating")
ACTIVE_INCIDENT_STATUSES = ("open", "investigating", "contained")
ALL_SEVERITIES = ("critical", "high", "medium", "low", "info")
EDGE_LIMIT = 300
DEFAULT_TOPOLOGY_NODES = 80
MAX_TOPOLOGY_NODES = 200
MAX_GEO_POINTS = 200
MAX_GEO_ARCS = 100
MAX_ATTACK_CHAINS = 20
DEFAULT_ATTACK_CHAINS = 5
MAX_BUCKETS = 3000
RECENT_LIMIT = 10
CRITICAL_RANK = SEVERITY_RANK.get("critical", 4)
HIGH_RANK = SEVERITY_RANK.get("high", 3)


# ---------------------------------------------------------------------------
# Window resolution
# ---------------------------------------------------------------------------
def resolve_window(
    window: str | None = None,
    start: str | None = None,
    end: str | None = None,
    *,
    now: Any = None,
) -> dict[str, Any]:
    """Resolve the common dashboard time window and bucketing step."""
    now_dt = ensure_utc(now) or utcnow()
    start_s = (start or "").strip() or None
    end_s = (end or "").strip() or None
    explicit = bool(start_s or end_s)
    window_s = (window or "").strip().lower()
    if window_s:
        raw_window = window_s
    elif explicit:
        # Backward compatibility: explicit start/end without window = custom range.
        raw_window = "custom"
    else:
        raw_window = DEFAULT_WINDOW
    if raw_window not in WINDOW_SECONDS and raw_window != "custom":
        raise ValidationAppError(
            f"不支持的 window: {window}",
            {"field": "window", "allowed": sorted(WINDOW_SECONDS) + ["custom"]},
        )
    if raw_window == REALTIME_WINDOW and explicit:
        raise ValidationAppError(
            "realtime 窗口固定为最近 60 秒，不支持 start/end",
            {"field": "window", "reason": "realtime_fixed_window"},
        )
    if explicit:
        if end_s:
            end_dt = parse_datetime(end_s, "end")
        else:
            end_dt = now_dt
        if start_s:
            start_dt = parse_datetime(start_s, "start")
        else:
            span = WINDOW_SECONDS.get(raw_window, 86400)
            start_dt = end_dt - timedelta(seconds=span)
        window_name = "custom"
    else:
        end_dt = now_dt
        start_dt = now_dt - timedelta(seconds=WINDOW_SECONDS[raw_window])
        window_name = raw_window
    if start_dt >= end_dt:
        raise ValidationAppError(
            "start 必须早于 end",
            {"field": "start", "reason": "invalid_time_range"},
        )
    span_seconds = (end_dt - start_dt).total_seconds()
    if span_seconds > MAX_RANGE_DAYS * 86400:
        raise AppError(
            422,
            "VALIDATION_ERROR",
            f"时间跨度不能超过 {MAX_RANGE_DAYS} 天",
            details={"reason": "time_range_too_large", "field": "end", "max_days": MAX_RANGE_DAYS},
        )
    if explicit:
        if span_seconds <= 6 * 3600:
            step = 300
        elif span_seconds <= 86400:
            step = 3600
        elif span_seconds <= 7 * 86400:
            step = 21600
        else:
            step = 86400
    else:
        step = WINDOW_BUCKET_SECONDS[window_name]
    realtime = window_name == REALTIME_WINDOW
    return {
        "window": window_name,
        "start": start_dt,
        "end": end_dt,
        "start_iso": to_iso(start_dt),
        "end_iso": to_iso(end_dt),
        "step": step,
        "realtime": realtime,
        "refresh_after_ms": REALTIME_REFRESH_AFTER_MS if realtime else None,
    }


def _buckets(win: dict[str, Any]) -> list[Any]:
    start_dt, end_dt, step = win["start"], win["end"], int(win["step"])
    total = int((end_dt - start_dt).total_seconds())
    count = max(1, min(MAX_BUCKETS, (total + step - 1) // step))
    return [start_dt + timedelta(seconds=step * i) for i in range(count)]


def _bucket_index(ts: Any, win: dict[str, Any], count: int) -> int | None:
    if ts is None:
        return None
    try:
        t = ensure_utc(ts)
    except Exception:
        return None
    if t is None or t < win["start"] or t >= win["end"]:
        return None
    step = int(win["step"])
    idx = int((t - win["start"]).total_seconds() // step)
    return idx if 0 <= idx < count else None


def _bucket_sql_expr(db: Session, column: Any, win: dict[str, Any], n: int) -> Any | None:
    """Portable SQL expression for a timeline bucket ordinal (None = unsupported dialect)."""
    dialect = db.get_bind().dialect.name
    step = int(win["step"])
    try:
        if dialect not in ("postgresql", "postgres"):
            return None
        # t31: PostgreSQL CAST(numeric AS integer) rounds to nearest instead of
        # truncating like SQLite.  Dividing first and flooring gives the same
        # [start + i*step, start + (i+1)*step) bucket boundaries as the Python
        # _bucket_index fallback; rounding could push the last rows into bucket n.
        epoch = func.extract("epoch", column) - int(win["start"].timestamp())
        return cast(func.floor(epoch / float(step)), Integer).label("bucket")
    except Exception:
        logger.debug("SQL bucket expression unavailable", exc_info=True)
        return None


def _timeline_counts(db: Session, column: Any, win: dict[str, Any], n: int, *conds: Any) -> list[int] | None:
    """Aggregate timeline buckets in SQL; fall back to scalar timestamps on other dialects."""
    bounds = (column >= win["start"], column < win["end"], *conds)
    try:
        bucket = _bucket_sql_expr(db, column, win, n)
        if bucket is None:
            return None
        rows = db.execute(
            select(bucket, func.count()).where(*bounds, bucket >= 0, bucket < n).group_by(bucket)
        ).all()
        counts = [0] * n
        for idx, count in rows:
            counts[int(idx)] = int(count or 0)
        return counts
    except Exception:
        # Some dialects/backends cannot evaluate the epoch expression over a
        # DateTime column; callers fall back to a scalar timestamp-only load.
        logger.debug("SQL timeline aggregation unavailable; using scalar fallback", exc_info=True)
        return None


def _window_meta(win: dict[str, Any]) -> dict[str, Any]:
    realtime = bool(win.get("realtime"))
    meta = {
        "window": win["window"],
        "start": win["start_iso"],
        "end": win["end_iso"],
        "generated_at": to_iso(utcnow()),
        "realtime": realtime,
        "refresh_after_ms": REALTIME_REFRESH_AFTER_MS if realtime else None,
    }
    return meta


# ---------------------------------------------------------------------------
# Result cache
# ---------------------------------------------------------------------------
_CACHE: dict[str, tuple[float, Any]] = {}
_CACHE_LOCK = threading.Lock()
_CACHE_MAX = 256
_INFLIGHT: dict[str, dict[str, Any]] = {}


def cache_ttl() -> float:
    raw = os.environ.get("NDR_DASHBOARD_CACHE_TTL")
    if raw is None:
        return 30.0
    try:
        return max(0.0, float(raw))
    except (TypeError, ValueError):
        return 30.0


def _inflight_wait_seconds() -> float:
    """How long a follower waits for an in-flight leader before rebuilding.

    Long-window snapshots on the 7M-flow host took >40s; the former fixed 30s
    wait made every follower time out and start its own heavy scan. Default
    120s (clamped 1..600), overridable with NDR_DASHBOARD_INFLIGHT_WAIT.
    """
    raw = os.environ.get("NDR_DASHBOARD_INFLIGHT_WAIT")
    if raw is None:
        return 120.0
    try:
        return min(600.0, max(1.0, float(raw)))
    except (TypeError, ValueError):
        return 120.0


def clear_cache(prefix: str | None = None) -> None:
    with _CACHE_LOCK:
        if prefix is None:
            _CACHE.clear()
        else:
            for key in [k for k in _CACHE if k.startswith(prefix)]:
                _CACHE.pop(key, None)
    # Optional shared L2 (Redis). No-op when NDR_CACHE_BACKEND is memory
    # (default), fail-open otherwise: never raises.
    try:
        cache_store.clear_prefix(prefix)
    except Exception:  # pragma: no cover - cache_store already swallows errors
        pass
    # Long-window snapshots (t17) live next to it; drop them on explicit
    # invalidation too so tests / reset endpoints cannot see stale data.
    try:
        long_snapshots.clear(prefix)
    except Exception:  # pragma: no cover
        pass


def _remember_local(key: str, value: Any, ttl: float) -> None:
    """Insert into the in-process TTL dict, applying the bounded-size eviction."""
    with _CACHE_LOCK:
        now = time.monotonic()
        if key not in _CACHE and len(_CACHE) >= _CACHE_MAX:
            expired = [k for k, v in _CACHE.items() if v[0] <= now]
            for k in expired:
                _CACHE.pop(k, None)
            if len(_CACHE) >= _CACHE_MAX:
                oldest = sorted(_CACHE.items(), key=lambda kv: kv[1][0])[: len(_CACHE) - _CACHE_MAX + 1]
                for k, _ in oldest:
                    _CACHE.pop(k, None)
        _CACHE[key] = (now + ttl, copy.deepcopy(value))


def _singleflight(key: str, builder: Any) -> Any:
    """Coalesce concurrent identical rebuilds (stampede protection).

    Sequential requests still call the builder normally (realtime has no TTL
    cache); only overlapping requests for the same snapshot wait for the
    in-flight build instead of hammering SQLite with duplicate heavy scans.
    """
    with _CACHE_LOCK:
        slot = _INFLIGHT.get(key)
        if slot is None:
            slot = {"event": threading.Event(), "value": None, "error": False}
            _INFLIGHT[key] = slot
            leader = True
        else:
            leader = False
    if not leader:
        finished = slot["event"].wait(timeout=_inflight_wait_seconds())
        if finished and not slot["error"]:
            return copy.deepcopy(slot["value"])
        return builder()
    try:
        value = builder()
        slot["value"] = copy.deepcopy(value)
        return value
    except BaseException:
        slot["error"] = True
        raise
    finally:
        slot["event"].set()
        with _CACHE_LOCK:
            if _INFLIGHT.get(key) is slot:
                _INFLIGHT.pop(key, None)


def _db_stamp(db: Session) -> str:
    """Cheap data-version fingerprint used as part of the snapshot cache key.

    Uses MAX(pk) + MAX(time column) per table instead of COUNT(*): both are
    index-backed lookups, whereas COUNT(*) scanned every row of the big tables
    on each dashboard request (T81: ~200 ms per table at 200k alerts).
    """
    # Raw Flow rows are intentionally excluded: capture inserts flows
    # continuously, so including them changed the stamp every second and made
    # TTL snapshots for 24h/7d Geo/Topology/Overview unreachable. Flow-based
    # endpoints still refresh at the cache TTL; alert/incident/asset mutations
    # still invalidate immediately.
    pairs = (
        (Alert, Alert.id, Alert.updated_at),
        (Incident, Incident.id, Incident.updated_at),
        (Asset, Asset.id, Asset.updated_at),
        (Ioc, Ioc.id, Ioc.updated_at),
        (RecoveredFile, RecoveredFile.id, RecoveredFile.first_seen),
        (ProbeNode, ProbeNode.node_id, ProbeNode.updated_at),
        (AttackChain, AttackChain.id, AttackChain.updated_at),
    )
    # One UNION ALL statement instead of eight round-trips. Each branch uses
    # index-backed MAX() lookups, and the literal ordinal keeps results stable.
    # PostgreSQL requires every UNION branch to share column types; the
    # tables mix integer / probe_id string primary keys and timestamp types.
    # Cast AFTER max() (a pre-cast textual max would order ids lexically) so
    # the stamp stays an exact max-pk + max-time fingerprint on PG.
    branches = [
        select(
            literal(idx),
            cast(func.max(pk_col), String),
            cast(func.max(col), String),
        ).select_from(model)
        for idx, (model, pk_col, col) in enumerate(pairs)
    ]
    try:
        rows = db.execute(union_all(*branches)).all()
        stamps = {int(row[0]): [
            str(row[1]) if row[1] is not None else "",
            str(row[2]) if row[2] is not None else "",
        ] for row in rows}
        parts = [stamps.get(idx, ["", ""]) for idx in range(len(pairs))]
    except Exception:
        try:
            db.rollback()
        except Exception:
            pass
        parts = [["err", ""] for _ in pairs]
    return hashlib.md5(json.dumps(parts, default=str).encode("utf-8")).hexdigest()


def _cache_key(endpoint: str, params: dict[str, Any], stamp: str) -> str:
    """Build the snapshot cache key.

    Named relative windows (1h/6h/24h/...) and realtime windows are anchored
    to ``now`` at build time, so their absolute ``start``/``end`` change on
    every request. Those boundaries are dropped from the key so repeated polls
    share one snapshot until the TTL expires or the data stamp changes.
    Custom absolute ranges keep their boundaries (distinct ranges must never
    share a snapshot). All other endpoint parameters remain part of the key.
    """
    normalized = dict(params)
    if normalized.get("window") in WINDOW_SECONDS or normalized.get("window") == "realtime":
        normalized.pop("start", None)
        normalized.pop("end", None)
    return endpoint + ":" + json.dumps(normalized, sort_keys=True, default=str) + ":" + stamp


# ---------------------------------------------------------------------------
# Long-window snapshots (t17)
# ---------------------------------------------------------------------------
# On hosts with millions of Flow rows a 24h traffic/geo/topology aggregate
# takes tens of seconds to minutes.  For named windows of at least
# NDR_DASHBOARD_SNAPSHOT_MIN_WINDOW (default 24h) over tables with at least
# NDR_DASHBOARD_SNAPSHOT_MIN_FLOWS (default 100k) flows these three endpoints
# are served from a persisted snapshot (stale-while-revalidate) that is
# rebuilt in a background thread.  Small databases and explicit start/end
# ranges keep the synchronous path, and therefore immediate read-your-writes.

SNAPSHOT_ENDPOINTS = ("traffic", "geo", "topology")

# Forced covering-index aggregation for the two grouped Flow scans (t17).
# The query planner otherwise picks ix_flows_src_dst for the geo GROUP BY on
# the 7M-flow host (hundreds of thousands of random table lookups, >250s).
# PostgreSQL cannot take a table hint without an extension, so these two
# statements are parameterised text SQL; callers fall back to the ORM
# statement when an older database lacks the index.
_GEO_FLOW_SQL = text(
    "SELECT src_ip, dst_ip, COALESCE(SUM(bytes_total), 0), COUNT(id) "
    "FROM flows "
    "WHERE start_time >= :start AND start_time < :end "
    "GROUP BY src_ip, dst_ip"
).bindparams(
    bindparam("start", type_=Flow.start_time.type),
    bindparam("end", type_=Flow.start_time.type),
)

_TOPOLOGY_FLOW_SQL = text(
    "SELECT src_ip, dst_ip, protocol, app_protocol, direction, "
    "COALESCE(SUM(bytes_total), 0), COALESCE(SUM(packets_total), 0), COUNT(id), "
    "COALESCE(SUM(alert_count), 0), MIN(start_time), MIN(id) "
    "FROM flows "
    "WHERE start_time >= :start AND start_time < :end "
    "GROUP BY src_ip, dst_ip, protocol, app_protocol, direction"
).bindparams(
    bindparam("start", type_=Flow.start_time.type),
    bindparam("end", type_=Flow.start_time.type),
)

# t17: on the 7M-flow host the 24h traffic read through ix_flows_start_time_id
# did 6.8M random table lookups (~474s in the synthetic bench).  A sequential
# full table scan of the same 12 columns is ~17x faster (~28s) because the
# window covers most of the table.  Used only by the background snapshot
# rebuild (session is not None); small/custom windows keep the indexed ORM
# statement unchanged.
_TRAFFIC_FLOW_SQL = text(
    "SELECT id, src_ip, dst_ip, dst_port, protocol, app_protocol, direction, "
    "bytes_total, packets_total, start_time, src_asset_id, dst_asset_id "
    "FROM flows "
    "WHERE start_time >= :start AND start_time < :end"
).bindparams(
    bindparam("start", type_=Flow.start_time.type),
    bindparam("end", type_=Flow.start_time.type),
)


def _traffic_bound_sql(sql: str):
    return text(sql).bindparams(
        bindparam("start", type_=Flow.start_time.type),
        bindparam("end", type_=Flow.start_time.type),
    )


_TRAFFIC_WINDOW = "FROM flows WHERE start_time >= :start AND start_time < :end"
# t21 pushdown: the eight traffic dimensions each aggregate in SQL using
# ix_flows_traffic_cover.  A Python pass over 5M rows held the GIL/allocated
# conversation dictionaries and took ~141s; the same output via SQL takes
# ~58s on the synthetic 7M DB.  Ordering below preserves the prior Python
# contract: ties for the app/port Counters follow the old ORM scan
# (ix_flows_traffic_cover starts with start_time): earliest MIN(start_time),
# then the value, matches Counter first-encounter order.
_TRAFFIC_AGG_SQL = {
    "kpi": _traffic_bound_sql(
        "SELECT COUNT(*), COALESCE(SUM(bytes_total), 0), COALESCE(SUM(packets_total), 0) "
        + _TRAFFIC_WINDOW
    ),
    "protocol": _traffic_bound_sql(
        "SELECT COALESCE(NULLIF(protocol, ''), 'unknown') AS k, COALESCE(SUM(bytes_total), 0) AS b, COUNT(*) AS c "
        + _TRAFFIC_WINDOW + " GROUP BY 1 ORDER BY b DESC, k ASC LIMIT 10"
    ),
    "app": _traffic_bound_sql(
        "SELECT COALESCE(NULLIF(app_protocol, ''), 'unknown') AS k, COUNT(*) AS c "
        + _TRAFFIC_WINDOW + " GROUP BY 1 ORDER BY c DESC, MIN(start_time) ASC, k ASC LIMIT 10"
    ),
    "direction": _traffic_bound_sql(
        "SELECT COALESCE(NULLIF(direction, ''), 'unknown') AS k, COUNT(*) AS c, COALESCE(SUM(bytes_total), 0) AS b "
        + _TRAFFIC_WINDOW + " GROUP BY 1 ORDER BY c DESC, k ASC LIMIT 10"
    ),
    "ports": _traffic_bound_sql(
        "SELECT dst_port, COUNT(*) AS c " + _TRAFFIC_WINDOW
        + " AND dst_port IS NOT NULL GROUP BY dst_port ORDER BY c DESC, MIN(start_time) ASC, dst_port ASC LIMIT 10"
    ),
    "conversations": _traffic_bound_sql(
        "SELECT src_ip, dst_ip, dst_port, COALESCE(NULLIF(app_protocol, ''), 'unknown') AS app, "
        "COALESCE(SUM(bytes_total), 0) AS b, COALESCE(SUM(packets_total), 0) AS p, COUNT(*) AS c "
        + _TRAFFIC_WINDOW + " GROUP BY src_ip, dst_ip, dst_port, app "
        + "ORDER BY b DESC, src_ip ASC, dst_ip ASC, dst_port ASC, app ASC LIMIT 10"
    ),
    "assets": _traffic_bound_sql(
        # Output aliases must differ from inner bo/bi/fc: SQLite otherwise resolves
        # ORDER BY bo+bi to an arbitrary input row, not the SUM aggregates, which
        # silently returned the wrong top assets.
        "SELECT aid, COALESCE(SUM(bo), 0) AS bytes_out, COALESCE(SUM(bi), 0) AS bytes_in, COALESCE(SUM(fc), 0) AS flow_count FROM ("
        + "SELECT src_asset_id AS aid, bytes_total AS bo, 0 AS bi, 1 AS fc " + _TRAFFIC_WINDOW
        + " AND src_asset_id IS NOT NULL UNION ALL SELECT dst_asset_id AS aid, 0 AS bo, bytes_total AS bi, "
        + "CASE WHEN src_asset_id IS NULL OR src_asset_id != dst_asset_id THEN 1 ELSE 0 END AS fc "
        + _TRAFFIC_WINDOW + " AND dst_asset_id IS NOT NULL"
        # PostgreSQL only allows a bare output alias in ORDER BY, not inside an
        # expression, so repeat the aggregate expression instead of bytes_out+bytes_in.
        + ") GROUP BY aid ORDER BY COALESCE(SUM(bo), 0) + COALESCE(SUM(bi), 0) DESC, aid ASC LIMIT 10"
    ),
}
_TRAFFIC_TIMELINE_SQL = _traffic_bound_sql(
    "SELECT CAST((CAST(EXTRACT(EPOCH FROM start_time) AS BIGINT) - :start_epoch) / :bucket_step AS INTEGER) AS bucket, "
    "COALESCE(SUM(bytes_total), 0), COALESCE(SUM(packets_total), 0), COUNT(*) "
    + _TRAFFIC_WINDOW + " GROUP BY bucket ORDER BY bucket"
).bindparams(bindparam("start_epoch", type_=Integer), bindparam("bucket_step", type_=Integer))


def _snapshot_key(endpoint: str, params: dict[str, Any]) -> str:
    normalized = dict(params)
    if normalized.get("window") in WINDOW_SECONDS:
        normalized.pop("start", None)
        normalized.pop("end", None)
    return endpoint + ":" + json.dumps(normalized, sort_keys=True, default=str)


def _snapshot_eligible(db: Session, endpoint: str, params: dict[str, Any]) -> bool:
    """Only named >=24h windows on a large Flow table use the snapshot path."""
    if endpoint not in SNAPSHOT_ENDPOINTS or not long_snapshots.snapshot_enabled():
        return False
    window = params.get("window")
    if window not in WINDOW_SECONDS or window == REALTIME_WINDOW:
        return False
    if WINDOW_SECONDS[window] < long_snapshots.snapshot_min_window():
        return False
    try:
        max_id = db.scalar(select(func.max(Flow.id)))
    except Exception:
        try:
            db.rollback()
        except Exception:
            pass
        return False
    try:
        return int(max_id or 0) >= long_snapshots.snapshot_min_flows()
    except (TypeError, ValueError):
        return False


def _snapshot_placeholder(endpoint: str, win: dict[str, Any], params: dict[str, Any]) -> dict[str, Any]:
    """Well-formed, empty payload served while the first snapshot is building."""
    if endpoint == "traffic":
        payload: dict[str, Any] = {
            "kpi": {"flows": 0, "bytes": 0, "packets": 0, "avg_bytes_per_flow": 0.0},
            "timeline": [
                {"bucket": to_iso(b), "bytes": 0, "packets": 0, "flows": 0} for b in _buckets(win)
            ],
            "protocol_distribution": [],
            "app_protocol_distribution": [],
            "direction_distribution": [],
            "top_conversations": [],
            "top_assets": [],
            "top_ports": [],
            "degraded": True,
        }
    elif endpoint == "topology":
        include_probes = bool(params.get("include_probes", True))
        payload = {
            "nodes": [],
            "edges": [],
            "meta": {
                "max_nodes": int(params.get("limit") or DEFAULT_TOPOLOGY_NODES),
                "truncated": False,
                "scope": "assets+ip+probes" if include_probes else "assets+ip",
                "include_probes": include_probes,
                "node_count": 0,
                "edge_count": 0,
            },
            "degraded": True,
        }
    else:
        payload = {
            "points": [],
            "arcs": [],
            "countries": [],
            "internal_assets": {"with_location": 0, "total": 0},
            "degraded": True,
            "geo_source": "none",
            "geoip": {"available": False, "source": None, "version": None, "record_count": 0},
            "has_traffic": False,
            "has_public_traffic": False,
            "public_ip_count": 0,
            "unmatched_public": 0,
        }
    payload.update(_window_meta(win))
    payload["computing"] = True
    return payload


def _snapshot_build_window(win: dict[str, Any]) -> dict[str, Any]:
    """Resolve a named rolling window at build time, not request/closure time.

    A persisted snapshot must not refresh yesterday's [start, end): each
    rebuild anchors the named window to the moment that rebuild actually
    starts.  Realtime/custom windows keep their explicit boundaries.
    """
    name = win.get("window")
    if not win.get("realtime") and name in WINDOW_SECONDS:
        return resolve_window(name)
    return win


def _geo_is_degraded(geo_source: str, public_ips: int, unmatched_public: int) -> bool:
    matched_public = max(0, public_ips - unmatched_public)
    return geo_source == "none" or (public_ips > 0 and matched_public == 0)


def _snapshot_response(key: str, entry: dict[str, Any], rebuild: Any, endpoint: str) -> dict[str, Any]:
    """Decorate a stored payload with its real age/freshness budget."""
    now = time.time()
    computed_at = float(entry.get("computed_at") or 0.0)
    age = max(0.0, now - computed_at)
    duration_ms = max(0.0, float(entry.get("duration_ms") or 0.0))
    fresh_for = long_snapshots.freshness_for(key, duration_ms / 1000.0)
    payload = copy.deepcopy(entry["payload"])
    payload["snapshot_age_ms"] = int(age * 1000)
    payload["build_duration_ms"] = int(round(duration_ms))
    payload["fresh_for_ms"] = int(round(fresh_for * 1000))
    if fresh_for <= 0 or age > fresh_for:
        payload["snapshot_stale"] = True
        long_snapshots.request_refresh(key, rebuild, endpoint=endpoint)
    else:
        payload.pop("snapshot_stale", None)
    # Even a fresh hit registers the refresher: the scheduler then starts the
    # next build before this entry's freshness budget expires.
    long_snapshots.register_refresh(
        key, rebuild, endpoint=endpoint, computed_at=computed_at, duration_ms=duration_ms
    )
    return payload


def _cached_long(endpoint: str, params: dict[str, Any], rebuild: Any, placeholder: Any) -> Any:
    """Serve the latest long-window snapshot; refresh it in the background.

    * fresh snapshot -> return it immediately;
    * stale snapshot -> return it (snapshot_stale: true) and start one
      background rebuild;
    * no snapshot yet -> start the rebuild, wait at most
      NDR_DASHBOARD_SNAPSHOT_WAIT seconds for it and otherwise return the
      degraded computing placeholder.
    """
    key = _snapshot_key(endpoint, params)
    entry = long_snapshots.load(key)
    if entry is not None:
        return _snapshot_response(key, entry, rebuild, endpoint)
    event = long_snapshots.request_refresh(key, rebuild, endpoint=endpoint)
    long_snapshots.register_refresh(key, rebuild, endpoint=endpoint)
    if event is not None:
        event.wait(timeout=long_snapshots.snapshot_wait())
    entry = long_snapshots.load(key)
    if entry is not None:
        return _snapshot_response(key, entry, rebuild, endpoint)
    return placeholder()


def _cached(
    db: Session,
    endpoint: str,
    params: dict[str, Any],
    builder: Any,
    *,
    realtime: bool = False,
    rebuild: Any = None,
    placeholder: Any = None,
) -> Any:
    if realtime:
        # Realtime snapshots must always be fresh: bypass the TTL cache entirely,
        # but still coalesce concurrent identical realtime rebuilds.
        # Normalize rolling boundaries, but keep every endpoint-specific option
        # (limit, include_probes, incident filters, ...) so callers never share
        # a builder result computed for different parameters.
        rt_key = "rt:" + _cache_key(endpoint, params, "realtime")
        return _singleflight(rt_key, builder)
    ttl = cache_ttl()
    if ttl <= 0:
        return builder()
    if rebuild is not None and placeholder is not None and _snapshot_eligible(db, endpoint, params):
        # Long-window snapshot path (t17): serve the persisted snapshot now,
        # rebuild in a background thread.  Any failure falls back to the
        # synchronous builder below so the endpoint contract never changes.
        try:
            return _cached_long(endpoint, params, rebuild, placeholder)
        except Exception:
            logger.exception("long-window snapshot path failed; falling back to synchronous build")
    try:
        stamp = _db_stamp(db)
    except Exception:
        return builder()
    key = _cache_key(endpoint, params, stamp)
    now = time.monotonic()
    with _CACHE_LOCK:
        hit = _CACHE.get(key)
        if hit is not None and hit[0] > now:
            return copy.deepcopy(hit[1])
    # Optional shared L2 snapshot cache (Redis, NDR_CACHE_BACKEND=redis).
    # Default backend is memory -> get() returns None immediately. Any Redis
    # problem is fail-open: fall through to the local build exactly as before.
    shared = cache_store.get(key)
    if shared is not None:
        _remember_local(key, shared, ttl)
        return copy.deepcopy(shared)
    value = _singleflight("cache:" + key, builder)
    _remember_local(key, value, ttl)
    if ttl > 0:
        cache_store.set(key, value, ttl)
    return value


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------
def _f(value: Any, digits: int = 2) -> float:
    try:
        return round(float(value or 0.0), digits)
    except (TypeError, ValueError):
        return 0.0


def _max_severity(values: Any) -> str | None:
    best: str | None = None
    best_rank = -1
    for v in values:
        if not v:
            continue
        rank = SEVERITY_RANK.get(str(v).lower(), -1)
        if rank > best_rank:
            best_rank = rank
            best = str(v).lower()
    return best


_INTERNAL_NETWORKS = tuple(
    ipaddress.ip_network(cidr)
    for cidr in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "fc00::/7",
        "fe80::/10",
    )
)


def _is_internal_ip(ip: str | None, asset_is_internal: bool | None = None) -> bool:
    if asset_is_internal is not None:
        return bool(asset_is_internal)
    if not ip:
        return False
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if addr.is_multicast or addr.is_unspecified:
        return True
    return any(addr.version == net.version and addr in net for net in _INTERNAL_NETWORKS)


def _recent_alerts(
    db: Session, limit: int = RECENT_LIMIT, win: dict[str, Any] | None = None
) -> list[dict[str, Any]]:
    stmt = select(Alert)
    if win is not None:
        stmt = stmt.where(Alert.first_seen >= win["start"], Alert.first_seen < win["end"])
    rows = db.scalars(stmt.order_by(Alert.last_seen.desc(), Alert.id.desc()).limit(limit)).all()
    return [alert_to_dict(r, include_evidence=False) for r in rows]


def _recent_incidents(
    db: Session, limit: int = RECENT_LIMIT, win: dict[str, Any] | None = None
) -> list[dict[str, Any]]:
    stmt = select(Incident)
    if win is not None:
        stmt = stmt.where(Incident.first_seen >= win["start"], Incident.first_seen < win["end"])
    rows = db.scalars(stmt.order_by(Incident.last_seen.desc(), Incident.id.desc()).limit(limit)).all()
    return [incident_summary(r) for r in rows]


def _probe_counts(db: Session) -> tuple[int, int]:
    rows = db.execute(
        select(ProbeNode.enabled, ProbeNode.status).where(ProbeNode.enabled.is_(True))
    ).all()
    total = len(rows)
    online = sum(1 for r in rows if r.status == "online")
    return online, total


def _health(db: Session) -> dict[str, Any]:
    components: dict[str, Any] = {}
    db_ok = True
    try:
        db.execute(select(1))
    except Exception:
        db_ok = False
        try:
            db.rollback()
        except Exception:
            pass
    components["database"] = "ok" if db_ok else "error"
    components["capture"] = "ok"
    try:
        from app.core import scheduler

        components["scheduler"] = "running" if scheduler.is_running() else "stopped"
    except Exception:
        components["scheduler"] = "unknown"
    try:
        from app.core import ws_manager

        components["websocket"] = "ok"
        components["ws_connections"] = int(ws_manager.connection_count)
    except Exception:
        components["websocket"] = "unknown"
    online, total = _probe_counts(db)
    components["probes"] = {"online": online, "total": total}
    status = "ok" if (db_ok and components["scheduler"] in ("running", "unknown")) else "degraded"
    return {"status": status, "components": components}


def _alert_rows(db: Session, win: dict[str, Any]) -> list[Any]:
    return db.execute(
        select(
            Alert.id,
            Alert.severity,
            Alert.status,
            Alert.source,
            Alert.engine,
            Alert.alert_type,
            Alert.src_ip,
            Alert.dst_ip,
            Alert.kill_chain_phase,
            Alert.mitre_tactic,
            Alert.mitre_technique,
            Alert.first_seen,
            Alert.resolved_at,
            Alert.false_positive,
        ).where(Alert.first_seen >= win["start"], Alert.first_seen < win["end"])
    ).all()


def _severity_distribution(alert_rows: list[Any]) -> list[dict[str, Any]]:
    counts = Counter((r.severity or "info") for r in alert_rows)
    return [{"severity": s, "count": int(counts.get(s, 0))} for s in ALL_SEVERITIES]


# ---------------------------------------------------------------------------
# Overview
# ---------------------------------------------------------------------------
def overview(db: Session, *, window: str | None = None, start: str | None = None, end: str | None = None) -> dict[str, Any]:
    win = resolve_window(window, start, end)
    params = {"window": win["window"], "start": win["start_iso"], "end": win["end_iso"]}

    def build() -> dict[str, Any]:
        start_dt, end_dt = win["start"], win["end"]
        # Aggregate in SQL instead of materialising every alert row. The grouped
        # result is bounded by distinct dimension tuples, not by event volume.
        alert_groups = db.execute(
            select(
                Alert.severity, Alert.status, Alert.source, Alert.engine, Alert.alert_type,
                func.count(),
                # Tie-break equal-count rankings by first event, matching the
                # original ordered raw scan without materialising alert rows.
                func.min(Alert.first_seen), func.min(Alert.id),
            )
            .where(Alert.first_seen >= start_dt, Alert.first_seen < end_dt)
            .group_by(Alert.severity, Alert.status, Alert.source, Alert.engine, Alert.alert_type)
        ).all()
        alerts_total = 0
        alerts_open = 0
        alerts_critical = 0
        alerts_high = 0
        severity_counts: Counter[str] = Counter()
        src_counts: Counter[str] = Counter()
        type_counts: Counter[tuple[str, str]] = Counter()
        src_first: dict[str, tuple[str, int]] = {}
        type_first: dict[tuple[str, str], tuple[str, int]] = {}
        for severity, status, source, engine, alert_type, count, first_seen, first_id in alert_groups:
            c = int(count or 0)
            alerts_total += c
            if status in OPEN_ALERT_STATUSES:
                alerts_open += c
            if severity == "critical":
                alerts_critical += c
            if severity == "high":
                alerts_high += c
            severity_counts[severity or "info"] += c
            source_key = source or "unknown"
            type_key = (alert_type or "unknown", engine or "unknown")
            first_key = (first_seen.isoformat() if first_seen is not None else "", int(first_id or 0))
            src_counts[source_key] += c
            if source_key not in src_first or first_key < src_first[source_key]:
                src_first[source_key] = first_key
            type_counts[type_key] += c
            if type_key not in type_first or first_key < type_first[type_key]:
                type_first[type_key] = first_key

        conv = db.execute(
            select(
                func.count(Flow.id),
                func.coalesce(func.sum(Flow.bytes_total), 0),
                func.coalesce(func.sum(Flow.packets_total), 0),
            ).where(Flow.start_time >= start_dt, Flow.start_time < end_dt)
        ).one()
        flows_total = int(conv[0] or 0)
        bytes_total = int(conv[1] or 0)
        packets_total = int(conv[2] or 0)

        asset_rows = db.execute(
            select(Asset.risk_level, Asset.status).where(Asset.status != "merged")
        ).all()
        assets_total = len(asset_rows)
        assets_at_risk = sum(1 for r in asset_rows if r.risk_level in ("high", "critical"))

        online, total = _probe_counts(db)
        ioc_active_rows = db.execute(
            select(func.count(), func.coalesce(func.sum(Ioc.hit_count), 0)).where(Ioc.is_active.is_(True))
        ).one()
        iocs_active = int(ioc_active_rows[0] or 0)
        iocs_hits = int(ioc_active_rows[1] or 0)

        files_malicious = int(
            db.scalar(
                select(func.count())
                .select_from(RecoveredFile)
                .where(
                    RecoveredFile.first_seen >= start_dt,
                    RecoveredFile.first_seen < end_dt,
                    RecoveredFile.av_verdict.in_(("malicious", "infected")),
                )
            )
            or 0
        )

        buckets = _buckets(win)
        n = len(buckets)
        alerts_per = [0] * n
        incidents_per = [0] * n
        alert_timeline = _timeline_counts(db, Alert.first_seen, win, n)
        if alert_timeline is None:
            for ts in db.scalars(select(Alert.first_seen).where(Alert.first_seen >= start_dt, Alert.first_seen < end_dt)):
                idx = _bucket_index(ts, win, n)
                if idx is not None:
                    alerts_per[idx] += 1
        else:
            alerts_per = alert_timeline
        incident_timeline = _timeline_counts(
            db, Incident.first_seen, win, n,
            Incident.last_seen >= start_dt, Incident.last_seen < end_dt,
        )
        if incident_timeline is None:
            for ts in db.scalars(select(Incident.first_seen).where(Incident.last_seen >= start_dt, Incident.last_seen < end_dt)):
                idx = _bucket_index(ts, win, n)
                if idx is not None:
                    incidents_per[idx] += 1
        else:
            incidents_per = incident_timeline
        inc_groups = db.execute(
            select(Incident.status, func.count()).where(
                Incident.last_seen >= start_dt, Incident.last_seen < end_dt
            ).group_by(Incident.status)
        ).all()
        inc_counts = Counter({status: int(count or 0) for status, count in inc_groups})
        trends = [
            {"bucket": to_iso(buckets[i]), "alerts": alerts_per[i], "incidents": incidents_per[i]}
            for i in range(n)
        ]

        top_sources = [
            {"source": s, "count": c}
            for s, c in sorted(src_counts.items(), key=lambda kv: (-kv[1], src_first[kv[0]]))[:10]
        ]
        top_alert_types = [
            {"alert_type": t, "count": c, "engine": e}
            for (t, e), c in sorted(type_counts.items(), key=lambda kv: (-kv[1], type_first[kv[0]]))[:10]
        ]

        risky_assets = db.execute(
            select(Asset.id, Asset.ip, Asset.hostname, Asset.risk_score, Asset.risk_level, Asset.alert_count)
            .where(Asset.status != "merged")
            .order_by(Asset.risk_score.desc(), Asset.id.asc())
            .limit(10)
        ).all()
        top_risky_assets = [
            {
                "id": r.id,
                "ip": r.ip,
                "hostname": r.hostname,
                "risk_score": _f(r.risk_score, 1),
                "risk_level": r.risk_level,
                "alert_count": int(r.alert_count or 0),
            }
            for r in risky_assets
        ]

        incidents_active = sum(c for s, c in inc_counts.items() if s in ACTIVE_INCIDENT_STATUSES)
        incidents_new = int(inc_counts.get("open", 0))
        result = {
            "kpi": {
                "alerts_total": alerts_total,
                "alerts_open": alerts_open,
                "alerts_critical": alerts_critical,
                "alerts_high": alerts_high,
                "incidents_active": incidents_active,
                "incidents_new": incidents_new,
                "flows_total": flows_total,
                "bytes_total": bytes_total,
                "packets_total": packets_total,
                "assets_total": assets_total,
                "assets_at_risk": assets_at_risk,
                "probes_online": online,
                "probes_total": total,
                "iocs_active": iocs_active,
                "iocs_hits": iocs_hits,
                "files_malicious": files_malicious,
            },
            "trends": trends,
            "severity_distribution": [
                {"severity": s, "count": int(severity_counts.get(s, 0))} for s in ALL_SEVERITIES
            ],
            "top_sources": top_sources,
            "top_alert_types": top_alert_types,
            "recent_alerts": _recent_alerts(db, win=win),
            "recent_incidents": _recent_incidents(db, win=win),
            "top_risky_assets": top_risky_assets,
            "health": _health(db),
            "degraded": False,
        }
        result.update(_window_meta(win))
        return result

    return _cached(db, "overview", params, build, realtime=bool(win.get("realtime")))


# ---------------------------------------------------------------------------
# Traffic
# ---------------------------------------------------------------------------
def _traffic_pushdown(dbs: Session, win: dict[str, Any], start_dt: Any, end_dt: Any) -> dict[str, Any] | None:
    """Aggregate all traffic dimensions in SQL on ix_flows_traffic_cover (t21).

    Returns None for unsupported dialects so the portable streaming Python builder
    stays the fallback.  The caller catches OperationalError (for example an
    older DB without the index) and rolls back to that same fallback.
    """
    if dbs.get_bind() is None or dbs.get_bind().dialect.name not in ("postgresql", "postgres"):
        return None
    bounds = {"start": start_dt, "end": end_dt}
    buckets = _buckets(win)
    n = len(buckets)
    flows_n, total_bytes, total_packets = dbs.execute(_TRAFFIC_AGG_SQL["kpi"], bounds).one()
    flows_n = int(flows_n or 0)
    total_bytes = int(total_bytes or 0)
    total_packets = int(total_packets or 0)
    protocol_distribution = [
        {"protocol": k, "bytes": int(b or 0), "flows": int(c or 0)}
        for k, b, c in dbs.execute(_TRAFFIC_AGG_SQL["protocol"], bounds).all()
    ]
    app_protocol_distribution = [
        {"app_protocol": k, "flows": int(c or 0)}
        for k, c in dbs.execute(_TRAFFIC_AGG_SQL["app"], bounds).all()
    ]
    direction_distribution = [
        {"direction": k, "flows": int(c or 0), "bytes": int(b or 0)}
        for k, c, b in dbs.execute(_TRAFFIC_AGG_SQL["direction"], bounds).all()
    ]
    top_ports = [
        {"port": int(port), "flows": int(c or 0)}
        for port, c in dbs.execute(_TRAFFIC_AGG_SQL["ports"], bounds).all()
    ]
    top_conversations = [
        {"src_ip": src, "dst_ip": dst, "dst_port": port, "app_protocol": app,
         "bytes": int(b or 0), "packets": int(p or 0), "flows": int(c or 0)}
        for src, dst, port, app, b, p, c in dbs.execute(_TRAFFIC_AGG_SQL["conversations"], bounds).all()
    ]
    bucket_bytes = [0] * n
    bucket_packets = [0] * n
    bucket_flows = [0] * n
    timeline_rows = dbs.execute(_TRAFFIC_TIMELINE_SQL, {
        **bounds, "start_epoch": int(win["start"].timestamp()), "bucket_step": int(win["step"]),
    }).all()
    for idx, b, p, c in timeline_rows:
        i = int(idx)
        if 0 <= i < n:
            bucket_bytes[i] = int(b or 0)
            bucket_packets[i] = int(p or 0)
            bucket_flows[i] = int(c or 0)
    timeline = [
        {"bucket": to_iso(buckets[i]), "bytes": bucket_bytes[i], "packets": bucket_packets[i], "flows": bucket_flows[i]}
        for i in range(n)
    ]
    asset_ranks = dbs.execute(_TRAFFIC_AGG_SQL["assets"], bounds).all()
    asset_ids = [int(aid) for aid, _bo, _bi, _fc in asset_ranks]
    asset_rows: dict[int, Any] = {}
    if asset_ids:
        asset_rows = {int(r.id): r for r in dbs.execute(
            select(Asset.id, Asset.ip, Asset.hostname).where(Asset.id.in_(asset_ids))
        ).all()}
    top_assets = []
    for aid, bo, bi, fc in asset_ranks:
        asset = asset_rows.get(int(aid))
        top_assets.append({
            "asset_id": int(aid), "ip": asset.ip if asset is not None else None,
            "hostname": asset.hostname if asset is not None else None,
            "bytes_out": int(bo or 0), "bytes_in": int(bi or 0), "flows": int(fc or 0),
        })
    result: dict[str, Any] = {
        "kpi": {
            "flows": flows_n, "bytes": total_bytes, "packets": total_packets,
            "avg_bytes_per_flow": _f(total_bytes / flows_n, 1) if flows_n else 0.0,
        },
        "timeline": timeline,
        "protocol_distribution": protocol_distribution,
        "app_protocol_distribution": app_protocol_distribution,
        "direction_distribution": direction_distribution,
        "top_conversations": top_conversations,
        "top_assets": top_assets,
        "top_ports": top_ports,
        "degraded": False,
    }
    result.update(_window_meta(win))
    return result


def traffic(db: Session, *, window: str | None = None, start: str | None = None, end: str | None = None) -> dict[str, Any]:
    win = resolve_window(window, start, end)
    params = {"window": win["window"], "start": win["start_iso"], "end": win["end_iso"]}

    def build(session: Session | None = None) -> dict[str, Any]:
        dbs = session if session is not None else db
        build_win = _snapshot_build_window(win)
        start_dt, end_dt = build_win["start"], build_win["end"]
        flow_window = (Flow.start_time >= start_dt, Flow.start_time < end_dt)
        # t21: SQL aggregates eight dimensions on ix_flows_traffic_cover
        # (~58s for 5M rows) instead of pulling every row into Python (~141s).
        # The single streaming pass below is still the fallback for other
        # dialects and for older databases missing the covering index.
        if dbs.get_bind() is not None and dbs.get_bind().dialect.name in ("postgresql", "postgres"):
            try:
                pushed = _traffic_pushdown(dbs, build_win, start_dt, end_dt)
                if pushed is not None:
                    return pushed
            except OperationalError:
                dbs.rollback()
        if session is not None:
            # Background snapshot rebuild (t17): sequential scan beats the
            # start_time index on large named windows (see _TRAFFIC_FLOW_SQL).
            rows = dbs.execute(_TRAFFIC_FLOW_SQL, {"start": start_dt, "end": end_dt})
        else:
            rows = dbs.execute(
                select(
                    Flow.id,
                    Flow.src_ip,
                    Flow.dst_ip,
                    Flow.dst_port,
                    Flow.protocol,
                    Flow.app_protocol,
                    Flow.direction,
                    Flow.bytes_total,
                    Flow.packets_total,
                    Flow.start_time,
                    Flow.src_asset_id,
                    Flow.dst_asset_id,
                ).where(*flow_window)
            )
        flows_n = 0
        total_bytes = 0
        total_packets = 0
        proto_acc: dict[str, list[int]] = defaultdict(lambda: [0, 0])
        app_acc: Counter = Counter()
        dir_acc: dict[str, list[int]] = defaultdict(lambda: [0, 0])
        conv_acc: dict[tuple, list[int]] = defaultdict(lambda: [0, 0, 0])
        port_acc: Counter = Counter()
        asset_acc: dict[int, list[int]] = defaultdict(lambda: [0, 0, 0])

        buckets = _buckets(build_win)
        n = len(buckets)
        bucket_bytes = [0] * n
        bucket_packets = [0] * n
        bucket_flows = [0] * n
        for r in rows:
            flows_n += 1
            b = int(r.bytes_total or 0)
            p = int(r.packets_total or 0)
            total_bytes += b
            total_packets += p
            proto = r.protocol or "unknown"
            proto_acc[proto][0] += b
            proto_acc[proto][1] += 1
            app_acc[r.app_protocol or "unknown"] += 1
            direction = r.direction or "unknown"
            dir_acc[direction][0] += 1
            dir_acc[direction][1] += b
            conv_key = (r.src_ip, r.dst_ip, r.dst_port, r.app_protocol or "unknown")
            conv_acc[conv_key][0] += b
            conv_acc[conv_key][1] += p
            conv_acc[conv_key][2] += 1
            if r.dst_port is not None:
                port_acc[int(r.dst_port)] += 1
            seen_assets = {a for a in (r.src_asset_id, r.dst_asset_id) if a is not None}
            if r.src_asset_id is not None:
                asset_acc[r.src_asset_id][0] += b
            if r.dst_asset_id is not None:
                asset_acc[r.dst_asset_id][1] += b
            for aid in seen_assets:
                asset_acc[aid][2] += 1
            row_started = r.start_time
            if isinstance(row_started, str):
                row_started = datetime.fromisoformat(row_started)
            idx = _bucket_index(row_started, build_win, n)
            if idx is not None:
                bucket_bytes[idx] += b
                bucket_packets[idx] += p
                bucket_flows[idx] += 1

        timeline = [
            {"bucket": to_iso(buckets[i]), "bytes": bucket_bytes[i], "packets": bucket_packets[i], "flows": bucket_flows[i]}
            for i in range(n)
        ]
        protocol_distribution = [
            {"protocol": k, "bytes": v[0], "flows": v[1]}
            for k, v in sorted(proto_acc.items(), key=lambda kv: (-kv[1][0], kv[0]))[:10]
        ]
        app_protocol_distribution = [
            {"app_protocol": k, "flows": v} for k, v in app_acc.most_common(10)
        ]
        direction_distribution = [
            {"direction": k, "flows": v[0], "bytes": v[1]}
            for k, v in sorted(dir_acc.items(), key=lambda kv: (-kv[1][0], kv[0]))
        ]
        top_conversations = [
            {
                "src_ip": k[0],
                "dst_ip": k[1],
                "dst_port": k[2],
                "app_protocol": k[3],
                "bytes": v[0],
                "packets": v[1],
                "flows": v[2],
            }
            for k, v in sorted(conv_acc.items(), key=lambda kv: (-kv[1][0], str(kv[0])))[:10]
        ]
        top_ports = [
            {"port": port, "flows": c} for port, c in port_acc.most_common(10)
        ]
        top_assets: list[dict[str, Any]] = []
        if asset_acc:
            asset_rows = {
                r.id: r
                for r in dbs.execute(
                    select(Asset.id, Asset.ip, Asset.hostname).where(Asset.id.in_(list(asset_acc.keys())))
                ).all()
            }
            ordered = sorted(
                asset_acc.items(), key=lambda kv: (-(kv[1][0] + kv[1][1]), kv[0])
            )[:10]
            for aid, v in ordered:
                asset = asset_rows.get(aid)
                top_assets.append(
                    {
                        "asset_id": aid,
                        "ip": asset.ip if asset is not None else None,
                        "hostname": asset.hostname if asset is not None else None,
                        "bytes_out": v[0],
                        "bytes_in": v[1],
                        "flows": v[2],
                    }
                )
        result = {
            "kpi": {
                "flows": flows_n,
                "bytes": total_bytes,
                "packets": total_packets,
                "avg_bytes_per_flow": _f(total_bytes / flows_n, 1) if flows_n else 0.0,
            },
            "timeline": timeline,
            "protocol_distribution": protocol_distribution,
            "app_protocol_distribution": app_protocol_distribution,
            "direction_distribution": direction_distribution,
            "top_conversations": top_conversations,
            "top_assets": top_assets,
            "top_ports": top_ports,
            "degraded": False,
        }
        result.update(_window_meta(build_win))
        return result

    return _cached(
        db,
        "traffic",
        params,
        build,
        realtime=bool(win.get("realtime")),
        rebuild=build,
        placeholder=lambda: _snapshot_placeholder("traffic", win, params),
    )

# ---------------------------------------------------------------------------
# Threats
# ---------------------------------------------------------------------------
def threats(db: Session, *, window: str | None = None, start: str | None = None, end: str | None = None) -> dict[str, Any]:
    win = resolve_window(window, start, end)
    params = {"window": win["window"], "start": win["start_iso"], "end": win["end_iso"]}

    def build() -> dict[str, Any]:
        start_dt, end_dt = win["start"], win["end"]
        now_dt = utcnow()
        alert_rows = _alert_rows(db, win)
        alerts_total = len(alert_rows)
        alerts_open = sum(1 for r in alert_rows if r.status in OPEN_ALERT_STATUSES)
        alerts_critical = sum(1 for r in alert_rows if r.severity == "critical")
        alerts_high = sum(1 for r in alert_rows if r.severity == "high")
        fp_count = sum(
            1
            for r in alert_rows
            if r.false_positive or r.status == "false_positive"
        )
        resolved_durations = [
            (ensure_utc(r.resolved_at) - ensure_utc(r.first_seen)).total_seconds()
            for r in alert_rows
            if r.resolved_at is not None and r.first_seen is not None and r.status == "resolved"
        ]
        mttr = _f(sum(resolved_durations) / len(resolved_durations), 1) if resolved_durations else None

        new_24h = int(
            db.scalar(
                select(func.count())
                .select_from(Alert)
                .where(Alert.first_seen >= now_dt - timedelta(hours=24), Alert.first_seen <= now_dt)
            )
            or 0
        )
        inc_rows = db.execute(
            select(Incident.last_seen, Incident.status).where(
                Incident.last_seen >= start_dt, Incident.last_seen < end_dt
            )
        ).all()
        active_incidents = sum(1 for r in inc_rows if r.status in ACTIVE_INCIDENT_STATUSES)
        ioc_hits = int(
            db.scalar(
                select(func.coalesce(func.sum(Ioc.hit_count), 0)).where(Ioc.is_active.is_(True))
            )
            or 0
        )

        buckets = _buckets(win)
        n = len(buckets)
        tl_count = [0] * n
        tl_crit = [0] * n
        tl_high = [0] * n
        for r in alert_rows:
            idx = _bucket_index(r.first_seen, win, n)
            if idx is None:
                continue
            tl_count[idx] += 1
            if r.severity == "critical":
                tl_crit[idx] += 1
            elif r.severity == "high":
                tl_high[idx] += 1
        timeline = [
            {"bucket": to_iso(buckets[i]), "count": tl_count[i], "critical": tl_crit[i], "high": tl_high[i]}
            for i in range(n)
        ]

        # distributions
        source_counts = Counter((r.source or "unknown") for r in alert_rows)
        source_distribution = [{"source": s, "count": c} for s, c in source_counts.most_common()]
        engine_counts = Counter((r.engine or "unknown") for r in alert_rows)
        engine_distribution = [{"engine": s, "count": c} for s, c in engine_counts.most_common()]

        type_acc: dict[str, list[Any]] = {}
        for r in alert_rows:
            key = r.alert_type or "unknown"
            entry = type_acc.setdefault(key, [0, None])
            entry[0] += 1
            entry[1] = _max_severity([entry[1], r.severity])
        attack_type_top = [
            {"attack_type": k, "count": v[0], "severity": v[1]}
            for k, v in sorted(type_acc.items(), key=lambda kv: (-kv[1][0], kv[0]))[:10]
        ]

        mitre_acc: Counter = Counter()
        for r in alert_rows:
            if r.mitre_tactic:
                mitre_acc[(r.mitre_tactic, r.mitre_technique or None)] += 1
        mitre_distribution = [
            {"tactic": k[0], "technique": k[1], "count": c} for k, c in mitre_acc.most_common(20)
        ]

        phase_acc = Counter(r.kill_chain_phase for r in alert_rows if r.kill_chain_phase)
        kill_chain_distribution = [
            {"phase": p, "count": c} for p, c in phase_acc.most_common()
        ]

        src_acc: dict[str, list[Any]] = {}
        dst_acc: dict[str, list[Any]] = {}
        for r in alert_rows:
            if r.src_ip:
                entry = src_acc.setdefault(r.src_ip, [0, None])
                entry[0] += 1
                entry[1] = _max_severity([entry[1], r.severity])
            if r.dst_ip:
                entry = dst_acc.setdefault(r.dst_ip, [0, None])
                entry[0] += 1
                entry[1] = _max_severity([entry[1], r.severity])
        top_attackers = [
            {"ip": ip, "count": v[0], "max_severity": v[1]}
            for ip, v in sorted(src_acc.items(), key=lambda kv: (-kv[1][0], kv[0]))[:10]
        ]
        target_items = sorted(dst_acc.items(), key=lambda kv: (-kv[1][0], kv[0]))[:10]
        asset_map: dict[str, Asset] = {}
        if target_items:
            for a in db.scalars(select(Asset).where(Asset.ip.in_([ip for ip, _ in target_items]))).all():
                asset_map[a.ip] = a
        top_targets = []
        for ip, v in target_items:
            a = asset_map.get(ip)
            top_targets.append(
                {
                    "ip": ip,
                    "asset_id": a.id if a is not None else None,
                    "count": v[0],
                    "hostname": a.hostname if a is not None else None,
                    "max_severity": v[1],
                }
            )

        result = {
            "kpi": {
                "alerts_total": alerts_total,
                "alerts_open": alerts_open,
                "alerts_critical": alerts_critical,
                "alerts_high": alerts_high,
                "new_24h": new_24h,
                "false_positive_rate": _f(fp_count / alerts_total, 4) if alerts_total else 0.0,
                "mttr_seconds": mttr,
                "active_incidents": active_incidents,
                "ioc_hits": ioc_hits,
            },
            "timeline": timeline,
            "severity_distribution": _severity_distribution(alert_rows),
            "source_distribution": source_distribution,
            "engine_distribution": engine_distribution,
            "attack_type_top": attack_type_top,
            "mitre_distribution": mitre_distribution,
            "kill_chain_distribution": kill_chain_distribution,
            "top_attackers": top_attackers,
            "top_targets": top_targets,
            "recent_alerts": _recent_alerts(db, win=win),
            "recent_incidents": _recent_incidents(db, win=win),
            "degraded": False,
        }
        result.update(_window_meta(win))
        return result

    return _cached(db, "threats", params, build, realtime=bool(win.get("realtime")))


# ---------------------------------------------------------------------------
# Topology
# ---------------------------------------------------------------------------
def topology(
    db: Session,
    *,
    window: str | None = None,
    start: str | None = None,
    end: str | None = None,
    limit: int = DEFAULT_TOPOLOGY_NODES,
    include_probes: bool = True,
) -> dict[str, Any]:
    win = resolve_window(window, start, end)
    try:
        limit_i = int(limit)
    except (TypeError, ValueError):
        limit_i = DEFAULT_TOPOLOGY_NODES
    limit_i = max(1, min(MAX_TOPOLOGY_NODES, limit_i))
    params = {
        "window": win["window"],
        "start": win["start_iso"],
        "end": win["end_iso"],
        "limit": limit_i,
        "include_probes": bool(include_probes),
    }

    def build(session: Session | None = None) -> dict[str, Any]:
        dbs = session if session is not None else db
        build_win = _snapshot_build_window(win)
        start_dt, end_dt = build_win["start"], build_win["end"]
        # Group protocol/app/direction in SQL. For each (src,dst) pair we only
        # need sums plus small label histograms, not every raw flow record.
        grouped_stmt = (
            select(
                Flow.src_ip,
                Flow.dst_ip,
                Flow.protocol, Flow.app_protocol, Flow.direction,
                func.coalesce(func.sum(Flow.bytes_total), 0),
                func.coalesce(func.sum(Flow.packets_total), 0),
                func.count(Flow.id),
                func.coalesce(func.sum(Flow.alert_count), 0),
                func.min(Flow.start_time), func.min(Flow.id),
            ).where(Flow.start_time >= start_dt, Flow.start_time < end_dt)
            .group_by(Flow.src_ip, Flow.dst_ip, Flow.protocol, Flow.app_protocol, Flow.direction)
        )
        try:
            # Covering index forced (t17): see _TOPOLOGY_FLOW_SQL.
            grouped = dbs.execute(_TOPOLOGY_FLOW_SQL, {"start": start_dt, "end": end_dt}).all()
        except OperationalError:
            # Older database without the covering index: plain ORM statement.
            dbs.rollback()
            grouped = dbs.execute(grouped_stmt).all()
        # t27: two lean passes over the grouped rows.  The former single pass
        # kept Counters/first-event maps for every observed IP pair (hundreds of
        # thousands on the production host, >1GB Python heap) even though only
        # pairs between the top N nodes can appear in the response.  Rank nodes
        # first, then aggregate label histograms for the kept pairs only.
        ip_bytes: dict[str, int] = defaultdict(int)
        ip_flows: dict[str, int] = defaultdict(int)
        for src_ip, dst_ip, _protocol, _app, _direction, b, _p, flow_count, _al, _fs, _fid in grouped:
            if not src_ip or not dst_ip:
                continue
            b = int(b or 0)
            fc = int(flow_count or 0)
            ip_bytes[src_ip] += b
            ip_bytes[dst_ip] += b
            ip_flows[src_ip] += fc
            ip_flows[dst_ip] += fc

        asset_rows = dbs.execute(
            select(
                Asset.id, Asset.ip, Asset.hostname, Asset.device_type,
                Asset.risk_score, Asset.risk_level, Asset.alert_count,
                Asset.status, Asset.importance, Asset.is_internal,
            ).where(Asset.status != "merged")
        ).all()
        asset_by_ip: dict[str, Any] = {}
        for a in asset_rows:
            if a.ip:
                asset_by_ip[a.ip] = a

        ip_alert_count: dict[str, int] = defaultdict(int)
        ip_max_sev: dict[str, str | None] = {}
        pair_sev: dict[tuple[str, str], str | None] = {}
        for src_ip, dst_ip, severity, count in dbs.execute(
            select(Alert.src_ip, Alert.dst_ip, Alert.severity, func.count(Alert.id)).where(
                Alert.first_seen >= start_dt, Alert.first_seen < end_dt
            ).group_by(Alert.src_ip, Alert.dst_ip, Alert.severity)
        ).all():
            cnt = int(count or 0)
            for ip in (src_ip, dst_ip):
                if ip:
                    ip_alert_count[ip] += cnt
                    ip_max_sev[ip] = _max_severity([ip_max_sev.get(ip), severity])
            if src_ip and dst_ip:
                key = (src_ip, dst_ip)
                pair_sev[key] = _max_severity([pair_sev.get(key), severity])

        def node_id_for(ip: str) -> str:
            asset = asset_by_ip.get(ip)
            return f"asset:{asset.id}" if asset is not None else f"ip:{ip}"

        candidates: list[dict[str, Any]] = []
        for ip, b in ip_bytes.items():
            asset = asset_by_ip.get(ip)
            if asset is not None:
                node = {
                    "id": f"asset:{asset.id}",
                    "kind": "asset",
                    "label": asset.hostname or asset.ip or ip,
                    "ip": asset.ip or ip,
                    "hostname": asset.hostname,
                    "device_type": asset.device_type,
                    "risk_score": _f(asset.risk_score, 1),
                    "risk_level": asset.risk_level,
                    "alert_count": int(ip_alert_count.get(ip, asset.alert_count or 0)),
                    "status": asset.status,
                    "importance": asset.importance,
                    "is_internal": bool(asset.is_internal),
                    "href": f"/assets/{asset.id}",
                }
            else:
                node = {
                    "id": f"ip:{ip}",
                    "kind": "ip",
                    "label": ip,
                    "ip": ip,
                    "hostname": None,
                    "alert_count": int(ip_alert_count.get(ip, 0)),
                    "risk_level": None,
                    "is_internal": _is_internal_ip(ip),
                    "status": "external" if not _is_internal_ip(ip) else "internal",
                }
            candidates.append((b, ip_flows.get(ip, 0), node))
        # Deduplicate asset nodes (an asset appears under one ip) and sort by traffic.
        seen_ids: set[str] = set()
        ordered_nodes: list[tuple[int, int, dict[str, Any]]] = []
        for b, fcount, node in sorted(candidates, key=lambda x: (-x[0], -x[1], x[2]["id"])):
            if node["id"] in seen_ids:
                continue
            seen_ids.add(node["id"])
            ordered_nodes.append((b, fcount, node))
        probe_nodes: list[dict[str, Any]] = []
        if include_probes:
            try:
                for p in dbs.scalars(select(ProbeNode).order_by(ProbeNode.name.asc())).all():
                    probe_nodes.append(
                        {
                            "id": f"probe:{p.node_id}",
                            "kind": "probe",
                            "label": p.name or p.node_id,
                            "ip": p.ip_address,
                            "hostname": p.hostname,
                            "status": p.status,
                            "alert_count": 0,
                        }
                    )
            except Exception:
                logger.exception("topology: failed to load probes")
        all_nodes = [n for _, _, n in ordered_nodes] + probe_nodes
        truncated = len(all_nodes) > limit_i
        nodes = all_nodes[:limit_i]
        kept = {n["id"] for n in nodes}

        pairs: dict[tuple[str, str], dict[str, Any]] = {}
        for src_ip, dst_ip, protocol, app_protocol, direction, b, p, flow_count, alert_total, first_seen, first_id in grouped:
            if not src_ip or not dst_ip:
                continue
            src_id = node_id_for(src_ip)
            dst_id = node_id_for(dst_ip)
            if src_id == dst_id or src_id not in kept or dst_id not in kept:
                continue
            b = int(b or 0)
            p = int(p or 0)
            fc = int(flow_count or 0)
            if isinstance(first_seen, str):
                first_seen = datetime.fromisoformat(first_seen)
            first_key = (first_seen.isoformat() if first_seen is not None else "", int(first_id or 0))
            acc = pairs.get((src_ip, dst_ip))
            if acc is None:
                acc = {
                    "bytes": 0, "packets": 0, "flows": 0, "alert_count": 0,
                    "app": Counter(), "proto": Counter(), "dir": Counter(),
                    "app_first": {}, "proto_first": {}, "dir_first": {},
                    "first": first_key,
                }
                pairs[(src_ip, dst_ip)] = acc
            if first_key < acc["first"]:
                acc["first"] = first_key
            acc["bytes"] += b
            acc["packets"] += p
            acc["flows"] += fc
            acc["alert_count"] += int(alert_total or 0)
            if app_protocol:
                acc["app"][app_protocol] += fc
                if app_protocol not in acc["app_first"] or first_key < acc["app_first"][app_protocol]:
                    acc["app_first"][app_protocol] = first_key
            if protocol:
                acc["proto"][protocol] += fc
                if protocol not in acc["proto_first"] or first_key < acc["proto_first"][protocol]:
                    acc["proto_first"][protocol] = first_key
            if direction:
                acc["dir"][direction] += fc
                if direction not in acc["dir_first"] or first_key < acc["dir_first"][direction]:
                    acc["dir_first"][direction] = first_key
        # Counter.most_common() breaks equal counts by insertion order. Rebuild
        # each histogram in earliest-event order, since SQL groups arrive sorted.
        for acc in pairs.values():
            for dim in ("app", "proto", "dir"):
                first = acc[dim + "_first"]
                acc[dim] = Counter({key: acc[dim][key] for key in sorted(first, key=first.get)})

        edge_acc: dict[tuple[str, str], dict[str, Any]] = {}
        # Merge pairs in first-event order, matching the former raw scan order.
        for (src_ip, dst_ip), acc in sorted(pairs.items(), key=lambda item: item[1]["first"]):
            src_id = node_id_for(src_ip)
            dst_id = node_id_for(dst_ip)
            if src_id == dst_id or src_id not in kept or dst_id not in kept:
                continue
            key = (src_id, dst_id)
            e = edge_acc.get(key)
            if e is None:
                e = {
                    "source": src_id,
                    "target": dst_id,
                    "bytes": 0,
                    "packets": 0,
                    "flows": 0,
                    "alert_count": 0,
                    "app": Counter(),
                    "proto": Counter(),
                    "dir": Counter(),
                    "sev": None,
                }
                edge_acc[key] = e
            e["bytes"] += acc["bytes"]
            e["packets"] += acc["packets"]
            e["flows"] += acc["flows"]
            e["alert_count"] += acc["alert_count"]
            e["app"].update(acc["app"])
            e["proto"].update(acc["proto"])
            e["dir"].update(acc["dir"])
            e["sev"] = _max_severity([e["sev"], pair_sev.get((src_ip, dst_ip))])

        edges_all: list[dict[str, Any]] = []
        for e in sorted(edge_acc.values(), key=lambda x: (-x["bytes"], x["source"], x["target"])):
            edges_all.append(
                {
                    "source": e["source"],
                    "target": e["target"],
                    "bytes": e["bytes"],
                    "packets": e["packets"],
                    "flows": e["flows"],
                    "protocol": e["proto"].most_common(1)[0][0] if e["proto"] else None,
                    "app_protocol": e["app"].most_common(1)[0][0] if e["app"] else None,
                    "alert_count": e["alert_count"],
                    "direction": e["dir"].most_common(1)[0][0] if e["dir"] else None,
                    "severity": e["sev"],
                }
            )
        if len(edges_all) > EDGE_LIMIT:
            edges_all = edges_all[:EDGE_LIMIT]
            truncated = True

        result = {
            "nodes": nodes,
            "edges": edges_all,
            "meta": {
                "max_nodes": limit_i,
                "truncated": bool(truncated),
                "scope": "assets+ip+probes" if include_probes else "assets+ip",
                "include_probes": bool(include_probes),
                "node_count": len(nodes),
                "edge_count": len(edges_all),
            },
        }
        result.update(_window_meta(build_win))
        return result

    return _cached(
        db,
        "topology",
        params,
        build,
        realtime=bool(win.get("realtime")),
        rebuild=build,
        placeholder=lambda: _snapshot_placeholder("topology", win, params),
    )


# ---------------------------------------------------------------------------
# Geo
# ---------------------------------------------------------------------------
def geo(
    db: Session,
    *,
    window: str | None = None,
    start: str | None = None,
    end: str | None = None,
) -> dict[str, Any]:
    win = resolve_window(window, start, end)
    params = {"window": win["window"], "start": win["start_iso"], "end": win["end_iso"]}

    def build(session: Session | None = None) -> dict[str, Any]:
        dbs = session if session is not None else db
        build_win = _snapshot_build_window(win)
        start_dt, end_dt = build_win["start"], build_win["end"]
        # Aggregate in SQL instead of pulling every Flow/Alert row into Python:
        # the 7d/30d window can contain millions of flows and the page is on
        # the hot path of every screen refresh.
        flow_rows_stmt = (
            select(
                Flow.src_ip,
                Flow.dst_ip,
                func.coalesce(func.sum(Flow.bytes_total), 0),
                func.count(Flow.id),
            )
            .where(Flow.start_time >= start_dt, Flow.start_time < end_dt)
            .group_by(Flow.src_ip, Flow.dst_ip)
        )
        try:
            # Covering index forced (t17): see _GEO_FLOW_SQL.
            flow_rows = dbs.execute(_GEO_FLOW_SQL, {"start": start_dt, "end": end_dt}).all()
        except OperationalError:
            dbs.rollback()
            flow_rows = dbs.execute(flow_rows_stmt).all()
        ip_bytes: dict[str, int] = defaultdict(int)
        ip_flows: dict[str, int] = defaultdict(int)
        pair_bytes: dict[tuple[str, str], int] = defaultdict(int)
        pair_flows: dict[tuple[str, str], int] = defaultdict(int)
        for src_ip, dst_ip, total_bytes, flow_count in flow_rows:
            b = int(total_bytes or 0)
            n = int(flow_count or 0)
            if src_ip:
                ip_bytes[src_ip] += b
                ip_flows[src_ip] += n
            if dst_ip:
                ip_bytes[dst_ip] += b
                ip_flows[dst_ip] += n
            if src_ip and dst_ip:
                key = (src_ip, dst_ip)
                pair_bytes[key] += b
                pair_flows[key] += n

        alert_rows = dbs.execute(
            select(
                Alert.src_ip,
                Alert.dst_ip,
                Alert.severity,
                Alert.alert_type,
                func.count(Alert.id),
            )
            .where(Alert.first_seen >= start_dt, Alert.first_seen < end_dt)
            .group_by(Alert.src_ip, Alert.dst_ip, Alert.severity, Alert.alert_type)
        ).all()
        ip_alert_count: dict[str, int] = defaultdict(int)
        ip_max_sev: dict[str, str | None] = {}
        ip_types: dict[str, Counter] = defaultdict(Counter)
        pair_sev: dict[tuple[str, str], str | None] = {}
        pair_alert_count: dict[tuple[str, str], int] = defaultdict(int)
        pair_types: dict[tuple[str, str], Counter] = defaultdict(Counter)
        for src_ip, dst_ip, severity, alert_type, alert_count in alert_rows:
            cnt = int(alert_count or 0)
            for ip in (src_ip, dst_ip):
                if ip:
                    ip_alert_count[ip] += cnt
                    ip_max_sev[ip] = _max_severity([ip_max_sev.get(ip), severity])
                    if alert_type:
                        ip_types[ip][alert_type] += cnt
            if src_ip and dst_ip:
                key = (src_ip, dst_ip)
                pair_sev[key] = _max_severity([pair_sev.get(key), severity])
                pair_alert_count[key] += cnt
                if alert_type:
                    pair_types[key][alert_type] += cnt

        asset_internal: dict[str, bool] = {}
        for ip, is_internal in dbs.execute(
            select(Asset.ip, Asset.is_internal).where(Asset.status != "merged")
        ).all():
            if ip:
                asset_internal[ip] = bool(is_internal)

        info: dict[str, dict[str, Any]] = {}
        any_non_demo = False
        any_demo = False
        unmatched_public = 0
        public_ips = 0
        public_keys: list[str] = []
        for ip in ip_bytes.keys():
            internal = _is_internal_ip(ip, asset_internal.get(ip))
            if internal:
                info[ip] = {
                    "internal": True,
                    "country_code": "LAN",
                    "country_name": "内部网络",
                    "city": None,
                    "latitude": None,
                    "longitude": None,
                    "asn": None,
                    "as_org": None,
                }
                continue
            public_ips += 1
            public_keys.append(ip)
        # One freshness check for the entire page instead of one DB aggregate
        # per public IP. Invalid addresses stay fail-open (unmatched), as before.
        try:
            lookups = geoip.lookup_ips(db, public_keys, skip_invalid=True) if public_keys else {}
        except Exception:
            logger.exception("geo: batched lookup failed for %s addresses", len(public_keys))
            lookups = {}
        for ip in public_keys:
            g = lookups.get(ip) or {"matched": False}
            if g.get("matched"):
                info[ip] = {
                    "internal": False,
                    "country_code": g.get("country_code") or "XX",
                    "country_name": g.get("country_name") or "未知",
                    "city": g.get("city"),
                    "latitude": g.get("latitude"),
                    "longitude": g.get("longitude"),
                    "asn": g.get("asn"),
                    "as_org": g.get("as_org"),
                }
                if g.get("is_demo"):
                    any_demo = True
                else:
                    any_non_demo = True
            else:
                unmatched_public += 1
                info[ip] = {
                    "internal": False,
                    "country_code": "XX",
                    "country_name": "未知",
                    "city": None,
                    "latitude": None,
                    "longitude": None,
                    "asn": None,
                    "as_org": None,
                }

        points_all: list[dict[str, Any]] = []
        for ip, b in ip_bytes.items():
            i = info[ip]
            max_sev = ip_max_sev.get(ip)
            rank = SEVERITY_RANK.get(max_sev or "", -1)
            if rank >= HIGH_RANK:
                threat_level = "malicious"
            elif rank >= 0:
                threat_level = "suspicious"
            else:
                threat_level = "normal"
            top_types = [t for t, _ in ip_types.get(ip, Counter()).most_common(3)]
            points_all.append(
                {
                    "ip": ip,
                    "country_code": i["country_code"],
                    "country_name": i["country_name"],
                    "city": i["city"],
                    "latitude": i["latitude"],
                    "longitude": i["longitude"],
                    "is_internal": bool(i["internal"]),
                    "flows": ip_flows.get(ip, 0),
                    "bytes": b,
                    "alerts": int(ip_alert_count.get(ip, 0)),
                    "threat_level": threat_level,
                    "asn": i["asn"],
                    "as_org": i["as_org"],
                    "top_attack_types": top_types,
                }
            )
        points_all.sort(key=lambda p: (-p["bytes"], p["ip"]))
        points = points_all[:MAX_GEO_POINTS]

        def _arc_threat(src_ip: str, dst_ip: str) -> tuple[str | None, int, list[str], str]:
            """Derive arc threat from pair alerts (either direction) and endpoint alerts.

            Alert direction and flow direction are not guaranteed to match, and
            many IDS alerts carry only one endpoint. Falling back to the reverse
            pair and to the endpoint threat levels keeps attack arcs colored as
            malicious/suspicious instead of looking like normal background flow.
            """
            fwd = (src_ip, dst_ip)
            rev = (dst_ip, src_ip)
            sev = _max_severity(
                [
                    pair_sev.get(fwd),
                    pair_sev.get(rev),
                    ip_max_sev.get(src_ip),
                    ip_max_sev.get(dst_ip),
                ]
            )
            count = int(pair_alert_count.get(fwd, 0) or pair_alert_count.get(rev, 0))
            types: Counter = Counter()
            types.update(pair_types.get(fwd, Counter()))
            types.update(pair_types.get(rev, Counter()))
            if not types:
                types.update(ip_types.get(src_ip, Counter()))
                types.update(ip_types.get(dst_ip, Counter()))
            rank = SEVERITY_RANK.get((sev or "").lower(), -1)
            if rank >= HIGH_RANK:
                level = "malicious"
            elif rank >= 0:
                level = "suspicious"
            else:
                level = "normal"
            return sev, count, [t for t, _ in types.most_common(3)], level

        arcs_all: list[dict[str, Any]] = []
        for (src_ip, dst_ip), b in pair_bytes.items():
            si = info.get(src_ip)
            di = info.get(dst_ip)
            if si is None or di is None:
                continue
            if si["internal"] or di["internal"]:
                continue
            if si["latitude"] is None or si["longitude"] is None or di["latitude"] is None or di["longitude"] is None:
                continue
            sev, alert_count, attack_types, threat_level = _arc_threat(src_ip, dst_ip)
            arcs_all.append(
                {
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "src_latitude": si["latitude"],
                    "src_longitude": si["longitude"],
                    "dst_latitude": di["latitude"],
                    "dst_longitude": di["longitude"],
                    "src_country": si["country_code"],
                    "dst_country": di["country_code"],
                    "bytes": b,
                    "flows": pair_flows.get((src_ip, dst_ip), 0),
                    "severity": sev,
                    "threat_level": threat_level,
                    "alert_count": alert_count,
                    "attack_types": attack_types,
                    "alert_only": False,
                }
            )
        # Alert pairs with no matching flow row (e.g. one-sided IDS alerts) are
        # still attack edges worth plotting when both public endpoints and
        # coordinates are already known from other traffic.
        seen_pairs = set(pair_bytes.keys())
        for (src_ip, dst_ip) in pair_alert_count.keys():
            if (src_ip, dst_ip) in seen_pairs or src_ip == dst_ip:
                continue
            si = info.get(src_ip)
            di = info.get(dst_ip)
            if si is None or di is None:
                continue
            if si["internal"] or di["internal"]:
                continue
            if si["latitude"] is None or si["longitude"] is None or di["latitude"] is None or di["longitude"] is None:
                continue
            sev, alert_count, attack_types, threat_level = _arc_threat(src_ip, dst_ip)
            arcs_all.append(
                {
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "src_latitude": si["latitude"],
                    "src_longitude": si["longitude"],
                    "dst_latitude": di["latitude"],
                    "dst_longitude": di["longitude"],
                    "src_country": si["country_code"],
                    "dst_country": di["country_code"],
                    "bytes": 0,
                    "flows": 0,
                    "severity": sev,
                    "threat_level": threat_level,
                    "alert_count": alert_count,
                    "attack_types": attack_types,
                    "alert_only": True,
                }
            )
        _arc_level_rank = {"malicious": 3, "suspicious": 2, "normal": 1}
        arcs_all.sort(
            key=lambda a: (
                -_arc_level_rank.get(str(a.get("threat_level")), 0),
                -SEVERITY_RANK.get((a.get("severity") or "").lower(), -1),
                -int(a.get("bytes") or 0),
                -int(a.get("flows") or 0),
                a["src_ip"],
                a["dst_ip"],
            )
        )
        arcs = arcs_all[:MAX_GEO_ARCS]

        # One bucket per ISO country code: the same country can be labelled by
        # different data sources (demo seed vs. built-in DB-IP), and must not be
        # listed twice. The display name comes from the highest-byte source seen first
        # (points_all is sorted by bytes descending).
        country_acc: dict[str, list[int]] = defaultdict(lambda: [0, 0, 0])
        country_names: dict[str, str] = {}
        for p in points_all:
            if p["is_internal"] or p["country_code"] == "XX":
                continue
            key = p["country_code"]
            country_names.setdefault(key, p["country_name"])
            country_acc[key][0] += p["flows"]
            country_acc[key][1] += p["bytes"]
            country_acc[key][2] += p["alerts"]
        countries = [
            {"country_code": k, "country_name": country_names[k], "flows": v[0], "bytes": v[1], "alerts": v[2]}
            for k, v in sorted(country_acc.items(), key=lambda kv: (-kv[1][1], kv[0]))[:50]
        ]

        internal_total = sum(1 for p in points_all if p["is_internal"])
        if any_non_demo:
            geo_source = "db"
        elif any_demo:
            geo_source = "demo_seed"
        else:
            geo_source = "none"
        # A handful of unmatched public addresses must not brand the entire
        # map degraded while hundreds of thousands of addresses geolocate.
        degraded = _geo_is_degraded(geo_source, public_ips, unmatched_public)
        try:
            geoip_dataset = geoip.dataset_summary()
        except Exception:  # pragma: no cover - defensive
            logger.exception("geo: dataset summary failed")
            geoip_dataset = {"available": False, "source": None, "version": None, "record_count": 0}

        result = {
            "points": points,
            "arcs": arcs,
            "countries": countries,
            "internal_assets": {"with_location": 0, "total": internal_total},
            "degraded": bool(degraded),
            "geo_source": geo_source,
            # Additive diagnostics: distinguishes "geo data unavailable" from
            # "geo data ready, but this window has no (public) traffic".
            "geoip": geoip_dataset,
            "has_traffic": bool(ip_bytes),
            "has_public_traffic": public_ips > 0,
            "public_ip_count": public_ips,
            "unmatched_public": unmatched_public,
        }
        result.update(_window_meta(build_win))
        return result

    return _cached(
        db,
        "geo",
        params,
        build,
        realtime=bool(win.get("realtime")),
        rebuild=build,
        placeholder=lambda: _snapshot_placeholder("geo", win, params),
    )


# ---------------------------------------------------------------------------
# Attack chains
# ---------------------------------------------------------------------------
def attack_chains(
    db: Session,
    *,
    window: str | None = None,
    start: str | None = None,
    end: str | None = None,
    limit: int = DEFAULT_ATTACK_CHAINS,
    incident_id: int | None = None,
    incident_uid: str | None = None,
    min_confidence: float | None = None,
) -> dict[str, Any]:
    win = resolve_window(window, start, end)
    try:
        limit_i = int(limit)
    except (TypeError, ValueError):
        limit_i = DEFAULT_ATTACK_CHAINS
    limit_i = max(1, min(MAX_ATTACK_CHAINS, limit_i))
    params = {
        "window": win["window"],
        "start": win["start_iso"],
        "end": win["end_iso"],
        "limit": limit_i,
        "incident_id": incident_id,
        "incident_uid": incident_uid,
        "min_confidence": min_confidence,
    }

    def build() -> dict[str, Any]:
        stmt = select(AttackChain, Incident).join(Incident, AttackChain.incident_id == Incident.id)
        if win.get("realtime"):
            # Realtime attack-chain semantics: a chain is "hot" when the chain
            # itself (generated/updated) OR its incident (last_seen/updated)
            # falls inside the sliding 60s window (half-open [start, end)).
            stmt = stmt.where(
                or_(
                    and_(
                        AttackChain.generated_at >= win["start"],
                        AttackChain.generated_at < win["end"],
                    ),
                    and_(
                        AttackChain.updated_at >= win["start"],
                        AttackChain.updated_at < win["end"],
                    ),
                    and_(
                        Incident.last_seen >= win["start"],
                        Incident.last_seen < win["end"],
                    ),
                    and_(
                        Incident.updated_at >= win["start"],
                        Incident.updated_at < win["end"],
                    ),
                )
            )
        else:
            stmt = stmt.where(
                AttackChain.generated_at >= win["start"],
                AttackChain.generated_at < win["end"],
            )
        if incident_id is not None:
            stmt = stmt.where(AttackChain.incident_id == incident_id)
        if incident_uid:
            stmt = stmt.where(Incident.incident_uid == incident_uid)
        if min_confidence is not None:
            stmt = stmt.where(AttackChain.confidence >= float(min_confidence))
        total = int(db.scalar(select(func.count()).select_from(stmt.subquery())) or 0)
        rows = db.execute(
            stmt.order_by(AttackChain.generated_at.desc(), AttackChain.id.desc()).limit(limit_i)
        ).all()
        # t27: load nodes/edges for every listed chain in two batched queries
        # instead of two queries per chain (N+1 on a page capped at 50 chains).
        chain_ids = [chain.id for chain, _inc in rows]
        nodes_by_chain: dict[int, list[Any]] = {}
        edges_by_chain: dict[int, list[Any]] = {}
        if chain_ids:
            for node in db.scalars(
                select(AttackChainNode)
                .where(AttackChainNode.chain_id.in_(chain_ids))
                .order_by(
                    AttackChainNode.chain_id.asc(),
                    AttackChainNode.order_index.asc(),
                    AttackChainNode.id.asc(),
                )
            ).all():
                nodes_by_chain.setdefault(node.chain_id, []).append(node)
            for edge in db.scalars(
                select(AttackChainEdge)
                .where(AttackChainEdge.chain_id.in_(chain_ids))
                .order_by(AttackChainEdge.chain_id.asc(), AttackChainEdge.id.asc())
            ).all():
                edges_by_chain.setdefault(edge.chain_id, []).append(edge)
        items: list[dict[str, Any]] = []
        for chain, inc in rows:
            nodes = nodes_by_chain.get(chain.id, [])
            edges = edges_by_chain.get(chain.id, [])
            phase_counts = Counter(
                n.phase for n in nodes if n.phase and n.phase != "unknown"
            )
            phases = [
                {"phase": p, "count": int(phase_counts[p]), "label": phase_label(p)}
                for p in KILL_CHAIN_ORDER
                if p in phase_counts
            ]
            items.append(
                {
                    "id": chain.id,
                    "chain_uid": chain.chain_uid,
                    "incident_id": chain.incident_id,
                    "incident_uid": inc.incident_uid,
                    "incident_title": inc.title,
                    "title": chain.title,
                    "summary": chain.summary,
                    "severity": inc.severity,
                    "algorithm": chain.algorithm,
                    "confidence": _f(chain.confidence, 2),
                    "phases": phases,
                    "raw_phases": list(chain.phases or []),
                    "node_count": len(nodes),
                    "edge_count": len(edges),
                    "generated_at": to_iso(chain.generated_at),
                    "window_start": to_iso(chain.window_start),
                    "window_end": to_iso(chain.window_end),
                    "nodes": [node_to_dict(n) for n in nodes],
                    "edges": [edge_to_dict(e) for e in edges],
                }
            )
        degraded = False
        try:
            db.execute(select(1))
        except Exception:
            degraded = True
            try:
                db.rollback()
            except Exception:
                pass
        result = {"chains": items, "total": total, "degraded": degraded}
        result.update(_window_meta(win))
        return result

    return _cached(db, "attack-chains", params, build, realtime=bool(win.get("realtime")))


# ---------------------------------------------------------------------------
# Realtime status snapshot (GET /dashboards/realtime-status)
# ---------------------------------------------------------------------------
def _db_available(db: Session) -> bool:
    try:
        db.execute(select(1))
        return True
    except Exception:
        try:
            db.rollback()
        except Exception:
            pass
        return False


def _realtime_traffic_stats(
    db: Session, start_dt: Any, end_dt: Any
) -> tuple[int, int, int, Any]:
    """Aggregate flows started inside [start_dt, end_dt) plus latest flow time."""
    row = db.execute(
        select(
            func.count(Flow.id),
            func.coalesce(func.sum(Flow.bytes_total), 0),
            func.coalesce(func.sum(Flow.packets_total), 0),
        ).where(Flow.start_time >= start_dt, Flow.start_time < end_dt)
    ).one()
    flows = int(row[0] or 0)
    bytes_total = int(row[1] or 0)
    packets_total = int(row[2] or 0)
    latest_flow_at = db.scalar(select(func.max(Flow.start_time)))
    return flows, bytes_total, packets_total, latest_flow_at


def _realtime_threat_stats(
    db: Session, start_dt: Any, end_dt: Any
) -> tuple[dict[str, int], Any]:
    """Threat counters: new-in-window alerts/incidents and current active state."""
    # t27: two aggregate statements (one per table) instead of six COUNT/MAX
    # round trips on every realtime poll; conditional counts use CASE so the
    # same scan serves the window counters and the current open-state counters.
    window = and_(Alert.first_seen >= start_dt, Alert.first_seen < end_dt)
    active = Alert.status.in_(OPEN_ALERT_STATUSES)
    latest_subq = select(func.max(Alert.first_seen)).scalar_subquery()
    # A WHERE prefilter lets PostgreSQL use ix_alerts_first_seen (window rows)
    # and ix_alerts_status (currently open rows) instead of scanning the full
    # alerts table with unqualified SUM(CASE ...) on every 3s screen poll.
    alert_row = db.execute(
        select(
            func.coalesce(func.sum(case((window, 1), else_=0)), 0),
            func.coalesce(func.sum(case((and_(window, Alert.severity == "critical"), 1), else_=0)), 0),
            func.coalesce(func.sum(case((and_(window, Alert.severity == "high"), 1), else_=0)), 0),
            func.coalesce(
                func.sum(
                    case(
                        (
                            and_(
                                active,
                                Alert.severity == "critical",
                            ),
                            1,
                        ),
                        else_=0,
                    )
                ),
                0,
            ),
            latest_subq,
        )
        .where(or_(window, active))
        .select_from(Alert)
    ).one()
    incident_window = and_(Incident.first_seen >= start_dt, Incident.first_seen < end_dt)
    incident_active = Incident.status.in_(ACTIVE_INCIDENT_STATUSES)
    incident_row = db.execute(
        select(
            func.coalesce(
                func.sum(case((incident_active, 1), else_=0)), 0
            ),
            func.coalesce(
                func.sum(
                    case(
                        (
                            incident_window,
                            1,
                        ),
                        else_=0,
                    )
                ),
                0,
            ),
        )
        .where(or_(incident_active, incident_window))
        .select_from(Incident)
    ).one()
    counts = {
        "alerts_new": int(alert_row[0] or 0),
        "alerts_critical_new": int(alert_row[1] or 0),
        "alerts_high_new": int(alert_row[2] or 0),
        "alerts_open_critical": int(alert_row[3] or 0),
        "incidents_active": int(incident_row[0] or 0),
        "incidents_new": int(incident_row[1] or 0),
    }
    return counts, alert_row[4]


def _empty_capture_health(reason: str = "health_error") -> dict[str, Any]:
    return {
        "status": "degraded",
        "ready": False,
        "degraded_reasons": [reason],
        "active_task": None,
        "interface": None,
        "last_packet_at": None,
        "recent_packets": 0,
        "receiving": False,
        "live_tasks": [],
    }


def realtime_status(db: Session, *, now: Any = None) -> dict[str, Any]:
    """Consistent realtime snapshot for the situational screen.

    Read-only, never raises: DB or health failures degrade into structured
    reasons (HTTP 200) instead of a 500.  Reuses capture.capture_health and
    core.websocket_runtime_info as the single sources of truth.
    """
    now_dt = ensure_utc(now) or utcnow()
    start_dt = now_dt - timedelta(seconds=REALTIME_WINDOW_SECONDS)
    reasons: list[str] = []

    def add_reason(code: Any) -> None:
        text = str(code) if code is not None else ""
        if text and text not in reasons:
            reasons.append(text)

    db_ok = _db_available(db)
    if not db_ok:
        add_reason("database_error")

    # --- capture health (real capture_health snapshot) ---------------------
    try:
        from app.domains.capture.service import capture_health

        health = capture_health(db)
        if not isinstance(health, dict):
            raise RuntimeError("capture_health returned non-dict result")
    except Exception as exc:  # pragma: no cover - defensive against broken health
        logger.warning("realtime capture health evaluation failed: %s", exc)
        health = _empty_capture_health("health_error")
    capture_reasons = [str(r) for r in (health.get("degraded_reasons") or []) if r]
    for code in capture_reasons:
        add_reason(code)
    capture = {
        "status": health.get("status") or ("ready" if health.get("ready") else "degraded"),
        "ready": bool(health.get("ready")),
        "degraded_reasons": capture_reasons,
        "active_task": health.get("active_task"),
        "interface": health.get("interface"),
        "last_packet_at": health.get("last_packet_at"),
        "recent_packets": int(health.get("recent_packets") or 0),
        "receiving": bool(health.get("receiving")),
        "live_tasks": list(health.get("live_tasks") or []),
    }

    # --- websocket protocol availability + live connections ----------------
    ws_available = False
    ws_connections = 0
    try:
        from app.core import websocket_runtime_info

        ws_info = websocket_runtime_info() or {}
        ws_available = bool(ws_info.get("available"))
    except Exception as exc:  # pragma: no cover - defensive
        logger.warning("realtime websocket runtime probe failed: %s", exc)
        ws_available = False
    if not ws_available:
        add_reason("websocket_unavailable")
    try:
        from app.core import ws_manager

        ws_connections = int(ws_manager.connection_count)
    except Exception as exc:  # pragma: no cover - defensive
        logger.warning("realtime websocket connection count failed: %s", exc)
        ws_connections = 0
        if ws_available:
            add_reason("websocket_error")

    # --- probes ------------------------------------------------------------
    online, total = 0, 0
    if db_ok:
        try:
            online, total = _probe_counts(db)
        except Exception as exc:
            logger.warning("realtime probe counts failed: %s", exc)
            add_reason("database_error")
            try:
                db.rollback()
            except Exception:
                pass

    # --- traffic (last 60 seconds) -----------------------------------------
    flows = bytes_total = packets_total = 0
    latest_flow_at: Any = None
    if db_ok:
        try:
            flows, bytes_total, packets_total, latest_flow_at = _realtime_traffic_stats(
                db, start_dt, now_dt
            )
        except Exception as exc:
            logger.warning("realtime traffic aggregation failed: %s", exc)
            add_reason("traffic_query_error")
            flows = bytes_total = packets_total = 0
            latest_flow_at = None
            try:
                db.rollback()
            except Exception:
                pass

    # --- threats (last 60 seconds / current active state) ------------------
    threat_counts = {
        "alerts_new": 0,
        "alerts_critical_new": 0,
        "alerts_high_new": 0,
        "alerts_open_critical": 0,
        "incidents_active": 0,
        "incidents_new": 0,
    }
    latest_alert_at: Any = None
    if db_ok:
        try:
            threat_counts, latest_alert_at = _realtime_threat_stats(db, start_dt, now_dt)
        except Exception as exc:
            logger.warning("realtime threat aggregation failed: %s", exc)
            add_reason("threats_query_error")
            latest_alert_at = None
            try:
                db.rollback()
            except Exception:
                pass

    query_errors = any(
        code in reasons
        for code in ("database_error", "traffic_query_error", "threats_query_error")
    )
    live = bool(capture["ready"]) and ws_available and not query_errors
    status = "live" if live else "degraded"

    window_seconds = float(REALTIME_WINDOW_SECONDS)
    return {
        "generated_at": to_iso(now_dt),
        "refresh_after_ms": REALTIME_REFRESH_AFTER_MS,
        "status": status,
        "degraded_reasons": reasons,
        "capture": capture,
        "websocket": {"available": ws_available, "connections": ws_connections},
        "probes": {"online": int(online), "total": int(total)},
        "traffic": {
            "flows": int(flows),
            "bytes": int(bytes_total),
            "packets": int(packets_total),
            "bytes_per_second": _f(bytes_total / window_seconds, 2),
            "packets_per_second": _f(packets_total / window_seconds, 2),
            "flows_per_minute": _f(flows * 60.0 / window_seconds, 2),
        },
        "threats": {k: int(v) for k, v in threat_counts.items()},
        "latest_alert_at": to_iso(latest_alert_at) if latest_alert_at is not None else None,
        "latest_flow_at": to_iso(latest_flow_at) if latest_flow_at is not None else None,
    }

# ---------------------------------------------------------------------------
# Startup warm-up (t17)
# ---------------------------------------------------------------------------
def warm_long_window_snapshots(windows: tuple[str, ...] = ("24h",)) -> bool:
    """Warm long-window dashboard snapshots in the background at startup.

    Cheap on small databases: a single MAX(flows.id) probe decides whether the
    snapshot path is eligible at all (NDR_DASHBOARD_SNAPSHOT_MIN_FLOWS).  The
    warm thread never touches the request path; failures only log at debug
    level and the endpoints keep working synchronously.
    """
    if not long_snapshots.snapshot_enabled() or cache_ttl() <= 0:
        return False

    def _probe() -> bool:
        try:
            from app.core.db import SessionLocal

            with SessionLocal() as s:
                max_id = s.scalar(select(func.max(Flow.id)))
            value = int(max_id or 0)
            if value < long_snapshots.snapshot_min_flows():
                return False
            warm_max = long_snapshots.snapshot_warm_max_flows()
            if warm_max > 0 and value > warm_max:
                logger.debug(
                    "dashboard snapshot warmup skipped: max flow id %s exceeds warm max %s",
                    value, warm_max,
                )
                return False
            return True
        except Exception:
            logger.debug("dashboard snapshot warm probe failed", exc_info=True)
            return False

    def _warm_one(endpoint: str, window: str) -> None:
        try:
            from app.core.db import SessionLocal

            with SessionLocal() as s:
                if endpoint == "traffic":
                    traffic(s, window=window)
                elif endpoint == "geo":
                    geo(s, window=window)
                elif endpoint == "topology":
                    topology(s, window=window)
        except Exception:
            logger.debug("dashboard snapshot warm %s failed", endpoint, exc_info=True)

    def _run() -> None:
        if not _probe():
            return
        # Warm strictly one endpoint at a time: three concurrent 7M-flow
        # aggregates at boot would multiply memory peak and I/O contention
        # (and could compete with capture writes on the real host).  After
        # endpoint() returns (it waits at most snapshot_wait()), poll until
        # its background build has left _BUILDING before starting the next.
        for endpoint in SNAPSHOT_ENDPOINTS:
            for window in windows:
                _warm_one(endpoint, window)
                prefix = endpoint + ":"
                deadline = time.time() + 1800.0
                while time.time() < deadline:
                    building = long_snapshots.status().get("building") or []
                    if not any(str(k).startswith(prefix) for k in building):
                        break
                    time.sleep(0.5)

    try:
        threading.Thread(target=_run, name="ndr-dash-warm", daemon=True).start()
    except Exception:
        logger.debug("dashboard snapshot warm thread start failed", exc_info=True)
        return False
    return True
