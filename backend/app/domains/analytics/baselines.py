"""Behaviour baselines computed on demand from captured flows.

Baselines use a seasonal profile keyed by (asset, metric, period, bucket):
  * period="hour_of_day", bucket 0-23: samples are per-day totals of the given hour
  * period="day",         bucket 0-6 : samples are per-date totals of the weekday (Mon=0)

Metrics: bytes | packets | flows | connections.
Nothing is persisted; results are recomputed from t_flows on each request.
"""
from __future__ import annotations

import math
from collections import defaultdict
from datetime import date, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core import utcnow
from app.core.time import ensure_utc, to_iso
from app.models import Asset, Flow

from .heuristics import mean, percentile, stdev

METRICS = ("bytes", "packets", "flows", "connections")
PERIODS = ("hour_of_day", "day")
FLOW_SCAN_LIMIT = 200000

_FLOW_COLUMNS = (
    Flow.id,
    Flow.start_time,
    Flow.src_ip,
    Flow.dst_ip,
    Flow.dst_port,
    Flow.protocol,
    Flow.app_protocol,
    Flow.bytes_total,
    Flow.bytes_fwd,
    Flow.bytes_rev,
    Flow.packets_total,
    Flow.packets_fwd,
    Flow.packets_rev,
    Flow.duration_ms,
    Flow.src_asset_id,
    Flow.tcp_state,
    Flow.meta,
    Flow.http,
)


def flow_select(since: datetime, until: datetime, limit: int = FLOW_SCAN_LIMIT):
    return (
        select(*_FLOW_COLUMNS)
        .where(Flow.start_time >= since, Flow.start_time <= until)
        .order_by(Flow.start_time.asc(), Flow.id.asc())
        .limit(limit)
    )


def scan_flows(db: Session, since: datetime, until: datetime, limit: int = FLOW_SCAN_LIMIT):
    """Return flow rows plus a truncated flag (limit reached)."""
    rows = db.execute(flow_select(since, until, limit)).all()
    return rows, len(rows) >= limit


def _metric_value(row, metric: str) -> float:
    if metric == "bytes":
        v = row.bytes_total
        if v is None:
            v = (row.bytes_fwd or 0) + (row.bytes_rev or 0)
        return float(v or 0)
    if metric == "packets":
        v = row.packets_total
        if v is None:
            v = (row.packets_fwd or 0) + (row.packets_rev or 0)
        return float(v or 0)
    # flows / connections handled by counting below
    return 1.0


def _stats(values: list[float]) -> dict[str, Any]:
    if not values:
        return {"mean": 0.0, "stddev": 0.0, "p95": 0.0, "samples": 0}
    return {
        "mean": round(mean(values), 2),
        "stddev": round(stdev(values), 2),
        "p95": round(percentile(values, 95), 2),
        "samples": len(values),
    }


def resolve_asset_map(db: Session, ips: set[str]) -> dict[str, Asset]:
    if not ips:
        return {}
    rows = db.execute(select(Asset).where(Asset.ip.in_(list(ips)))).scalars().all()
    return {a.ip: a for a in rows}


def build_profiles(
    rows,
    metric: str,
    asset_map: dict[str, Asset],
) -> tuple[dict[tuple, list[tuple[date, int, float]]], dict[tuple, dict[str, Any]]]:
    """Aggregate raw flow rows into seasonal samples.

    Returns (samples, entities):
      samples[(entity_key, hour)] = [(date, hour, value), ...]
      samples[(entity_key, "day", weekday)] ...
    Simpler shape: samples[(entity_key, period, bucket)] -> list[(sample_date, value)]
    entities[entity_key] = {asset_id, ip, hostname}
    """
    samples: dict[tuple, list[tuple[date, float]]] = defaultdict(list)
    entities: dict[tuple, dict[str, Any]] = {}

    # pass 1: per (entity, date, hour) accumulators
    hour_agg: dict[tuple, float] = defaultdict(float)
    hour_conns: dict[tuple, set] = defaultdict(set)
    day_agg: dict[tuple, float] = defaultdict(float)
    day_conns: dict[tuple, set] = defaultdict(set)
    flow_entity: dict[tuple, tuple] = {}

    for row in rows:
        ts: datetime = row.start_time
        if ts is None:
            continue
        asset = asset_map.get(row.src_ip)
        asset_id = getattr(row, "src_asset_id", None) or (asset.id if asset else None)
        if asset_id is not None:
            ekey: tuple = ("asset", asset_id)
            ent = entities.setdefault(ekey, {
                "asset_id": asset_id,
                "ip": asset.ip if asset else row.src_ip,
                "hostname": asset.hostname if asset else None,
            })
        else:
            ekey = ("ip", row.src_ip)
            ent = entities.setdefault(ekey, {"asset_id": None, "ip": row.src_ip, "hostname": None})
        d = ts.date()
        hkey = (ekey, d, ts.hour)
        wkey = (ekey, d, ts.weekday())
        if metric in ("bytes", "packets"):
            val = _metric_value(row, metric)
            hour_agg[hkey] += val
            day_agg[wkey] = day_agg.get(wkey, 0.0) + val
        elif metric == "flows":
            hour_agg[hkey] += 1.0
            day_agg[wkey] = day_agg.get(wkey, 0.0) + 1.0
        else:  # connections
            endpoint = (row.dst_ip, row.dst_port)
            hour_conns[hkey].add(endpoint)
            day_conns[wkey].add(endpoint)
            hour_agg.setdefault(hkey, 0.0)
            day_agg.setdefault(wkey, 0.0)

    for (ekey, d, hour), val in hour_agg.items():
        if metric == "connections":
            val = float(len(hour_conns.get((ekey, d, hour), ())))
        samples[(ekey, "hour_of_day", hour)].append((d, val))
    for (ekey, d, wd), val in day_agg.items():
        if metric == "connections":
            val = float(len(day_conns.get((ekey, d, wd), ())))
        samples[(ekey, "day", wd)].append((d, val))
    return samples, entities


def compute_baselines(
    db: Session,
    *,
    metric: str | None = None,
    asset_id: int | None = None,
    window_days: int = 7,
    page: int = 1,
    page_size: int = 20,
    now: datetime | None = None,
) -> dict[str, Any]:
    now = now or utcnow()
    since = now - timedelta(days=window_days)
    rows, truncated = scan_flows(db, since, now)
    asset_map = resolve_asset_map(db, {r.src_ip for r in rows if r.src_ip})
    selected = METRICS if metric is None else (metric,)
    computed_at = to_iso(now)

    items: list[dict[str, Any]] = []
    any_truncated = truncated
    for m in selected:
        samples, entities = build_profiles(rows, m, asset_map)
        for (ekey, period, bucket), pairs in samples.items():
            ent = entities[ekey]
            if asset_id is not None and ent["asset_id"] != asset_id:
                continue
            values = [v for _, v in pairs]
            st = _stats(values)
            items.append({
                "asset_id": ent["asset_id"],
                "ip": ent["ip"],
                "hostname": ent["hostname"],
                "metric": m,
                "period": period,
                "bucket": bucket,
                "mean": st["mean"],
                "stddev": st["stddev"],
                "p95": st["p95"],
                "samples": st["samples"],
                "updated_at": computed_at,
            })
    # deterministic ordering
    period_order = {p: i for i, p in enumerate(PERIODS)}
    metric_order = {m: i for i, m in enumerate(METRICS)}
    items.sort(key=lambda i: (
        i["asset_id"] is None, i["asset_id"] or 0, i["ip"] or "",
        metric_order.get(i["metric"], 99), period_order.get(i["period"], 9), i["bucket"],
    ))
    total = len(items)
    if page_size <= 0:
        paged: list[dict[str, Any]] = []
    else:
        start = max(0, (page - 1) * page_size)
        paged = items[start:start + page_size]
    pages = int(math.ceil(total / page_size)) if page_size > 0 else 0
    out: dict[str, Any] = {
        "items": paged,
        "total": total,
        "page": page,
        "page_size": page_size,
        "pages": pages,
        "window_days": window_days,
        "computed_at": computed_at,
        "degraded": bool(any_truncated),
    }
    if any_truncated:
        out["notes"] = [f"窗口内流量超过扫描上限 {FLOW_SCAN_LIMIT} 条，基线基于部分样本计算"]
    return out


def hour_profile(rows, metric: str, *, end_before: datetime) -> dict[tuple[str, int], list[float]]:
    """Per-(src_ip, hour_of_day) samples derived from daily totals of flows.

    Only flows with start_time < end_before are used (baseline data).
    Returns {(src_ip, hour): [daily totals...]}.
    """
    daily: dict[tuple[str, date, int], float] = defaultdict(float)
    conns: dict[tuple[str, date, int], set] = defaultdict(set)
    for row in rows:
        ts: datetime = row.start_time
        if ts is None or ensure_utc(ts) >= ensure_utc(end_before):
            continue
        key = (row.src_ip, ts.date(), ts.hour)
        if metric == "bytes":
            daily[key] += _metric_value(row, "bytes")
        elif metric == "packets":
            daily[key] += _metric_value(row, "packets")
        elif metric == "flows":
            daily[key] += 1.0
        else:
            conns[key].add((row.dst_ip, row.dst_port))
            daily.setdefault(key, 0.0)
    out: dict[tuple[str, int], list[float]] = defaultdict(list)
    for key, v in daily.items():
        ip, _d, h = key
        val = float(len(conns[key])) if metric == "connections" else float(v)
        out[(ip, h)].append(val)
    return out
