"""Indicator lookup orchestration: local IOC + external providers with cache/degrade."""
from __future__ import annotations

import math
import time
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import delete as sa_delete
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core import (
    ValidationAppError,
    ensure_utc,
    to_iso,
    utcnow,
    write_audit,
)
from app.models import IntelCache, IntelProvider, IntelQuery, Ioc

from .normalize import (
    IOC_TYPES,
    IocValidationError,
    infer_ioc_type,
    normalize_ioc,
)
from .providers import (
    ProviderError,
    query_provider,
    trim_raw,
)

_VERDICT_PRIORITY = {"malicious": 3, "suspicious": 2, "benign": 1, "unknown": 0}
_LEVEL_TO_VERDICT = {
    "malicious": "malicious",
    "suspicious": "suspicious",
    "benign": "benign",
    "unknown": "unknown",
}
QUERY_RETENTION_DAYS = 180


def _parse_indicator(indicator: Any, indicator_type: Any) -> tuple[str, str]:
    raw = "" if indicator is None else str(indicator).strip()
    if not raw:
        raise ValidationAppError(
            "indicator 不能为空",
            details=[{"field": "indicator", "message": "必填"}],
        )
    if indicator_type is not None and str(indicator_type).strip():
        it = str(indicator_type).strip().lower()
        if it not in IOC_TYPES:
            raise ValidationAppError(
                f"indicator_type 必须为 {', '.join(IOC_TYPES)} 之一",
                details=[{"field": "indicator_type", "message": f"支持 {', '.join(IOC_TYPES)}"}],
            )
    else:
        it = infer_ioc_type(raw, allow_ja3=True) or ""
        if not it:
            raise ValidationAppError(
                "无法识别 indicator 类型，请显式提供 indicator_type",
                details=[{"field": "indicator", "message": "无法推断指标类型"}],
            )
    try:
        normalized = normalize_ioc(it, raw)
    except IocValidationError as exc:
        raise ValidationAppError(
            f"indicator 格式无效: {exc}",
            details=[{"field": "indicator", "message": str(exc)}],
        )
    return it, normalized


def _local_lookup(
    db: Session, indicator_type: str, normalized: str, now: datetime
) -> tuple[dict[str, Any], dict[str, Any] | None, bool]:
    """Return (local dict, local source entry or None, matched_but_inactive)."""
    local: dict[str, Any] = {
        "matched": False,
        "ioc_id": None,
        "threat_type": None,
        "threat_level": None,
        "hit_count": None,
    }
    candidates = [normalized]
    if indicator_type == "domain":
        labels = normalized.split(".")
        for idx in range(1, len(labels) - 1):
            candidates.append(".".join(labels[idx:]))
    ioc = None
    for candidate in candidates:
        ioc = db.scalar(
            select(Ioc).where(Ioc.ioc_type == indicator_type, Ioc.normalized_value == candidate)
        )
        if ioc is not None:
            break
    if ioc is None:
        return local, None, False
    expired = ioc.expires_at is not None and ensure_utc(ioc.expires_at) <= now
    if not ioc.is_active or expired:
        return local, None, True
    ioc.hit_count = int(ioc.hit_count or 0) + 1
    ioc.last_hit_at = now
    local = {
        "matched": True,
        "ioc_id": ioc.id,
        "threat_type": ioc.threat_type,
        "threat_level": ioc.threat_level,
        "hit_count": ioc.hit_count,
    }
    level = str(ioc.threat_level or "malicious").lower()
    source = {
        "provider": "local",
        "verdict": _LEVEL_TO_VERDICT.get(level, "unknown"),
        "score": float(ioc.confidence) if ioc.confidence is not None else None,
        "threat_type": ioc.threat_type,
        "description": ioc.description,
        "tags": list(ioc.tags or []),
        "last_seen": to_iso(ioc.last_seen) if ioc.last_seen else None,
        "cached": False,
        "error": None,
        "latency_ms": 0.0,
    }
    return local, source, False


def _aggregate(sources: list[dict[str, Any]], local_source: dict[str, Any] | None) -> tuple[str, float | None]:
    all_entries = list(sources)
    if local_source is not None:
        all_entries.append(local_source)
    best_verdict = "unknown"
    best_rank = 0
    for entry in all_entries:
        verdict = str(entry.get("verdict") or "unknown").lower()
        rank = _VERDICT_PRIORITY.get(verdict, 0)
        if rank > best_rank:
            best_rank = rank
            best_verdict = verdict
    if best_rank == 0:
        return "unknown", None
    scores: list[float] = []
    for entry in all_entries:
        if str(entry.get("verdict") or "unknown").lower() != best_verdict:
            continue
        score = entry.get("score")
        if isinstance(score, (int, float)) and not isinstance(score, bool):
            scores.append(float(score))
    if best_verdict == "benign" and not scores:
        scores.append(0.0)
    return best_verdict, (round(max(scores), 2) if scores else None)


def _request_id(request: Any) -> str | None:
    if request is None:
        return None
    state = getattr(request, "state", None)
    rid = getattr(state, "request_id", None) if state is not None else None
    return str(rid) if rid else None


def lookup_indicator(
    db: Session,
    *,
    indicator: Any,
    indicator_type: Any = None,
    user: Any = None,
    request: Any = None,
) -> dict[str, Any]:
    started = time.monotonic()
    now = utcnow()
    it, normalized = _parse_indicator(indicator, indicator_type)
    notes: list[str] = []

    local, local_source, was_inactive = _local_lookup(db, it, normalized, now)
    if was_inactive:
        notes.append("本地 IOC 命中但已失效（禁用或过期）")

    providers = db.scalars(
        select(IntelProvider).where(IntelProvider.enabled.is_(True)).order_by(IntelProvider.id.asc())
    ).all()

    sources: list[dict[str, Any]] = []
    errors: list[str] = []
    live_success = 0
    cached_used = 0
    failures = 0

    for provider in providers:
        pname = provider.name
        ttl = int(provider.cache_ttl_seconds or 0)
        cache_row = None
        if ttl > 0:
            cache_row = db.scalar(
                select(IntelCache).where(
                    IntelCache.provider == pname,
                    IntelCache.indicator_type == it,
                    IntelCache.indicator == normalized,
                    IntelCache.expires_at.is_not(None),
                    IntelCache.expires_at > now,
                )
            )
        if cache_row is not None:
            cached_used += 1
            raw_meta = cache_row.raw if isinstance(cache_row.raw, dict) else {}
            sources.append(
                {
                    "provider": pname,
                    "verdict": cache_row.verdict or "unknown",
                    "score": cache_row.score,
                    "threat_type": raw_meta.get("threat_type"),
                    "description": raw_meta.get("description"),
                    "tags": raw_meta.get("tags") or [],
                    "last_seen": raw_meta.get("last_seen"),
                    "cached": True,
                    "error": None,
                    "latency_ms": 0.0,
                }
            )
            continue
        try:
            result = query_provider(provider, normalized, it)
        except ProviderError as exc:
            failures += 1
            errors.append(f"{pname}: {exc.message}")
            sources.append(
                {
                    "provider": pname,
                    "verdict": "unknown",
                    "score": None,
                    "threat_type": None,
                    "description": None,
                    "tags": [],
                    "last_seen": None,
                    "cached": False,
                    "error": exc.message,
                    "latency_ms": None,
                }
            )
            continue
        except Exception as exc:  # noqa: BLE001
            failures += 1
            message = f"{type(exc).__name__}: {exc}"
            errors.append(f"{pname}: {message}")
            sources.append(
                {
                    "provider": pname,
                    "verdict": "unknown",
                    "score": None,
                    "threat_type": None,
                    "description": None,
                    "tags": [],
                    "last_seen": None,
                    "cached": False,
                    "error": message,
                    "latency_ms": None,
                }
            )
            continue
        live_success += 1
        if ttl > 0:
            try:
                if cache_row is None:
                    cache_row = db.scalar(
                        select(IntelCache).where(
                            IntelCache.provider == pname,
                            IntelCache.indicator_type == it,
                            IntelCache.indicator == normalized,
                        )
                    )
                if cache_row is None:
                    cache_row = IntelCache(provider=pname, indicator_type=it, indicator=normalized)
                    db.add(cache_row)
                cache_row.verdict = result.get("verdict")
                cache_row.score = result.get("score")
                cache_row.raw = trim_raw(
                    {
                        "raw": result.get("raw"),
                        "threat_type": result.get("threat_type"),
                        "description": result.get("description"),
                        "tags": result.get("tags"),
                        "last_seen": result.get("last_seen"),
                    }
                )
                cache_row.fetched_at = now
                cache_row.expires_at = now + timedelta(seconds=ttl)
                db.flush()
            except Exception as exc:  # noqa: BLE001
                notes.append(f"{pname}: 缓存写入失败 {type(exc).__name__}")
        sources.append(
            {
                "provider": pname,
                "verdict": result.get("verdict") or "unknown",
                "score": result.get("score"),
                "threat_type": result.get("threat_type"),
                "description": result.get("description"),
                "tags": result.get("tags") or [],
                "last_seen": result.get("last_seen"),
                "cached": False,
                "error": None,
                "latency_ms": result.get("latency_ms"),
            }
        )

    if not providers:
        status = "success" if local["matched"] else "empty"
        degraded = False
        notes.append("未配置启用的外部情报源，仅使用本地 IOC 库")
    elif live_success > 0:
        status = "success" if failures == 0 else "degraded"
        degraded = failures > 0
    elif cached_used > 0:
        status = "cached" if failures == 0 else "degraded"
        degraded = failures > 0
    elif failures > 0:
        status = "failed"
        degraded = True
        notes.append("所有外部情报源查询失败，已降级为本地结果")
    else:
        status = "empty"
        degraded = False
    if degraded and failures > 0 and live_success > 0:
        notes.append(f"{failures} 个情报源查询失败，已降级")

    verdict, score = _aggregate(sources, local_source)
    duration_ms = round((time.monotonic() - started) * 1000.0, 1)
    if len(providers) == 0:
        provider_label = "local"
    elif len(providers) == 1:
        provider_label = providers[0].name
    else:
        provider_label = "multi"
    error_text = "; ".join(errors)[:2000] if errors else None
    query = IntelQuery(
        provider=provider_label,
        indicator=normalized[:512],
        indicator_type=it,
        user_id=getattr(user, "id", None),
        status=status,
        request_id=_request_id(request),
        error=error_text,
        duration_ms=duration_ms,
    )
    db.add(query)
    db.flush()
    write_audit(
        db,
        request=request,
        user=user,
        action="intel.lookup",
        resource_type="intel_query",
        resource_id=query.id,
        detail={
            "indicator": normalized[:200],
            "indicator_type": it,
            "verdict": verdict,
            "degraded": degraded,
            "status": status,
            "local_matched": bool(local["matched"]),
        },
    )
    query_id = query.id
    db.commit()

    response_sources = list(sources)
    if local_source is not None:
        response_sources = [local_source] + response_sources
    return {
        "indicator": normalized,
        "indicator_type": it,
        "verdict": verdict,
        "score": score,
        "sources": response_sources,
        "local": local,
        "degraded": degraded,
        "notes": notes,
        "duration_ms": duration_ms,
        "query_id": query_id,
    }


# ---------------------------------------------------------------------------
# Query log
# ---------------------------------------------------------------------------
def query_to_dict(q: IntelQuery) -> dict[str, Any]:
    return {
        "id": q.id,
        "provider": q.provider,
        "indicator": q.indicator,
        "indicator_type": q.indicator_type,
        "user_id": q.user_id,
        "status": q.status,
        "request_id": q.request_id,
        "error": q.error,
        "duration_ms": q.duration_ms,
        "created_at": to_iso(q.created_at) if q.created_at else None,
    }


def list_queries(
    db: Session,
    *,
    provider: str | None = None,
    status: str | None = None,
    indicator: str | None = None,
    start: datetime | None = None,
    end: datetime | None = None,
    page: int = 1,
    page_size: int = 20,
    sort: str = "-created_at",
) -> dict[str, Any]:
    stmt = select(IntelQuery)
    if provider:
        stmt = stmt.where(IntelQuery.provider == provider)
    if status:
        stmt = stmt.where(IntelQuery.status == status)
    if indicator:
        stmt = stmt.where(IntelQuery.indicator.contains(str(indicator).strip(), autoescape=True))
    if start is not None:
        stmt = stmt.where(IntelQuery.created_at >= start)
    if end is not None:
        stmt = stmt.where(IntelQuery.created_at <= end)
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    page = max(1, int(page or 1))
    page_size = max(1, min(200, int(page_size or 20)))
    if sort == "created_at":
        order = (IntelQuery.created_at.asc(), IntelQuery.id.asc())
    else:
        order = (IntelQuery.created_at.desc(), IntelQuery.id.desc())
    rows = db.scalars(stmt.order_by(*order).offset((page - 1) * page_size).limit(page_size)).all()
    return {
        "items": [query_to_dict(q) for q in rows],
        "total": int(total),
        "page": page,
        "page_size": page_size,
        "pages": int(math.ceil(total / page_size)) if total else 0,
    }


# ---------------------------------------------------------------------------
# Cache / query-log cleanup job
# ---------------------------------------------------------------------------
def cleanup_cache_job() -> dict[str, int]:
    """Delete expired intel cache rows and very old query-log rows."""
    from app.core.db import session_scope

    now = utcnow()
    removed_cache = 0
    removed_queries = 0
    with session_scope() as db:
        res = db.execute(
            sa_delete(IntelCache).where(
                (IntelCache.expires_at.is_not(None)) & (IntelCache.expires_at < now)
            )
        )
        removed_cache = int(res.rowcount or 0)
        res2 = db.execute(
            sa_delete(IntelQuery).where(
                IntelQuery.created_at < now - timedelta(days=QUERY_RETENTION_DAYS)
            )
        )
        removed_queries = int(res2.rowcount or 0)
    return {"removed_cache": removed_cache, "removed_queries": removed_queries}
