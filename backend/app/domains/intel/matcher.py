"""Real-time IOC matching against flows, DNS, TLS sessions and recovered files."""
from __future__ import annotations

import logging
from types import SimpleNamespace
from typing import Any, Callable, Iterable

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core import ensure_utc, event_bus, scheduler, session_scope, upsert_alert, utcnow
from app.models import DnsRecord, Flow, Ioc, RecoveredFile, TlsSession

from .normalize import IocValidationError, normalize_ioc

logger = logging.getLogger("ndr.intel.matcher")

CLEANUP_JOB_NAME = "intel.cache_cleanup"
CLEANUP_INTERVAL_SECONDS = 600.0
CLEANUP_INITIAL_DELAY_SECONDS = 30.0

_SEVERITY_BY_LEVEL = {
    "malicious": "high",
    "suspicious": "medium",
    "benign": "low",
    "unknown": "low",
}
_TITLE_MAX = 180


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _norm(ioc_type: str, value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    try:
        return normalize_ioc(ioc_type, text)
    except IocValidationError:
        return None


def _domain_candidates(name: Any) -> list[tuple[str, str]]:
    """Return [(field, normalized_domain)] for a raw DNS name / SNI."""
    out: list[tuple[str, str]] = []
    normalized = _norm("domain", name)
    if not normalized:
        return out
    out.append(("domain", normalized))
    # all parent suffixes so an IOC on "evil.com" or "bad.evil.com" matches "a.bad.evil.com"
    labels = normalized.split(".")
    for idx in range(1, len(labels) - 1):
        parent = ".".join(labels[idx:])
        if parent and parent != normalized:
            out.append(("base_domain", parent))
    return out


def _answer_candidates(answers: Any) -> list[tuple[str, str, str]]:
    """Extract (ioc_type, field, normalized) from DNS answers."""
    out: list[tuple[str, str, str]] = []
    if not isinstance(answers, (list, tuple)):
        return out
    for item in answers[:30]:
        raw = None
        if isinstance(item, str):
            raw = item
        elif isinstance(item, dict):
            raw = item.get("data") or item.get("value") or item.get("ip") or item.get("address") or item.get("target")
        if not raw:
            continue
        text = str(raw).strip()
        ip_norm = _norm("ip", text)
        if ip_norm:
            out.append(("ip", "answers", ip_norm))
            continue
        dom_norm = _norm("domain", text)
        if dom_norm:
            out.append(("domain", "answers", dom_norm))
    return out


def _load_active_iocs(db: Session, ioc_type: str, values: Iterable[str], now) -> dict[str, Ioc]:
    wanted = {v for v in values if v}
    if not wanted:
        return {}
    # During one capture batch remember both hits and candidate misses on
    # this short-lived Session.  Only values actually observed by the batch
    # are selected; an unrelated active IOC must never be loaded or cached.
    # The cache is discarded after the batch commit/rollback.
    batch_cache = db.info.get("_ndr_ioc_batch_cache")
    if batch_cache is not None:
        cached: dict[str, Ioc | None] = batch_cache.setdefault(ioc_type, {})
        missing = sorted(v for v in wanted if v not in cached)
        if missing:
            rows = db.scalars(
                select(Ioc).where(
                    Ioc.ioc_type == ioc_type,
                    Ioc.is_active.is_(True),
                    Ioc.normalized_value.in_(missing),
                )
            ).all()
            found: dict[str, Ioc] = {}
            for ioc in rows:
                if ioc.expires_at is not None and ensure_utc(ioc.expires_at) <= now:
                    continue
                found[ioc.normalized_value] = ioc
            # None is a negative-cache entry: do not re-query this candidate
            # later in the same batch (nor treat it as an IOC hit).
            for value in missing:
                cached[value] = found.get(value)
        return {v: cached[v] for v in wanted if cached[v] is not None}
    stmt = select(Ioc).where(Ioc.ioc_type == ioc_type, Ioc.is_active.is_(True))
    stmt = stmt.where(Ioc.normalized_value.in_(sorted(wanted)))
    rows = db.scalars(stmt).all()
    found: dict[str, Ioc] = {}
    for ioc in rows:
        if ioc.expires_at is not None and ensure_utc(ioc.expires_at) <= now:
            continue
        found[ioc.normalized_value] = ioc
    return found


def _query_iocs(db: Session, candidates: list[tuple[str, str, str]], now) -> list[tuple[Ioc, str, str]]:
    """candidates: [(ioc_type, field, normalized_value)] -> [(Ioc, field, normalized_value)]."""
    by_type: dict[str, set[str]] = {}
    for ioc_type, _field, value in candidates:
        by_type.setdefault(ioc_type, set()).add(value)
    cache: dict[str, dict[str, Ioc]] = {}
    for ioc_type, values in by_type.items():
        cache[ioc_type] = _load_active_iocs(db, ioc_type, values, now)
    matches: list[tuple[Ioc, str, str]] = []
    seen: set[tuple[int, str, str]] = set()
    for ioc_type, field, value in candidates:
        ioc = cache.get(ioc_type, {}).get(value)
        if ioc is None:
            continue
        key = (id(ioc), field, value)
        if key in seen:
            continue
        seen.add(key)
        matches.append((ioc, field, value))
    return matches


def _emit_ioc_alerts(
    db: Session,
    *,
    entity_type: str,
    entity_id: int | None,
    matches: list[tuple[Ioc, str, str]],
    id_field: str | None,
    src_ip: str | None = None,
    dst_ip: str | None = None,
    asset_id: int | None = None,
    description_prefix: str = "",
) -> int:
    if not matches:
        return 0
    now = utcnow()
    # group by ioc
    grouped: dict[int, tuple[Ioc, list[tuple[str, str]]]] = {}
    for ioc, field, value in matches:
        entry = grouped.get(ioc.id)
        if entry is None:
            grouped[ioc.id] = (ioc, [(field, value)])
        else:
            entry[1].append((field, value))
    emitted = 0
    for ioc, field_values in grouped.values():
        ioc.hit_count = int(ioc.hit_count or 0) + 1
        ioc.last_hit_at = now
        level = str(ioc.threat_level or "malicious").lower()
        severity = _SEVERITY_BY_LEVEL.get(level, "medium")
        value_display = ioc.value if len(ioc.value) <= 120 else ioc.value[:117] + "..."
        threat_type = ioc.threat_type or "unknown"
        title = f"威胁情报命中：{value_display}（{threat_type}）"[:_TITLE_MAX]
        matched_fields = sorted({f for f, _v in field_values})
        desc_parts = []
        if description_prefix:
            desc_parts.append(description_prefix)
        desc_parts.append(
            f"{entity_type} 命中 {ioc.ioc_type.upper()} IOC {value_display}（威胁等级 {level}，来源 {ioc.source or 'manual'}）"
        )
        description = "；".join(desc_parts)[:1000]
        dedup_key = f"ioc:{ioc.id}:{entity_type}:{entity_id if entity_id is not None else 0}"[:128]
        evidence = {
            "ioc": {
                "id": ioc.id,
                "ioc_type": ioc.ioc_type,
                "value": ioc.value,
                "normalized_value": ioc.normalized_value,
                "threat_type": ioc.threat_type,
                "threat_level": level,
                "source": ioc.source,
                "confidence": ioc.confidence,
                "description": ioc.description,
                "tags": list(ioc.tags or []),
            },
            "entity_type": entity_type,
            "entity_id": entity_id,
            "matched_fields": matched_fields,
            "matches": [{"field": f, "matched_value": v} for f, v in field_values],
            "matched_value": field_values[0][1],
            "matched_field": field_values[0][0],
        }
        fields: dict[str, Any] = {"ioc_id": ioc.id}
        if id_field and entity_id is not None:
            fields[id_field] = entity_id
        if src_ip:
            fields["src_ip"] = src_ip
        if dst_ip:
            fields["dst_ip"] = dst_ip
        if asset_id is not None:
            fields["asset_id"] = asset_id
        tags = ["intel", "ioc_match", threat_type]
        confidence = float(ioc.confidence) if ioc.confidence is not None else 80.0
        upsert_alert(
            db,
            title=title,
            source="intel",
            engine="intel",
            alert_type="ioc_match",
            description=description,
            severity=severity,
            dedup_key=dedup_key,
            confidence=confidence,
            tags=tags,
            evidence=evidence,
            **fields,
        )
        emitted += 1
    return emitted


# ---------------------------------------------------------------------------
# Entity matchers
# ---------------------------------------------------------------------------
def _flow_candidates(flow: Any) -> list[tuple[str, str, str]]:
    candidates: list[tuple[str, str, str]] = []
    for field, attr in (("src_ip", "src_ip"), ("dst_ip", "dst_ip")):
        val = _norm("ip", getattr(flow, attr, None))
        if val:
            candidates.append(("ip", field, val))
    return candidates


def match_flow(db: Session, flow: Any) -> int:
    """Match an IOC against a flow's src/dst IPs. Returns alerts upserted."""
    now = utcnow()
    candidates = _flow_candidates(flow)
    matches = _query_iocs(db, candidates, now)
    src_ip = getattr(flow, "src_ip", None)
    dst_ip = getattr(flow, "dst_ip", None)
    prefix = f"流量 {src_ip or '?'}:{getattr(flow, 'src_port', '') or 0} -> {dst_ip or '?'}:{getattr(flow, 'dst_port', '') or 0}"
    aid = getattr(flow, "src_asset_id", None) or getattr(flow, "dst_asset_id", None)
    return _emit_ioc_alerts(
        db,
        entity_type="flow",
        entity_id=getattr(flow, "id", None),
        matches=matches,
        id_field="flow_id",
        src_ip=src_ip,
        dst_ip=dst_ip,
        asset_id=aid,
        description_prefix=prefix,
    )


def _dns_candidates(record: Any) -> list[tuple[str, str, str]]:
    candidates: list[tuple[str, str, str]] = []
    query_name = getattr(record, "query_name", None)
    for field, value in _domain_candidates(query_name):
        candidates.append(("domain", field, value))
    for ioc_type, field, value in _answer_candidates(getattr(record, "answers", None)):
        candidates.append((ioc_type, field, value))
    return candidates


def match_dns(db: Session, record: Any) -> int:
    now = utcnow()
    candidates = _dns_candidates(record)
    query_name = getattr(record, "query_name", None)
    matches = _query_iocs(db, candidates, now)
    qname = (str(query_name) if query_name else "?")[:200]
    qtype = getattr(record, "query_type", None) or "A"
    prefix = f"DNS 查询 {qname} ({qtype}) 来自 {getattr(record, 'src_ip', None) or '?'}"
    return _emit_ioc_alerts(
        db,
        entity_type="dns_record",
        entity_id=getattr(record, "id", None),
        matches=matches,
        id_field="dns_record_id",
        src_ip=getattr(record, "src_ip", None),
        dst_ip=getattr(record, "dst_ip", None),
        asset_id=getattr(record, "asset_id", None),
        description_prefix=prefix,
    )


def _tls_candidates(session: Any) -> list[tuple[str, str, str]]:
    candidates: list[tuple[str, str, str]] = []
    sni = getattr(session, "sni", None)
    for field, value in _domain_candidates(sni):
        candidates.append(("domain", field, value))
    for attr in ("ja3", "ja3s"):
        val = _norm("ja3", getattr(session, attr, None))
        if val:
            candidates.append(("ja3", attr, val))
    cert_sha = _norm("sha256", getattr(session, "cert_sha256", None))
    if cert_sha:
        candidates.append(("sha256", "cert_sha256", cert_sha))
    for field, attr in (("src_ip", "src_ip"), ("dst_ip", "dst_ip")):
        val = _norm("ip", getattr(session, attr, None))
        if val:
            candidates.append(("ip", field, val))
    return candidates


def match_tls(db: Session, session: Any) -> int:
    now = utcnow()
    candidates = _tls_candidates(session)
    sni = getattr(session, "sni", None)
    matches = _query_iocs(db, candidates, now)
    src_ip = getattr(session, "src_ip", None)
    dst_ip = getattr(session, "dst_ip", None)
    prefix = f"TLS 会话 {src_ip or '?'} -> {dst_ip or '?'}:{getattr(session, 'dst_port', '') or 0} SNI={sni or '-'}"
    return _emit_ioc_alerts(
        db,
        entity_type="tls_session",
        entity_id=getattr(session, "id", None),
        matches=matches,
        id_field="tls_session_id",
        src_ip=src_ip,
        dst_ip=dst_ip,
        asset_id=getattr(session, "asset_id", None),
        description_prefix=prefix,
    )


def _file_candidates(rfile: Any) -> list[tuple[str, str, str]]:
    candidates: list[tuple[str, str, str]] = []
    for attr, ioc_type in (("sha256", "sha256"), ("md5", "md5"), ("sha1", "sha1")):
        val = _norm(ioc_type, getattr(rfile, attr, None))
        if val:
            candidates.append((ioc_type, attr, val))
    source_url = getattr(rfile, "source_url", None)
    if source_url:
        val = _norm("url", source_url)
        if val:
            candidates.append(("url", "source_url", val))
        try:
            from urllib.parse import urlsplit

            host = urlsplit(str(source_url)).hostname
        except Exception:  # noqa: BLE001
            host = None
        if host:
            dom = _norm("domain", host)
            if dom:
                candidates.append(("domain", "source_url_host", dom))
    for field, attr in (("source_ip", "source_ip"), ("dest_ip", "dest_ip")):
        val = _norm("ip", getattr(rfile, attr, None))
        if val:
            candidates.append(("ip", field, val))
    return candidates


def match_file(db: Session, rfile: Any) -> int:
    now = utcnow()
    candidates = _file_candidates(rfile)
    matches = _query_iocs(db, candidates, now)
    prefix = f"样本文件 {getattr(rfile, 'filename', None) or '?'} (sha256={getattr(rfile, 'sha256', None) or '?'})"
    src_ip = getattr(rfile, "source_ip", None) or getattr(rfile, "dest_ip", None)
    return _emit_ioc_alerts(
        db,
        entity_type="recovered_file",
        entity_id=getattr(rfile, "id", None),
        matches=matches,
        id_field="file_id",
        src_ip=src_ip,
        dst_ip=getattr(rfile, "dest_ip", None),
        asset_id=None,
        description_prefix=prefix,
    )


# ---------------------------------------------------------------------------
# Event bus integration
# ---------------------------------------------------------------------------
_ENTITY_SPECS: dict[str, dict[str, Any]] = {
    "flow": {
        "model": Flow,
        "matcher": match_flow,
        "id_keys": ("flow_id", "id"),
        "wrapper_keys": ("flow",),
        "defaults": {"src_ip": None, "dst_ip": None},
    },
    "dns_record": {
        "model": DnsRecord,
        "matcher": match_dns,
        "id_keys": ("dns_record_id", "record_id", "dns_id", "id"),
        "wrapper_keys": ("dns_record", "dns", "record"),
        "defaults": {"query_name": None, "answers": []},
    },
    "tls_session": {
        "model": TlsSession,
        "matcher": match_tls,
        "id_keys": ("tls_session_id", "session_id", "tls_id", "id"),
        "wrapper_keys": ("tls_session", "tls", "session"),
        "defaults": {"sni": None, "ja3": None, "ja3s": None, "cert_sha256": None},
    },
    "recovered_file": {
        "model": RecoveredFile,
        "matcher": match_file,
        "id_keys": ("file_id", "recovered_file_id", "recovered_id", "id"),
        "wrapper_keys": ("recovered_file", "file", "record"),
        "defaults": {"filename": None, "sha256": None, "md5": None, "sha1": None},
    },
}

_EVENT_TOPICS: list[tuple[str, str]] = [
    ("flow.created", "flow"),
    ("dns.created", "dns_record"),
    ("dns_record.created", "dns_record"),
    ("tls.created", "tls_session"),
    ("tls_session.created", "tls_session"),
    ("file.recovered", "recovered_file"),
    ("recovered_file.created", "recovered_file"),
]

# Only the columns each matcher reads are loaded for a batch.  In particular a
# flow alert does not need its large http/metadata JSON or other UI columns.
_BATCH_COLUMNS: dict[str, tuple[str, ...]] = {
    "flow": ("id", "src_ip", "src_port", "dst_ip", "dst_port", "src_asset_id", "dst_asset_id"),
    "dns_record": ("id", "query_name", "query_type", "answers", "src_ip", "dst_ip", "asset_id"),
    "tls_session": ("id", "sni", "ja3", "ja3s", "cert_sha256", "src_ip", "dst_ip", "dst_port", "asset_id"),
    "recovered_file": ("id", "filename", "sha256", "md5", "sha1", "source_url", "source_ip", "dest_ip"),
}

_CANDIDATE_BUILDERS: dict[str, Callable[[Any], list[tuple[str, str, str]]]] = {
    "flow": _flow_candidates,
    "dns_record": _dns_candidates,
    "tls_session": _tls_candidates,
    "recovered_file": _file_candidates,
}


def _extract_payload(data: Any, spec: dict[str, Any]) -> dict[str, Any] | None:
    if not isinstance(data, dict):
        return None
    for key in spec["wrapper_keys"]:
        inner = data.get(key)
        if isinstance(inner, dict):
            merged = dict(data)
            merged.pop(key, None)
            merged.update(inner)
            return merged
    return data


def _find_id(payload: dict[str, Any], id_keys: tuple[str, ...]) -> int | None:
    for key in id_keys:
        val = payload.get(key)
        if val is None and key != "id":
            continue
        if val is None:
            continue
        try:
            return int(val)
        except (TypeError, ValueError):
            continue
    return None


def _match_entity_in_session(db: Session, event: Any, entity: str) -> None:
    spec = _ENTITY_SPECS[entity]
    if not isinstance(event, dict):
        return
    etype = str(event.get("type") or "")
    data = event.get("data")
    payload = _extract_payload(data, spec)
    if payload is None:
        return
    entity_id = _find_id(payload, spec["id_keys"])
    matcher: Callable[[Session, Any], int] = spec["matcher"]
    row: Any = None
    if entity_id is not None:
        try:
            row = db.get(spec["model"], entity_id)
        except Exception:  # noqa: BLE001
            row = None
    if row is None:
        # tolerate inline payloads (no persisted row / id yet)
        shim_fields = dict(spec["defaults"])
        shim_fields.update(payload)
        shim_fields["id"] = entity_id
        shim_fields["type"] = etype
        row = SimpleNamespace(**shim_fields)
    matcher(db, row)
    db.flush()


def _handle_entity_event(event: Any, entity: str) -> None:
    try:
        if not isinstance(event, dict):
            return
        with session_scope() as db:
            _match_entity_in_session(db, event, entity)
    except Exception:  # pragma: no cover - background safety
        logger.exception("intel IOC matcher failed for %s event", entity)


def _prefetch_batch_rows(
    db: Session, wanted: dict[str, set[int]]
) -> dict[str, dict[int, Any]]:
    """Load each entity kind once using only matcher-relevant columns."""
    maps: dict[str, dict[int, Any]] = {}
    for entity, ids in wanted.items():
        if not ids:
            continue
        model = _ENTITY_SPECS[entity]["model"]
        columns = [getattr(model, name) for name in _BATCH_COLUMNS[entity]]
        rows = db.execute(select(*columns).where(model.id.in_(sorted(ids)))).all()
        maps[entity] = {row.id: SimpleNamespace(**dict(row._mapping)) for row in rows}
    return maps


def _prepare_batch_rows(
    db: Session, events: list[dict[str, Any]], by_type: dict[str, str]
) -> list[tuple[str, Any]]:
    """Resolve payloads/ids once, in event order, with inline fallback intact."""
    pending: list[tuple[str, dict[str, Any], int | None, str]] = []
    wanted: dict[str, set[int]] = {}
    for event in events:
        entity = by_type.get(str(event.get("type") or ""))
        if entity is None:
            continue
        spec = _ENTITY_SPECS[entity]
        payload = _extract_payload(event.get("data"), spec)
        if payload is None:
            continue
        entity_id = _find_id(payload, spec["id_keys"])
        etype = str(event.get("type") or "")
        pending.append((entity, payload, entity_id, etype))
        if entity_id is not None:
            wanted.setdefault(entity, set()).add(entity_id)

    maps = _prefetch_batch_rows(db, wanted)
    prepared: list[tuple[str, Any]] = []
    for entity, payload, entity_id, etype in pending:
        row = maps.get(entity, {}).get(entity_id) if entity_id is not None else None
        if row is None:
            # Same inline-payload fallback as _match_entity_in_session: a
            # missing persisted row must not discard an event's payload.
            spec = _ENTITY_SPECS[entity]
            shim_fields = dict(spec["defaults"])
            shim_fields.update(payload)
            shim_fields["id"] = entity_id
            shim_fields["type"] = etype
            row = SimpleNamespace(**shim_fields)
        prepared.append((entity, row))
    return prepared


def _prefetch_batch_iocs(
    db: Session, prepared: list[tuple[str, Any]], now
) -> None:
    """One candidate-value SELECT per IOC type for the whole batch.

    The populated per-batch cache, rather than a second matching path, is what
    the ordinary entity matchers consume: hits and negative misses therefore
    keep the exact expiry/typing semantics of _load_active_iocs.
    """
    by_type: dict[str, set[str]] = {}
    for entity, row in prepared:
        for ioc_type, _field, value in _CANDIDATE_BUILDERS[entity](row):
            by_type.setdefault(ioc_type, set()).add(value)
    for ioc_type, values in by_type.items():
        _load_active_iocs(db, ioc_type, values, now)


def _handle_capture_batch(events: list[dict[str, Any]]) -> None:
    """Match a drained capture batch in one session (t27/t43).

    With no active IOC the batch avoids opening a session at all.  Otherwise
    entity rows and observed IOC candidates are prefetched once per kind/type
    for the short-lived batch session; alerts, hit counters, flush ordering
    and commit still use the ordinary matcher/upsert path.  A failure rolls
    back and falls back to per-event handlers.
    """
    by_type = {topic: entity for topic, entity in _EVENT_TOPICS}
    try:
        with session_scope() as db:
            has_ioc = db.scalar(select(Ioc.id).where(Ioc.is_active.is_(True)).limit(1))
            if has_ioc is None:
                return
            db.info["_ndr_ioc_batch_cache"] = {}
            try:
                prepared = _prepare_batch_rows(db, events, by_type)
                if prepared:
                    _prefetch_batch_iocs(db, prepared, utcnow())
                    for entity, row in prepared:
                        _ENTITY_SPECS[entity]["matcher"](db, row)
                        db.flush()
                db.flush()
            finally:
                db.info.pop("_ndr_ioc_batch_cache", None)
    except Exception:
        logger.warning("intel IOC batch failed; retrying events individually", exc_info=True)
        for event in events:
            entity = by_type.get(str(event.get("type") or ""))
            if entity:
                _handle_entity_event(event, entity)


def handle_flow_event(event: Any) -> None:
    _handle_entity_event(event, "flow")


def handle_dns_event(event: Any) -> None:
    _handle_entity_event(event, "dns_record")


def handle_tls_event(event: Any) -> None:
    _handle_entity_event(event, "tls_session")


def handle_file_event(event: Any) -> None:
    _handle_entity_event(event, "recovered_file")


_HANDLERS: dict[str, Callable[[Any], None]] = {
    "flow": handle_flow_event,
    "dns_record": handle_dns_event,
    "tls_session": handle_tls_event,
    "recovered_file": handle_file_event,
}


def install_hooks(app: Any = None) -> None:
    """Subscribe IOC matching handlers (idempotent) and register cleanup job."""
    for topic, entity in _EVENT_TOPICS:
        handler = _HANDLERS[entity]
        try:
            event_bus.unsubscribe(topic, handler)
        except Exception:  # noqa: BLE001
            pass
    event_bus.subscribe_batch([topic for topic, _ in _EVENT_TOPICS], _handle_capture_batch)
    try:
        from .lookup import cleanup_cache_job

        scheduler.register(
            CLEANUP_JOB_NAME,
            cleanup_cache_job,
            CLEANUP_INTERVAL_SECONDS,
            initial_delay=CLEANUP_INITIAL_DELAY_SECONDS,
            jitter=5.0,
        )
    except Exception:  # pragma: no cover
        logger.exception("failed to register intel cleanup job")
    if app is not None:
        try:
            app.state.ndr_intel_hooks_installed = True
        except Exception:  # noqa: BLE001
            pass


__all__ = [
    "CLEANUP_JOB_NAME",
    "install_hooks",
    "match_flow",
    "match_dns",
    "match_tls",
    "match_file",
    "handle_flow_event",
    "handle_dns_event",
    "handle_tls_event",
    "handle_file_event",
]
