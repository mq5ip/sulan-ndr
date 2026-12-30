"""Event-driven detection orchestration.

Subscribes to capture events (flow.created / dns.created / tls.created /
file.recovered) and runs the IDS / AV engines.  Handlers are defensive: a
malformed or unknown event must never crash the capture pipeline.
"""
from __future__ import annotations

import contextvars
import copy
import logging
import os
import queue
import threading
import time
from types import SimpleNamespace
from typing import Any, Optional

from sqlalchemy import Integer, any_, bindparam, func, select, text
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.orm.attributes import set_committed_value

from app.core import SessionLocal, event_bus
from app.core.db import is_locked_error
from app.core.events import PENDING_EVENTS_KEY
from app.core.settings_service import setting_read_scope
from app.models.traffic import DnsRecord, Flow, RecoveredFile, TlsSession

from . import prepared_cache
from . import service as detection_service

logger = logging.getLogger("ndr.detection.orchestrator")

_lock = threading.Lock()
_subscribed = False

_FLOW_FIELDS = (
    "id", "flow_key", "capture_task_id", "probe_id", "src_ip", "src_port", "dst_ip", "dst_port",
    "protocol", "app_protocol", "direction", "start_time", "end_time", "duration_ms", "packets_fwd",
    "packets_rev", "bytes_fwd", "bytes_rev", "packets_total", "bytes_total", "src_asset_id",
    "dst_asset_id", "tcp_state", "pcap_file_id", "alert_count", "risk_score", "http", "meta",
)

# t50: fixed array binds give the three batch prefetch reads stable SQL text
# and one primary-key / flow-id plan regardless of how many ids a batch has.
# Bound the prefetch by partition time so TimescaleDB can exclude older,
# compressed chunks.  Without it a plain ``id = ANY(...)`` lookup scans every
# compressed chunk's metadata and becomes a multi-second full-column scan once
# old chunks are compressed (live host: prefetch ~1.3s per batch, starving the
# event bus queue).  Detection events are emitted right after capture commit,
# so a 2-day window keeps all relevant live rows while pruning compressed
# chunks at plan time.
_PREFETCH_FLOWS_SQL = select(Flow).where(
    Flow.id == any_(bindparam("prefetch_flow_ids", type_=ARRAY(Integer))),
    Flow.start_time >= func.now() - text("INTERVAL '2 days'"),
    Flow.start_time <= func.now() + text("INTERVAL '1 day'"),
)
_PREFETCH_DNS_SQL = select(DnsRecord).where(
    DnsRecord.flow_id == any_(bindparam("prefetch_dns_flow_ids", type_=ARRAY(Integer)))
).order_by(DnsRecord.flow_id.asc(), DnsRecord.id.asc())
_PREFETCH_TLS_SQL = select(TlsSession).where(
    TlsSession.flow_id == any_(bindparam("prefetch_tls_flow_ids", type_=ARRAY(Integer)))
).order_by(TlsSession.flow_id.asc(), TlsSession.id.asc())


def _data_of(event: Any) -> dict:
    if isinstance(event, dict):
        data = event.get("data")
        if isinstance(data, dict):
            return data
        return {}
    return {}


def _as_int(value: Any) -> Optional[int]:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    try:
        return int(str(value).strip())
    except Exception:  # noqa: BLE001
        return None


def _nested(data: dict, *keys: str) -> Optional[dict]:
    for k in keys:
        v = data.get(k)
        if isinstance(v, dict):
            return v
    return None


def _flow_ref_id(data: dict) -> Optional[int]:
    nested = _nested(data, "flow")
    flow_id = _as_int(data.get("flow_id"))
    if flow_id is None and nested is not None:
        flow_id = _as_int(nested.get("id") if "id" in nested else nested.get("flow_id"))
    if flow_id is None and nested is None:
        flow_id = _as_int(data.get("id"))
    return flow_id


def _flow_from_data(db, data: dict, flow_map: Optional[dict] = None) -> Any:
    nested = _nested(data, "flow")
    source = nested if nested else data
    flow_id = _flow_ref_id(data)
    if flow_id is not None:
        flow = (flow_map.get(flow_id) if flow_map is not None else db.get(Flow, flow_id))
        if flow is not None:
            return flow
    if nested is None and "src_ip" not in data and "dst_ip" not in data and "flow_key" not in data:
        return None
    ns = SimpleNamespace(
        id=flow_id,
        flow_key=source.get("flow_key"),
        capture_task_id=source.get("capture_task_id"),
        probe_id=source.get("probe_id"),
        src_ip=source.get("src_ip"),
        src_port=_as_int(source.get("src_port")),
        dst_ip=source.get("dst_ip"),
        dst_port=_as_int(source.get("dst_port")),
        protocol=source.get("protocol"),
        app_protocol=source.get("app_protocol"),
        direction=source.get("direction"),
        pcap_file_id=_as_int(source.get("pcap_file_id")),
        dst_asset_id=_as_int(source.get("dst_asset_id")),
        src_asset_id=_as_int(source.get("src_asset_id")),
        asset_id=_as_int(source.get("asset_id")),
        alert_count=0,
        risk_score=0.0,
    )
    ns.http = source.get("http") if isinstance(source.get("http"), dict) else source.get("http")
    meta = source.get("meta")
    if meta is None:
        meta = source.get("metadata")
    ns.meta = meta
    # top-level convenience fields sometimes shipped flat in the event payload
    for k in ("method", "uri", "url", "path", "query", "host", "headers", "body", "user_agent", "status_code", "file_type", "file_name", "payload", "payload_preview", "visible_strings"):
        if k in data and k not in source:
            setattr(ns, k, data.get(k))
    return ns


def _load_related(db, flow: Any, data: dict, related_map: Optional[dict] = None) -> tuple[list, list]:
    dns_list: list = []
    tls_list: list = []
    fid = _as_int(getattr(flow, "id", None))
    if fid is not None and hasattr(flow, "_sa_instance_state"):
        try:
            if related_map is not None:
                cached_dns, cached_tls = related_map.get(fid, ([], []))
                dns_list = list(cached_dns)
                tls_list = list(cached_tls)
            else:
                dns_list = list(db.scalars(select(DnsRecord).where(DnsRecord.flow_id == fid).order_by(DnsRecord.id.asc())).all())
                tls_list = list(db.scalars(select(TlsSession).where(TlsSession.flow_id == fid).order_by(TlsSession.id.asc())).all())
        except Exception:  # noqa: BLE001
            logger.debug("failed loading related dns/tls", exc_info=True)
    for key, target_name in (("dns_record", "dns"), ("dns", "dns"), ("dns_records", "dns")):
        v = data.get(key)
        if isinstance(v, dict):
            dns_list.append(SimpleNamespace(**v))
        elif isinstance(v, list):
            for item in v:
                if isinstance(item, dict):
                    dns_list.append(SimpleNamespace(**item))
    for key in ("tls_session", "tls", "tls_sessions"):
        v = data.get(key)
        if isinstance(v, dict):
            tls_list.append(SimpleNamespace(**v))
        elif isinstance(v, list):
            for item in v:
                if isinstance(item, dict):
                    tls_list.append(SimpleNamespace(**item))
    return dns_list, tls_list


# t18: transient lock/serialization errors under concurrent 24h reads used to
# drop IDS alerts (run_ids) or app-identification metadata.  Each phase now
# retries such an error on a fresh session instead of losing the event.
_LOCK_RETRY_ATTEMPTS = 4
_LOCK_RETRY_BASE_DELAY = 0.25

# r12: ambient transaction for one drained batch.  The batch functions below
# keep their original standalone signatures (fresh Session + commit); when
# _dispatch_batch sets this ContextVar they join the batch's single Session
# instead, and the batch commits once at the end (group commit: every row and
# publish_after_commit event is still durable before the batch is acknowledged).
_BATCH_TXN: contextvars.ContextVar[Optional["_BatchTxn"]] = contextvars.ContextVar(
    "ndr_detection_batch_txn", default=None
)
_FLOW_PHASE_MAPS: contextvars.ContextVar[Optional[tuple[dict, dict]]] = contextvars.ContextVar(
    "ndr_detection_flow_phase_maps", default=None
)
_last_batch_stats: Optional[dict[str, Any]] = None
_stats_lock = threading.Lock()


def get_batch_diagnostics() -> Optional[dict[str, Any]]:
    """Immutable, lock-copied diagnostics for the most recent drained batch."""
    with _stats_lock:
        return copy.deepcopy(_last_batch_stats)


class _BatchTxn:
    """Bookkeeping for the single transaction used by one drained batch."""

    def __init__(self, db):
        self.db = db
        # r15: when the EventBus worker already opened an ambient batch scope,
        # the detection batch joins THAT Session and leaves the single real
        # COMMIT to the scope (so downstream subscribers can join it too).
        # Standalone calls (tests, direct _dispatch_batch) keep own Session.
        self.deferred_to_scope = None
        self.staged: dict[str, tuple[list[Any], Any]] = {}
        self.prefetch = None
        self.commits = 0
        self.commit_failures = 0
        self.savepoints = 0
        self.fallbacks: dict[str, int] = {}
        self.events: dict[str, Any] = {}
        self.ms: dict[str, float] = {}
        self.engine_config: Optional[dict] = None

    def add_ms(self, key: str, started: float) -> None:
        self.ms[key] = self.ms.get(key, 0.0) + (time.perf_counter() - started) * 1000.0

    def stage(self, key: str, events: list[Any], fallback) -> None:
        self.staged[key] = (list(events), fallback)

    def snapshot(self) -> dict[str, Any]:
        return {
            "events": dict(self.events),
            "input_events": int(self.events.get("input_events", 0) or 0),
            "total_ms": float(self.events.get("total_ms", 0.0) or 0.0),
            "engine_config_reads": int(self.events.get("engine_config_reads", 0) or 0),
            "get_setting_calls": int(self.events.get("get_setting_calls", 0) or 0),
            "prepared_cache": dict(self.events.get("prepared_cache", {})),
            "commits": self.commits,
            "commit_failures": self.commit_failures,
            "savepoints": self.savepoints,
            "prefetch_loads": self.events.get("prefetch_loads", 0),
            "prefetch_reused": self.events.get("prefetch_reused", 0),
            "fallbacks": dict(self.fallbacks),
            "ms": {
                key: round(float(self.ms.get(key, 0.0)), 3)
                for key in (
                    "ids_context", "prefetch", "flow_ids", "app_context",
                    "app_identify", "app_persist", "dns_ids", "tls_ids",
                    "av_context", "file_av", "commit",
                )
            },
        }


def _attempt_in_savepoint(tx: "_BatchTxn", fn):
    """Run one batch-phase attempt inside a SAVEPOINT of the batch Session.

    A failed attempt rolls back only its own writes.  Events registered via
    publish_after_commit are appended to ``session.info`` and published by the
    after_commit listener; they are truncated back to the pre-attempt mark so
    rolled-back rows are never announced.
    """
    db = tx.db
    pending = db.info.get(PENDING_EVENTS_KEY)
    mark = len(pending) if pending is not None else None
    tx.savepoints += 1
    try:
        with db.begin_nested():
            return fn()
    except Exception:
        current = db.info.get(PENDING_EVENTS_KEY)
        if current is not None:
            if mark is None:
                current.clear()
            elif len(current) > mark:
                del current[mark:]
        raise


def _run_group_fallback(tx: "_BatchTxn", key: str, events: list[Any], fallback) -> None:
    tx.fallbacks[key] = tx.fallbacks.get(key, 0) + len(events)
    fallback(events)


def _commit_staged(tx: "_BatchTxn", *, flush_now: bool = False) -> bool:
    """Commit every phase staged so far in the batch Session (one fsync).

    On failure the whole transaction is rolled back (nothing becomes visible)
    and each staged group is replayed through its original per-event handler.
    Returns True only when the commit itself succeeded.
    """
    staged = list(tx.staged.items())
    if not staged:
        return True
    scope = tx.deferred_to_scope
    if scope is not None and not scope.closed and not flush_now:
        # r15: join the EventBus cycle transaction.  Rows and pending events
        # stay in the ambient Session; the cycle commits them once (and then
        # publishes every pending event) or rolls them back on failure.
        tx.staged.clear()
        tx.events["deferred_to_event_batch"] = 1
        return True
    tx.staged.clear()
    started = time.perf_counter()
    try:
        if scope is not None and not scope.closed:
            # Error/fallback path needs a durable partial commit now so the
            # independent per-event fallback sessions can see it.
            scope.finish_round()
            tx.commits += 1
            tx.add_ms("commit", started)
            tx.prefetch = None
            return True
        tx.db.commit()
    except Exception:  # noqa: BLE001
        tx.commit_failures += 1
        tx.add_ms("commit_failed", started)
        logger.exception("detection batch commit failed; retrying staged events individually")
        try:
            tx.db.rollback()
        except Exception:  # noqa: BLE001
            logger.exception("detection batch rollback failed")
        tx.prefetch = None
        drop_apps = any(key == "flow_ids" for key, _ in staged)
        for key, (events, fallback) in staged:
            if drop_apps and key == "flow_apps":
                # The legacy flow handler performs IDS + app identification.
                continue
            try:
                _run_group_fallback(tx, key, events, fallback)
            except Exception:  # noqa: BLE001
                logger.exception("detection %s per-event fallback failed", key)
        return False
    tx.commits += 1
    tx.add_ms("commit", started)
    tx.prefetch = None
    return True


def _retry_on_lock(label: str, fn, *, tx_aware: bool = False):
    for attempt in range(_LOCK_RETRY_ATTEMPTS):
        try:
            if tx_aware:
                tx = _BATCH_TXN.get()
                if tx is not None:
                    return _attempt_in_savepoint(tx, fn)
            return fn()
        except Exception as exc:  # noqa: BLE001 - re-raised when not a lock error
            if not is_locked_error(exc) or attempt >= _LOCK_RETRY_ATTEMPTS - 1:
                raise
            logger.warning(
                "detection %s hit database lock, retrying (%s/%s)",
                label, attempt + 1, _LOCK_RETRY_ATTEMPTS,
            )
            tx = _BATCH_TXN.get() if tx_aware else None
            if tx is not None and tx.staged:
                # The failed attempt's savepoint is already rolled back; make
                # earlier phases durable and release their row locks before
                # sleeping and retrying.
                _commit_staged(tx)
            time.sleep(_LOCK_RETRY_BASE_DELAY * (attempt + 1))


def _flow_ids_in_session(db, data: dict, batch_context=None, flow_map=None, related_map=None) -> tuple[bool, int, int]:
    flow = _flow_from_data(db, data, flow_map)
    if flow is None:
        return False, 0, 0
    dns_list, tls_list = _load_related(db, flow, data, related_map)
    _, created, updated = detection_service.run_ids(db, flow=flow, dns_records=dns_list, tls_sessions=tls_list, batch_context=batch_context)
    return True, created, updated


def _flow_apps_in_session(db, data: dict, batch_context=None, flow_map=None, related_map=None, persist: bool = True):
    flow = _flow_from_data(db, data, flow_map)
    if flow is None:
        return None
    dns_list, tls_list = _load_related(db, flow, data, related_map)
    return detection_service.identify_apps(db, flow=flow, dns_records=dns_list, tls_sessions=tls_list, batch_context=batch_context, persist=persist)


def _flow_ids_once(data: dict) -> tuple[bool, int, int]:
    with SessionLocal() as db:
        result = _flow_ids_in_session(db, data)
        db.commit()
    return result


def _prefetch_flow_maps(db, datas: list[dict]) -> tuple[dict, dict]:
    """Resolve a drained batch's flows and DNS/TLS children with three bulk reads."""
    ids = {fid for fid in (_flow_ref_id(d) for d in datas) if fid is not None}
    if not ids:
        return {}, {}
    ordered = sorted(ids)
    flows = {
        f.id: f
        for f in db.scalars(_PREFETCH_FLOWS_SQL, {"prefetch_flow_ids": ordered}).all()
    }
    persistent = [fid for fid, flow in flows.items() if hasattr(flow, "_sa_instance_state")]
    if not persistent:
        return flows, {}
    dns_by_flow: dict[int, list] = {}
    for record in db.scalars(_PREFETCH_DNS_SQL, {"prefetch_dns_flow_ids": persistent}).all():
        dns_by_flow.setdefault(record.flow_id, []).append(record)
    tls_by_flow: dict[int, list] = {}
    for record in db.scalars(_PREFETCH_TLS_SQL, {"prefetch_tls_flow_ids": persistent}).all():
        tls_by_flow.setdefault(record.flow_id, []).append(record)
    related = {fid: (dns_by_flow.get(fid, []), tls_by_flow.get(fid, [])) for fid in persistent}
    return flows, related


def _flow_apps_once(data: dict):
    with SessionLocal() as db:
        result = _flow_apps_in_session(db, data)
        db.commit()
    return result


def _shared_ids_batch(shared_state: dict[str, Any], label: str, fn):
    """Prepare one detached IDS context per successful drained batch phase.

    The first flow/DNS/TLS transaction to run prepares the snapshot and the
    following phases in the same _dispatch_batch call reuse it.  A failed
    attempt discards it before the bounded lock retry or per-event fallback,
    so a retry/fallback never inherits a context tainted by rollback.
    """
    def attempt():
        batch_context = shared_state.get("context")
        if batch_context is None:
            started = time.perf_counter()
            tx = _BATCH_TXN.get()
            with SessionLocal() as setup_db:
                batch_context = detection_service.prepare_batch_context(
                    setup_db, ids=True, cache=True,
                    engine_config=tx.engine_config if tx is not None else None,
                )
            if tx is not None:
                tx.add_ms("ids_context", started)
            shared_state["context"] = batch_context
        try:
            return fn(batch_context)
        except Exception:
            shared_state.pop("context", None)
            raise
    return _retry_on_lock(label, attempt, tx_aware=True)


def _tx_flow_maps(tx: "_BatchTxn", db, datas: list[dict], *, count_reuse: bool = True) -> tuple[dict, dict]:
    """Shared, incrementally extended prefetch for the flow phases of one batch."""
    cached = tx.prefetch
    if cached is not None:
        _, flow_map, related_map = cached
        missing = sorted({fid for fid in (_flow_ref_id(d) for d in datas) if fid is not None and fid not in flow_map})
        if not missing:
            if count_reuse:
                tx.events["prefetch_reused"] = tx.events.get("prefetch_reused", 0) + 1
            return flow_map, related_map
        started = time.perf_counter()
        extra_flows, extra_related = _prefetch_flow_maps(db, [{"flow_id": fid} for fid in missing])
        flow_map.update(extra_flows)
        related_map.update(extra_related)
        tx.add_ms("prefetch", started)
        tx.events["prefetch_loads"] = tx.events.get("prefetch_loads", 0) + 1
        tx.events["prefetch_incremental"] = tx.events.get("prefetch_incremental", 0) + len(missing)
        tx.prefetch = (tuple(sorted(flow_map)), flow_map, related_map)
        return flow_map, related_map
    started = time.perf_counter()
    flow_map, related_map = _prefetch_flow_maps(db, datas)
    tx.add_ms("prefetch", started)
    tx.events["prefetch_loads"] = tx.events.get("prefetch_loads", 0) + 1
    tx.prefetch = (tuple(sorted(flow_map)), flow_map, related_map)
    return flow_map, related_map


def _flow_ids_batch_once(datas: list[dict], batch_context=None) -> tuple[int, int, int]:
    """Flow IDS for one drained batch (one commit; joins the batch tx if any)."""
    found = created_total = updated_total = 0
    tx = _BATCH_TXN.get()
    if tx is not None:
        db = tx.db
        if batch_context is None:
            started = time.perf_counter()
            batch_context = detection_service.prepare_batch_context(
                db, ids=True, cache=True, engine_config=tx.engine_config,
            )
            tx.add_ms("ids_context", started)
        flow_map, related_map = _tx_flow_maps(tx, db, datas)
        started = time.perf_counter()
        for data in datas:
            found_i, created, updated = _flow_ids_in_session(db, data, batch_context, flow_map, related_map)
            found += int(found_i)
            created_total += created
            updated_total += updated
        tx.add_ms("flow_ids", started)
        return found, created_total, updated_total
    with SessionLocal() as db:
        # Direct callers get a fresh snapshot.  _dispatch_batch supplies the
        # detached snapshot shared by the IDS phases of one drained batch.
        if batch_context is None:
            batch_context = detection_service.prepare_batch_context(db, ids=True, cache=True)
        flow_map, related_map = _prefetch_flow_maps(db, datas)
        for data in datas:
            found_i, created, updated = _flow_ids_in_session(db, data, batch_context, flow_map, related_map)
            found += int(found_i)
            created_total += created
            updated_total += updated
        db.commit()
    return found, created_total, updated_total


_APP_PERSIST_QUEUE: Optional["queue.Queue[Any]"] = None
_APP_PERSIST_THREAD: Optional[threading.Thread] = None
_APP_PERSIST_LOCK = threading.Lock()
_APP_PERSIST_QUEUE_MAX = 100000


def _app_persist_skip_no_match_enabled() -> bool:
    """Skip no_match annotation UPDATEs in production release by default.

    On a large live database every stored flow row was rewritten with an
    app_identification JSON patch; for no-match flows (the dominant share of
    mirror traffic) this carried no identification result and doubled flow
    UPDATE volume.  Production release defaults to skipping no_match writes;
    tests/dev keep the full contract.  Explicit NDR_APP_PERSIST_SKIP_NO_MATCH
    always wins.
    """
    raw = os.environ.get("NDR_APP_PERSIST_SKIP_NO_MATCH")
    if raw is not None and raw.strip():
        return raw.strip().lower() in ("1", "true", "yes", "on")
    try:
        from app.core.config import settings

        return (
            str(settings.ndr_env or "").strip().lower() in ("production", "prod")
            and settings.is_release
        )
    except Exception:  # pragma: no cover - defensive
        return False


def _app_persist_async_enabled() -> bool:
    """Offload app annotation persistence from the event-bus thread in production.

    Application identification is metadata-only; its DB UPDATE can wait behind
    large flow indexes and capture writer commits.  Keeping it synchronous on
    the single event-bus dispatch thread directly lowers flow-event throughput.
    Tests/default environments keep the synchronous contract; production
    release (or explicit NDR_APP_PERSIST_ASYNC=1) uses the bounded background
    writer.  An explicit env value always wins.
    """
    raw = os.environ.get("NDR_APP_PERSIST_ASYNC")
    if raw is not None and raw.strip():
        return raw.strip().lower() in ("1", "true", "yes", "on")
    try:
        from app.core.config import settings

        return (
            str(settings.ndr_env or "").strip().lower() in ("production", "prod")
            and settings.is_release
        )
    except Exception:  # pragma: no cover - defensive
        return False


def _app_persist_worker_loop(q: "queue.Queue[Any]") -> None:
    while True:
        item = q.get()
        if item is None:
            return
        batch = [item]
        # Drain everything already queued without waiting; each detection batch
        # is itself a natural coalescing window.
        while len(batch) < 4096:
            try:
                nxt = q.get_nowait()
            except queue.Empty:
                break
            if nxt is None:
                q.put(None)
                break
            batch.append(nxt)
        updates: list[tuple[int, dict]] = []
        snapshot: dict[int, Any] = {}
        for group_updates, group_snapshot in batch:
            updates.extend(group_updates)
            snapshot.update(group_snapshot)
        if not updates:
            continue
        try:
            with SessionLocal() as db:
                token = detection_service._APP_PERSIST_SNAPSHOT.set(snapshot)
                try:
                    detection_service.persist_app_annotations(db, updates)
                finally:
                    detection_service._APP_PERSIST_SNAPSHOT.reset(token)
                db.commit()
        except Exception:  # noqa: BLE001 - metadata-only background writer
            logger.exception("async app annotation persistence failed")


def _ensure_app_persist_worker() -> "queue.Queue[Any]":
    global _APP_PERSIST_QUEUE, _APP_PERSIST_THREAD
    if _APP_PERSIST_QUEUE is not None and _APP_PERSIST_THREAD is not None and _APP_PERSIST_THREAD.is_alive():
        return _APP_PERSIST_QUEUE
    with _APP_PERSIST_LOCK:
        if _APP_PERSIST_QUEUE is None:
            _APP_PERSIST_QUEUE = queue.Queue(maxsize=_APP_PERSIST_QUEUE_MAX)
        if _APP_PERSIST_THREAD is None or not _APP_PERSIST_THREAD.is_alive():
            _APP_PERSIST_THREAD = threading.Thread(
                target=_app_persist_worker_loop,
                args=(_APP_PERSIST_QUEUE,),
                name="ndr-app-persist",
                daemon=True,
            )
            _APP_PERSIST_THREAD.start()
        return _APP_PERSIST_QUEUE


def _persist_app_updates(db, updates: list[tuple[int, dict]], flow_map: dict) -> None:
    """Pass prefetched annotation snapshots without changing the persist call contract."""
    if not updates:
        return
    snapshot: dict[int, Any] = {}
    for fid, _ in updates:
        meta = getattr(flow_map.get(fid), "meta", None)
        snapshot[fid] = meta.get("app_identification") if isinstance(meta, dict) else None
    if _app_persist_async_enabled():
        q = _ensure_app_persist_worker()
        try:
            q.put_nowait((list(updates), snapshot))
            return
        except queue.Full:
            logger.warning("async app annotation queue full; persisting batch synchronously")
    token = detection_service._APP_PERSIST_SNAPSHOT.set(snapshot)
    try:
        detection_service.persist_app_annotations(db, updates)
    finally:
        detection_service._APP_PERSIST_SNAPSHOT.reset(token)


def _flow_apps_batch_once(datas: list[dict]) -> tuple[int, int]:
    """Application identification for a batch (joins the batch tx if any)."""
    found = matched = 0
    tx = _BATCH_TXN.get()
    if tx is not None:
        db = tx.db
        started = time.perf_counter()
        batch_context = detection_service.prepare_batch_context(
            db, app=True, cache=True, engine_config=tx.engine_config,
        )
        tx.add_ms("app_context", started)
        flow_map, related_map = _tx_flow_maps(tx, db, datas)
        updates: list[tuple[int, dict]] = []
        started = time.perf_counter()
        for data in datas:
            result = _flow_apps_in_session(db, data, batch_context, flow_map, related_map, persist=False)
            if result is not None:
                found += 1
                matched += int(result.get("matched_count") or 0)
                status = result.get("status")
                if status != "disabled" and not (
                    status == "no_match" and _app_persist_skip_no_match_enabled()
                ):
                    fid = _flow_ref_id(data)
                    if fid is not None:
                        updates.append((fid, result))
        tx.add_ms("app_identify", started)
        started = time.perf_counter()
        _persist_app_updates(db, updates, flow_map)
        tx.add_ms("app_persist", started)
        return found, matched
    with SessionLocal() as db:
        batch_context = detection_service.prepare_batch_context(db, app=True, cache=True)
        flow_map, related_map = _prefetch_flow_maps(db, datas)
        updates: list[tuple[int, dict]] = []
        for data in datas:
            result = _flow_apps_in_session(db, data, batch_context, flow_map, related_map, persist=False)
            if result is not None:
                found += 1
                matched += int(result.get("matched_count") or 0)
                status = result.get("status")
                if status != "disabled" and not (
                    status == "no_match" and _app_persist_skip_no_match_enabled()
                ):
                    fid = _flow_ref_id(data)
                    if fid is not None:
                        updates.append((fid, result))
        _persist_app_updates(db, updates, flow_map)
        db.commit()
    return found, matched


def _handle_flow_event(event: Any) -> None:
    data = _data_of(event)
    try:
        found, created, updated = _retry_on_lock("flow ids", lambda: _flow_ids_once(data))
    except Exception:  # noqa: BLE001
        logger.exception("flow event detection failed")
        return
    if not found:
        return
    if created or updated:
        logger.info("flow event ids detection: created=%s updated=%s", created, updated)
    # Application identification is a metadata annotation only.  It runs in its
    # own transaction so a failure can never roll back IDS alerts.
    try:
        app_result = _retry_on_lock("flow app identification", lambda: _flow_apps_once(data))
    except Exception:  # noqa: BLE001
        logger.exception("flow event app identification failed")
        return
    if app_result and app_result.get("matched_count"):
        logger.info(
            "flow event app identification: matched=%s primary=%s",
            app_result.get("matched_count"),
            (app_result.get("primary") or {}).get("app_id"),
        )


def _dns_ids_in_session(db, data: dict, batch_context=None):
    flow_map, related_map = _FLOW_PHASE_MAPS.get() or (None, None)
    nested = _nested(data, "record", "dns_record")
    rid = _as_int(data.get("dns_record_id"))
    if rid is None and nested is not None:
        rid = _as_int(nested.get("id"))
    if rid is None:
        rid = _as_int(data.get("id"))
    record = None
    if rid is not None:
        record = db.get(DnsRecord, rid)
    if record is None:
        src = nested if nested else data
        if "query_name" not in src and "query_name" not in data:
            return None
        values = {}
        for fld in ("id", "flow_id", "probe_id", "query_time", "src_ip", "src_port", "dst_ip", "dst_port", "transaction_id", "query_name", "query_type", "query_class", "response_code", "answers", "ttl", "response_size", "latency_ms", "asset_id", "threat_flags"):
            if fld in src:
                values[fld] = src.get(fld)
            elif fld in data:
                values[fld] = data.get(fld)
        record = SimpleNamespace(**values)
        if getattr(record, "id", None) is None and rid is not None:
            record.id = rid
    fid = _as_int(getattr(record, "flow_id", None))
    flow = (flow_map.get(fid) if flow_map is not None else db.get(Flow, fid)) if fid is not None else None
    if flow is None and fid is not None and related_map is not None:
        flow = db.get(Flow, fid)
    dns_list = [record]
    tls_list: list = []
    if flow is not None:
        # keep flow context minimal: attach the DNS record explicitly
        if related_map is not None and fid in related_map:
            tls_list = list(related_map[fid][1])
        elif flow_map is None:
            tls_list = list(db.scalars(select(TlsSession).where(TlsSession.flow_id == fid).order_by(TlsSession.id.asc())).all())
        else:
            tls_list = []
    _, created, updated = detection_service.run_ids(db, flow=flow, dns_records=dns_list, tls_sessions=tls_list, batch_context=batch_context)
    return created, updated


def _dns_ids_once(data: dict):
    with SessionLocal() as db:
        result = _dns_ids_in_session(db, data)
        db.commit()
        return result


def _dns_ids_batch_once(datas: list[dict], batch_context=None) -> tuple[int, int]:
    created_total = updated_total = 0
    tx = _BATCH_TXN.get()
    if tx is not None:
        db = tx.db
        if batch_context is None:
            started = time.perf_counter()
            batch_context = detection_service.prepare_batch_context(
                db, ids=True, cache=True, engine_config=tx.engine_config,
            )
            tx.add_ms("ids_context", started)
        started = time.perf_counter()
        flow_map, related_map = _tx_flow_maps(tx, db, datas, count_reuse=False)
        token = _FLOW_PHASE_MAPS.set((flow_map, related_map))
        try:
            for data in datas:
                result = _dns_ids_in_session(db, data, batch_context)
                if result:
                    created_total += result[0]
                    updated_total += result[1]
        finally:
            _FLOW_PHASE_MAPS.reset(token)
        tx.add_ms("dns_ids", started)
        return created_total, updated_total
    with SessionLocal() as db:
        if batch_context is None:
            batch_context = detection_service.prepare_batch_context(db, ids=True, cache=True)
        for data in datas:
            result = _dns_ids_in_session(db, data, batch_context)
            if result:
                created_total += result[0]
                updated_total += result[1]
        db.commit()
    return created_total, updated_total


def _handle_dns_event(event: Any) -> None:
    data = _data_of(event)
    try:
        result = _retry_on_lock("dns ids", lambda: _dns_ids_once(data))
    except Exception:  # noqa: BLE001
        logger.exception("dns event detection failed")
        return
    if result and (result[0] or result[1]):
        logger.info("dns event ids detection: created=%s updated=%s", result[0], result[1])


def _tls_ids_in_session(db, data: dict, batch_context=None):
    flow_map = (_FLOW_PHASE_MAPS.get() or (None, None))[0]
    nested = _nested(data, "session", "tls_session")
    tid = _as_int(data.get("tls_session_id"))
    if tid is None and nested is not None:
        tid = _as_int(nested.get("id"))
    if tid is None:
        tid = _as_int(data.get("id"))
    tls_session = db.get(TlsSession, tid) if tid is not None else None
    if tls_session is None:
        src = nested if nested else data
        if "sni" not in src and "cert_subject" not in src and "ja3" not in src and "sni" not in data:
            return None
        values = {}
        for fld in ("id", "flow_id", "probe_id", "src_ip", "src_port", "dst_ip", "dst_port", "sni", "tls_version", "cipher_suite", "ja3", "ja3s", "ja4", "ja4s", "alpn", "cert_subject", "cert_issuer", "cert_sha256", "cert_serial", "handshake_time"):
            if fld in src:
                values[fld] = src.get(fld)
            elif fld in data:
                values[fld] = data.get(fld)
        tls_session = SimpleNamespace(**values)
        if getattr(tls_session, "id", None) is None and tid is not None:
            tls_session.id = tid
    fid = _as_int(getattr(tls_session, "flow_id", None))
    flow = (flow_map.get(fid) if flow_map is not None else db.get(Flow, fid)) if fid is not None else None
    if flow is None and fid is not None and flow_map is not None:
        flow = db.get(Flow, fid)
    _, created, updated = detection_service.run_ids(db, flow=flow, dns_records=[], tls_sessions=[tls_session], batch_context=batch_context)
    return created, updated


def _tls_ids_once(data: dict):
    with SessionLocal() as db:
        result = _tls_ids_in_session(db, data)
        db.commit()
        return result


def _tls_ids_batch_once(datas: list[dict], batch_context=None) -> tuple[int, int]:
    created_total = updated_total = 0
    tx = _BATCH_TXN.get()
    if tx is not None:
        db = tx.db
        if batch_context is None:
            started = time.perf_counter()
            batch_context = detection_service.prepare_batch_context(
                db, ids=True, cache=True, engine_config=tx.engine_config,
            )
            tx.add_ms("ids_context", started)
        started = time.perf_counter()
        flow_map, related_map = _tx_flow_maps(tx, db, datas, count_reuse=False)
        token = _FLOW_PHASE_MAPS.set((flow_map, related_map))
        try:
            for data in datas:
                result = _tls_ids_in_session(db, data, batch_context)
                if result:
                    created_total += result[0]
                    updated_total += result[1]
        finally:
            _FLOW_PHASE_MAPS.reset(token)
        tx.add_ms("tls_ids", started)
        return created_total, updated_total
    with SessionLocal() as db:
        if batch_context is None:
            batch_context = detection_service.prepare_batch_context(db, ids=True, cache=True)
        for data in datas:
            result = _tls_ids_in_session(db, data, batch_context)
            if result:
                created_total += result[0]
                updated_total += result[1]
        db.commit()
    return created_total, updated_total


def _handle_tls_event(event: Any) -> None:
    data = _data_of(event)
    try:
        result = _retry_on_lock("tls ids", lambda: _tls_ids_once(data))
    except Exception:  # noqa: BLE001
        logger.exception("tls event detection failed")
        return
    if result and (result[0] or result[1]):
        logger.info("tls event ids detection: created=%s updated=%s", result[0], result[1])


def _file_id_of(data: dict) -> int | None:
    nested = _nested(data, "file", "recovered_file")
    fid = _as_int(data.get("file_id"))
    if fid is None:
        fid = _as_int(data.get("recovered_file_id"))
    if fid is None and nested is not None:
        fid = _as_int(nested.get("id") if "id" in nested else nested.get("file_id"))
    if fid is None:
        fid = _as_int(data.get("id"))
    return fid


def _file_av_in_session(db, data: dict, batch_context=None, records_map=None, prefetched_hashes=None):
    from app.core import get_setting

    cfg = batch_context.engine_config if batch_context is not None else (get_setting(db, "detection.engines", None) or {})
    if isinstance(cfg, dict) and cfg.get("av", True) is False:
        return None
    fid = _file_id_of(data)
    if fid is None:
        return None
    # Each event used to issue its own SELECT.  In the ambient batch path the
    # caller prefetches the recovered records once; retain the per-event get
    # for direct callers.
    record = records_map.get(fid) if records_map is not None else db.get(RecoveredFile, fid)
    if record is None:
        return None
    result = detection_service.scan_record(
        db, record,
        signatures=(batch_context.av_signatures if batch_context is not None else None),
        prefetched_hashes=(prefetched_hashes or {}).get(fid) if prefetched_hashes is not None else None,
    )
    return fid, result


def _file_av_once(data: dict):
    with SessionLocal() as db:
        result = _file_av_in_session(db, data)
        db.commit()
        return result


def _file_av_batch_once(datas: list[dict]) -> list[tuple[int, dict]]:
    outcomes: list[tuple[int, dict]] = []
    tx = _BATCH_TXN.get()
    if tx is not None:
        db = tx.db
        started = time.perf_counter()
        batch_context = detection_service.prepare_batch_context(
            db, av=True, cache=True, engine_config=tx.engine_config,
        )
        tx.add_ms("av_context", started)
        started = time.perf_counter()
        fids = {fid for data in datas if (fid := _file_id_of(data)) is not None}
        records_map = (
            {record.id: record for record in db.scalars(select(RecoveredFile).where(RecoveredFile.id.in_(fids))).all()}
            if fids else {}
        )
        cfg = batch_context.engine_config if isinstance(batch_context.engine_config, dict) else {}
        prefetched_hashes = (
            detection_service.prefetch_record_hashes(records_map.values())
            if cfg.get("av", True) is not False and records_map else None
        )
        for data in datas:
            outcome = _file_av_in_session(
                db, data, batch_context, records_map=records_map, prefetched_hashes=prefetched_hashes,
            )
            if outcome:
                outcomes.append(outcome)
        tx.add_ms("file_av", started)
        return outcomes
    with SessionLocal() as db:
        batch_context = detection_service.prepare_batch_context(db, av=True, cache=True)
        for data in datas:
            outcome = _file_av_in_session(db, data, batch_context)
            if outcome:
                outcomes.append(outcome)
        db.commit()
    return outcomes


def _handle_file_event(event: Any) -> None:
    data = _data_of(event)
    try:
        outcome = _retry_on_lock("file av", lambda: _file_av_once(data))
    except Exception:  # noqa: BLE001
        logger.exception("file event detection failed")
        return
    if not outcome:
        return
    fid, result = outcome
    logger.info(
        "file event av scan: file_id=%s verdict=%s matched=%s",
        fid, result.get("av_verdict"), len(result.get("matched", [])),
    )


def _dispatch(event: Any) -> None:
    _dispatch_batch([event] if isinstance(event, dict) else [])


def _fallback_events(kind: str, events: list[Any], handler) -> None:
    for event in events:
        handler(event)


def _fallback_flow_apps(events: list[Any]) -> None:
    """Per-event app identification only (flow IDS already committed)."""
    for event in events:
        data = _data_of(event)
        try:
            _retry_on_lock("flow app identification", lambda d=data: _flow_apps_once(d))
        except Exception:  # noqa: BLE001
            logger.exception("flow event app identification failed")


def _dispatch_batch_impl(
    events: list[dict[str, Any]],
    telemetry: Optional[dict[str, Any]] = None,
    setting_reads: Optional[list[int]] = None,
) -> None:
    """Consume drained capture events in grouped passes over one transaction.

    r12 group commit: flow IDS, application identification, DNS IDS, TLS IDS
    and file AV are staged in one Session and committed once for the whole
    drained batch (one WAL flush instead of one per phase).  Each phase still
    runs inside its own SAVEPOINT: a non-lock failure rolls back only that
    phase.  If earlier phases hold staged writes, they are committed first so
    the original partial-failure semantics are kept and the independent
    per-event fallback sessions neither see uncommitted rows nor block on our
    row locks.  Application annotations still live in the same transaction as
    flow IDS here (a batch failure keeps the committed IDS alerts and replays
    apps per event, as before).  Lock errors keep the bounded retry.
    """
    global _last_batch_stats
    if not events:
        return
    by_type: dict[str, list[Any]] = {}
    for event in events:
        if isinstance(event, dict):
            by_type.setdefault(str(event.get("type") or ""), []).append(event)

    # Shared only inside this drained batch.  The snapshot contains plain
    # values, never expiring ORM rule instances owned by a closed Session.
    shared_ids: dict[str, Any] = {}
    started_all = time.perf_counter()
    from app.core.db import _BATCH_SCOPE

    ambient_scope = _BATCH_SCOPE.get()
    owns_db = ambient_scope is None or ambient_scope.closed
    db = SessionLocal() if owns_db else ambient_scope.db
    tx = _BatchTxn(db)
    if not owns_db:
        tx.deferred_to_scope = ambient_scope
    # r19: one engine-config read is the snapshot for every detection phase of
    # this drained batch, including the fallback paths that prepare a context
    # inside the ambient transaction.  External setting changes become visible
    # to the next batch (no process-wide configuration cache).
    tx.engine_config = detection_service._engine_config(db)
    tx.events["engine_config_reads"] = 1
    tx.events["input_events"] = len(events)
    token = _BATCH_TXN.set(tx)
    try:
        flow_events = by_type.get("flow.created", [])
        if flow_events:
            flow_datas = [_data_of(e) for e in flow_events]
            ids_ok = False
            try:
                found, created, updated = _shared_ids_batch(
                    shared_ids, "flow ids batch",
                    lambda ids_context: _flow_ids_batch_once(flow_datas, batch_context=ids_context),
                )
                ids_ok = True
                tx.stage(
                    "flow_ids", flow_events,
                    lambda evs: _fallback_events("flow ids", evs, _handle_flow_event),
                )
                if found != len(flow_events):
                    # Missing/inline events need the per-event fallback so inline
                    # payload shaping remains compatible; only use batch when all
                    # rows were resolved to persisted Flow rows.  The batch rows
                    # are committed first, exactly like the former per-phase commit.
                    ids_ok = False
                    shared_ids.pop("context", None)
                    raise LookupError("batch contains unresolved flow events")
                if created or updated:
                    logger.info("flow batch ids detection: events=%s created=%s updated=%s", len(flow_datas), created, updated)
            except Exception:
                logger.warning("flow IDS batch failed; retrying events individually", exc_info=True)
                if not ids_ok:
                    keep_going = _commit_staged(tx, flush_now=True) if tx.staged else True
                    if keep_going:
                        _run_group_fallback(
                            tx, "flow_ids", flow_events,
                            lambda evs: _fallback_events("flow ids", evs, _handle_flow_event),
                        )
                    flow_events = []  # legacy handler already did apps too
            if ids_ok and flow_events:
                try:
                    found_apps, matched = _retry_on_lock(
                        "flow app identification batch",
                        lambda: _flow_apps_batch_once(flow_datas),
                        tx_aware=True,
                    )
                    tx.stage("flow_apps", flow_events, _fallback_flow_apps)
                    if found_apps != len(flow_events):
                        raise LookupError("batch contains unresolved flow events")
                    if matched:
                        logger.info("flow batch app identification: events=%s matched=%s", len(flow_datas), matched)
                except Exception:
                    logger.warning("flow app identification batch failed; retrying events individually", exc_info=True)
                    # Flow IDS is still uncommitted in the batch Session here:
                    # commit it first so the independent per-event app sessions
                    # observe the flow rows and do not wait on our row locks.
                    keep_going = _commit_staged(tx, flush_now=True) if tx.staged else True
                    if keep_going:
                        _run_group_fallback(tx, "flow_apps", flow_events, _fallback_flow_apps)

        dns_events = by_type.get("dns.created", [])
        if dns_events:
            datas = [_data_of(e) for e in dns_events]
            try:
                created, updated = _shared_ids_batch(
                    shared_ids, "dns ids batch",
                    lambda ids_context: _dns_ids_batch_once(datas, batch_context=ids_context),
                )
                tx.stage("dns_ids", dns_events, lambda evs: _fallback_events("dns ids", evs, _handle_dns_event))
                if created or updated:
                    logger.info("dns batch ids detection: events=%s created=%s updated=%s", len(datas), created, updated)
            except Exception:
                logger.warning("dns IDS batch failed; retrying events individually", exc_info=True)
                keep_going = _commit_staged(tx, flush_now=True) if tx.staged else True
                if keep_going:
                    _run_group_fallback(
                        tx, "dns_ids", dns_events,
                        lambda evs: _fallback_events("dns ids", evs, _handle_dns_event),
                    )

        tls_events = by_type.get("tls.created", [])
        if tls_events:
            datas = [_data_of(e) for e in tls_events]
            try:
                created, updated = _shared_ids_batch(
                    shared_ids, "tls ids batch",
                    lambda ids_context: _tls_ids_batch_once(datas, batch_context=ids_context),
                )
                tx.stage("tls_ids", tls_events, lambda evs: _fallback_events("tls ids", evs, _handle_tls_event))
                if created or updated:
                    logger.info("tls batch ids detection: events=%s created=%s updated=%s", len(datas), created, updated)
            except Exception:
                logger.warning("TLS IDS batch failed; retrying events individually", exc_info=True)
                keep_going = _commit_staged(tx, flush_now=True) if tx.staged else True
                if keep_going:
                    _run_group_fallback(
                        tx, "tls_ids", tls_events,
                        lambda evs: _fallback_events("tls ids", evs, _handle_tls_event),
                    )

        file_events = by_type.get("file.recovered", [])
        if file_events:
            datas = [_data_of(e) for e in file_events]
            try:
                outcomes = _retry_on_lock("file av batch", lambda: _file_av_batch_once(datas), tx_aware=True)
                tx.stage("file_av", file_events, lambda evs: _fallback_events("file av", evs, _handle_file_event))
                for fid, result in outcomes:
                    logger.info(
                        "file batch av scan: file_id=%s verdict=%s matched=%s",
                        fid, result.get("av_verdict"), len(result.get("matched", [])),
                    )
            except Exception:
                logger.warning("file AV batch failed; retrying events individually", exc_info=True)
                keep_going = _commit_staged(tx, flush_now=True) if tx.staged else True
                if keep_going:
                    _run_group_fallback(
                        tx, "file_av", file_events,
                        lambda evs: _fallback_events("file av", evs, _handle_file_event),
                    )

        if tx.staged:
            _commit_staged(tx)
    finally:
        _BATCH_TXN.reset(token)
        if owns_db:
            try:
                db.close()
            except Exception:  # noqa: BLE001
                logger.exception("failed closing detection batch session")
        tx.prefetch = None
        tx.events["total_ms"] = int(round((time.perf_counter() - started_all) * 1000.0))
        tx.events["prepared_cache"] = dict(telemetry or {})
        tx.events["get_setting_calls"] = int(setting_reads[0]) if setting_reads is not None else 0
        snapshot = tx.snapshot()
        with _stats_lock:
            _last_batch_stats = snapshot


def _dispatch_batch(events: list[dict[str, Any]]) -> None:
    """Drained-batch entry point with constant-cost, context-local telemetry."""
    if not events:
        return
    with prepared_cache.capture_telemetry() as telemetry, setting_read_scope() as setting_reads:
        _dispatch_batch_impl(events, telemetry, setting_reads)


def subscribe_events() -> None:
    """Idempotently register detection batch handler on the event bus."""
    global _subscribed
    with _lock:
        if _subscribed:
            return
        event_bus.subscribe_batch(
            ("flow.created", "dns.created", "tls.created", "file.recovered"), _dispatch_batch
        )
        _subscribed = True
        logger.info("detection orchestrator subscribed to capture events (batch)")
