"""Separate event-consumption worker process for production deployments.

The main process owns HTTP/WebSocket, capture parsing and the live flow writer.
Business subscribers (detection batch, IOC matcher, incidents correlation,
notifications and response policies) run in one child process fed by a bounded
IPC queue.  This gives the single-threaded Python event bus its own GIL/core
while capture parsing and database writes proceed in the parent process.

Protocol:
* parent -> child: event dicts (``in_q``) and ``None`` shutdown sentinel.
* child -> parent: ``("event", event)`` post-commit observer copies for
  WebSocket-visible topics, ``("stats", snapshot)`` periodically, and
  ``("fatal", message)`` on startup failure.

The parent EventBus keeps its public API; ``WorkerBridge`` supplies stats and
routes ``publish`` through the IPC queue.  Total waiting capacity remains
20,000 events: 10,000 in the IPC queue plus 10,000 in the child's local queue.
"""
from __future__ import annotations

import logging
import os
import queue as std_queue
import threading
import time
import traceback
from typing import Any

logger = logging.getLogger("ndr.event_worker")

TOTAL_QUEUE_CAPACITY = 20000
HALF_QUEUE_CAPACITY = 10000


def _noop_handler(event: dict[str, Any]) -> None:
    """Placeholder keeping per-event subscriber slots/count in the child bus."""
    return None


def worker_mode_enabled() -> bool:
    """Whether this process should route business events to a worker child.

    Explicit ``NDR_EVENT_WORKER=0/1`` always wins.  Otherwise production
    release deployments use the worker while test/development (including the
    full local pytest gate, which sets NDR_ENV=test) retain the single-process
    bus so existing embedding/tests keep their synchronous contract.
    """
    raw = os.environ.get("NDR_EVENT_WORKER")
    if raw is not None and raw.strip():
        return raw.strip().lower() in ("1", "true", "yes", "on")
    if os.environ.get("NDR_EVENT_WORKER_CHILD") == "1":
        return False
    try:
        from app.core.config import settings

        return (
            str(settings.ndr_env or "").strip().lower() in ("production", "prod")
            and settings.is_release
        )
    except Exception:  # pragma: no cover - defensive
        return False


class WorkerBridge:
    """Parent-side handle for the child event worker process."""

    def __init__(self, bus: Any) -> None:
        import multiprocessing

        self._bus = bus
        self._ctx = multiprocessing.get_context("spawn")
        self._in_q = self._ctx.Queue(maxsize=HALF_QUEUE_CAPACITY)
        self._out_q = self._ctx.Queue()
        self._proc: Any = None
        self._reader: threading.Thread | None = None
        self._start_lock = threading.Lock()
        self._state_lock = threading.Lock()
        self._stop = threading.Event()
        self._ready = threading.Event()
        self._snapshot: dict[str, Any] = {}
        self._detection_batch: dict[str, Any] | None = None
        self._dropped = 0
        self._last_error: dict[str, Any] | None = None
        self._started = False
        self._fatal: str | None = None

    # -- lifecycle ---------------------------------------------------------
    def start(self) -> None:
        with self._start_lock:
            if self._started and self._proc is not None and self._proc.is_alive():
                return
            self._stop.clear()
            self._ready.clear()
            self._fatal = None
            self._proc = self._ctx.Process(
                target=_child_entry,
                args=(self._in_q, self._out_q),
                name="ndr-event-worker",
                daemon=True,
            )
            self._proc.start()
            self._reader = threading.Thread(
                target=self._reader_loop,
                name="ndr-event-bridge",
                daemon=True,
            )
            self._reader.start()
            self._started = True
        if not self._ready.wait(timeout=30.0):
            detail = self._fatal or "child did not report ready within 30s"
            alive = self._proc is not None and self._proc.is_alive()
            raise RuntimeError(f"事件处理工作进程启动失败: {detail} (alive={alive})")
        if self._fatal:
            raise RuntimeError(f"事件处理工作进程启动失败: {self._fatal}")

    def running(self) -> bool:
        return self._proc is not None and self._proc.is_alive()

    def shutdown(self, timeout: float = 2.0) -> None:
        self._stop.set()
        try:
            self._in_q.put_nowait(None)
        except Exception:
            pass
        proc = self._proc
        if proc is not None and proc.is_alive():
            proc.join(timeout=max(0.5, float(timeout)))
            if proc.is_alive():
                proc.terminate()
                proc.join(timeout=1.0)
        reader = self._reader
        if reader is not None and reader.is_alive():
            reader.join(timeout=1.0)
        with self._start_lock:
            self._started = False

    # -- publishing --------------------------------------------------------
    def submit(self, event: dict[str, Any]) -> None:
        if not self._started:
            self.start()
        try:
            self._in_q.put_nowait(event)
        except std_queue.Full:
            with self._state_lock:
                self._dropped += 1
                self._last_error = {
                    "type": "queue_full",
                    "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                }

    # -- stats -------------------------------------------------------------
    def _reader_loop(self) -> None:
        while not self._stop.is_set():
            try:
                kind, payload = self._out_q.get(timeout=0.25)
            except std_queue.Empty:
                proc = self._proc
                if proc is not None and not proc.is_alive() and self._ready.is_set() and not self._stop.is_set():
                    # Keep waiting for a restart decision; parent health shows running=false.
                    time.sleep(0.05)
                continue
            except Exception:  # pragma: no cover - defensive on closed queue
                if self._stop.is_set():
                    return
                time.sleep(0.05)
                continue
            if kind == "event":
                try:
                    self._bus._call_observers(payload)
                except Exception:  # pragma: no cover - observer isolation
                    logger.exception("worker observer delivery failed")
            elif kind == "stats":
                det = None
                if isinstance(payload, dict):
                    det = payload.pop("_detection_batch", None)
                    with self._state_lock:
                        self._snapshot = payload
                        self._detection_batch = det
                    self._ready.set()
            elif kind == "fatal":
                with self._state_lock:
                    self._fatal = str(payload)[:2000]
                    self._last_error = {"type": "worker_fatal", "message": str(payload)[:500]}
                logger.error("event worker fatal startup error: %s", payload)
                self._ready.set()

    def detection_batch(self) -> dict[str, Any] | None:
        with self._state_lock:
            return self._detection_batch

    def stats(self) -> dict[str, Any]:
        with self._state_lock:
            snap = dict(self._snapshot)
            dropped_local = self._dropped
            last_error_local = self._last_error
            detection = self._detection_batch
        try:
            ipc_queued = int(self._in_q.qsize())
        except Exception:  # pragma: no cover - platform qsize unsupported
            ipc_queued = 0
        child_queued = int(snap.get("queued", 0) or 0)
        queued = ipc_queued + child_queued
        child_published = int(snap.get("published", 0) or 0)
        child_dropped = int(snap.get("dropped", 0) or 0)
        total_dropped = child_dropped + int(dropped_local)
        # Dropped ingress attempts are still counted as published, matching the
        # single-process queue semantics where publish increments before drop.
        published = child_published + int(dropped_local)
        high_water = max(int(snap.get("high_water", 0) or 0), queued)
        alive = self.running()
        return {
            "running": bool(alive and snap.get("running", False)),
            "subscribers": int(snap.get("subscribers", 0) or 0),
            "per_event_subscribers": int(snap.get("per_event_subscribers", 0) or 0),
            "batch_subscribers": int(snap.get("batch_subscribers", 0) or 0),
            "queued": queued,
            "queue_capacity": TOTAL_QUEUE_CAPACITY,
            "high_water": high_water,
            "max_batch": int(snap.get("max_batch", 0) or 0),
            "published": published,
            "dispatched": int(snap.get("dispatched", 0) or 0),
            "dropped": total_dropped,
            "batches": int(snap.get("batches", 0) or 0),
            "failed": int(snap.get("failed", 0) or 0),
            "last_error": snap.get("last_error") or last_error_local,
            "active_cycle": bool(snap.get("active_cycle", False)),
            "cycles": int(snap.get("cycles", 0) or 0),
            "last_cycle_diagnostics": snap.get("last_cycle_diagnostics"),
            "worker_alive": bool(alive),
            "worker_pid": int(self._proc.pid) if self._proc is not None and alive else None,
            "worker_detection_batch": detection,
        }


def _child_entry(in_q: Any, out_q: Any) -> None:
    try:
        run_event_worker(in_q, out_q)
    except Exception:
        detail = traceback.format_exc()
        logger.exception("event worker crashed")
        try:
            out_q.put_nowait(("fatal", detail))
        except Exception:
            pass


def run_event_worker(in_q: Any, out_q: Any) -> None:
    """Child process entry point (imports the backend inside the child)."""
    os.environ["NDR_EVENT_WORKER_CHILD"] = "1"
    os.environ.setdefault("NDR_DB_POOL_SIZE", "8")
    os.environ.setdefault("NDR_DB_MAX_OVERFLOW", "8")
    from types import SimpleNamespace

    from app.core.config import settings
    from app.core.logging_config import configure_logging

    configure_logging(settings.log_level)
    worker_logger = logging.getLogger("ndr.event_worker.child")

    from app.core.events import ALL_WS_TOPICS, WS_TOPIC_BY_EVENT, event_bus

    # Total pending capacity is shared: parent IPC queue (10k) + local queue (10k).
    event_bus._queue = std_queue.Queue(maxsize=HALF_QUEUE_CAPACITY)
    event_bus._maxsize = HALF_QUEUE_CAPACITY

    # Register the exact production business subscribers + startup seeds.
    from app.domains.detection import orchestrator

    orchestrator.subscribe_events()
    from app.domains.intel import matcher

    matcher.install_hooks(None)
    dummy_app = SimpleNamespace(state=SimpleNamespace())
    from app.domains.incidents import service as incident_service

    incident_service.on_startup(dummy_app)
    from app.domains.notifications import service as notification_service

    notification_service.install_hooks(dummy_app)
    from app.domains.response import service as response_service

    response_service.install_hooks(dummy_app)
    stop = threading.Event()

    # IOC matching is independent of IDS detection and reads only committed
    # capture rows.  Keep its batch subscriber slot/count but move the work to
    # a dedicated worker so a 254-event intel pass (~68ms) no longer delays the
    # detection batch on the single event-bus thread.
    original_intel_handler = None
    for _idx, (_topics, _fn) in enumerate(list(event_bus._batch_handlers)):
        if getattr(_fn, "__module__", "").endswith("intel.matcher"):
            original_intel_handler = _fn
            break
    intel_queue: "std_queue.Queue[list[dict[str, Any]]]" = std_queue.Queue(maxsize=2000)
    if original_intel_handler is not None:
        def _intel_enqueue(events: list[dict[str, Any]]) -> None:
            try:
                intel_queue.put_nowait(list(events))
            except std_queue.Full:
                worker_logger.warning("intel deferred batch queue full; running batch synchronously")
                original_intel_handler(events)

        def _intel_loop() -> None:
            while not stop.is_set():
                try:
                    batch = intel_queue.get(timeout=0.25)
                except std_queue.Empty:
                    continue
                if batch is None:
                    return
                try:
                    original_intel_handler(batch)
                except Exception:  # pragma: no cover - handler already isolates
                    worker_logger.exception("deferred intel batch failed")
                    try:
                        event_bus._record_handler_error(batch[0].get("type") if batch else None)
                    except Exception:
                        pass

        event_bus._batch_handlers = [
            (_topics, _intel_enqueue if _fn is original_intel_handler else _fn)
            for _topics, _fn in event_bus._batch_handlers
        ]
        threading.Thread(target=_intel_loop, name="ndr-event-intel", daemon=True).start()

    # Per-event business handlers (incidents correlation, notifications,
    # response policies) are downstream of committed alerts/incidents.  Running
    # them synchronously on the single event-bus thread made 10 alerts block a
    # 2,483-flow cycle for ~2.7s on the real host.  Keep the same subscribed
    # slot count for observability, but turn the slots into no-ops and execute
    # the original handlers in registration order on a dedicated post-commit
    # worker fed by an observer (the observer fires only after real COMMIT).
    deferred_handlers = list(event_bus._handlers)
    deferred_topics = {t for t, _ in deferred_handlers if t is not None}
    has_wildcard_handler = any(t is None for t, _ in deferred_handlers)
    event_bus._handlers = [(t, _noop_handler) for t, _ in deferred_handlers] if deferred_handlers else []
    deferred_queue: "std_queue.Queue[tuple[Any, dict[str, Any]]]" = std_queue.Queue(maxsize=20000)
    # Alert storms publish many alert.updated events for the same alert id.
    # Handlers read the current row by id, so coalescing repeated events per
    # (type, object id) is lossless for the post-commit state while keeping the
    # bounded queue from overflowing (previously a full queue made the event
    # bus thread run incident correlation synchronously inside the committing
    # transaction, causing InFailedSqlTransaction tracebacks and starving the
    # detection batch).
    deferred_lock = threading.Lock()
    deferred_pending: set[tuple[str, str]] = set()
    deferred_stats = {"dropped": 0, "coalesced": 0, "shed": 0, "last_warn": 0.0}

    def _event_key(event: dict[str, Any]) -> tuple[str, str] | None:
        etype = str(event.get("type") or "")
        data = event.get("data") or {}
        oid = data.get("id")
        if oid is None:
            oid = data.get("alert_id")
        if oid is None and data.get("ref_id") is not None:
            oid = data.get("ref_id")
        if oid is None:
            return None
        return (etype, str(oid))

    def _run_deferred_handlers(event: dict[str, Any]) -> None:
        ev_type = event.get("type")
        ev_topic = event.get("topic")
        for sub_topic, fn in deferred_handlers:
            if sub_topic is not None and sub_topic != ev_topic and sub_topic != ev_type:
                continue
            try:
                fn(event)
            except Exception:  # pragma: no cover - mirror EventBus isolation/counters
                worker_logger.exception("deferred event handler failed for %s", ev_type)
                try:
                    event_bus._record_handler_error(ev_type)
                except Exception:
                    pass

    def _deferred_loop() -> None:
        while not stop.is_set():
            try:
                key, queued = deferred_queue.get(timeout=0.25)
            except std_queue.Empty:
                continue
            except (EOFError, OSError):
                return
            try:
                if queued is not None:
                    _run_deferred_handlers(queued)
            finally:
                if key is not None:
                    with deferred_lock:
                        deferred_pending.discard(key)

    def _defer_observer(event: dict[str, Any]) -> None:
        if not deferred_handlers:
            return
        if not has_wildcard_handler and event.get("type") not in deferred_topics:
            return
        key = _event_key(event)
        if key is not None:
            with deferred_lock:
                if key in deferred_pending:
                    deferred_stats["coalesced"] += 1
                    return
                deferred_pending.add(key)
        try:
            deferred_queue.put_nowait((key, event))
            return
        except std_queue.Full:
            pass
        # Queue is saturated: shed the oldest queued item (never execute
        # business handlers on the event-bus thread inside its transaction).
        try:
            old_key, _old_event = deferred_queue.get_nowait()
            if old_key is not None:
                with deferred_lock:
                    deferred_pending.discard(old_key)
            deferred_stats["shed"] += 1
        except std_queue.Empty:  # pragma: no cover - race with consumer
            pass
        try:
            deferred_queue.put_nowait((key, event))
        except std_queue.Full:  # pragma: no cover - extremely unlikely
            if key is not None:
                with deferred_lock:
                    deferred_pending.discard(key)
            deferred_stats["dropped"] += 1
        now_mono = time.monotonic()
        if now_mono - deferred_stats["last_warn"] >= 60.0:
            deferred_stats["last_warn"] = now_mono
            worker_logger.warning(
                "deferred event queue full; coalesced=%s shed=%s dropped=%s (business handlers stay off the event-bus thread)",
                deferred_stats["coalesced"], deferred_stats["shed"], deferred_stats["dropped"],
            )

    def _forward_observer(event: dict[str, Any]) -> None:
        topic = event.get("topic")
        if topic in ALL_WS_TOPICS or event.get("type") in WS_TOPIC_BY_EVENT:
            try:
                out_q.put_nowait(("event", event))
            except Exception:  # pragma: no cover - observer never breaks bus
                pass

    event_bus.subscribe_observer(None, _defer_observer)
    event_bus.subscribe_observer(None, _forward_observer)
    threading.Thread(target=_deferred_loop, name="ndr-event-deferred", daemon=True).start()

    def _reader_loop() -> None:
        while not stop.is_set():
            try:
                item = in_q.get(timeout=0.5)
            except std_queue.Empty:
                continue
            except (EOFError, OSError):
                stop.set()
                return
            except Exception:  # pragma: no cover - defensive
                continue
            if item is None:
                stop.set()
                return
            try:
                event_bus.submit_external_event(item)
            except Exception:  # pragma: no cover - defensive
                worker_logger.exception("event worker failed to enqueue forwarded event")

    reader = threading.Thread(target=_reader_loop, name="ndr-event-worker-in", daemon=True)
    reader.start()
    event_bus.start()

    def _stats_loop() -> None:
        while not stop.is_set():
            try:
                snap = event_bus.stats()
                try:
                    from app.domains.detection import orchestrator as orch

                    snap["_detection_batch"] = orch.get_batch_diagnostics()
                except Exception:
                    snap["_detection_batch"] = None
                out_q.put_nowait(("stats", snap))
            except Exception:  # pragma: no cover - diagnostics only
                worker_logger.debug("stats snapshot failed", exc_info=True)
            stop.wait(0.25)

    # Initial snapshot satisfies the parent's readiness handshake immediately;
    # the periodic thread then reports live counters and diagnostics.
    initial = event_bus.stats()
    initial["_detection_batch"] = None
    try:
        out_q.put_nowait(("stats", initial))
    except Exception:  # pragma: no cover
        pass
    threading.Thread(target=_stats_loop, name="ndr-event-worker-stats", daemon=True).start()

    stop.wait()
    try:
        event_bus.shutdown(timeout=5.0)
    except Exception:  # pragma: no cover - shutdown best effort
        worker_logger.exception("event worker shutdown failed")


def attach_event_worker_bridge(bus: Any) -> WorkerBridge:
    """Attach a child-event-worker bridge to ``bus`` and suppress parent subscriptions."""
    from .events import set_business_subscriptions_suppressed

    bridge = WorkerBridge(bus)
    bus._worker_bridge = bridge
    set_business_subscriptions_suppressed(True)
    return bridge
