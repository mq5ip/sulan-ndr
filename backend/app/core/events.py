"""In-process event bus + WebSocket topic mapping.

publish() never blocks the calling request: events are queued and dispatched by
a daemon thread to subscribers. publish_after_commit(db, ...) defers the publish
until the SQLAlchemy session commits (and drops it on rollback), which keeps
clients from observing rows that do not exist.
"""
from __future__ import annotations

import contextvars
import copy
import logging
import os
import queue
import threading
import time
import uuid
from typing import Any, Callable, Iterable

from sqlalchemy import event as sa_event
from sqlalchemy.orm import Session as SASession

from .time import to_iso, utcnow

logger = logging.getLogger("ndr.events")

ALL_WS_TOPICS: tuple[str, ...] = (
    "alerts", "incidents", "broadcasts", "probes", "capture", "responses",
    "notifications", "ai", "stats", "signatures", "logs",
)

WS_TOPIC_BY_EVENT: dict[str, str] = {
    "alert.created": "alerts",
    "alert.updated": "alerts",
    "incident.created": "incidents",
    "incident.updated": "incidents",
    "incident.timeline": "incidents",
    "attack_chain.updated": "incidents",
    "broadcast.created": "broadcasts",
    "broadcast.updated": "broadcasts",
    "probe.status": "probes",
    "probe.command": "probes",
    "capture.status": "capture",
    "response.updated": "responses",
    "notification.delivery": "notifications",
    "ai.insight": "ai",
    "ai.report": "ai",
    "stats.tick": "stats",
    "signature.updated": "signatures",
    "log.source.status": "logs",
}

EVENT_TOPIC_BY_PREFIX: tuple[tuple[str, str], ...] = (
    ("alert.", "alerts"),
    ("incident.", "incidents"),
    ("attack_chain.", "incidents"),
    ("broadcast.", "broadcasts"),
    ("probe.", "probes"),
    ("capture.", "capture"),
    ("response.", "responses"),
    ("notification.", "notifications"),
    ("ai.", "ai"),
    ("stats.", "stats"),
    ("signature.", "signatures"),
    ("log.", "logs"),
)

PENDING_EVENTS_KEY = "_ndr_pending_events"
# r15: events already handled inside the dispatching transaction.  After the
# real COMMIT publishes them, business subscribers must not run again; only
# external observers (WebSocket fan-out) receive the post-commit copy.
INLINE_EVENT_KEY = "_r15_inline_handled"
_CYCLE_METRICS: contextvars.ContextVar[dict[str, Any] | None] = contextvars.ContextVar(
    "ndr_event_bus_cycle_metrics", default=None
)
_BUSINESS_SUBSCRIPTIONS_SUPPRESSED = False


def set_business_subscriptions_suppressed(suppressed: bool) -> None:
    """Parent-process mode: business handlers live in the event worker child."""
    global _BUSINESS_SUBSCRIPTIONS_SUPPRESSED
    _BUSINESS_SUBSCRIPTIONS_SUPPRESSED = bool(suppressed)


def business_subscriptions_suppressed() -> bool:
    return bool(_BUSINESS_SUBSCRIPTIONS_SUPPRESSED)


def topic_for_event(event_type: str) -> str:
    topic = WS_TOPIC_BY_EVENT.get(event_type)
    if topic:
        return topic
    for prefix, candidate in EVENT_TOPIC_BY_PREFIX:
        if event_type.startswith(prefix):
            return candidate
    return event_type.split(".", 1)[0] or "system"


def build_event(event_type: str, data: dict[str, Any] | None = None, topic: str | None = None) -> dict[str, Any]:
    return {
        "type": event_type,
        "event_id": "evt_" + uuid.uuid4().hex,
        "topic": topic or topic_for_event(event_type),
        "timestamp": to_iso(utcnow()),
        "data": data if isinstance(data, dict) else {"value": data},
    }


class EventBus:
    def __init__(self, maxsize: int = 20000, max_batch: int | None = None) -> None:
        self._handlers: list[tuple[str | None, Callable[[dict[str, Any]], Any]]] = []
        # External observers (e.g. the WebSocket hub).  They are notified only
        # after real commit and never drive business transactions.
        self._observers: list[tuple[str | None, Callable[[dict[str, Any]], Any]]] = []
        # t27: high-rate capture topics are consumed in bounded batches.  One
        # subscriber callback handles up to max_batch events, so it can share a
        # transaction and rule-set without changing per-event subscribers.
        # t29: operators may tune the bound with NDR_EVENT_MAX_BATCH; an explicit
        # constructor argument (tests/embedding) still takes precedence.
        self._batch_handlers: list[tuple[frozenset[str] | None, Callable[[list[dict[str, Any]]], Any]]] = []
        if max_batch is None:
            raw = os.environ.get("NDR_EVENT_MAX_BATCH", "").strip()
            if not raw:
                env_name = os.environ.get("NDR_ENV", "").strip().lower()
                edition = os.environ.get("NDR_EDITION", "").strip().lower()
                max_batch = 1024 if env_name in ("production", "prod") and edition == "release" else 256
            else:
                try:
                    max_batch = int(raw)
                except ValueError as exc:
                    raise ValueError("NDR_EVENT_MAX_BATCH must be a positive integer") from exc
                if max_batch < 1:
                    raise ValueError("NDR_EVENT_MAX_BATCH must be a positive integer")
        self._max_batch = max(1, int(max_batch))
        self._lock = threading.RLock()
        self._queue: queue.Queue = queue.Queue(maxsize=maxsize)
        self._maxsize = maxsize
        self._high_water = 0
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._dropped = 0
        self._published = 0
        self._dispatched = 0
        self._batches = 0
        self._failed = 0
        self._last_error: dict[str, Any] | None = None
        self._active_cycle = False
        self._cycles = 0
        self._last_cycle_stats: dict[str, Any] | None = None
        self._last_cycle_diagnostics: dict[str, Any] | None = None
        # r20: the worker thread's ContextVar is not readable by HTTP health
        # handlers.  Keep the live metrics object here and mutate/copy it under
        # the bus lock so stats() can report an in-flight cycle.
        self._live_cycle: dict[str, Any] | None = None
        # Optional parent-side bridge to a separate event worker process.
        self._worker_bridge: Any | None = None

    def _group_started(self, key: str) -> float:
        metrics = _CYCLE_METRICS.get()
        if metrics is None:
            return 0.0
        started = time.perf_counter()
        with self._lock:
            metrics["current_group"] = key
            metrics["_current_started_perf"] = started
        return started

    def _group_done(self, key: str, started: float) -> None:
        metrics = _CYCLE_METRICS.get()
        if metrics is None or not started:
            return
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        with self._lock:
            groups = metrics["subscriber_groups"]
            group = groups.get(key)
            if group is None:
                group = groups[key] = {"calls": 0, "ms": 0.0}
            group["calls"] += 1
            group["ms"] += elapsed_ms
            if metrics.get("current_group") == key:
                metrics["current_group"] = None
                metrics["_current_started_perf"] = None

    # -- subscriptions ------------------------------------------------------
    def subscribe(self, topic_or_handler: Any, handler: Callable[[dict[str, Any]], Any] | None = None) -> None:
        """subscribe(topic, handler) or subscribe(handler) for all events.

        A topic of None (or "*") receives every event.
        """
        if handler is None:
            topic, fn = None, topic_or_handler
        else:
            topic, fn = topic_or_handler, handler
        if topic == "*":
            topic = None
        if not callable(fn):
            raise TypeError("event handler must be callable")
        if _BUSINESS_SUBSCRIPTIONS_SUPPRESSED:
            logger.debug("business subscriber registration skipped in parent worker mode: %s", getattr(fn, "__name__", fn))
            return
        with self._lock:
            self._handlers.append((topic, fn))

    def subscribe_observer(self, topic_or_handler: Any, handler: Callable[[dict[str, Any]], Any] | None = None) -> None:
        """Register a post-commit external observer (not a transactional subscriber)."""
        if handler is None:
            topic, fn = None, topic_or_handler
        else:
            topic, fn = topic_or_handler, handler
        if topic == "*":
            topic = None
        if not callable(fn):
            raise TypeError("event observer must be callable")
        with self._lock:
            self._observers.append((topic, fn))

    def unsubscribe(self, topic_or_handler: Any, handler: Callable[[dict[str, Any]], Any] | None = None) -> None:
        if handler is None:
            topic, fn = None, topic_or_handler
        else:
            topic, fn = topic_or_handler, handler
        with self._lock:
            self._handlers = [(t, h) for (t, h) in self._handlers if not (t == topic and h == fn)]

    def subscribe_batch(self, topics: Iterable[str], handler: Callable[[list[dict[str, Any]]], Any]) -> None:
        """Register a callback that receives bounded lists of matching events.

        The callback is synchronous on the bus thread.  Exceptions are counted
        and logged by the bus; callers must handle their own retries and never
        let one malformed event abort the rest of a batch.
        """
        wanted = frozenset(str(t) for t in topics)
        if not wanted or not callable(handler):
            raise ValueError("batch subscription requires topics and a callable handler")
        if _BUSINESS_SUBSCRIPTIONS_SUPPRESSED:
            logger.debug("batch subscriber registration skipped in parent worker mode: %s", getattr(handler, "__name__", handler))
            return
        with self._lock:
            if not any(h is handler and t == wanted for t, h in self._batch_handlers):
                self._batch_handlers.append((wanted, handler))

    def unsubscribe_batch(self, handler: Callable[[list[dict[str, Any]]], Any]) -> None:
        with self._lock:
            self._batch_handlers = [(t, h) for t, h in self._batch_handlers if h is not handler]

    def _matches_batch(self, event: dict[str, Any]) -> bool:
        if event.get(INLINE_EVENT_KEY):
            return False
        etype = str(event.get("type") or "")
        return any(t is None or etype in t for t, _ in self._batch_handlers)

    # -- publishing ---------------------------------------------------------
    def publish(self, type: str, data: dict[str, Any] | None = None, topic: str | None = None) -> dict[str, Any]:
        event = build_event(type, data, topic)
        _dbg_path = os.environ.get("R15_DEBUG_CYCLE")
        if _dbg_path and type == "flow.created" and not getattr(self, "_r15_dbg_stack", False):
            import traceback
            self._r15_dbg_stack = True
            with open(_dbg_path, "a", encoding="utf-8") as _dbg:
                _dbg.write("R15DBG flow.created publish stack:\n" + "".join(traceback.format_stack(limit=14)) + "\n")
        self._enqueue_event(event)
        return event

    def publish_external(self, event: dict[str, Any]) -> dict[str, Any]:
        """After the real COMMIT, deliver an already-handled in-transaction
        event to external observers only (same event identity/id as inline).

        It is not re-queued: business subscribers already ran inside the
        transaction, and observers (WebSocket hub) are lightweight sinks that
        must see the event only once the rows are durable.
        """
        with self._lock:
            self._published += 1
            self._dispatched += 1
        self._call_observers(event)
        return event

    def _enqueue_event(self, event: dict[str, Any]) -> None:
        bridge = self._worker_bridge
        if bridge is not None:
            self.start()
            bridge.submit(event)
            return
        self.start()
        with self._lock:
            self._published += 1
        try:
            self._queue.put_nowait(event)
        except queue.Full:
            try:
                self._queue.get_nowait()
                with self._lock:
                    self._dropped += 1
            except queue.Empty:  # pragma: no cover
                pass
            try:
                self._queue.put_nowait(event)
            except queue.Full:  # pragma: no cover
                with self._lock:
                    self._dropped += 1
        size = self._queue.qsize()
        if size > self._high_water:
            with self._lock:
                self._high_water = max(self._high_water, size)

    def submit_external_event(self, event: dict[str, Any]) -> None:
        """Child-worker entry: enqueue an event forwarded by the parent process.

        Counts as a publish in this process (parents dropped before forwarding
        are accounted for by the parent bridge); blocking put lets the bounded
        child queue exert backpressure through the IPC queue.
        """
        self.start()
        with self._lock:
            self._published += 1
        self._queue.put(event)
        size = self._queue.qsize()
        if size > self._high_water:
            with self._lock:
                self._high_water = max(self._high_water, size)

    def emit(self, type: str, data: dict[str, Any] | None = None, topic: str | None = None) -> dict[str, Any]:
        """Publish and synchronously dispatch to subscribers (used by tests/tools)."""
        event = build_event(type, data, topic)
        self._dispatch(event)
        return event

    # -- lifecycle ----------------------------------------------------------
    def start(self) -> None:
        bridge = self._worker_bridge
        if bridge is not None:
            bridge.start()
            return
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop.clear()
            self._thread = threading.Thread(target=self._run, name="ndr-event-bus", daemon=True)
            self._thread.start()

    def shutdown(self, timeout: float = 2.0) -> None:
        bridge = self._worker_bridge
        if bridge is not None:
            bridge.shutdown(timeout=timeout)
        with self._lock:
            thread = self._thread
            self._thread = None
            self._stop.set()
        if thread is not None and thread.is_alive():
            thread.join(timeout=timeout)

    @property
    def running(self) -> bool:
        bridge = self._worker_bridge
        if bridge is not None:
            return bridge.running()
        return self._thread is not None and self._thread.is_alive()

    def worker_detection_batch(self) -> dict[str, Any] | None:
        bridge = self._worker_bridge
        if bridge is None:
            return None
        return bridge.detection_batch()

    def stats(self) -> dict[str, Any]:
        bridge = self._worker_bridge
        if bridge is not None:
            return bridge.stats()
        with self._lock:
            cycle_diag = copy.deepcopy(self._last_cycle_diagnostics)
            if self._active_cycle and self._live_cycle is not None:
                # r20: never expose a cyc-stale completed snapshot while a long
                # saturated cycle is running.  All reads are under the lock;
                # worker mutations of these dicts also take this lock.
                live = self._live_cycle
                now = time.perf_counter()
                current_key = live.get("current_group")
                current_started = live.get("_current_started_perf")
                cycle_diag = {
                    "cycle_seq": live["cycle_seq"],
                    "started_at": live["started_at"],
                    "ended_at": None,
                    "started_epoch": round(float(live["started_epoch"]), 6),
                    "ended_epoch": None,
                    "duration_ms": round((now - live["_started_perf"]) * 1000.0, 3),
                    "root_events": live["root_events"],
                    "root_event_types": dict(live["root_event_types"]),
                    "event_types": dict(live["event_types"]),
                    "subscriber_groups": {
                        key: {"calls": int(group["calls"]), "ms": round(float(group["ms"]), 3)}
                        for key, group in live["subscriber_groups"].items()
                    },
                    "in_progress": True,
                    "current_group": current_key,
                    "current_call_ms": (
                        round((now - current_started) * 1000.0, 3)
                        if current_key is not None and current_started is not None
                        else None
                    ),
                }
            return {
                "running": self.running,
                "subscribers": len(self._handlers) + len(self._batch_handlers),
                "per_event_subscribers": len(self._handlers),
                "batch_subscribers": len(self._batch_handlers),
                "queued": self._queue.qsize(),
                "queue_capacity": self._maxsize,
                "high_water": self._high_water,
                "max_batch": self._max_batch,
                "published": self._published,
                "dispatched": self._dispatched,
                "dropped": self._dropped,
                "batches": self._batches,
                "failed": self._failed,
                "last_error": self._last_error,
                "active_cycle": self._active_cycle,
                "cycles": self._cycles,
                "last_cycle_diagnostics": cycle_diag,
            }

    # -- internals ----------------------------------------------------------
    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                event = self._queue.get(timeout=0.25)
            except queue.Empty:
                continue
            if event.get(INLINE_EVENT_KEY):
                # r15: already handled in-transaction by the producing cycle;
                # this post-commit queued copy is only for external observers.
                self._call_observers(event)
                continue
            events = [event]
            # Only capture-style topics have batch subscribers.  Draining must
            # not reorder or merge unrelated alert/notification events.
            if self._matches_batch(event):
                for _ in range(self._max_batch - 1):
                    try:
                        events.append(self._queue.get_nowait())
                    except queue.Empty:
                        break
                is_batch = True
            else:
                is_batch = False
            with self._lock:
                self._active_cycle = True
            try:
                self._dispatch_cycle(events, is_batch)
            except Exception:  # pragma: no cover - defensive; never kill the worker
                logger.exception("event bus dispatch cycle failed unexpectedly")
            finally:
                with self._lock:
                    self._active_cycle = False
                    self._cycles += 1

    def _drain_queued(self, limit: int) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        for _ in range(max(1, limit)):
            try:
                items.append(self._queue.get_nowait())
            except queue.Empty:
                break
        return items

    def _dispatch_replay(
        self, events: list[dict[str, Any]], is_batch: bool, *, restore_saved: bool = True
    ) -> None:
        """Re-run events without an ambient batch scope (fresh Session/COMMIT
        per handler scope), used when the group commit itself failed."""
        from .db import _BATCH_SCOPE  # local import: db is a sibling core module

        with self._lock:
            dispatched = self._dispatched
            batches = self._batches
        token = _BATCH_SCOPE.set(None)
        try:
            if is_batch:
                self._dispatch_batch(events)
            else:
                for item in events:
                    self._dispatch_full(item)
        finally:
            _BATCH_SCOPE.reset(token)
            if restore_saved:
                with self._lock:
                    self._dispatched = dispatched
                    self._batches = batches

    def _call_observers(self, event: dict[str, Any]) -> None:
        topic = event.get("topic")
        with self._lock:
            observers = list(self._observers)
        for index, (sub_topic, fn) in enumerate(observers):
            if sub_topic is not None and sub_topic != topic and sub_topic != event.get("type"):
                continue
            started = self._group_started(f"observer:{index}")
            try:
                fn(event)
            except Exception:
                logger.exception("event observer failed for %s", event.get("type"))
                self._record_handler_error(event.get("type"))
            finally:
                self._group_done(f"observer:{index}", started)

    def _dispatch_cycle(self, events: list[dict[str, Any]], is_batch: bool) -> None:
        """r15: run a dispatch generation and its publish-after-commit cascade
        inside one ambient EventBatchScope on one shared Session.

        Downstream ``session_scope()`` calls are SAVEPOINTs.  Pending events of
        a generation are handled inline in the same transaction when no other
        queued work is waiting (FIFO preserved); the cycle then commits ONCE.
        After that real COMMIT the already-handled events are queued as
        external-only copies (WebSocket observers), so business subscribers
        never run twice.  If other events are already queued, the generation
        commits first and the normal FIFO commit->publish->queue path applies.
        A failed group commit rolls everything back and replays the root
        events without the ambient scope (old per-scope commit behaviour).
        """
        from .db import _PENDING_EVENTS_KEY, event_batch_scope

        root_events = events
        root_is_batch = is_batch
        with self._lock:
            root_dispatched = self._dispatched
            root_batches = self._batches
            cycle_seq = self._cycles + 1
        metrics: dict[str, Any] = {
            "cycle_seq": cycle_seq,
            "started_at": to_iso(utcnow()),
            "started_epoch": time.time(),
            "root_events": len(root_events),
            "root_event_types": {},
            "event_types": {},
            "subscriber_groups": {},
        }
        for item in root_events:
            etype = str(item.get("type") or "")
            metrics["root_event_types"][etype] = metrics["root_event_types"].get(etype, 0) + 1
        started_perf = time.perf_counter()
        metrics["_started_perf"] = started_perf
        metrics_token = _CYCLE_METRICS.set(metrics)
        with self._lock:
            self._live_cycle = metrics
        generation = events
        generation_is_batch = is_batch
        generation_is_inline = False
        taken = 0
        with event_batch_scope("event_bus") as scope:
            try:
                while generation:
                    try:
                        for item in generation:
                            etype = str(item.get("type") or "")
                            with self._lock:
                                metrics["event_types"][etype] = metrics["event_types"].get(etype, 0) + 1
                        if generation_is_batch:
                            self._dispatch_batch(generation)
                        else:
                            for item in generation:
                                if not generation_is_inline:
                                    self._call_observers(item)
                                self._dispatch_full(item)
                    except Exception:  # pragma: no cover - handlers already isolate
                        logger.exception("event bus generation dispatch failed")
                        scope.abort()
                        return
                    if generation_is_inline:
                        # Mark only after the in-transaction business handlers ran;
                        # the post-commit queued copy is then observer-only.
                        for item in generation:
                            item[INLINE_EVENT_KEY] = True
                    pending = scope.db.info.get(_PENDING_EVENTS_KEY) or []
                    new_pending = pending[taken:] if len(pending) > taken else []
                    if os.environ.get("R15_DEBUG_CYCLE"):
                        with open(os.environ["R15_DEBUG_CYCLE"], "a", encoding="utf-8") as _dbg:
                            _dbg.write("R15DBG after-dispatch gen_inline=%s pending=%s new=%s qsize=%s\n" % (
                            generation_is_inline,
                            [(x.get("type"), bool(x.get("_r15_built_event"))) for x in pending],
                            [x.get("type") for x in new_pending], self._queue.qsize()))
                    if new_pending and self._queue.qsize() == 0:
                        # Inline the next cascade generation in this transaction.
                        built: list[dict[str, Any]] = []
                        for item in new_pending:
                            ev = build_event(item["type"], item.get("data"), item.get("topic"))
                            ev["_r15_count_at_publish"] = True
                            item["_r15_built_event"] = ev
                            built.append(ev)
                        taken = len(pending)
                        generation = built
                        generation_is_batch = False
                        generation_is_inline = True
                        continue
                    try:
                        scope.finish_round()
                    except Exception:
                        logger.exception(
                            "event batch commit failed; replaying %d root events individually",
                            len(root_events),
                        )
                        try:
                            self._record_handler_error(
                                root_events[0].get("type") if root_events else None
                            )
                        except Exception:  # pragma: no cover - defensive
                            pass
                        scope.abort()
                        with self._lock:
                            self._dispatched = root_dispatched
                            self._batches = root_batches
                        self._dispatch_replay(root_events, root_is_batch, restore_saved=False)
                        return
                    taken = 0
                    if self._stop.is_set():
                        return
                    followups = self._drain_queued(self._max_batch)
                    if not followups:
                        return
                    if os.environ.get("R15_DEBUG_CYCLE"):
                        with open(os.environ["R15_DEBUG_CYCLE"], "a", encoding="utf-8") as _dbg:
                            _dbg.write("R15DBG followups=%s\n" % [
                            (x.get("type"), x.get(INLINE_EVENT_KEY), x.get("_r15_count_at_publish")) for x in followups])
                    marked = [ev for ev in followups if ev.get(INLINE_EVENT_KEY)]
                    normal = [ev for ev in followups if not ev.get(INLINE_EVENT_KEY)]
                    for ev in marked:
                        self._call_observers(ev)
                    if not normal:
                        return
                    generation = normal
                    # A drained chunk can mix capture events with alert/status
                    # events.  Deciding by the first item only used to send the
                    # whole chunk down the per-event path whenever a non-capture
                    # event was at its head, which called the detection batch
                    # handler once per flow.created event and collapsed real-host
                    # throughput.  Route the chunk through _dispatch_batch when
                    # any item has a batch subscriber; it still runs per-event
                    # subscribers for every item and batch handlers only for
                    # their matching topics, in queue order.
                    generation_is_batch = any(self._matches_batch(ev) for ev in normal)
                    generation_is_inline = False
            finally:
                self._last_cycle_stats = scope.snapshot()
                ended_epoch = time.time()
                completed: dict[str, Any] = {
                    "cycle_seq": cycle_seq,
                    "started_at": metrics["started_at"],
                    "ended_at": to_iso(utcnow()),
                    "started_epoch": round(float(metrics["started_epoch"]), 6),
                    "ended_epoch": round(ended_epoch, 6),
                    "duration_ms": round((time.perf_counter() - started_perf) * 1000.0, 3),
                    "root_events": metrics["root_events"],
                    "root_event_types": dict(metrics["root_event_types"]),
                    "event_types": dict(metrics["event_types"]),
                    "subscriber_groups": {
                        key: {"calls": int(group["calls"]), "ms": round(float(group["ms"]), 3)}
                        for key, group in metrics["subscriber_groups"].items()
                    },
                    "in_progress": False,
                    "current_group": None,
                    "current_call_ms": None,
                }
                with self._lock:
                    self._last_cycle_diagnostics = completed
                    self._live_cycle = None
                _CYCLE_METRICS.reset(metrics_token)

    def _record_handler_error(self, event_type: Any) -> None:
        with self._lock:
            self._failed += 1
            self._last_error = {"type": str(event_type or ""), "at": to_iso(utcnow())}

    def _dispatch(self, event: dict[str, Any]) -> None:
        """Synchronous single-event dispatch (also used by emit/tests)."""
        if event.get(INLINE_EVENT_KEY):
            self._call_observers(event)
            return
        self._call_observers(event)
        self._dispatch_full(event)

    def _dispatch_full(self, event: dict[str, Any]) -> None:
        self._call_per_event([event])
        if self._batch_handlers:
            for index, (topics, fn) in enumerate(list(self._batch_handlers)):
                if topics is not None and event.get("type") not in topics:
                    continue
                started = self._group_started(f"batch:{index}")
                try:
                    fn([event])
                except Exception:
                    logger.exception("event batch handler failed for %s", event.get("type"))
                    self._record_handler_error(event.get("type"))
                finally:
                    self._group_done(f"batch:{index}", started)
        if not event.get("_r15_count_at_publish"):
            self._dispatched += 1

    def _call_per_event(self, events: list[dict[str, Any]]) -> None:
        for event in events:
            topic = event.get("topic")
            with self._lock:
                handlers = list(self._handlers)
            for index, (sub_topic, fn) in enumerate(handlers):
                if sub_topic is not None and sub_topic != topic and sub_topic != event.get("type"):
                    continue
                started = self._group_started(f"per_event:{index}")
                try:
                    fn(event)
                except Exception:
                    logger.exception("event handler failed for %s", event.get("type"))
                    self._record_handler_error(event.get("type"))
                finally:
                    self._group_done(f"per_event:{index}", started)

    def _dispatch_batch(self, events: list[dict[str, Any]]) -> None:
        if not events:
            return
        events = [e for e in events if not e.get(INLINE_EVENT_KEY)]
        if not events:
            return
        for item in events:
            self._call_observers(item)
        # Preserve registration ordering for per-event subscribers; batch
        # subscribers then receive their matching slice in queue order.
        self._call_per_event(events)
        with self._lock:
            batch_handlers = list(self._batch_handlers)
        for index, (topics, fn) in enumerate(batch_handlers):
            selected = [e for e in events if topics is None or e.get("type") in topics]
            if not selected:
                continue
            started = self._group_started(f"batch:{index}")
            try:
                fn(selected)
            except Exception:
                logger.exception("event batch handler failed for %s events", len(selected))
                self._record_handler_error(selected[0].get("type"))
            finally:
                self._group_done(f"batch:{index}", started)
        with self._lock:
            self._batches += 1
            self._dispatched += len(events)


event_bus = EventBus()


# ---------------------------------------------------------------------------
# Publish-after-commit helpers
# ---------------------------------------------------------------------------
def publish_after_commit(
    db: Any,
    type: str,
    data: dict[str, Any] | None = None,
    topic: str | None = None,
) -> None:
    """Queue an event to be published when the session commits."""
    pending = db.info.setdefault(PENDING_EVENTS_KEY, [])
    pending.append({"type": type, "data": data, "topic": topic})


@sa_event.listens_for(SASession, "after_commit")
def _publish_pending_events(session: SASession) -> None:
    # SQLAlchemy also dispatches ``after_commit`` for a SAVEPOINT release.
    # That is not a durable commit: keep queued events until the outermost
    # transaction commits (otherwise a later outer rollback would have
    # announced rows that were never persisted).
    if session.in_nested_transaction():
        return
    pending = session.info.pop(PENDING_EVENTS_KEY, None)
    for item in pending or []:
        try:
            built = item.get("_r15_built_event")
            if built is not None:
                # r15: already handled inside the committing transaction; the
                # post-commit copy is for external observers only.
                event_bus.publish_external(built)
            else:
                event_bus.publish(item["type"], item.get("data"), item.get("topic"))
        except Exception:  # pragma: no cover
            logger.exception("failed to publish pending event %s", item.get("type"))


@sa_event.listens_for(SASession, "after_rollback")
def _discard_pending_events(session: SASession) -> None:
    # A nested rollback only undoes its own savepoint.  Queued events of
    # earlier work in the same transaction must survive until the outer
    # commit; the owner of the savepoint trims its own additions.
    if session.in_nested_transaction():
        return
    session.info.pop(PENDING_EVENTS_KEY, None)
