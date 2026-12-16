"""In-process event bus + WebSocket topic mapping.

publish() never blocks the calling request: events are queued and dispatched by
a daemon thread to subscribers. publish_after_commit(db, ...) defers the publish
until the SQLAlchemy session commits (and drops it on rollback), which keeps
clients from observing rows that do not exist.
"""
from __future__ import annotations

import logging
import queue
import threading
import uuid
from typing import Any, Callable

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
    def __init__(self, maxsize: int = 20000) -> None:
        self._handlers: list[tuple[str | None, Callable[[dict[str, Any]], Any]]] = []
        self._lock = threading.RLock()
        self._queue: queue.Queue = queue.Queue(maxsize=maxsize)
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._dropped = 0
        self._published = 0
        self._dispatched = 0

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
        with self._lock:
            self._handlers.append((topic, fn))

    def unsubscribe(self, topic_or_handler: Any, handler: Callable[[dict[str, Any]], Any] | None = None) -> None:
        if handler is None:
            topic, fn = None, topic_or_handler
        else:
            topic, fn = topic_or_handler, handler
        with self._lock:
            self._handlers = [(t, h) for (t, h) in self._handlers if not (t == topic and h == fn)]

    # -- publishing ---------------------------------------------------------
    def publish(self, type: str, data: dict[str, Any] | None = None, topic: str | None = None) -> dict[str, Any]:
        event = build_event(type, data, topic)
        self.start()
        try:
            self._queue.put_nowait(event)
        except queue.Full:
            try:
                self._queue.get_nowait()
                self._dropped += 1
            except queue.Empty:  # pragma: no cover
                pass
            try:
                self._queue.put_nowait(event)
            except queue.Full:  # pragma: no cover
                self._dropped += 1
        self._published += 1
        return event

    def emit(self, type: str, data: dict[str, Any] | None = None, topic: str | None = None) -> dict[str, Any]:
        """Publish and synchronously dispatch to subscribers (used by tests/tools)."""
        event = build_event(type, data, topic)
        self._dispatch(event)
        return event

    # -- lifecycle ----------------------------------------------------------
    def start(self) -> None:
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop.clear()
            self._thread = threading.Thread(target=self._run, name="ndr-event-bus", daemon=True)
            self._thread.start()

    def shutdown(self, timeout: float = 2.0) -> None:
        with self._lock:
            thread = self._thread
            self._thread = None
            self._stop.set()
        if thread is not None and thread.is_alive():
            thread.join(timeout=timeout)

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def stats(self) -> dict[str, Any]:
        with self._lock:
            return {
                "running": self.running,
                "subscribers": len(self._handlers),
                "queued": self._queue.qsize(),
                "published": self._published,
                "dispatched": self._dispatched,
                "dropped": self._dropped,
            }

    # -- internals ----------------------------------------------------------
    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                event = self._queue.get(timeout=0.25)
            except queue.Empty:
                continue
            self._dispatch(event)

    def _dispatch(self, event: dict[str, Any]) -> None:
        topic = event.get("topic")
        with self._lock:
            handlers = list(self._handlers)
        for sub_topic, fn in handlers:
            if sub_topic is not None and sub_topic != topic and sub_topic != event.get("type"):
                continue
            try:
                fn(event)
            except Exception:
                logger.exception("event handler failed for %s", event.get("type"))
        self._dispatched += 1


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
    pending = session.info.pop(PENDING_EVENTS_KEY, None)
    for item in pending or []:
        try:
            event_bus.publish(item["type"], item.get("data"), item.get("topic"))
        except Exception:  # pragma: no cover
            logger.exception("failed to publish pending event %s", item.get("type"))


@sa_event.listens_for(SASession, "after_rollback")
def _discard_pending_events(session: SASession) -> None:
    session.info.pop(PENDING_EVENTS_KEY, None)
