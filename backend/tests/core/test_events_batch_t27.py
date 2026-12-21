"""t27: bounded batch dispatch on the in-process event bus."""
from __future__ import annotations

import threading
import time

from app.core.events import EventBus


def _wait(predicate, timeout: float = 3.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.01)
    return predicate()


def test_batch_handler_receives_bounded_slices_without_losing_events() -> None:
    bus = EventBus(maxsize=256, max_batch=8)
    per_event: list[str] = []
    batches: list[list[str]] = []
    lock = threading.Lock()

    def on_event(event):  # noqa: ANN001
        with lock:
            per_event.append(event["type"])

    def on_batch(events):  # noqa: ANN001
        with lock:
            batches.append([e["type"] for e in events])

    bus.subscribe(on_event)
    bus.subscribe_batch({"flow.created", "dns.created"}, on_batch)
    try:
        bus.start()
        for i in range(40):
            bus.publish("flow.created", {"i": i})
        for i in range(5):
            bus.publish("alert.created", {"i": i})
        assert _wait(lambda: len(per_event) >= 45 and sum(len(b) for b in batches) >= 40)
        with lock:
            assert per_event.count("flow.created") == 40
            assert per_event.count("alert.created") == 5
            flat = [t for batch in batches for t in batch]
            assert flat.count("flow.created") == 40
            assert "alert.created" not in flat  # non-matching events never enter batch slices
            assert all(len(batch) <= 8 for batch in batches)
        stats = bus.stats()
        assert stats["batch_subscribers"] == 1
        assert stats["per_event_subscribers"] == 1
        assert stats["dispatched"] >= 45
        assert stats["dropped"] == 0
        assert stats["batches"] >= 5
    finally:
        bus.shutdown()


def test_batch_handler_failure_is_counted_and_does_not_stop_dispatch() -> None:
    bus = EventBus(maxsize=64, max_batch=4)
    seen: list[int] = []

    def boom(events):  # noqa: ANN001
        raise RuntimeError("batch boom")

    def on_event(event):  # noqa: ANN001
        seen.append(event["data"]["i"])

    bus.subscribe(on_event)
    bus.subscribe_batch({"flow.created"}, boom)
    try:
        bus.emit("flow.created", {"i": 1})
        bus.emit("flow.created", {"i": 2})
        assert seen == [1, 2]
        stats = bus.stats()
        assert stats["failed"] == 2
        assert stats["last_error"]["type"] == "flow.created"
    finally:
        bus.shutdown()


def test_unsubscribe_batch_and_emit_order() -> None:
    bus = EventBus(maxsize=16, max_batch=4)
    order: list[str] = []

    def on_event(event):  # noqa: ANN001
        order.append("event:" + event["type"])

    def on_batch(events):  # noqa: ANN001
        order.extend("batch:" + e["type"] for e in events)

    bus.subscribe(on_event)
    bus.subscribe_batch({"flow.created"}, on_batch)
    try:
        bus.emit("flow.created", {})
        assert order == ["event:flow.created", "batch:flow.created"]
        bus.unsubscribe_batch(on_batch)
        order.clear()
        bus.emit("flow.created", {})
        assert order == ["event:flow.created"]
        assert bus.stats()["batch_subscribers"] == 0
    finally:
        bus.shutdown()


def test_mixed_followup_chunk_keeps_capture_batching() -> None:
    """A drained followup chunk starting with a non-capture event must still
    deliver the capture events in one batch slice (not one call per event)."""
    bus = EventBus(maxsize=256, max_batch=16)
    entered = threading.Event()
    release = threading.Event()
    batch_sizes: list[int] = []
    lock = threading.Lock()

    def gate(event):  # noqa: ANN001
        if event["type"] == "alert.created":
            entered.set()
            assert release.wait(2.0)

    def on_batch(events):  # noqa: ANN001
        with lock:
            batch_sizes.append(len(events))

    bus.subscribe("alert.created", gate)
    bus.subscribe_batch({"flow.created"}, on_batch)
    try:
        bus.start()
        bus.publish("alert.created", {"i": 0})
        assert entered.wait(2.0)
        # Queue a non-capture event first, then capture events, while the
        # initial alert dispatch is still inside `gate`.
        bus.publish("stats.tick", {"i": 0})
        for i in range(5):
            bus.publish("flow.created", {"i": i + 1})
        release.set()
        assert _wait(
            lambda: sum(batch_sizes) >= 5
            and bus.stats()["queued"] == 0
            and not bus.stats()["active_cycle"]
        )
        with lock:
            assert sum(batch_sizes) == 5
            assert max(batch_sizes) == 5, f"capture events were not batched together: {batch_sizes}"
    finally:
        release.set()
        bus.shutdown()

