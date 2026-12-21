"""r15 event-bus transaction batching: savepoint isolation, single commit, observer ordering."""
from __future__ import annotations

import time
from types import SimpleNamespace

from sqlalchemy import event as sa_event
from sqlalchemy.orm import Session as SASession

from app.core.db import event_batch_scope, session_scope
from app.core import events as events_mod
from app.core.events import EventBus, publish_after_commit


def _wait_idle(bus, timeout=5.0):
    deadline = time.monotonic() + timeout
    stable = 0
    while time.monotonic() < deadline:
        s = bus.stats()
        if not s.get("active_cycle") and s["queued"] == 0 and s["dispatched"] == s["published"]:
            stable += 1
            if stable >= 3:
                return s
        else:
            stable = 0
        time.sleep(0.01)
    raise AssertionError("event bus did not drain: %r" % (bus.stats(),))


def test_savepoint_failure_discards_only_its_pending_events(monkeypatch):
    published = []
    monkeypatch.setattr(events_mod, "event_bus", SimpleNamespace(publish=lambda *a, **k: published.append((a, k))))
    with event_batch_scope("t15") as scope:
        with scope.savepoint_scope() as db:
            publish_after_commit(db, "kept.before", {"n": 1})
        try:
            with scope.savepoint_scope() as db:
                publish_after_commit(db, "ghost.after", {"n": 2})
                raise RuntimeError("simulated rule failure")
        except RuntimeError:
            pass
        assert [e["type"] for e in scope.db.info["_ndr_pending_events"]] == ["kept.before"]
        assert scope.rollback_savepoints == 1
        assert scope.finish_round() is True
        assert scope.commits == 1
    assert [a[0][0] for a in published] == ["kept.before"]


def test_inline_cascade_commits_once_and_delivers_observer_after_commit(monkeypatch):
    bus = EventBus(max_batch=8)
    seen_internal = []
    seen_observer = []
    commits = []

    def on_commit(session):
        if not session.in_nested_transaction():
            commits.append(1)

    def on_alert(ev):
        seen_internal.append("alert.created")
        with session_scope() as db:
            publish_after_commit(db, "incident.created", {"id": 7})

    def on_incident(ev):
        seen_internal.append("incident.created")

    bus.subscribe("alert.created", on_alert)
    bus.subscribe("incident.created", on_incident)
    bus.subscribe_observer(None, lambda ev: seen_observer.append(ev["type"]))
    monkeypatch.setattr(events_mod, "event_bus", bus)
    sa_event.listen(SASession, "after_commit", on_commit)
    try:
        bus.start()
        bus.publish("alert.created", {"id": 5})
        s = _wait_idle(bus)
        assert seen_internal == ["alert.created", "incident.created"]
        # External observers only see the cascade after the durable commit, in order.
        assert seen_observer == ["alert.created", "incident.created"]
        assert len(commits) == 1, "one group commit for dispatch + inline cascade"
        assert s["published"] == 2 and s["dispatched"] == 2
        assert s["failed"] == 0 and s["queued"] == 0
    finally:
        sa_event.remove(SASession, "after_commit", on_commit)
        bus.shutdown(timeout=2.0)


def test_failed_handler_savepoint_does_not_leak_events_or_block_other_handlers(monkeypatch):
    bus = EventBus(max_batch=8)
    seen_internal = []
    seen_observer = []

    def bad_handler(ev):
        with session_scope() as db:
            publish_after_commit(db, "ghost.created", {"id": 1})
            raise RuntimeError("simulated failing subscriber")

    def good_handler(ev):
        seen_internal.append("good")
        with session_scope() as db:
            publish_after_commit(db, "good.created", {"id": 2})

    bus.subscribe("alert.created", bad_handler)
    bus.subscribe("alert.created", good_handler)
    bus.subscribe("ghost.created", lambda ev: seen_internal.append("ghost"))
    bus.subscribe("good.created", lambda ev: seen_internal.append("good.created"))
    bus.subscribe_observer(None, lambda ev: seen_observer.append(ev["type"]))
    monkeypatch.setattr(events_mod, "event_bus", bus)
    try:
        bus.start()
        bus.publish("alert.created", {"id": 9})
        s = _wait_idle(bus)
        assert seen_internal == ["good", "good.created"]
        assert seen_observer == ["alert.created", "good.created"]
        assert s["failed"] == 1
        assert s["published"] == 2 and s["dispatched"] == 2
    finally:
        bus.shutdown(timeout=2.0)
