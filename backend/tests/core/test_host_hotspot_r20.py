"""r20/t26: live cycle diagnostics and skip-unchanged app annotations."""
from __future__ import annotations

import threading
import time
import uuid

from sqlalchemy import event as sa_event
from sqlalchemy.engine import Engine
from sqlalchemy import select

from app.core import SessionLocal, utcnow
from app.core.events import EventBus
from app.domains.detection import orchestrator, service
from app.models.signature import AppSignature
from app.models.traffic import Flow


def _wait_until(predicate, timeout=3.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.01)
    return False


def test_stats_reports_live_cycle_progress_and_current_subscriber():
    bus = EventBus(max_batch=8)
    entered = threading.Event()
    release = threading.Event()

    def slow(_event):
        entered.set()
        release.wait(timeout=5)

    bus.subscribe("r20.slow", slow)
    bus.start()
    try:
        bus.publish("r20.slow", {"n": 1})
        assert entered.wait(2), "worker did not enter the slow subscriber"
        first = bus.stats()
        assert first["active_cycle"] is True
        live = first["last_cycle_diagnostics"]
        assert live["in_progress"] is True
        assert live["cycle_seq"] == 1
        assert live["root_events"] == 1
        assert live["root_event_types"] == {"r20.slow": 1}
        assert live["event_types"] == {"r20.slow": 1}
        assert live["ended_at"] is None and live["ended_epoch"] is None
        assert live["current_group"] == "per_event:0"
        assert live["current_call_ms"] is not None and live["current_call_ms"] >= 0
        time.sleep(0.03)
        second = bus.stats()
        later = second["last_cycle_diagnostics"]
        assert later["in_progress"] is True and later["cycle_seq"] == 1
        assert later["duration_ms"] > live["duration_ms"]
        assert later["current_call_ms"] > live["current_call_ms"]
        # Still running: the health view must not jump to a completed snapshot.
        assert later["ended_at"] is None
    finally:
        release.set()
        assert _wait_until(lambda: not bus.stats()["active_cycle"])
        bus.shutdown(timeout=2)
    finished = bus.stats()
    done = finished["last_cycle_diagnostics"]
    assert done["in_progress"] is False
    assert done["cycle_seq"] == 1 and done["ended_at"] is not None
    assert done["ended_epoch"] is not None and done["duration_ms"] >= 0
    assert done["current_group"] is None and done["current_call_ms"] is None
    assert done["subscriber_groups"]["per_event:0"]["calls"] == 1
    assert done["subscriber_groups"]["per_event:0"]["ms"] >= 0


def test_persist_skips_only_timestamp_identical_and_updates_real_changes(clean_db):
    with SessionLocal() as db:
        flow = Flow(
            flow_key="r20-" + uuid.uuid4().hex,
            src_ip="192.0.2.20", src_port=42020, dst_ip="198.51.100.20", dst_port=80,
            protocol="TCP", app_protocol="HTTP", direction="outbound", start_time=utcnow(),
            http={"host": "r20-app.invalid"},
            meta={"keep": {"nested": 1}},
        )
        db.add(flow)
        db.flush()
        fid = int(flow.id)
        db.commit()

    original = {
        "engine": "app", "status": "matched", "signature_version": "v1",
        "identified_at": "2026-12-21T00:00:00+00:00", "rules_count": 1,
        "matched_count": 1, "primary": {"app_id": "r20-app"},
        "matches": [{"app_id": "r20-app", "confidence": 88}],
        "observed": {"protocols": ["http"], "dst_ports": [80]},
    }
    with SessionLocal() as db:
        assert service.persist_app_annotations(db, [(fid, original)]) == 1
        db.commit()

    updates = []
    def count_updates(conn, cursor, statement, parameters, context, executemany):
        if statement.lstrip().upper().startswith("UPDATE FLOWS"):
            updates.append(statement)

    sa_event.listen(Engine, "before_cursor_execute", count_updates)
    try:
        # Exact same data with a new timestamp: no row rewrite.
        rerun = {**original, "identified_at": "2026-12-21T01:00:00+00:00"}
        with SessionLocal() as db:
            assert service.persist_app_annotations(db, [(fid, rerun)]) == 0
            db.commit()
        with SessionLocal() as db:
            meta = db.scalar(select(Flow.meta).where(Flow.id == fid))
            assert meta["keep"] == {"nested": 1}
            assert meta["app_identification"]["identified_at"] == original["identified_at"]

        # Any semantic field change is persisted (even when the timestamp is old).
        changed = {**rerun, "matches": [{"app_id": "r20-app-v2", "confidence": 91}],
                   "identified_at": original["identified_at"]}
        with SessionLocal() as db:
            assert service.persist_app_annotations(db, [(fid, changed)]) == 1
            db.commit()
        with SessionLocal() as db:
            meta = db.scalar(select(Flow.meta).where(Flow.id == fid))
            assert meta["keep"] == {"nested": 1}
            assert meta["app_identification"] == changed
        # Each call issues one set-based statement; the database predicate
        # changed the rowcount from 0 (timestamp-only rerun) to 1 (real change).
        assert len(updates) == 2
    finally:
        sa_event.remove(Engine, "before_cursor_execute", count_updates)


def test_app_batch_repeat_does_not_rewrite_unchanged_flow(clean_db):
    with SessionLocal() as db:
        db.add(AppSignature(
            app_id="r20-skip-app", name="r20 skip app", protocol="http", enabled=True,
            is_builtin=False, source="custom", confidence=90.0, category="web",
            match={"protocols": ["http"], "http_hosts": ["r20-skip.invalid"]},
        ))
        db.flush()
        flow = Flow(
            flow_key="r20-" + uuid.uuid4().hex,
            src_ip="192.0.2.21", src_port=42021, dst_ip="198.51.100.21", dst_port=80,
            protocol="TCP", app_protocol="HTTP", direction="outbound", start_time=utcnow(),
            http={"host": "r20-skip.invalid"},
            meta={"probe": "kept"},
        )
        db.add(flow)
        db.flush()
        fid = int(flow.id)
        db.commit()

    assert orchestrator._flow_apps_batch_once([{"flow_id": fid}]) == (1, 1)
    with SessionLocal() as db:
        first = dict(db.scalar(select(Flow.meta).where(Flow.id == fid)))
    assert first["probe"] == "kept"
    assert first["app_identification"]["primary"]["app_id"] == "r20-skip-app"

    updates = []
    def count_updates(conn, cursor, statement, parameters, context, executemany):
        if statement.lstrip().upper().startswith("UPDATE FLOWS"):
            updates.append(statement)

    sa_event.listen(Engine, "before_cursor_execute", count_updates)
    try:
        assert orchestrator._flow_apps_batch_once([{"flow_id": fid}]) == (1, 1)
        with SessionLocal() as db:
            second = dict(db.scalar(select(Flow.meta).where(Flow.id == fid)))
        assert second == first
        # One set-based UPDATE is issued, but its WHERE predicate skips the row.
        assert len(updates) == 1
    finally:
        sa_event.remove(Engine, "before_cursor_execute", count_updates)
