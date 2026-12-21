"""r17: EventBatchScope must commit Core DML and keep read-only rounds rolled back."""
from __future__ import annotations

import time
import uuid

from sqlalchemy import event as sa_event, select, update
from sqlalchemy.orm import Session as SASession

from app.core import SessionLocal, utcnow
from app.core.db import event_batch_scope, merge_jsonb_columns
from app.core.events import EventBus
from app.core.settings_service import get_setting
from app.domains.detection import orchestrator
from app.models.signature import AppSignature, IdsRule
from app.models.system import SystemSetting
from app.models.traffic import Flow


def _wait_idle(bus, timeout=8.0):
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


def _set_engines(db, **changes):
    cfg = dict(get_setting(db, "detection.engines", {}))
    row = db.scalar(select(SystemSetting).where(SystemSetting.key == "detection.engines"))
    assert row is not None
    row.value = {**cfg, **changes}
    db.commit()


def _setup_benign_app_detection(db):
    db.execute(update(IdsRule).values(enabled=False))
    db.execute(update(AppSignature).values(enabled=False))
    db.add(AppSignature(
        app_id="r17-benign-app", name="r17 benign app", protocol="http", enabled=True,
        is_builtin=False, source="custom", confidence=88.0, category="web",
        match={"protocols": ["http"], "http_hosts": ["r17-benign.invalid"]},
    ))
    db.commit()
    _set_engines(db, ids=False, app=True, av=False)


def _benign_flow(db, *, meta):
    flow = Flow(
        flow_key="r17-" + uuid.uuid4().hex,
        src_ip="192.0.2.17", src_port=42170, dst_ip="198.51.100.17", dst_port=8080,
        protocol="TCP", app_protocol="HTTP", direction="outbound", start_time=utcnow(),
        http={"host": "r17-benign.invalid", "request": {
            "method": "GET", "uri": "/r17/benign", "host": "r17-benign.invalid", "headers": {},
        }},
        meta=dict(meta),
    )
    db.add(flow)
    db.commit()
    return int(flow.id)


def _dispatch_one_flow_created(flow_id: int) -> dict:
    bus = EventBus(max_batch=8)
    bus.subscribe_batch(
        ("flow.created", "dns.created", "tls.created", "file.recovered"),
        orchestrator._dispatch_batch,
    )
    bus.start()
    try:
        bus.publish("flow.created", {"id": flow_id, "flow_id": flow_id})
        return _wait_idle(bus)
    finally:
        bus.shutdown(timeout=2.0)


def _count_outer_commits():
    commits = []

    def on_commit(session):
        if not session.in_nested_transaction():
            commits.append(1)

    sa_event.listen(SASession, "after_commit", on_commit)
    return commits, on_commit


def test_real_event_bus_single_benign_flow_commits_core_app_annotation(clean_db):
    with SessionLocal() as db:
        _setup_benign_app_detection(db)
        flow_id = _benign_flow(db, meta={"probe_flag": True})
    commits, listener = _count_outer_commits()
    try:
        stats = _dispatch_one_flow_created(flow_id)
    finally:
        sa_event.remove(SASession, "after_commit", listener)
    assert stats["published"] == 1 and stats["dispatched"] == 1
    assert stats["dropped"] == 0 and stats["failed"] == 0 and stats["queued"] == 0
    assert len(commits) == 1, "detection writes must commit once, not roll back as read-only"
    with SessionLocal() as fresh:
        flow = fresh.get(Flow, flow_id)
        meta = dict(flow.meta)
        assert meta["probe_flag"] is True
        ident = meta["app_identification"]
        assert ident["status"] == "matched"
        assert ident["matched_count"] == 1
        assert ident["primary"]["app_id"] == "r17-benign-app"


def test_duplicate_merge_preserves_probe_and_concurrent_metadata_when_app_annotation_commits(clean_db):
    with SessionLocal() as db:
        _setup_benign_app_detection(db)
        flow_id = _benign_flow(db, meta={"probe_flag": True})
    with SessionLocal() as writer:
        # Simulates the duplicate-ingest path merging another key before the
        # deferred detection annotation reaches its real commit.
        assert merge_jsonb_columns(writer, Flow, flow_id, {"extra": 1}) == 1
        writer.commit()
    commits, listener = _count_outer_commits()
    try:
        stats = _dispatch_one_flow_created(flow_id)
    finally:
        sa_event.remove(SASession, "after_commit", listener)
    assert stats["failed"] == 0 and stats["dropped"] == 0
    assert len(commits) == 1
    with SessionLocal() as fresh:
        meta = dict(fresh.get(Flow, flow_id).meta)
        assert meta["probe_flag"] is True
        assert meta["extra"] == 1
        assert meta["app_identification"]["status"] == "matched"
        assert meta["app_identification"]["primary"]["app_id"] == "r17-benign-app"


def test_pure_select_round_is_rolled_back_without_commit_or_dirty_mark(clean_db):
    with SessionLocal() as db:
        flow_id = _benign_flow(db, meta={"probe_flag": True})
    commits, listener = _count_outer_commits()
    try:
        with event_batch_scope("r17-readonly") as scope:
            with scope.savepoint_scope() as db:
                rows = db.execute(select(Flow.id).where(Flow.id == flow_id)).all()
                assert [int(r[0]) for r in rows] == [flow_id]
            assert scope.wrote is False
            assert scope.finish_round() is False
            assert scope.commits == 0
            assert scope.readonly_rounds == 1
            assert scope.wrote is False
    finally:
        sa_event.remove(SASession, "after_commit", listener)
    assert commits == []


def test_shared_session_core_bulk_update_marks_dirty_and_commits(clean_db):
    with SessionLocal() as db:
        flow_id = _benign_flow(db, meta={"probe_flag": True})
    commits, listener = _count_outer_commits()
    try:
        with event_batch_scope("r17-core-dml") as scope:
            with scope.savepoint_scope() as db:
                changed = merge_jsonb_columns(db, Flow, flow_id, {"core_update": "kept"})
                assert changed == 1
            assert scope.wrote is True, "Core UPDATE via Session.execute must mark wrote"
            assert scope.finish_round() is True
            assert scope.commits == 1
            assert scope.readonly_rounds == 0
    finally:
        sa_event.remove(SASession, "after_commit", listener)
    assert len(commits) == 1
    with SessionLocal() as fresh:
        meta = dict(fresh.get(Flow, flow_id).meta)
        assert meta["probe_flag"] is True and meta["core_update"] == "kept"
