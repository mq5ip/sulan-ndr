"""t29: set-based app annotation writes, snapshot invalidation and dedup windows."""
from __future__ import annotations

import uuid

from sqlalchemy import func, select, update

from app.core import SessionLocal, utcnow
from app.core.settings_service import get_setting
from app.domains.detection import orchestrator, service
from app.models.alert import Alert
from app.models.signature import AppSignature, IdsRule
from app.models.system import SystemSetting
from app.models.traffic import Flow


def _new_flow(db, *, host="t29-batch.invalid", uri="/t29-dose", meta=None) -> int:
    flow = Flow(
        flow_key="t29-" + uuid.uuid4().hex,
        src_ip="192.0.2.29", src_port=42029, dst_ip="198.51.100.29", dst_port=8080,
        protocol="TCP", app_protocol="HTTP", direction="outbound", start_time=utcnow(),
        http={"host": host, "request": {"method": "GET", "uri": uri, "host": host, "headers": {}}},
        meta=dict(meta or {"probe": "keep"}),
    )
    db.add(flow)
    db.commit()
    return int(flow.id)


def _app_rules_only(db, host="t29-batch.invalid") -> None:
    db.execute(update(AppSignature).values(enabled=False))
    db.add(AppSignature(
        app_id="t29-batch-app", name="t29 batch app", protocol="http", enabled=True,
        is_builtin=False, source="custom", confidence=87.5, category="web",
        match={"protocols": ["http"], "http_hosts": [host]},
    ))
    db.commit()


def _set_engines(db, **changes):
    cfg = dict(get_setting(db, "detection.engines", {}))
    row = db.scalar(select(SystemSetting).where(SystemSetting.key == "detection.engines"))
    assert row is not None
    row.value = {**cfg, **changes}
    db.commit()


def test_bulk_app_annotations_last_result_wins_and_preserves_concurrent_metadata(clean_db):
    db = SessionLocal()
    try:
        _app_rules_only(db)
        f1 = _new_flow(db, meta={"keep": "a", "app_identification": {"status": "old"}})
        f2 = _new_flow(db, host="t29-two.invalid", uri="/two", meta={"other": 2})
        # Keep f1/f2 in this ORM identity map (old metadata) while a second
        # transaction merges a concurrent metadata key, as the capture worker does.
        writer = SessionLocal()
        try:
            row = writer.get(Flow, f1)
            row.meta = {**dict(row.meta), "concurrent": "kept"}
            writer.commit()
        finally:
            writer.close()
        assert db.get(Flow, f1).meta["concurrent"] == "kept"
        first = {"status": "matched", "matched_count": 1, "matches": [{"app_id": "stale"}]}
        latest = {"status": "matched", "matched_count": 1, "matches": [{"app_id": "latest"}]}
        second = {"status": "no_match", "matched_count": 0, "matches": []}
        count = service.persist_app_annotations(db, [(f1, first), (f2, second), (f1, latest)])
        assert count == 2
        db.commit()
        # A non-persisting scan really leaves the ORM object untouched.
        before = dict(db.get(Flow, f1).meta)
        ctx = service.prepare_batch_context(db, app=True)
        dry = service.identify_apps(db, flow=db.get(Flow, f1), batch_context=ctx, persist=False)
        assert dry["status"] == "matched"
        assert dict(db.get(Flow, f1).meta) == before
    finally:
        db.close()
    fresh = SessionLocal()
    try:
        m1 = fresh.get(Flow, f1).meta
        m2 = fresh.get(Flow, f2).meta
        assert m1["app_identification"] == latest
        assert m1["keep"] == "a" and m1["concurrent"] == "kept"
        assert m2["app_identification"] == second and m2["other"] == 2
    finally:
        fresh.close()


def test_flow_batch_persists_visible_annotation_and_refreshes_rule_snapshot(clean_db):
    db = SessionLocal()
    try:
        _app_rules_only(db)
        f1 = _new_flow(db)
        f2 = _new_flow(db, host="t29-batch.invalid", uri="/two", meta={"probe": "two"})
        assert orchestrator._flow_apps_batch_once([{"flow_id": f1}, {"flow_id": f2}]) == (2, 2)
    finally:
        db.close()
    db = SessionLocal()
    try:
        for fid, marker in ((f1, "keep"), (f2, "two")):
            flow = db.get(Flow, fid)
            ann = flow.meta["app_identification"]
            assert ann["status"] == "matched" and ann["matched_count"] == 1
            assert ann["primary"]["app_id"] == "t29-batch-app"
            assert flow.meta["probe"] == marker
        rule = db.scalar(select(AppSignature).where(AppSignature.app_id == "t29-batch-app"))
        rule.match = {"protocols": ["http"], "http_hosts": ["other.invalid"]}
        db.commit()
        # Next batch re-reads the rule; it must not persist the prior match.
        assert orchestrator._flow_apps_batch_once([{"flow_id": f1}]) == (1, 0)
    finally:
        db.close()
    db = SessionLocal()
    try:
        ann = db.get(Flow, f1).meta["app_identification"]
        assert ann["status"] == "no_match" and ann["matches"] == []
        assert ann["rules_count"] == 1
        before = dict(db.get(Flow, f1).meta)
        _set_engines(db, app=False)
        assert orchestrator._flow_apps_batch_once([{"flow_id": f1}]) == (1, 0)
        db.expire_all()
        assert dict(db.get(Flow, f1).meta) == before
    finally:
        db.close()


def test_app_batch_failure_rolls_back_bulk_write_and_falls_back_per_event(clean_db, monkeypatch):
    db = SessionLocal()
    try:
        _app_rules_only(db)
        _set_engines(db, ids=False, app=True, av=False)
        fid = _new_flow(db)
    finally:
        db.close()
    real = service.persist_app_annotations
    calls = {"bulk": 0}

    def fail_after_bulk_write(session, updates):
        calls["bulk"] += 1
        real(session, updates)  # pending SQL runs inside the batch transaction
        raise RuntimeError("t29 simulated bulk annotation failure")

    monkeypatch.setattr(orchestrator.detection_service, "persist_app_annotations", fail_after_bulk_write)
    orchestrator._dispatch_batch([{"type": "flow.created", "data": {"flow_id": fid}}])
    assert calls["bulk"] == 1
    with SessionLocal() as check:
        ann = check.get(Flow, fid).meta["app_identification"]
        assert ann["status"] == "matched" and ann["primary"]["app_id"] == "t29-batch-app"
        assert check.get(Flow, fid).meta["probe"] == "keep"


def test_batch_dedup_window_raw_zero_disables_lookup_but_uses_normalized_bucket(clean_db):
    db = SessionLocal()
    try:
        db.execute(update(IdsRule).values(enabled=False))
        db.add(IdsRule(
            sid="T29DEDUP01", name="t29 dedup", protocol="http", pattern_type="contains",
            pattern="T29DEDUP", match={}, category="generic", severity="medium",
            enabled=True, is_builtin=False, source="custom",
        ))
        row = db.scalar(select(SystemSetting).where(SystemSetting.key == "detection.dedup_window_seconds"))
        assert row is not None
        row.value = 0
        db.commit()
        f0 = _new_flow(db, uri="/T29DEDUP-zero")
        flow = db.get(Flow, f0)
        ctx = service.prepare_batch_context(db, ids=True)
        for expected_created in (1, 1):
            matches, created, updated = service.run_ids(db, flow=flow, batch_context=ctx)
            assert len(matches) == 1 and created == expected_created and updated == 0
        assert ctx.dedup_window_setting == 0 and ctx.dedup_window_seconds == 300
        count0 = db.scalar(select(func.count()).select_from(Alert).where(Alert.source == "ids", Alert.flow_id == f0))
        assert count0 == 2
        db.commit()
        row = db.scalar(select(SystemSetting).where(SystemSetting.key == "detection.dedup_window_seconds"))
        row.value = 300
        db.commit()
        f1 = _new_flow(db, uri="/T29DEDUP-window")
        flow1 = db.get(Flow, f1)
        ctx1 = service.prepare_batch_context(db, ids=True)
        first = service.run_ids(db, flow=flow1, batch_context=ctx1)
        second = service.run_ids(db, flow=flow1, batch_context=ctx1)
        assert first[1:] == (1, 0) and second[1:] == (0, 1)
        assert ctx1.dedup_window_setting == 300 and ctx1.dedup_window_seconds == 300
        alerts = list(db.scalars(select(Alert).where(Alert.source == "ids", Alert.flow_id == f1)).all())
        assert len(alerts) == 1 and alerts[0].hit_count == 2
    finally:
        db.close()
