"""r15 event worker bridge / async app persistence mode helpers."""
from __future__ import annotations

import time
from types import SimpleNamespace

from app.core import events as events_mod
from app.core.event_worker import worker_mode_enabled
from app.domains.detection import orchestrator


def test_worker_mode_env_override(monkeypatch):
    monkeypatch.setenv("NDR_EVENT_WORKER", "1")
    assert worker_mode_enabled() is True
    monkeypatch.setenv("NDR_EVENT_WORKER", "0")
    assert worker_mode_enabled() is False
    monkeypatch.delenv("NDR_EVENT_WORKER", raising=False)
    # Full test gate runs with NDR_ENV=test so production-only default is off.
    assert worker_mode_enabled() is False


def test_parent_business_subscription_suppression_keeps_observers(monkeypatch):
    bus = events_mod.EventBus(maxsize=8, max_batch=4)
    observed = []
    events_mod.set_business_subscriptions_suppressed(True)
    try:
        bus.subscribe("alert.created", lambda ev: None)
        bus.subscribe_batch(["flow.created"], lambda evs: None)
        bus.subscribe_observer(None, observed.append)
        stats = bus.stats()
        assert stats["subscribers"] == 0
        assert stats["per_event_subscribers"] == 0
        assert stats["batch_subscribers"] == 0
    finally:
        events_mod.set_business_subscriptions_suppressed(False)
    bus.subscribe("alert.created", lambda ev: None)
    assert bus.stats()["subscribers"] == 1


def test_async_app_persist_mode_env_override(monkeypatch):
    monkeypatch.setenv("NDR_APP_PERSIST_ASYNC", "1")
    assert orchestrator._app_persist_async_enabled() is True
    monkeypatch.setenv("NDR_APP_PERSIST_ASYNC", "0")
    assert orchestrator._app_persist_async_enabled() is False
    monkeypatch.delenv("NDR_APP_PERSIST_ASYNC")
    assert orchestrator._app_persist_async_enabled() is False


def test_async_app_persist_updates_flow_metadata(clean_db, monkeypatch):
    from sqlalchemy import select

    from app.core import SessionLocal, utcnow
    from app.models.traffic import Flow

    with SessionLocal() as db:
        flow = Flow(
            flow_key="r15-async-app-flow", src_ip="10.9.0.1", src_port=40001,
            dst_ip="10.9.0.2", dst_port=80, protocol="TCP", app_protocol="HTTP",
            direction="outbound", start_time=utcnow(), http={"host": "x.example"}, meta={},
        )
        db.add(flow)
        db.commit()
        fid = int(flow.id)
    result = {
        "engine": "app", "status": "matched", "signature_version": "v",
        "identified_at": "2026-12-21T00:00:00Z", "rules_count": 1,
        "matched_count": 1, "primary": {"app_id": "r15-app"},
        "matches": [{"app_id": "r15-app"}], "observed": {},
    }
    monkeypatch.setenv("NDR_APP_PERSIST_ASYNC", "1")
    with SessionLocal() as db:
        flow_obj = db.get(Flow, fid)
        orchestrator._persist_app_updates(db, [(fid, result)], {fid: flow_obj})
    deadline = time.time() + 10.0
    got = None
    while time.time() < deadline:
        with SessionLocal() as db:
            row = db.scalar(select(Flow).where(Flow.id == fid))
            got = (row.meta or {}).get("app_identification")
        if got is not None:
            break
        time.sleep(0.05)
    assert got is not None
    assert got["status"] == "matched"
    assert got["primary"]["app_id"] == "r15-app"
