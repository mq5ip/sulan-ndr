"""Regression tests: a transient PostgreSQL lock must not fail detectors or kill capture."""
from __future__ import annotations

import threading
from datetime import timedelta
from types import SimpleNamespace

from sqlalchemy.exc import OperationalError

from app.core import utcnow
from app.domains.analytics import service as analytics_service
from app.domains.capture import live_capture, service as capture_service
from app.domains.capture.pcap_io import RawPacket
from app.models import CaptureTask


def _lock_error() -> OperationalError:
    from psycopg.errors import DeadlockDetected

    return OperationalError("INSERT INTO alerts ...", {}, DeadlockDetected("deadlock detected"))


class _FakeDb:
    def __init__(self) -> None:
        self.commits = 0
        self.rollbacks = 0

    def commit(self) -> None:
        self.commits += 1

    def rollback(self) -> None:
        self.rollbacks += 1


def test_run_all_retries_detector_after_database_lock(monkeypatch):
    monkeypatch.setattr(analytics_service.time, "sleep", lambda _s: None)
    calls = {"n": 0}

    def fake_run_detector(db, name, cfg, start, end, limit, deadline):
        calls["n"] += 1
        if calls["n"] == 1:
            raise _lock_error()
        return SimpleNamespace(alerts=[], scanned=3, truncated=False)

    monkeypatch.setattr(analytics_service.detector_impl, "run_detector", fake_run_detector)
    monkeypatch.setattr(
        analytics_service, "get_detector_states",
        lambda db: {"port_scan": {"enabled": True, "config": {}}},
    )
    monkeypatch.setattr(analytics_service, "get_engine_flags", lambda db: {})
    db = _FakeDb()
    out = analytics_service.run_all(db, names=["port_scan"], audit=False)
    assert calls["n"] == 2
    assert out["results"] and "error" not in out["results"][0]
    assert out["results"][0]["scanned"] == 3
    assert db.rollbacks == 1 and db.commits >= 1


def test_run_all_audit_lock_does_not_fail_detector_run(monkeypatch):
    monkeypatch.setattr(analytics_service.time, "sleep", lambda _s: None)
    def boom(*args, **kwargs):
        raise _lock_error()

    monkeypatch.setattr(analytics_service, "write_audit", boom)
    monkeypatch.setattr(
        analytics_service, "get_detector_states",
        lambda db: {"port_scan": {"enabled": True, "config": {}}},
    )
    monkeypatch.setattr(analytics_service, "get_engine_flags", lambda db: {})
    monkeypatch.setattr(
        analytics_service.detector_impl, "run_detector",
        lambda *a, **k: SimpleNamespace(alerts=[], scanned=0, truncated=False),
    )
    db = _FakeDb()
    out = analytics_service.run_all(db, names=["port_scan"], audit=True)
    assert out["results"] and "error" not in out["results"][0]
    assert db.commits >= 1 and db.rollbacks >= 1


def test_live_flush_retries_lock_and_runner_stays_alive(db_session, monkeypatch):
    task = CaptureTask(
        name="lock-retry-live", mode="live", status="running", is_simulated=False,
        restart_policy="on_boot", interface="eth-test", config={},
    )
    db_session.add(task)
    db_session.commit()
    task_id = int(task.id)

    monkeypatch.setattr(capture_service.time, "sleep", lambda _s: None)
    monkeypatch.setattr(capture_service, "_live_register", lambda *a, **k: None)
    monkeypatch.setattr(capture_service, "_live_unregister", lambda *a, **k: None)
    monkeypatch.setattr(capture_service, "_emit_status", lambda *a, **k: None)

    handle = capture_service._Runner(task_id)
    attempts = {"n": 0}

    def fake_process(db, task_obj, **kwargs):
        attempts["n"] += 1
        if attempts["n"] == 1:
            raise _lock_error()
        return None

    monkeypatch.setattr(capture_service, "_process_task", fake_process)

    def fake_iter(interface, **kwargs):
        yield RawPacket(ts=utcnow(), data=b"\x00" * 20, link_type=1)
        handle.stop_event.set()

    monkeypatch.setattr(live_capture, "iter_live_packets", fake_iter)

    capture_service._run_live(task_id, handle)

    assert attempts["n"] == 2
    db_session.expire_all()
    row = db_session.get(CaptureTask, task_id)
    assert row.status == "stopped", row.last_error
    assert row.last_error is None
