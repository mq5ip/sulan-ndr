"""t18 regression tests: live capture writes are decoupled from packet intake."""
from __future__ import annotations

import threading
import time

from sqlalchemy.exc import OperationalError
from psycopg.errors import DeadlockDetected

from app.core import utcnow
from app.domains.capture import live_capture, service as capture_service
from app.domains.capture.pcap_io import RawPacket
from app.models import CaptureTask


def _lock_error() -> OperationalError:
    return OperationalError("INSERT INTO flows ...", {}, DeadlockDetected("deadlock detected"))


def _live_task(db_session) -> int:
    task = CaptureTask(
        name="t18-writer-live", mode="live", status="running", is_simulated=False,
        restart_policy="on_boot", interface="eth-test", config={},
    )
    db_session.add(task)
    db_session.commit()
    return int(task.id)


def _chunk(n: int):
    return [RawPacket(ts=utcnow(), data=bytes([i % 251]) * 24, link_type=1) for i in range(n)]


def test_writer_retries_lock_many_times_without_dropping_and_preserves_order(db_session, monkeypatch):
    task_id = _live_task(db_session)
    monkeypatch.setattr(capture_service.time, "sleep", lambda _s: None)
    seen: list[int] = []
    state = {"calls": 0}

    def fake_process(db, task_obj, **kwargs):
        state["calls"] += 1
        # old flush retried only 4 times (bounded attempts) and then gave up
        if state["calls"] <= 7:
            raise _lock_error()
        seen.append(kwargs["packets"][0].data[0])
        assert kwargs["finalize"] is False and kwargs["rebase"] is False
        assert kwargs["pcap_source"] == "live" and kwargs["pcap_kind"] == "live"

    monkeypatch.setattr(capture_service, "_process_task", fake_process)
    writer = capture_service._LiveChunkWriter(task_id, maxsize=8)
    writer.start()
    try:
        for n in (1, 2, 3):
            writer.submit([RawPacket(ts=utcnow(), data=bytes([n]) * 24, link_type=1)])
        assert writer.finish(drain_timeout=10.0) is True
    finally:
        writer.finish(drain_timeout=1.0)
    assert writer.committed_chunks == 3
    assert writer.dropped_chunks == 0 and writer.shed_chunks == 0
    assert writer.lock_retries == 7  # all 7 locks hit chunk 1; chunks 2 and 3 commit cleanly
    assert seen == [1, 2, 3]
    assert state["calls"] == 10


def test_writer_submit_never_blocks_and_sheds_oldest_when_backlog_full():
    writer = capture_service._LiveChunkWriter(4242, maxsize=2)
    # Deliberately not started: simulates a writer thread stuck on the database.
    started = time.monotonic()
    for n in (1, 2, 3, 4):
        writer.submit([n])  # type: ignore[list-item]
    elapsed = time.monotonic() - started
    assert elapsed < 0.5
    assert writer.submitted_chunks == 4
    assert writer.shed_chunks == 2
    assert writer._queue.qsize() == 2
    first = writer._queue.get_nowait()
    second = writer._queue.get_nowait()
    writer._queue.task_done()
    writer._queue.task_done()
    assert first == [3] and second == [4]


def test_writer_non_lock_failure_drops_only_that_chunk_and_keeps_running(db_session, monkeypatch):
    task_id = _live_task(db_session)
    state = {"calls": 0}

    def fake_process(db, task_obj, **kwargs):
        state["calls"] += 1
        if state["calls"] == 1:
            raise ValueError("corrupt packet")

    monkeypatch.setattr(capture_service, "_process_task", fake_process)
    writer = capture_service._LiveChunkWriter(task_id, maxsize=4)
    writer.start()
    try:
        writer.submit(_chunk(1))
        writer.submit(_chunk(1))
        assert writer.finish(drain_timeout=5.0) is True
    finally:
        writer.finish(drain_timeout=1.0)
    assert state["calls"] == 2
    assert writer.dropped_chunks == 1 and writer.committed_chunks == 1
    assert writer.lock_retries == 0


def test_writer_task_disappeared_counts_as_dropped_not_retried(db_session, monkeypatch):
    monkeypatch.setattr(capture_service.time, "sleep", lambda _s: None)
    writer = capture_service._LiveChunkWriter(987654321, maxsize=2)
    writer.start()
    try:
        writer.submit(_chunk(1))
        assert writer.finish(drain_timeout=5.0) is True
    finally:
        writer.finish(drain_timeout=1.0)
    assert writer.dropped_chunks == 1 and writer.committed_chunks == 0
    assert writer.lock_retries == 0


def test_finish_without_drain_returns_false_and_writer_keeps_committing(db_session, monkeypatch):
    task_id = _live_task(db_session)
    release = threading.Event()
    committed = threading.Event()
    monkeypatch.setattr(capture_service.time, "sleep", lambda _s: None)

    def fake_process(db, task_obj, **kwargs):
        release.wait(5.0)
        committed.set()

    monkeypatch.setattr(capture_service, "_process_task", fake_process)
    writer = capture_service._LiveChunkWriter(task_id, maxsize=4)
    writer.start()
    try:
        writer.submit(_chunk(1))
        assert writer.finish(drain_timeout=0.05) is False
        assert writer.closed is True
        release.set()
        assert committed.wait(3.0)
        deadline = time.monotonic() + 3.0
        while writer.committed_chunks < 1 and time.monotonic() < deadline:
            time.sleep(0.01)
        assert writer.committed_chunks == 1
    finally:
        release.set()
        writer.finish(drain_timeout=2.0)


def test_live_runner_keeps_recording_while_writer_is_stuck_on_database(db_session, monkeypatch):
    """The regression that mattered on the real host: telemetry froze with the flush."""
    task_id = _live_task(db_session)
    monkeypatch.setattr(capture_service, "_emit_status", lambda *a, **k: None)
    writer_started = threading.Event()
    release = threading.Event()
    state = {"calls": 0, "chunk_sizes": []}

    def fake_process(db, task_obj, **kwargs):
        state["calls"] += 1
        state["chunk_sizes"].append(len(kwargs["packets"]))
        if state["calls"] == 1:
            writer_started.set()
            release.wait(10.0)

    monkeypatch.setattr(capture_service, "_process_task", fake_process)
    handle = capture_service._Runner(task_id)
    total = 460
    # Pin the chunk size so this decoupling test does not depend on the tuned default.
    monkeypatch.setattr(capture_service, "_live_chunk_packets", lambda: 200)

    def fake_iter(interface, **kwargs):
        for i in range(total):
            yield RawPacket(ts=utcnow(), data=b"\x00" * 20, link_type=1)
        handle.stop_event.set()

    monkeypatch.setattr(live_capture, "iter_live_packets", fake_iter)
    runner = threading.Thread(target=capture_service._run_live, args=(task_id, handle), daemon=True)
    runner.start()
    try:
        assert writer_started.wait(5.0)
        deadline = time.monotonic() + 5.0
        snap = None
        while time.monotonic() < deadline:
            snap = capture_service._live_snapshot(task_id)
            if snap is not None and snap["packets"] >= 400:
                break
            time.sleep(0.01)
        assert snap is not None
        # while chunk #1 is still not committed, the reader kept reading:
        # the old inline flush blocked here at exactly 200 packets.
        assert snap["packets"] == total, snap
        assert snap["recent_packets"] == total
        assert snap["receiving"] is True
        assert state["calls"] == 1  # writer still blocked on chunk 1
        assert handle.thread is not None or runner.is_alive()
        release.set()
        runner.join(15.0)
        assert not runner.is_alive()
    finally:
        release.set()
        runner.join(5.0)
        capture_service._live_unregister(task_id)
    assert state["calls"] == 3
    assert state["chunk_sizes"] == [200, 200, 60]
    db_session.expire_all()
    row = db_session.get(CaptureTask, task_id)
    assert row.status == "stopped", row.last_error
    assert row.last_error is None


def test_live_write_env_settings_are_clamped(monkeypatch):
    monkeypatch.setenv("NDR_CAPTURE_WRITE_QUEUE_CHUNKS", "999999")
    monkeypatch.setenv("NDR_CAPTURE_WRITE_DRAIN_SECONDS", "-5")
    assert capture_service._live_write_queue_chunks() == 8192
    assert capture_service._live_write_drain_seconds() == 0.0
    monkeypatch.setenv("NDR_CAPTURE_WRITE_QUEUE_CHUNKS", "abc")
    monkeypatch.setenv("NDR_CAPTURE_WRITE_DRAIN_SECONDS", "nan")
    assert capture_service._live_write_queue_chunks() == capture_service._LIVE_WRITE_QUEUE_CHUNKS
    assert capture_service._live_write_drain_seconds() == capture_service._LIVE_WRITE_DRAIN_SECONDS
    monkeypatch.delenv("NDR_CAPTURE_WRITE_QUEUE_CHUNKS", raising=False)
    monkeypatch.delenv("NDR_CAPTURE_WRITE_DRAIN_SECONDS", raising=False)
    assert capture_service._live_write_queue_chunks() == 512
    assert capture_service._live_write_drain_seconds() == 30.0


def test_writer_waits_out_a_real_row_lock_and_commits(db_session, monkeypatch):
    """A second connection holds the capture_tasks row lock: the writer waits and commits."""
    from sqlalchemy import update

    from tests.conftest import pg_connection

    task_id = _live_task(db_session)
    holder = pg_connection(str(db_session.get_bind().url))
    holder.execute("SELECT id FROM capture_tasks WHERE id = %s FOR UPDATE", (int(task_id),))
    state = {"calls": 0}

    def fake_process(db, task_obj, **kwargs):
        state["calls"] += 1
        # real write inside the writer's own session/transaction
        db.execute(
            update(CaptureTask)
            .where(CaptureTask.id == task_id)
            .values(packets_captured=CaptureTask.packets_captured + len(kwargs["packets"]))
        )

    monkeypatch.setattr(capture_service, "_process_task", fake_process)
    writer = capture_service._LiveChunkWriter(task_id, maxsize=4)
    writer.start()
    released = threading.Event()

    def release_later():
        time.sleep(1.2)
        holder.rollback()
        released.set()

    timer = threading.Thread(target=release_later, daemon=True)
    started = time.monotonic()
    timer.start()
    try:
        writer.submit(_chunk(3))
        assert writer.finish(drain_timeout=20.0) is True
        elapsed = time.monotonic() - started
        assert released.is_set()
        assert elapsed >= 1.0, elapsed
    finally:
        timer.join(5.0)
        try:
            holder.close()
        except Exception:
            pass
        writer.finish(drain_timeout=2.0)
    assert writer.committed_chunks == 1 and writer.dropped_chunks == 0
    assert state["calls"] == 1
    db_session.expire_all()
    row = db_session.get(CaptureTask, task_id)
    assert row.packets_captured == 3
