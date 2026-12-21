"""t21/t24 regressions: live capture progress reflects pre-lock analysis and commit."""
from __future__ import annotations

import threading
import time
from datetime import timedelta

from sqlalchemy.exc import OperationalError
from psycopg.errors import DeadlockDetected

from app.core import utcnow
from app.domains.capture import router as capture_router, service as capture_service
from app.domains.capture.demo_pcap import _udp_frame
from app.domains.capture.pcap_io import RawPacket
from app.models import CaptureTask


def _lock_error() -> OperationalError:
    return OperationalError("INSERT INTO flows ...", {}, DeadlockDetected("deadlock detected"))


def _live_task(db_session) -> int:
    task = CaptureTask(
        name="t21-progress-live", mode="live", status="running", is_simulated=False,
        restart_policy="on_boot", interface="eth-test", config={},
    )
    db_session.add(task)
    db_session.commit()
    return int(task.id)


def _chunk(n: int):
    return [RawPacket(ts=utcnow(), data=bytes([i % 251]) * 24, link_type=1) for i in range(n)]


def test_pending_analysis_counts_once_overlay_and_becomes_durable_on_commit(db_session, monkeypatch):
    task_id = _live_task(db_session)
    monkeypatch.setattr(capture_service.time, "sleep", lambda _s: None)
    analyzed = threading.Event()
    release = threading.Event()
    calls = {"n": 0}
    analysis_calls = {"n": 0}
    seen_analyses = []

    def fake_analyze(packets, *, tls_key_resolver=None):
        analysis_calls["n"] += 1
        return capture_service.analyzer.AnalysisResult(packets_total=10, bytes_total=1000)

    def fake_process(db, task_obj, **kwargs):
        calls["n"] += 1
        assert kwargs["analysis"].packets_total == 10
        assert "on_analyzed" not in kwargs
        seen_analyses.append(kwargs["analysis"])
        if calls["n"] == 1:
            analyzed.set()
            assert release.wait(5.0)
            raise _lock_error()
        # The grouped writer calls _process_task with counters=False and adds the
        # returned deltas to capture_tasks itself, so the fake must not also
        # mutate the row or the chunk would be counted twice.

    monkeypatch.setattr(capture_service.analyzer, "analyze_raw_packets", fake_analyze)
    monkeypatch.setattr(capture_service, "_process_task", fake_process)
    writer = capture_service._LiveChunkWriter(task_id, maxsize=4)
    writer.start()
    try:
        writer.submit(_chunk(2))
        assert analyzed.wait(5.0)
        # Analysis ran before the write transaction; that transaction is still
        # open/rolled back below, while overlay already exposes analyzed work.
        db_session.expire_all()
        assert db_session.get(CaptureTask, task_id).packets_captured == 0
        pending = capture_service.live_counter_overlay(task_id, 0, 0)
        assert pending == {"packets_captured": 10, "bytes_captured": 1000}
        task = db_session.get(CaptureTask, task_id)
        assert capture_router._task_response(task)["packets_captured"] == 10
        assert capture_service._health_task_row(task)["bytes_captured"] == 1000
        release.set()
        assert writer.finish(drain_timeout=10.0) is True
    finally:
        release.set()
        writer.finish(drain_timeout=2.0)
        with capture_service._live_writers_lock:
            capture_service._live_writers.pop(task_id, None)

    # A failed lock attempt rolls back; retry must not double-count the chunk.
    assert calls["n"] == 2 and writer.lock_retries == 1
    assert analysis_calls["n"] == 1
    assert len(seen_analyses) == 2 and seen_analyses[0] is seen_analyses[1]
    assert writer.analyzed_packets == 10 and writer.committed_packets == 10
    assert writer.analyzed_bytes == 1000 and writer.committed_bytes == 1000
    assert writer.dropped_packets == 0
    db_session.expire_all()
    durable = db_session.get(CaptureTask, task_id)
    assert durable.packets_captured == 10 and durable.bytes_captured == 1000
    assert capture_service.live_counter_overlay(task_id, durable.packets_captured, durable.bytes_captured) == {
        "packets_captured": 10, "bytes_captured": 1000,
    }
    # After the writer exits, the durable DB row is the sole source of truth.
    with capture_service._live_writers_lock:
        assert task_id not in capture_service._live_writers


def test_dropped_chunk_is_removed_from_effective_overlay(db_session, monkeypatch):
    task_id = _live_task(db_session)

    def fake_analyze(packets, *, tls_key_resolver=None):
        return capture_service.analyzer.AnalysisResult(packets_total=7, bytes_total=700)

    def fake_process(db, task_obj, **kwargs):
        assert kwargs["analysis"].packets_total == 7
        raise ValueError("corrupt packet")

    monkeypatch.setattr(capture_service.analyzer, "analyze_raw_packets", fake_analyze)
    monkeypatch.setattr(capture_service, "_process_task", fake_process)
    writer = capture_service._LiveChunkWriter(task_id, maxsize=2)
    writer.start()
    try:
        writer.submit(_chunk(1))
        assert writer.finish(drain_timeout=5.0) is True
    finally:
        writer.finish(drain_timeout=1.0)
    assert writer.analyzed_packets == 7 and writer.dropped_packets == 7
    assert writer.analyzed_bytes == 700 and writer.dropped_bytes == 700
    assert writer.effective_packets() == 0 and writer.effective_bytes() == 0
    assert writer.committed_chunks == 0 and writer.dropped_chunks == 1


def _valid_udp_chunk(start: int, count: int) -> list[RawPacket]:
    """Real analyzable Ethernet/IPv4/UDP frames, each with its own flow tuple."""
    stamp = utcnow()
    return [
        RawPacket(
            ts=stamp + timedelta(milliseconds=offset),
            data=_udp_frame("10.24.0.21", "10.24.0.53", 40000 + start + offset, 5300, b"t24-progress"),
            link_type=1,
        )
        for offset in range(count)
    ]


def test_real_writer_analysis_advances_under_external_row_lock(db_session):
    """t24/t31: no fakes. Real analyzer, writer and a held capture_tasks row lock."""
    from tests.conftest import pg_connection

    task_id = _live_task(db_session)
    writer = capture_service._LiveChunkWriter(task_id, maxsize=16)
    holder = None

    def wait_for(predicate, timeout: float = 10.0) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if predicate():
                return
            time.sleep(0.01)
        raise AssertionError(
            "writer did not reach expected state: "
            f"analyzed={writer.analyzed_packets}/{writer.analyzed_bytes} "
            f"committed={writer.committed_packets}/{writer.committed_bytes} "
            f"chunks={writer.committed_chunks} retries={writer.lock_retries} "
            f"dropped={writer.dropped_chunks}"
        )

    try:
        # Establish a real committed baseline through the same long-lived writer.
        baseline = _valid_udp_chunk(0, 10)
        baseline_packets = len(baseline)
        baseline_bytes = sum(len(packet.data) for packet in baseline)
        writer.start()
        writer.submit(baseline)
        wait_for(lambda: writer.committed_chunks == 1)
        assert writer.analyzed_packets == baseline_packets
        assert writer.committed_packets == baseline_packets
        assert writer.analyzed_bytes == baseline_bytes == writer.committed_bytes
        db_session.expire_all()
        durable_before = db_session.get(CaptureTask, task_id)
        assert durable_before.packets_captured == baseline_packets
        assert durable_before.bytes_captured == baseline_bytes

        # A separate connection holds the capture_tasks row lock.  The writer
        # may read TLS keys and analyze, but it cannot update or commit.
        holder = pg_connection(str(db_session.get_bind().url))
        holder.execute("SELECT id FROM capture_tasks WHERE id = %s FOR UPDATE", (int(task_id),))

        queued = [_valid_udp_chunk(10, 2), _valid_udp_chunk(12, 3), _valid_udp_chunk(15, 1)]
        for chunk in queued:
            writer.submit(chunk)
        queued_packets = sum(len(chunk) for chunk in queued)
        queued_bytes = sum(len(packet.data) for chunk in queued for packet in chunk)
        # t27 group commit analyzes the whole group before waiting for the
        # write lock, so every queued chunk is visible immediately while the
        # database still holds only the baseline.
        wait_for(lambda: writer.analyzed_packets == baseline_packets + queued_packets)

        # The lock is still held, no new chunk is committed, yet analysis is
        # visible both as writer counters and through the API/health mappings.
        assert not holder.closed
        assert writer.lock_retries == 0
        assert writer.committed_chunks == 1 and writer.committed_packets == baseline_packets
        assert writer.committed_bytes == baseline_bytes
        assert writer.effective_packets() == baseline_packets + queued_packets
        assert writer.effective_bytes() == baseline_bytes + queued_bytes
        assert writer.analyzed_packets - writer.dropped_packets == writer.effective_packets()

        db_session.expire_all()
        pending = db_session.get(CaptureTask, task_id)
        assert pending.packets_captured == baseline_packets  # durable count unchanged
        assert pending.bytes_captured == baseline_bytes
        assert capture_service.live_counter_overlay(task_id, pending.packets_captured, pending.bytes_captured) == {
            "packets_captured": baseline_packets + queued_packets,
            "bytes_captured": baseline_bytes + queued_bytes,
        }
        api_row = capture_router._task_response(pending)
        assert api_row["packets_captured"] == baseline_packets + queued_packets
        assert api_row["bytes_captured"] == baseline_bytes + queued_bytes
        health_row = capture_service._health_task_row(pending)
        assert health_row["packets_captured"] == baseline_packets + queued_packets
        assert health_row["bytes_captured"] == baseline_bytes + queued_bytes

        holder.rollback()
        holder.close()
        holder = None
        assert writer.finish(drain_timeout=20.0) is True
    finally:
        if holder is not None:
            try:
                holder.rollback()
            except Exception:
                pass
            holder.close()
        writer.finish(drain_timeout=10.0)

    total_packets = baseline_packets + sum(len(chunk) for chunk in queued)
    total_bytes = baseline_bytes + sum(len(packet.data) for chunk in queued for packet in chunk)
    assert writer.submitted_chunks == writer.committed_chunks == 4
    assert writer.dropped_chunks == 0 and writer.shed_chunks == 0
    assert writer.analyzed_packets == writer.committed_packets == total_packets
    assert writer.analyzed_bytes == writer.committed_bytes == total_bytes
    assert writer.effective_packets() == total_packets
    assert writer.effective_bytes() == total_bytes
    db_session.expire_all()
    durable_after = db_session.get(CaptureTask, task_id)
    assert durable_after.packets_captured == total_packets
    assert durable_after.bytes_captured == total_bytes
    assert durable_after.flows_parsed == total_packets
    assert capture_service.live_counter_overlay(task_id, durable_after.packets_captured, durable_after.bytes_captured) == {
        "packets_captured": total_packets,
        "bytes_captured": total_bytes,
    }
    with capture_service._live_writers_lock:
        assert task_id not in capture_service._live_writers


def test_task_list_default_descending_returns_items_with_overlay(client, db_session, admin_headers):
    first = CaptureTask(
        name="t21-list-first", mode="live", status="stopped", is_simulated=False,
        restart_policy="on_boot", interface="eth-test", config={},
    )
    second = CaptureTask(
        name="t21-list-second", mode="live", status="stopped", is_simulated=False,
        restart_policy="on_boot", interface="eth-test", config={},
    )
    db_session.add_all([first, second])
    db_session.commit()
    response = client.get("/api/v1/capture/tasks", headers=admin_headers)
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["total"] >= 2
    assert [row["id"] for row in body["items"][:2]] == [second.id, first.id]
    assert all("packets_captured" in row and "bytes_captured" in row for row in body["items"])
