"""t72 writer pipeline: bounded overlap, failure ordering and drop accounting."""
from __future__ import annotations

import threading
import time
from types import SimpleNamespace

from app.domains.capture import service as capture_service
from app.core import utcnow
from app.domains.capture.pcap_io import RawPacket
from app.models import CaptureTask


def _wait(predicate, timeout: float = 3.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.01)
    return predicate()


def test_prepares_next_group_while_previous_commit_is_still_running(monkeypatch) -> None:
    writer = capture_service._LiveChunkWriter(720001, maxsize=8)
    monkeypatch.setattr(capture_service, "_live_group_chunks", lambda: 1)
    first_commit_started = threading.Event()
    second_prepared = threading.Event()
    release_first = threading.Event()
    sequence: list[tuple[str, int]] = []

    def prepare(group):
        marker = group[0][0]
        sequence.append(("prepare", marker))
        if marker == 2:
            second_prepared.set()
        return ([(group[0], None, 1, 24)], [False], [None])

    def persist(items, flags, pcaps):
        marker = items[0][0][0]
        sequence.append(("commit-start", marker))
        if marker == 1:
            first_commit_started.set()
            assert release_first.wait(5.0)
        sequence.append(("commit-done", marker))

    monkeypatch.setattr(writer, "_prepare_chunks", prepare)
    monkeypatch.setattr(writer, "_persist_chunks", persist)
    writer.submit([1])
    writer.submit([2])
    writer.start()
    try:
        assert first_commit_started.wait(2.0)
        assert second_prepared.wait(2.0), "preparation must proceed during the previous commit"
        # Preparing is not permission to open a second concurrent DB writer.
        assert not any(seq == ("commit-start", 2) for seq in sequence)
        release_first.set()
        assert writer.finish(drain_timeout=10.0) is True
    finally:
        release_first.set()
        writer.finish(drain_timeout=5.0)
    assert sequence == [
        ("prepare", 1), ("commit-start", 1), ("prepare", 2),
        ("commit-done", 1), ("commit-start", 2), ("commit-done", 2),
    ]
    assert writer._queue.unfinished_tasks == 0


def test_failed_commit_never_submits_the_prepared_next_group_and_releases_queue(monkeypatch) -> None:
    writer = capture_service._LiveChunkWriter(720002, maxsize=8)
    monkeypatch.setattr(capture_service, "_live_group_chunks", lambda: 1)
    first_commit_started = threading.Event()
    second_prepared = threading.Event()
    release_first = threading.Event()
    prepared: list[int] = []
    committed: list[int] = []
    errors: list[BaseException] = []

    def old_hook(args):
        errors.append(args.exc_value)

    monkeypatch.setattr(threading, "excepthook", old_hook)

    def prepare(group):
        marker = group[0][0]
        prepared.append(marker)
        if marker == 2:
            second_prepared.set()
        return ([(group[0], None, 1, 24)], [False], [None])

    def persist(items, flags, pcaps):
        marker = items[0][0][0]
        committed.append(marker)
        if marker == 1:
            first_commit_started.set()
            assert release_first.wait(5.0)
            raise RuntimeError("simulated failed first commit")

    monkeypatch.setattr(writer, "_prepare_chunks", prepare)
    monkeypatch.setattr(writer, "_persist_chunks", persist)
    writer.submit([1])
    writer.submit([2])
    writer.start()
    try:
        assert first_commit_started.wait(2.0)
        assert second_prepared.wait(2.0)
        release_first.set()
        assert writer.finish(drain_timeout=10.0) is True
    finally:
        release_first.set()
        writer.finish(drain_timeout=5.0)
    assert prepared == [1, 2]
    assert committed == [1], "the prepared group after a failed commit must not be written"
    assert len(errors) == 1 and isinstance(errors[0], RuntimeError)
    assert writer._queue.unfinished_tasks == 0, "every dequeued group must be released exactly once"
    # Group 2 was prepared (and its pcap files may exist) before group 1 failed.
    assert (writer.dropped_chunks, writer.dropped_packets, writer.dropped_bytes) == (1, 1, 24)


def test_analysis_drop_and_first_commit_drop_are_both_counted(db_session, monkeypatch) -> None:
    task = CaptureTask(
        name="t72-drop-accounting", mode="live", status="running", is_simulated=False,
        restart_policy="on_boot", interface="bench0", config={},
    )
    db_session.add(task)
    db_session.commit()
    writer = capture_service._LiveChunkWriter(task.id, maxsize=8)
    monkeypatch.setattr(capture_service, "_live_group_chunks", lambda: 1)
    monkeypatch.setattr(capture_service, "_live_pcap_task_metadata", lambda task_id: None)
    first_commit_started = threading.Event()
    release_first = threading.Event()
    calls: list[int] = []

    def analyze(task_id, chunk):
        marker = chunk[0].data[0]
        if marker == 1:
            return SimpleNamespace(flows=[], packets_total=1, bytes_total=24, first_ts=None, last_ts=None)
        return None  # analysis rejection increments dropped_chunks from the owner thread

    def process(db, task_obj, **kwargs):
        calls.append(kwargs["packets"][0].data[0])
        first_commit_started.set()
        assert release_first.wait(5.0)
        raise ValueError("simulated non-lock persistence failure")

    monkeypatch.setattr(capture_service, "_pre_analyze_live_chunk", analyze)
    monkeypatch.setattr(capture_service, "_process_task", process)
    first = [RawPacket(ts=utcnow(), data=b"\x01" * 24, link_type=1)]
    second = [RawPacket(ts=utcnow(), data=b"\x02" * 24, link_type=1)]
    writer.submit(first)
    writer.start()
    try:
        assert first_commit_started.wait(2.0)
        writer.submit(second)
        assert _wait(lambda: writer.dropped_chunks >= 1), "the analysis rejection must be visible"
        assert writer.dropped_chunks == 1 and release_first.is_set() is False
        release_first.set()
        assert writer.finish(drain_timeout=10.0) is True
    finally:
        release_first.set()
        writer.finish(drain_timeout=5.0)
    assert calls == [1]
    assert writer.dropped_chunks == 2, "both threads' terminal drops must survive (no lost increment)"
    assert writer.dropped_packets == 1 and writer.dropped_bytes == 24
    assert writer.analyzed_packets == 1 and writer.analyzed_bytes == 24
    assert writer.effective_packets() == 0 and writer.effective_bytes() == 0
    assert writer.committed_chunks == 0 and writer.groups_committed == 0
    assert writer.lock_retries == 0 and writer._queue.unfinished_tasks == 0
