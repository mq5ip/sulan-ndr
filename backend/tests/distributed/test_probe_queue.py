"""Unit tests for the probe's persistent local queue."""
from __future__ import annotations

import pytest

from probe.queue import LocalQueue


def test_enqueue_assigns_sequences_and_roundtrips(tmp_path):
    q = LocalQueue(tmp_path / "queue.db")
    try:
        a = q.enqueue("flows", b'[{"flow_key":"f1"}]', 1, now=100.0)
        b = q.enqueue("flows", b'[{"flow_key":"f2"}]', 1, now=101.0)
        c = q.enqueue("dns", b"[]", 0, now=102.0)
        assert a["seq"] == 1 and b["seq"] == 2 and c["seq"] == 1
        assert a["batch_id"] != b["batch_id"]
        assert len(a["batch_id"]) <= 64
        assert a["payload"] == b'[{"flow_key":"f1"}]'
        assert a["is_pcap"] is False
        rows = q.due(now=200.0)
        assert [r["seq"] for r in rows] == [1, 2, 1]
        assert [r["data_type"] for r in rows] == ["flows", "flows", "dns"]
        stats = q.stats()
        assert stats["backlog_count"] == 3
        assert stats["backlog_bytes"] == len(a["payload"]) + len(b["payload"]) + 2
        assert stats["by_type"]["flows"]["count"] == 2
    finally:
        q.close()


def test_enqueue_rejects_unknown_type(tmp_path):
    q = LocalQueue(tmp_path / "queue.db")
    try:
        with pytest.raises(ValueError):
            q.enqueue("bogus", b"x")
    finally:
        q.close()


def test_mark_sent_removes_and_counts(tmp_path):
    q = LocalQueue(tmp_path / "queue.db")
    try:
        a = q.enqueue("flows", b"[]", 0, now=10.0)
        q.enqueue("tls", b"[]", 0, now=11.0)
        q.mark_sent(a["id"])
        assert q.count() == 1
        assert q.stats()["sent_count"] == 1
        q.mark_sent(a["id"])
        assert q.stats()["sent_count"] == 1  # deleting a missing row does not double count
    finally:
        q.close()


def test_mark_failure_exponential_backoff(tmp_path):
    q = LocalQueue(tmp_path / "queue.db")
    try:
        row = q.enqueue("flows", b"x", 0, now=100.0)
        t1 = q.mark_failure(row["id"], now=100.0, base_seconds=1.0, max_seconds=60.0, jitter=False)
        assert t1 == pytest.approx(101.0)
        t2 = q.mark_failure(row["id"], now=101.0, base_seconds=1.0, max_seconds=60.0, jitter=False)
        assert t2 == pytest.approx(103.0)
        t3 = q.mark_failure(row["id"], now=103.0, base_seconds=1.0, max_seconds=60.0, jitter=False)
        assert t3 == pytest.approx(107.0)
        # not due before next_attempt_at
        assert q.due(now=106.9) == []
        assert [r["id"] for r in q.due(now=107.0)] == [row["id"]]
        # attempts keep increasing; delay is capped
        last = t3
        for i in range(12):
            prev = last
            last = q.mark_failure(row["id"], now=last, base_seconds=1.0, max_seconds=60.0, jitter=False)
            assert 0 < last - prev <= 60.0
        got = q.get(row["id"])
        assert got["attempts"] == 15
        assert got["next_attempt_at"] == pytest.approx(last)
    finally:
        q.close()


def test_capacity_drops_oldest_and_counts(tmp_path):
    q = LocalQueue(tmp_path / "queue.db", max_bytes=100)
    try:
        a = q.enqueue("flows", b"a" * 40, 0, now=1.0)
        b = q.enqueue("flows", b"b" * 40, 0, now=2.0)
        c = q.enqueue("flows", b"c" * 40, 0, now=3.0)
        assert a is not None and b is not None and c is not None
        rows = q.due(now=10.0)
        # total would be 120 > 100 -> the oldest (40 bytes) is dropped
        assert [r["seq"] for r in rows] == [2, 3]
        stats = q.stats()
        assert stats["dropped_count"] == 1 and stats["dropped_bytes"] == 40
        assert stats["backlog_bytes"] == 80
        # sequence numbers keep increasing after drops
        d = q.enqueue("flows", b"d" * 40, 0, now=4.0)
        assert d["seq"] == 4
        assert [r["seq"] for r in q.due(now=10.0)] == [3, 4]
        # a single batch larger than the whole capacity is rejected and counted
        big = q.enqueue("flows", b"z" * 101, 0, now=5.0)
        assert big is None
        assert q.stats()["dropped_count"] == 3
    finally:
        q.close()


def test_queue_persists_across_reopen(tmp_path):
    path = tmp_path / "sub" / "queue.db"
    q = LocalQueue(path, id_prefix="probe-abc")
    a = q.enqueue("flows", b"persist", 1, now=5.0)
    q.mark_failure(a["id"], now=5.0, base_seconds=2.0, max_seconds=60.0, jitter=False)
    q.close()
    q2 = LocalQueue(path, id_prefix="probe-abc")
    try:
        rows = q2.due(now=7.0)
        assert len(rows) == 1
        assert rows[0]["payload"] == b"persist"
        assert rows[0]["attempts"] == 1
        assert rows[0]["batch_id"].startswith("probe-abc-")
        nxt = q2.enqueue("flows", b"next", 0, now=8.0)
        assert nxt["seq"] == 2
    finally:
        q2.close()


def test_drop_and_pcap_rows(tmp_path):
    q = LocalQueue(tmp_path / "queue.db")
    try:
        p = q.enqueue("pcap", b"\xd4\xc3\xb2\xa1", 1, is_pcap=True, meta={"filename": "cap.pcap"}, now=1.0)
        assert p["is_pcap"] is True and p["meta"]["filename"] == "cap.pcap"
        assert p["data_type"] == "pcap"
        assert q.drop(p["id"]) is True
        assert q.drop(p["id"]) is False
        stats = q.stats()
        assert stats["backlog_count"] == 0 and stats["dropped_count"] == 1
        assert stats["sent_count"] == 0
    finally:
        q.close()


def test_due_limit_and_data_type_filter(tmp_path):
    q = LocalQueue(tmp_path / "queue.db")
    try:
        for i in range(5):
            q.enqueue("flows", b"f", 0, now=1.0 + i)
            q.enqueue("dns", b"d", 0, now=1.0 + i)
        assert len(q.due(now=100.0, limit=3)) == 3
        only_dns = q.due(now=100.0, data_types=["dns"])
        assert len(only_dns) == 5 and all(r["data_type"] == "dns" for r in only_dns)
        assert q.due(now=100.0, data_types=[]) == []
        assert q.next_ready_at() == 0.0  # default next_attempt_at is 0 (due immediately)
    finally:
        q.close()
