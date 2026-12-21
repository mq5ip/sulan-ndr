"""t65 writer residual tests: PostgreSQL COPY fidelity and group-scoped reads."""
from __future__ import annotations

from datetime import timedelta
from types import SimpleNamespace

from sqlalchemy import func, select

from app.core import utcnow
from app.domains.capture import batch_persist as bp
from app.domains.capture import service as capture_service
from app.domains.capture import tls_keys
from app.domains.capture.batch_persist import persist_analysis_bulk
from app.domains.capture.pcap_io import RawPacket
from app.models.traffic import CaptureTask, Flow


def _task(db_session, name: str = "t65-writer") -> CaptureTask:
    task = CaptureTask(
        name=name, mode="live", status="running", is_simulated=False,
        restart_policy="on_boot", interface="bench0", config={},
    )
    db_session.add(task)
    db_session.commit()
    return task


def _flow_record(i: int) -> SimpleNamespace:
    now = utcnow()
    return SimpleNamespace(
        flow_key=f"flow-t65-{i}", src_ip=f"10.65.0.{i}", src_port=41000 + i, dst_ip="10.65.0.1", dst_port=8443,
        protocol="TCP", app_protocol="HTTP", direction="outbound", start_time=now, end_time=None, duration_ms=7.5,
        packets_fwd=4, packets_rev=5, bytes_fwd=123, bytes_rev=456, packets_total=9, bytes_total=579,
        tcp_state="ESTABLISHED", risk_score=12.5, http={"path": "/t65"}, meta={"probe_flag": True},
        dns=[], tls=None, files=[],
    )


def _analysis(*, packets_total: int, bytes_total: int) -> SimpleNamespace:
    return SimpleNamespace(flows=[], packets_total=packets_total, bytes_total=bytes_total, first_ts=None, last_ts=None)


def test_t65_copy_preserves_flow_values_json_defaults_and_special_text(client, db_session, caplog) -> None:
    task = _task(db_session)
    first = _flow_record(1)
    first.flow_key = "flow-t65-\tline1\nline2\\slash-雪-\"quoted\""
    first.http = {"method": "POST", "path": "/雪?q=1", "headers": {"x": "a\tb\nc\\d"}, "nested": [1, None, True, {"k": "雪"}]}
    first.meta = {"probe_flag": True, "none": None, "escaped": "a\\b\tc\nd", "items": [1, "雪", False]}
    second = _flow_record(2)
    second.app_protocol = "TLS测试"
    second.end_time = utcnow()
    second.http = None
    second.meta = {}
    # SQLAlchemy JSON encodes a top-level string as a JSON string, not raw SQL text.
    third = _flow_record(3)
    third.http = "http\ttext\"雪\\end"
    third.meta = {"escaped_meta": "meta-line\nvalue"}
    before = utcnow()
    ids = persist_analysis_bulk(
        db_session, task, SimpleNamespace(flows=[first, second, third]),
        pcap_file_id=None, probe_id="probe-t65",
    )
    assert ids is not None and len(ids) == 3 and all(i > 0 for i in ids)
    db_session.commit()
    db_session.expire_all()
    after = utcnow()
    rows = db_session.scalars(select(Flow).order_by(Flow.id)).all()
    assert [row.id for row in rows] == ids
    row1, row2, row3 = rows
    assert row3.http == third.http and row3.meta == third.meta
    assert row1.flow_key == first.flow_key and row1.app_protocol == "HTTP" and row1.http == first.http
    assert row1.meta == first.meta and row1.end_time is None and row1.probe_id == "probe-t65"
    assert row1.risk_score == 12.5 and row1.duration_ms == 7.5 and row1.capture_task_id == task.id
    assert (row1.packets_total, row1.bytes_total, row1.alert_count) == (9, 579, 0)
    assert row2.flow_key == second.flow_key and row2.app_protocol == second.app_protocol
    assert row2.http is None and row2.meta == {} and row2.end_time is not None and row2.end_time.tzinfo is not None
    for row in rows:
        assert row.created_at is not None and row.created_at.tzinfo is not None
        assert row.updated_at is not None and row.updated_at.tzinfo is not None
        assert before - timedelta(seconds=1) <= row.created_at <= after + timedelta(seconds=1)
        assert before - timedelta(seconds=1) <= row.updated_at <= after + timedelta(seconds=1)
    warnings = [r for r in caplog.records if r.name == "ndr.capture.batch_persist" and r.levelname == "WARNING"]
    assert warnings == [], "COPY path must not silently fall back to the legacy insert"


def test_t65_copy_failure_rolls_back_flow_and_session_recovers(client, db_session, monkeypatch) -> None:
    task = _task(db_session)
    original = bp._copy_flow_rows
    calls: list[int] = []

    def spy(db, rows):
        calls.append(len(rows))
        return original(db, rows)

    monkeypatch.setattr(bp, "_copy_flow_rows", spy)
    bad = _flow_record(1)
    bad.http = {"not_serializable": object()}
    assert persist_analysis_bulk(db_session, task, SimpleNamespace(flows=[bad]), pcap_file_id=None, probe_id=None) is None
    assert calls == [1]
    assert db_session.scalar(select(func.count(Flow.id))) == 0
    good = _flow_record(2)
    ids = persist_analysis_bulk(db_session, task, SimpleNamespace(flows=[good]), pcap_file_id=None, probe_id=None)
    assert calls == [1, 1] and ids is not None and len(ids) == 1
    db_session.commit()
    assert db_session.scalar(select(func.count(Flow.id))) == 1


def test_t65_writer_group_reads_task_and_tls_keys_once_and_clears_scope(client, db_session, monkeypatch) -> None:
    task = _task(db_session)
    task_id = int(task.id)
    key_map = {"key-t65": {"client_random": "00", "secret": "redacted-test-only"}}
    key_calls: list[int] = []

    def get_keys(db):
        key_calls.append(1)
        return key_map

    observed: list[object] = []
    monkeypatch.setattr(tls_keys, "get_tls_key_map", get_keys)
    monkeypatch.setattr(capture_service, "_analyze_packets_with_tls", lambda chunk, keys: (observed.append(keys), _analysis(packets_total=1, bytes_total=len(chunk[0].data)))[1])
    monkeypatch.setattr(capture_service, "_build_generated_pcap_artifact", lambda *args, **kwargs: None)
    chunks = [[RawPacket(ts=utcnow(), data=bytes([i + 1]) * 24, link_type=1)] for i in range(3)]
    writer = capture_service._LiveChunkWriter(task_id, maxsize=16)
    writer._write_chunks(chunks)
    assert key_calls == [1] and len(observed) == 3 and all(keys is key_map for keys in observed)
    assert writer.committed_chunks == 3 and writer.dropped_chunks == 0 and writer.groups_committed == 1
    assert writer.committed_packets == 3 and writer.committed_bytes == 72
    assert getattr(capture_service._live_analysis_scope, "current", None) is None
    db_session.expire_all()
    refreshed = db_session.get(CaptureTask, task_id)
    assert (refreshed.packets_captured, refreshed.bytes_captured) == (3, 72)


def test_t65_missing_task_scope_skips_analysis_and_preserves_drop_accounting(client, db_session, monkeypatch) -> None:
    def forbidden(*args, **kwargs):
        raise AssertionError("deleted task chunks must not be analyzed or load TLS keys")

    monkeypatch.setattr(tls_keys, "get_tls_key_map", forbidden)
    monkeypatch.setattr(capture_service, "_analyze_packets_with_tls", forbidden)
    chunks = [[RawPacket(ts=utcnow(), data=b"t65-missing-task")] for _ in range(2)]
    writer = capture_service._LiveChunkWriter(987654321, maxsize=8)
    writer._write_chunks(chunks)
    assert writer.dropped_chunks == 2 and writer.committed_chunks == 0
    assert writer.analyzed_packets == 0 and writer.groups_committed == 0
    assert getattr(capture_service._live_analysis_scope, "current", None) is None


def test_t65_scope_read_failure_falls_back_to_per_chunk_preanalysis(client, db_session, monkeypatch) -> None:
    task = _task(db_session)
    task_id = int(task.id)
    monkeypatch.setattr(capture_service, "_load_live_analysis_scope", lambda tid: None)
    observed: list[int] = []
    monkeypatch.setattr(capture_service, "_analyze_packets_with_tls", lambda chunk, keys: (observed.append(len(chunk)), _analysis(packets_total=1, bytes_total=len(chunk[0].data)))[1])
    monkeypatch.setattr(tls_keys, "get_tls_key_map", lambda db: {})
    monkeypatch.setattr(capture_service, "_build_generated_pcap_artifact", lambda *args, **kwargs: None)
    chunks = [[RawPacket(ts=utcnow(), data=bytes([i + 1]) * 24, link_type=1)] for i in range(3)]
    writer = capture_service._LiveChunkWriter(task_id, maxsize=16)
    writer._write_chunks(chunks)
    assert observed == [1, 1, 1]
    assert writer.dropped_chunks == 0 and writer.committed_chunks == 3 and writer.groups_committed == 1
    assert getattr(capture_service._live_analysis_scope, "current", None) is None
