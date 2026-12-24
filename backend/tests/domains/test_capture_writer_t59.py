"""t59 writer follow-up: database children via Core, parallel durable pcap prep.

These are targeted regression tests for PostgreSQL paths.  The existing t27/t18
suites remain the baseline; these add defaults/rollback/concurrency/order checks.
"""
from __future__ import annotations

import hashlib
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from types import SimpleNamespace

from sqlalchemy import func, select

from app.core import utcnow
from app.core.events import event_bus
from app.domains.capture import batch_persist as bp
from app.domains.capture import service as capture_service
from app.domains.capture import storage
from app.domains.capture.batch_persist import persist_analysis_bulk
from app.domains.capture.pcap_io import RawPacket
from app.models.traffic import CaptureTask, DnsRecord, Flow, PcapFile, TlsSession


def _task(db_session) -> CaptureTask:
    task = CaptureTask(
        name="t59-writer", mode="live", status="running", is_simulated=False,
        restart_policy="on_boot", interface="bench0", config={},
    )
    db_session.add(task)
    db_session.commit()
    return task


def _flow_record(i: int, *, dns: bool = False, tls: bool = False) -> SimpleNamespace:
    now = utcnow()
    dns_rows = []
    if dns:
        dns_rows.append(SimpleNamespace(
            query_time=now, src_ip=f"10.0.0.{i}", src_port=54000 + i, dst_ip="10.0.0.53", dst_port=53,
            transaction_id=i, query_name=f"host{i}.example.test", query_type="A", query_class="IN",
            response_code=0, answers=[f"10.0.0.{i}"], ttl=60, response_size=48, latency_ms=1.5, threat_flags=[],
        ))
    tls_obj = None
    if tls:
        tls_obj = SimpleNamespace(
            sni=f"sni{i}.example.test", tls_version="TLSv1.3", cipher_suite="TLS_AES_128_GCM_SHA256",
            ja3="ja3", ja3s="ja3s", ja4="ja4", ja4s="ja4s", alpn=["h2"], cert_subject="CN=test",
            cert_issuer="CN=ca", cert_sha256="a" * 64, cert_serial="1", cert_not_before=None,
            cert_not_after=None, cert_is_self_signed=False, cert_is_expired=False, handshake_time=now,
            client_bytes=10, server_bytes=20, packet_length_stats={}, timing_stats={}, risk_flags=[],
            decrypt_status="not_attempted", decrypted_protocol=None, decrypt_error=None,
        )
    return SimpleNamespace(
        flow_key=f"flow-{i}", src_ip=f"10.0.0.{i}", src_port=40000 + i, dst_ip="10.0.0.1", dst_port=443,
        protocol="TCP", app_protocol="TLS", direction="outbound", start_time=now, end_time=now, duration_ms=1.0,
        packets_fwd=2, packets_rev=3, bytes_fwd=100, bytes_rev=200, packets_total=5, bytes_total=300,
        tcp_state="ESTABLISHED", risk_score=0.0, http=None, meta={"probe_flag": True},
        dns=dns_rows, tls=tls_obj, files=[],
    )


def _wait(predicate, timeout: float = 3.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.01)
    return predicate()


def _analysis(*, flows=(), packets_total: int = 0, bytes_total: int = 0) -> SimpleNamespace:
    return SimpleNamespace(flows=list(flows), packets_total=packets_total, bytes_total=bytes_total, first_ts=None, last_ts=None)


def test_core_child_ids_defaults_and_flow_references_are_exact(client, db_session, monkeypatch) -> None:
    task = _task(db_session)
    calls: list[int] = []
    original = bp._insert_child_rows_core

    def spy(db, children):
        calls.append(len(children))
        return original(db, children)

    monkeypatch.setattr(bp, "_insert_child_rows_core", spy)
    before = utcnow()
    rows = [_flow_record(1, dns=True, tls=True), _flow_record(2, dns=True), _flow_record(3, dns=True, tls=True)]
    ids = persist_analysis_bulk(db_session, task, SimpleNamespace(flows=rows), pcap_file_id=None, probe_id=None)
    assert ids is not None and len(ids) == 3 and all(isinstance(i, int) and i > 0 for i in ids)
    assert calls == [5], "all five children must go through the PostgreSQL Core helper in one batch"
    db_session.commit()
    db_session.expire_all()
    after = utcnow()
    dns_rows = db_session.scalars(select(DnsRecord).order_by(DnsRecord.id)).all()
    tls_rows = db_session.scalars(select(TlsSession).order_by(TlsSession.id)).all()
    assert len(dns_rows) == 3 and len(tls_rows) == 2
    assert len({r.id for r in dns_rows}) == 3 and len({r.id for r in tls_rows}) == 2
    assert {r.flow_id for r in dns_rows} == set(ids)
    assert {r.flow_id for r in tls_rows} == {ids[0], ids[2]}
    by_dns_flow = {r.flow_id: r for r in dns_rows}
    assert [by_dns_flow[fid].query_name for fid in ids] == ["host1.example.test", "host2.example.test", "host3.example.test"]
    by_tls_flow = {r.flow_id: r for r in tls_rows}
    assert by_tls_flow[ids[0]].sni == "sni1.example.test" and by_tls_flow[ids[2]].sni == "sni3.example.test"
    # created_at is omitted from Core INSERT to let the mapped Python default run.
    for child in [*dns_rows, *tls_rows]:
        assert child.created_at is not None and child.created_at.tzinfo is not None
        assert before - timedelta(seconds=1) <= child.created_at <= after + timedelta(seconds=1)


def test_core_child_failure_rolls_back_entire_savepoint_and_session_recovers(client, db_session, monkeypatch) -> None:
    task = _task(db_session)
    good = _flow_record(1, dns=True, tls=True)
    bad = _flow_record(2, dns=True, tls=True)
    bad.tls.risk_flags = [object()]  # child JSON bind error after flow + DNS inserts
    calls: list[int] = []
    original = bp._insert_child_rows_core

    def spy(db, children):
        calls.append(len(children))
        return original(db, children)

    monkeypatch.setattr(bp, "_insert_child_rows_core", spy)
    ids = persist_analysis_bulk(db_session, task, SimpleNamespace(flows=[good, bad]), pcap_file_id=None, probe_id=None)
    assert ids is None and calls == [4]
    assert db_session.scalar(select(func.count(Flow.id))) == 0
    assert db_session.scalar(select(func.count(DnsRecord.id))) == 0
    assert db_session.scalar(select(func.count(TlsSession.id))) == 0
    assert db_session.scalar(select(func.count(CaptureTask.id))) == 1
    # The failed bulk savepoint is rolled back; the session remains usable and a
    # later good batch gets real, non-null ids/defaults (sequence gaps are fine).
    fresh = _flow_record(3, dns=True, tls=True)
    ids = persist_analysis_bulk(db_session, task, SimpleNamespace(flows=[fresh]), pcap_file_id=None, probe_id=None)
    assert ids is not None and len(ids) == 1
    db_session.commit()
    assert db_session.scalar(select(func.count(Flow.id))) == 1
    assert db_session.scalar(select(func.count(DnsRecord.id))) == 1
    assert db_session.scalar(select(func.count(TlsSession.id))) == 1


def test_writer_fsyncs_all_pcaps_in_parallel_before_recording_any_reference(client, db_session, monkeypatch, tmp_path) -> None:
    task = _task(db_session)
    task_id = int(task.id)
    monkeypatch.setenv("NDR_CAPTURE_PCAP_AGGREGATE", "0")
    monkeypatch.setattr(capture_service.settings, "data_dir", str(tmp_path))
    chunks = [[RawPacket(ts=utcnow(), data=bytes([i + 1]) * 24, link_type=1)] for i in range(3)]
    monkeypatch.setattr(capture_service, "_pre_analyze_live_chunk", lambda tid, chunk: _analysis(packets_total=1, bytes_total=24))
    barrier = threading.Barrier(3)
    builds: list[int] = []
    lock = threading.Lock()
    original_build = capture_service._build_generated_pcap_artifact

    def gated_build(*args, **kwargs):
        with lock:
            builds.append(threading.get_ident())
        barrier.wait(timeout=5.0)  # serial code can never pass all three workers
        return original_build(*args, **kwargs)

    monkeypatch.setattr(capture_service, "_build_generated_pcap_artifact", gated_build)
    fsync_calls: list[int] = []
    original_fsync = os.fsync

    def counting_fsync(fd):
        fsync_calls.append(fd)
        return original_fsync(fd)

    monkeypatch.setattr(os, "fsync", counting_fsync)
    records: list[dict] = []
    original_record = capture_service._record_generated_pcap

    def observe_record(db, artifact):
        path = storage.resolve_data_path(artifact["storage_path"], must_exist=True)
        records.append({"fsyncs": len(fsync_calls), "exists": path.is_file(), "path": artifact["storage_path"]})
        return original_record(db, artifact)

    monkeypatch.setattr(capture_service, "_record_generated_pcap", observe_record)
    writer = capture_service._LiveChunkWriter(task_id, maxsize=16)
    writer._write_chunks(chunks)
    assert len(builds) == 3 and len(set(builds)) == 3, "three pcap preparations must overlap on distinct workers"
    assert len(records) == 3 and all(r["exists"] for r in records)
    assert records[0]["fsyncs"] == 3, "every pcap must already have completed os.fsync before the first DB reference"
    assert len(fsync_calls) == 3
    assert writer.committed_chunks == 3 and writer.dropped_chunks == 0 and writer.shed_chunks == 0
    assert writer.lock_retries == 0 and writer.groups_committed == 1
    assert writer.committed_packets == 3 and writer.committed_bytes == 72
    db_session.expire_all()
    rows = db_session.scalars(select(PcapFile).order_by(PcapFile.id)).all()
    assert len(rows) == 3 and {r.storage_path for r in rows} == {r["path"] for r in records}
    assert all(r.packet_count == 1 and r.source == "live" and r.capture_task_id == task_id for r in rows)
    assert all(r.description == "采集流量: t59-writer" and r.interface == "bench0" for r in rows)
    for row in rows:
        data = (tmp_path / row.storage_path).read_bytes()
        assert len(data) == row.size_bytes and hashlib.sha256(data).hexdigest() == row.sha256
    refreshed = db_session.get(CaptureTask, task_id)
    assert (refreshed.packets_captured, refreshed.bytes_captured, refreshed.flows_parsed) == (3, 72, 0)


def test_writer_one_pcap_failure_loses_only_that_artifact_not_the_chunk(client, db_session, monkeypatch, tmp_path) -> None:
    task = _task(db_session)
    task_id = int(task.id)
    monkeypatch.setenv("NDR_CAPTURE_PCAP_AGGREGATE", "0")
    monkeypatch.setattr(capture_service.settings, "data_dir", str(tmp_path))
    original_build = capture_service._build_generated_pcap_artifact

    def flaky_build(*args, **kwargs):
        if args[4][0].data[0] == 0:
            raise OSError("simulated pcap prepare failure")
        return original_build(*args, **kwargs)

    monkeypatch.setattr(capture_service, "_build_generated_pcap_artifact", flaky_build)
    monkeypatch.setattr(capture_service, "_pre_analyze_live_chunk", lambda tid, chunk: _analysis(packets_total=1, bytes_total=24))
    chunks = [[RawPacket(ts=utcnow(), data=bytes([n]) * 24, link_type=1)] for n in (1, 0, 2)]
    writer = capture_service._LiveChunkWriter(task_id, maxsize=16)
    writer._write_chunks(chunks)
    assert writer.committed_chunks == 3 and writer.dropped_chunks == 0
    assert writer.committed_packets == 3 and writer.committed_bytes == 72
    db_session.expire_all()
    rows = db_session.scalars(select(PcapFile).order_by(PcapFile.id)).all()
    assert len(rows) == 2
    for row in rows:
        data = (tmp_path / row.storage_path).read_bytes()
        assert len(data) == row.size_bytes and hashlib.sha256(data).hexdigest() == row.sha256
    refreshed = db_session.get(CaptureTask, task_id)
    assert refreshed.packets_captured == 3 and refreshed.flows_parsed == 0


def test_writer_core_children_keep_grouped_event_order_and_accounting(client, db_session, monkeypatch) -> None:
    task = _task(db_session)
    task_id = int(task.id)
    # Prepared artifact path is exercised separately; avoid disk IO while checking event ordering.
    monkeypatch.setattr(capture_service, "_build_generated_pcap_artifact", lambda *args, **kwargs: None)
    def fake_analyze(tid, chunk):
        if chunk[0].data[0] == 1:
            flows = [_flow_record(11, dns=True, tls=True), _flow_record(12)]
        else:
            flows = [_flow_record(21, dns=True)]
        return _analysis(flows=flows, packets_total=1, bytes_total=len(chunk[0].data))
    monkeypatch.setattr(capture_service, "_pre_analyze_live_chunk", fake_analyze)
    seen: list[tuple[str, int]] = []

    def collect(event):
        if event["type"] in {"flow.created", "dns.created", "tls.created", "file.recovered"}:
            seen.append((event["type"], int(event["data"]["flow_id"])))

    event_bus.subscribe(collect)
    try:
        writer = capture_service._LiveChunkWriter(task_id, maxsize=8)
        chunks = [[RawPacket(ts=utcnow(), data=bytes([marker]) * 24, link_type=1)] for marker in (1, 2)]
        writer._write_chunks(chunks)
        assert _wait(lambda: len(seen) == 6)
        assert writer.committed_chunks == 2 and writer.dropped_chunks == 0 and writer.shed_chunks == 0
        assert writer.committed_packets == 2 and writer.committed_bytes == 48 and writer.groups_committed == 1
        db_session.expire_all()
        id_by_key = {row.flow_key: row.id for row in db_session.scalars(select(Flow)).all()}
        assert set(id_by_key) == {"flow-11", "flow-12", "flow-21"}
        expected = [
            ("flow.created", id_by_key["flow-11"]), ("dns.created", id_by_key["flow-11"]),
            ("tls.created", id_by_key["flow-11"]), ("flow.created", id_by_key["flow-12"]),
            ("flow.created", id_by_key["flow-21"]), ("dns.created", id_by_key["flow-21"]),
        ]
        assert seen == expected
        assert db_session.scalar(select(func.count(Flow.id))) == 3
        assert db_session.scalar(select(func.count(DnsRecord.id))) == 2
        assert db_session.scalar(select(func.count(TlsSession.id))) == 1
    finally:
        event_bus.unsubscribe(collect)


def test_store_pcap_run_parallel_mkdir_resolution_is_thread_safe(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(storage.settings, "data_dir", str(tmp_path))
    original_data_dir = storage.data_dir
    observations: list[bool] = []

    def observed_data_dir():
        observations.append(storage._path_resolve_lock._is_owned())
        return original_data_dir()

    monkeypatch.setattr(storage, "data_dir", observed_data_dir)

    def store_and_read(i: int):
        payload = b"T59-" + i.to_bytes(4, "little") + b"-unique-pcap-payload"
        rel, digest, size = storage.store_pcap_run(payload, task_id=59, name=f"t59-worker-{i}")
        stored = storage.resolve_data_path(rel, must_exist=True).read_bytes()
        assert stored == payload and digest == hashlib.sha256(payload).hexdigest() and size == len(payload)
        return rel

    with ThreadPoolExecutor(max_workers=8) as pool:
        paths = list(pool.map(store_and_read, range(64)))
    assert len(paths) == len(set(paths)) == 64
    assert len(observations) >= 128 and all(observations), "both resolution callers must hold the path lock"
    files = list((tmp_path / "pcap").rglob("*.pcap"))
    assert len(files) == 64 and all(f.stat().st_size > 0 for f in files)


def test_writer_aggregates_group_packets_into_shared_pcap(client, db_session, monkeypatch, tmp_path) -> None:
    """r19: one writer group -> one PCAP file/row, shared by every chunk."""
    task = _task(db_session)
    task_id = int(task.id)
    monkeypatch.setattr(capture_service.settings, "data_dir", str(tmp_path))
    monkeypatch.setattr(capture_service, "_pre_analyze_live_chunk", lambda tid, chunk: _analysis(packets_total=1, bytes_total=len(chunk[0].data)))
    chunks = [[RawPacket(ts=utcnow(), data=bytes([i + 1]) * 24, link_type=1)] for i in range(4)]
    writer = capture_service._LiveChunkWriter(task_id, maxsize=16)
    writer._write_chunks(chunks)
    assert writer.committed_chunks == 4 and writer.committed_packets == 4 and writer.committed_bytes == 96
    db_session.expire_all()
    rows = db_session.scalars(select(PcapFile).order_by(PcapFile.id)).all()
    assert len(rows) == 1, "group aggregation must produce one shared PCAP row"
    row = rows[0]
    assert row.packet_count == 4 and row.source == "live" and row.capture_task_id == task_id
    data = (tmp_path / row.storage_path).read_bytes()
    assert len(data) == row.size_bytes
    assert hashlib.sha256(data).hexdigest() == row.sha256
    flows = db_session.scalars(select(Flow).order_by(Flow.id)).all()
    assert len(flows) == 0  # analysis stub returns no flows
