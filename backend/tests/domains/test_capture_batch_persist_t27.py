"""t27: bulk chunk persistence keeps ids, children and event order."""
from __future__ import annotations

import time
from types import SimpleNamespace

from sqlalchemy import func, select

from app.core import utcnow
from app.core import publish_after_commit
from app.core.events import PENDING_EVENTS_KEY, event_bus
from app.domains.capture import service as capture_service
from app.domains.capture.batch_persist import persist_analysis_bulk
from app.models.traffic import CaptureTask, DnsRecord, Flow, TlsSession


def _task(db_session) -> CaptureTask:
    task = CaptureTask(
        name="t27-bulk", mode="live", status="running", is_simulated=False,
        restart_policy="on_boot", interface="eth-test", config={},
    )
    db_session.add(task)
    db_session.commit()
    return task


def _flow_record(i: int, *, dns: bool = False, tls: bool = False) -> SimpleNamespace:
    now = utcnow()
    dns_rows = []
    if dns:
        dns_rows.append(SimpleNamespace(
            query_time=now, src_ip=f"10.0.0.{i}", src_port=54000 + i,
            dst_ip="10.0.0.53", dst_port=53, transaction_id=i,
            query_name=f"host{i}.example.test", query_type="A", query_class="IN",
            response_code=0, answers=[f"10.0.0.{i}"], ttl=60, response_size=48,
            latency_ms=1.5, threat_flags=[],
        ))
    tls_obj = None
    if tls:
        tls_obj = SimpleNamespace(
            sni=f"sni{i}.example.test", tls_version="TLSv1.3", cipher_suite="TLS_AES_128_GCM_SHA256",
            ja3="ja3", ja3s="ja3s", ja4="ja4", ja4s="ja4s", alpn=["h2"],
            cert_subject="CN=test", cert_issuer="CN=ca", cert_sha256="a" * 64, cert_serial="1",
            cert_not_before=None, cert_not_after=None, cert_is_self_signed=False,
            cert_is_expired=False, handshake_time=now, client_bytes=10, server_bytes=20,
            packet_length_stats={}, timing_stats={}, risk_flags=[], decrypt_status="not_attempted",
            decrypted_protocol=None, decrypt_error=None,
        )
    return SimpleNamespace(
        flow_key=f"flow-{i}", src_ip=f"10.0.0.{i}", src_port=40000 + i,
        dst_ip="10.0.0.1", dst_port=443, protocol="TCP", app_protocol="TLS",
        direction="outbound", start_time=now, end_time=now, duration_ms=1.0,
        packets_fwd=2, packets_rev=3, bytes_fwd=100, bytes_rev=200,
        packets_total=5, bytes_total=300, tcp_state="ESTABLISHED", risk_score=0.0,
        http=None, meta={"probe_flag": True}, dns=dns_rows, tls=tls_obj, files=[],
    )


def _wait(predicate, timeout: float = 3.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.01)
    return predicate()


def test_bulk_persist_writes_flows_children_and_ordered_events(client, db_session) -> None:
    task = _task(db_session)
    seen: list[str] = []

    def collect(event):  # noqa: ANN001
        seen.append(event["type"])

    event_bus.subscribe(collect)
    try:
        analysis = SimpleNamespace(flows=[_flow_record(1, dns=True, tls=True), _flow_record(2)])
        ids = persist_analysis_bulk(db_session, task, analysis, pcap_file_id=None, probe_id=None)
        assert ids is not None and len(ids) == 2 and all(ids)
        db_session.commit()
        assert _wait(lambda: seen.count("flow.created") == 2 and seen.count("dns.created") == 1)
        # flow.created precedes its children; the two flows keep input order.
        assert seen.index("flow.created") < seen.index("dns.created")
        assert seen.index("dns.created") < seen.index("tls.created")
        assert db_session.scalar(select(func.count(Flow.id))) == 2
        assert db_session.scalar(select(func.count(DnsRecord.id))) == 1
        assert db_session.scalar(select(func.count(TlsSession.id))) == 1
        persisted = db_session.scalars(select(Flow).order_by(Flow.id.asc())).all()
        assert [f.flow_key for f in persisted] == ["flow-1", "flow-2"]
        rec = db_session.scalars(select(DnsRecord).where(DnsRecord.flow_id == persisted[0].id)).one()
        assert rec.query_name == "host1.example.test"
    finally:
        event_bus.unsubscribe(collect)


def test_bulk_persist_falls_back_without_leaving_partial_rows(client, db_session) -> None:
    task = _task(db_session)
    bad = _flow_record(3)
    bad.src_ip = None  # NOT NULL violation inside the one bulk savepoint
    analysis = SimpleNamespace(flows=[_flow_record(2), bad])
    ids = persist_analysis_bulk(db_session, task, analysis, pcap_file_id=None, probe_id=None)
    assert ids is None
    assert db_session.scalar(select(func.count(Flow.id))) == 0
    # The session is still usable and the caller can run the legacy path.
    assert db_session.scalar(select(func.count(CaptureTask.id))) == 1


def test_failed_chunk_in_group_discards_its_pending_events(client, db_session, monkeypatch) -> None:
    """A rolled-back chunk must not publish events queued before its failure.

    Group commit keeps events on the session until the shared commit.  A chunk
    savepoint rollback therefore has to truncate the pending list explicitly,
    otherwise subscribers see flow.created/dns.created for rows that never
    persisted.
    """
    task = _task(db_session)
    seen: list[dict] = []

    def collect(event):  # noqa: ANN001
        if event["type"] == "flow.created":
            seen.append(event["data"])

    event_bus.subscribe(collect)
    calls = {"n": 0}

    def fake_analyze(task_id, chunk):
        return SimpleNamespace(packets_total=len(chunk), bytes_total=len(chunk) * 10)

    def fake_process(db, task_obj, **kwargs):
        calls["n"] += 1
        publish_after_commit(db, "flow.created", {"flow_id": calls["n"]})
        if calls["n"] == 2:
            raise RuntimeError("chunk persistence failed")
        return {}

    monkeypatch.setattr(capture_service, "_pre_analyze_live_chunk", fake_analyze)
    monkeypatch.setattr(capture_service, "_process_task", fake_process)
    writer = capture_service._LiveChunkWriter(task.id)
    try:
        writer._write_chunks([[b"a"], [b"b"]])
        assert _wait(lambda: bool(seen), 2.0)
        assert writer.committed_chunks == 1
        assert writer.dropped_chunks == 1
        assert [item["flow_id"] for item in seen] == [1]
    finally:
        event_bus.unsubscribe(collect)
