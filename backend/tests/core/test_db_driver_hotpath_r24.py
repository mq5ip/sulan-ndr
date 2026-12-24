"""r24/t50: prepared-statement configuration and stable bulk access paths."""
from __future__ import annotations

import os
import uuid

import pytest
from sqlalchemy import event as sa_event, select
from sqlalchemy.engine import Engine

from app.core import SessionLocal, utcnow
from app.core import db as db_core
from app.core.db import event_batch_scope
from app.domains.detection import orchestrator, service
from app.models.traffic import DnsRecord, Flow, TlsSession


def _flow(db, *, src="192.0.2.24", dst="198.51.100.24", meta=None):
    flow = Flow(
        flow_key="r24-" + uuid.uuid4().hex,
        src_ip=src, src_port=42024, dst_ip=dst, dst_port=80,
        protocol="TCP", app_protocol="HTTP", direction="outbound", start_time=utcnow(),
        http={"host": "r24.invalid"}, meta=dict(meta or {"keep": {"nested": 1}}),
    )
    db.add(flow)
    db.flush()
    return int(flow.id)


def _annotation(marker, at="2026-12-21T00:00:00+00:00"):
    return {
        "engine": "app", "status": "matched", "signature_version": "v1",
        "identified_at": at, "rules_count": 1, "matched_count": 1,
        "primary": {"app_id": marker},
        "matches": [{"app_id": marker, "confidence": 88}],
        "observed": {"protocols": ["http"], "dst_ports": [80]},
    }


def test_prepare_threshold_environment_is_strict_and_explicit(monkeypatch):
    monkeypatch.delenv("NDR_DB_PREPARE_THRESHOLD", raising=False)
    assert db_core._prepare_threshold_from_env() == 5
    for raw, expected in (("none", None), (" NONE ", None), ("", None), ("   ", None),
                          ("0", 0), ("5", 5), (" 12 ", 12)):
        monkeypatch.setenv("NDR_DB_PREPARE_THRESHOLD", raw)
        assert db_core._prepare_threshold_from_env() == expected
    for raw in ("-1", "+1", "1.5", "true", "off", "abc", "5x", "1_000"):
        monkeypatch.setenv("NDR_DB_PREPARE_THRESHOLD", raw)
        with pytest.raises(ValueError, match="NDR_DB_PREPARE_THRESHOLD"):
            db_core._prepare_threshold_from_env()


@pytest.mark.parametrize(("raw", "expected"), [("0", 0), ("5", 5), ("none", None)])
def test_engine_passes_prepare_threshold_to_real_psycopg_connection(monkeypatch, raw, expected):
    monkeypatch.setenv("NDR_DB_PREPARE_THRESHOLD", raw)
    eng = db_core._make_engine(os.environ["DATABASE_URL"])
    try:
        raw_conn = eng.raw_connection()
        try:
            assert raw_conn.driver_connection._prepared.prepare_threshold == expected
        finally:
            raw_conn.close()
    finally:
        eng.dispose()


def test_invalid_prepare_threshold_fails_at_engine_construction(monkeypatch):
    monkeypatch.setenv("NDR_DB_PREPARE_THRESHOLD", "-1")
    with pytest.raises(ValueError, match="NDR_DB_PREPARE_THRESHOLD"):
        db_core._make_engine(os.environ["DATABASE_URL"])


def test_fixed_guarded_and_plain_persist_sql_shapes_across_batch_sizes(clean_db):
    with SessionLocal() as db:
        f1, f2, f3 = (_flow(db) for _ in range(3))
        db.commit()
    seen = []

    def capture(conn, cursor, statement, parameters, context, executemany):
        if "jsonb_to_recordset" in statement:
            seen.append(statement)

    sa_event.listen(Engine, "before_cursor_execute", capture)
    try:
        with SessionLocal() as db:
            assert service.persist_app_annotations(db, [(f1, _annotation("one"))]) == 1
            guarded_one = seen[-1]
            assert service.persist_app_annotations(
                db, [(f1, _annotation("three-a")), (f2, _annotation("three-b")),
                     (f3, _annotation("three-c"))]
            ) == 3
            guarded_three = seen[-1]
            assert guarded_one == guarded_three
            assert "guard IS FALSE" in guarded_one and "IS DISTINCT FROM" in guarded_one

            token = service._APP_PERSIST_SNAPSHOT.set({f1: None, f2: None, f3: None})
            try:
                assert service.persist_app_annotations(db, [(f1, _annotation("plain-one"))]) == 1
                plain_one = seen[-1]
                assert service.persist_app_annotations(
                    db, [(f1, _annotation("plain-a")), (f2, _annotation("plain-b")),
                         (f3, _annotation("plain-c"))]
                ) == 3
                plain_three = seen[-1]
            finally:
                service._APP_PERSIST_SNAPSHOT.reset(token)
            assert plain_one == plain_three
            assert "guard IS FALSE" not in plain_one and "IS DISTINCT FROM" not in plain_one
            assert guarded_one != plain_one
            db.commit()
    finally:
        sa_event.remove(Engine, "before_cursor_execute", capture)
    assert len(seen) == 4


def test_fixed_persist_rowcount_skip_and_non_dict_json_values(clean_db):
    with SessionLocal() as db:
        skipped, changed, nulled, emptied = (_flow(db) for _ in range(4))
        db.commit()
    old = _annotation("old")
    with SessionLocal() as db:
        assert service.persist_app_annotations(
            db, [(skipped, old), (changed, old), (nulled, old), (emptied, old)]
        ) == 4
        db.commit()

    with SessionLocal() as db:
        count = service.persist_app_annotations(db, [
            (skipped, _annotation("old", at="2026-12-21T01:00:00+00:00")),
            (changed, _annotation("new")),
            (nulled, None),
            (emptied, []),
        ])
        assert count == 3
        db.commit()

    with SessionLocal() as db:
        m_skip = db.scalar(select(Flow.meta).where(Flow.id == skipped))
        m_change = db.scalar(select(Flow.meta).where(Flow.id == changed))
        m_null = db.scalar(select(Flow.meta).where(Flow.id == nulled))
        m_empty = db.scalar(select(Flow.meta).where(Flow.id == emptied))
        assert m_skip["app_identification"] == old
        assert m_change["app_identification"]["primary"]["app_id"] == "new"
        assert m_null["app_identification"] is None and m_null["keep"] == {"nested": 1}
        assert m_empty["app_identification"] == [] and m_empty["keep"] == {"nested": 1}


def test_fixed_persist_core_dml_marks_shared_batch_scope_wrote(clean_db):
    with SessionLocal() as db:
        fid = _flow(db)
        db.commit()
    with event_batch_scope("r24-dml-wrote") as scope:
        scope.wrote = False
        count = service.persist_app_annotations(scope.db, [(fid, _annotation("wrote"))])
        assert count == 1
        assert scope.wrote is True
        scope.abort()
    with SessionLocal() as check:
        assert check.scalar(select(Flow.meta).where(Flow.id == fid)) == {"keep": {"nested": 1}}


def test_fixed_prefetch_sql_shape_ordering_and_array_edge_cases(clean_db):
    with SessionLocal() as db:
        f1, f2 = (_flow(db) for _ in range(2))
        d1 = DnsRecord(flow_id=f1, query_time=utcnow(), src_ip="192.0.2.24",
                       dst_ip="198.51.100.53", query_name="one.invalid", answers=["198.51.100.53"])
        d2 = DnsRecord(flow_id=f1, query_time=utcnow(), src_ip="192.0.2.24",
                       dst_ip="198.51.100.54", query_name="two.invalid", answers=["198.51.100.54"])
        d3 = DnsRecord(flow_id=f2, query_time=utcnow(), src_ip="192.0.2.24",
                       dst_ip="198.51.100.55", query_name="three.invalid", answers=["198.51.100.55"])
        t1 = TlsSession(flow_id=f1, src_ip="192.0.2.24", dst_ip="198.51.100.56", sni="one.invalid")
        t2 = TlsSession(flow_id=f2, src_ip="192.0.2.24", dst_ip="198.51.100.57", sni="two.invalid")
        db.add_all([d3, d2, d1, t2, t1])
        db.commit()
        d1_id, d2_id, d3_id = int(d1.id), int(d2.id), int(d3.id)
        t1_id, t2_id = int(t1.id), int(t2.id)

    seen = []

    def capture(conn, cursor, statement, parameters, context, executemany):
        if "FROM flows" in statement or "FROM dns_records" in statement or "FROM tls_sessions" in statement:
            seen.append(statement)

    sa_event.listen(Engine, "before_cursor_execute", capture)
    try:
        with SessionLocal() as db:
            assert orchestrator._prefetch_flow_maps(db, []) == ({}, {})
            assert not seen
            one_flows, one_rel = orchestrator._prefetch_flow_maps(db, [{"flow_id": f1}])
            first_statements = list(seen)
            seen.clear()
            many_flows, many_rel = orchestrator._prefetch_flow_maps(
                db, [{"flow_id": f2}, {"flow_id": f1}, {"flow_id": 987654321}]
            )
            second_statements = list(seen)
            assert set(one_flows) == {f1} and set(many_flows) == {f1, f2}
            assert [int(r.id) for r in one_rel[f1][0]] == sorted([d1_id, d2_id])
            assert [int(r.id) for r in one_rel[f1][1]] == [t1_id]
            assert [int(r.id) for r in many_rel[f1][0]] == sorted([d1_id, d2_id])
            assert [int(r.id) for r in many_rel[f2][0]] == [d3_id]
            assert [int(r.id) for r in many_rel[f1][1]] == [t1_id]
            assert [int(r.id) for r in many_rel[f2][1]] == [t2_id]
            assert len(first_statements) == len(second_statements) == 3
            assert first_statements == second_statements
            for text, bind in zip(first_statements, (
                "prefetch_flow_ids", "prefetch_dns_flow_ids", "prefetch_tls_flow_ids"
            )):
                assert "ANY" in text.upper() and bind in text
            assert "ORDER BY dns_records.flow_id ASC, dns_records.id ASC" in first_statements[1]
            assert "ORDER BY tls_sessions.flow_id ASC, tls_sessions.id ASC" in first_statements[2]
            for stmt, bind in (
                (orchestrator._PREFETCH_FLOWS_SQL, "prefetch_flow_ids"),
                (orchestrator._PREFETCH_DNS_SQL, "prefetch_dns_flow_ids"),
                (orchestrator._PREFETCH_TLS_SQL, "prefetch_tls_flow_ids"),
            ):
                assert db.scalars(stmt, {bind: []}).all() == []
                assert db.scalars(stmt, {bind: None}).all() == []
    finally:
        sa_event.remove(Engine, "before_cursor_execute", capture)

def test_app_persist_sql_bounds_start_time_for_timescaledb_chunk_pruning():
    """Regression: compressed flows chunks must be excluded from app UPDATEs.

    Without a partition-time predicate TimescaleDB decompresses every
    compressed chunk for a single-row UPDATE and fails with
    "tuple decompression limit exceeded" once a chunk exceeds 100k rows.
    """
    guarded = str(service._APP_PERSIST_GUARDED_SQL)
    plain = str(service._APP_PERSIST_PLAIN_SQL)
    for sql in (guarded, plain):
        assert "flows.start_time >= now() - INTERVAL '24 hours'" in sql

    # Detection batch prefetch uses the same partition-time bound so SELECT
    # lookups prune compressed chunks instead of scanning them.
    prefetch = str(orchestrator._PREFETCH_FLOWS_SQL)
    assert "flows.start_time >= now()" in prefetch
    assert "INTERVAL '2 days'" in prefetch
