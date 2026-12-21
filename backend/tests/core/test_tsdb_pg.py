"""Real-PostgreSQL contract tests for the non-extension half of t32.

The local PostgreSQL 16 has no timescaledb extension, so ``create_hypertable``
and the policy scheduler cannot run here.  These tests still exercise the
production helpers against a real, uniquely named database: the constraint
drop (PKs and every FK touching the four telemetry tables), the replacement
non-unique indexes, repeated-run idempotence, and ORM/write/aggregate/retention
behaviour after the single-column primary keys are gone.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy import create_engine, delete, func, insert, select, text, update
from sqlalchemy.orm import Session

from app.core import tsdb
from app.models import Base
from app.models.log import LogEntry, LogSource
from app.models.traffic import DnsRecord, Flow, TlsSession

BASE_TIME = datetime(2026, 12, 1, tzinfo=timezone.utc)


def _constraint_inventory(conn):
    seen = {}
    for spec in tsdb.hypertable_specs():
        for row in conn.execute(tsdb._CONSTRAINT_SQL, {"relation": spec.table}).mappings():
            key = (row["table_name"], row["constraint_name"])
            seen[key] = row["constraint_type"]
    return seen


def _replace_constraints_and_indexes(engine) -> int:
    """Mirror the constraint/index half of ensure_tsdb on plain PostgreSQL."""
    dropped = 0
    with engine.begin() as conn:
        for spec in tsdb.hypertable_specs():
            dropped += tsdb._drop_replaced_constraints(conn, spec)
            for statement in tsdb.create_index_statements(spec):
                conn.exec_driver_sql(statement)
    return dropped


def test_real_postgres_constraint_replacement_and_orm_equivalence(pg_database_url):
    engine = create_engine(pg_database_url)
    try:
        Base.metadata.create_all(bind=engine)
        with Session(engine) as session:
            source = LogSource(name="tsdb-pg-test-source", source_type="syslog_udp")
            session.add(source)
            session.flush()
            flows = [
                Flow(
                    src_ip="10.0.0.1",
                    dst_ip=f"10.0.1.{i + 5}",
                    protocol="TCP",
                    app_protocol="HTTPS",
                    direction="internal",
                    start_time=BASE_TIME + timedelta(hours=i),
                    bytes_total=100 * (i + 1),
                    packets_total=i + 1,
                )
                for i in range(5)
            ]
            session.add_all(flows)
            session.flush()
            flow_ids = [flow.id for flow in flows]
            assert flow_ids == sorted(flow_ids) and len(set(flow_ids)) == 5
            session.add_all([
                DnsRecord(
                    flow_id=flow_ids[i],
                    query_time=BASE_TIME + timedelta(minutes=i),
                    src_ip="10.0.0.1",
                    dst_ip="10.0.0.53",
                    query_name=f"host{i}.example.test",
                )
                for i in range(3)
            ])
            session.add_all([
                TlsSession(
                    flow_id=flow_ids[i],
                    src_ip="10.0.0.1",
                    dst_ip="10.0.1.5",
                    sni="tls.example.test",
                    created_at=BASE_TIME + timedelta(minutes=i),
                )
                for i in range(2)
            ])
            session.add(LogEntry(
                source_id=source.id,
                event_time=BASE_TIME + timedelta(minutes=1),
                message="tsdb pg contract entry",
            ))
            session.commit()
            source_id = source.id

        # Inventory as the production SQL sees it: 4 single-column PKs and the
        # 3 flows-referencing FKs + the log_entries -> log_sources FK.
        with engine.connect() as conn:
            inventory = _constraint_inventory(conn)
        assert sorted(inventory.values()).count("p") == 4
        assert sorted(inventory.values()).count("f") == 4
        assert inventory[("flows", "flows_pkey")] == "p"
        assert inventory[("dns_records", "dns_records_flow_id_fkey")] == "f"
        assert inventory[("tls_sessions", "tls_sessions_flow_id_fkey")] == "f"
        assert inventory[("recovered_files", "recovered_files_flow_id_fkey")] == "f"
        assert inventory[("log_entries", "log_entries_source_id_fkey")] == "f"
        assert inventory[("log_entries", "log_entries_pkey")] == "p"

        # First run drops every blocking constraint once and creates 5 indexes.
        assert _replace_constraints_and_indexes(engine) == 8
        with engine.connect() as conn:
            assert _constraint_inventory(conn) == {}
            remaining = conn.execute(text(
                "SELECT count(*) FROM pg_constraint WHERE contype IN ('p', 'f') "
                "AND (conrelid::regclass::text = ANY(ARRAY['flows', 'dns_records', 'tls_sessions', 'log_entries']) "
                "OR confrelid::regclass::text = ANY(ARRAY['flows', 'dns_records', 'tls_sessions', 'log_entries']))"
            )).scalar_one()
            assert remaining == 0
            indexes = conn.execute(text(
                "SELECT indexname, indexdef FROM pg_indexes WHERE schemaname = current_schema() "
                "AND tablename = ANY(ARRAY['flows', 'dns_records', 'tls_sessions', 'log_entries']) "
                "AND indexname LIKE 'ix_tsdb_%' ORDER BY indexname"
            )).mappings().all()
            assert len(indexes) == 5
            by_name = {row["indexname"]: row["indexdef"] for row in indexes}
            assert "UNIQUE" not in " ".join(by_name.values())
            assert "(id, start_time)" in by_name["ix_tsdb_flows_id_start_time"]
            assert "(id, query_time)" in by_name["ix_tsdb_dns_records_id_query_time"]
            assert "(id, created_at)" in by_name["ix_tsdb_tls_sessions_id_created_at"]
            assert "(created_at, id)" in by_name["ix_tsdb_tls_sessions_created_at_id"]
            assert "(id, event_time)" in by_name["ix_tsdb_log_entries_id_event_time"]
            # Serial/identity defaults survive the PK constraint drop.
            for table, column in (("flows", "id"), ("dns_records", "id"), ("tls_sessions", "id"), ("log_entries", "id")):
                assert conn.execute(text("SELECT pg_get_serial_sequence(:t, :c)"), {"t": table, "c": column}).scalar_one()

        # A second startup finds nothing left to drop and must not duplicate indexes.
        assert _replace_constraints_and_indexes(engine) == 0
        with engine.connect() as conn:
            assert conn.execute(text(
                "SELECT count(*) FROM pg_indexes WHERE schemaname = current_schema() AND indexname LIKE 'ix_tsdb_%'"
            )).scalar_one() == 5

        # ORM identity / db.get(Flow, id), writes, updates, aggregates, search
        # pagination and the application-level retention delete all still work.
        with Session(engine) as session:
            first = session.get(Flow, flow_ids[0])
            assert first is not None and first.id == flow_ids[0]
            assert session.get(Flow, flow_ids[0]) is first
            created = Flow(
                src_ip="10.9.9.9",
                dst_ip="10.8.8.8",
                protocol="UDP",
                app_protocol="DNS",
                direction="inbound",
                start_time=BASE_TIME + timedelta(hours=10),
                bytes_total=777,
            )
            session.add(created)
            session.commit()
            assert created.id == max(flow_ids) + 1
            new_id = created.id
            created.bytes_total = 888
            session.commit()

        with Session(engine) as session:
            loaded = session.get(Flow, new_id)
            assert loaded is not None and loaded.bytes_total == 888
            grouped = session.execute(
                select(Flow.protocol, func.count(), func.sum(Flow.bytes_total))
                .group_by(Flow.protocol)
                .order_by(Flow.protocol)
            ).all()
            assert grouped == [("TCP", 5, 1500), ("UDP", 1, 888)]
            window_sum = session.scalar(
                select(func.sum(Flow.bytes_total)).where(
                    Flow.start_time >= BASE_TIME + timedelta(hours=2),
                    Flow.start_time < BASE_TIME + timedelta(hours=5),
                )
            )
            assert window_sum == 1200
            page = session.scalars(
                select(Flow).order_by(Flow.start_time.desc(), Flow.id.desc()).limit(2)
            ).all()
            assert [flow.id for flow in page] == [new_id, flow_ids[4]]
            assert session.scalar(select(func.count()).select_from(Flow).where(Flow.id.in_(flow_ids))) == 5

            # Same explicit child-update + parent-delete sequence run_retention
            # performs; the dropped FKs must not leave dangling flow_id values.
            stale_ids = [flow_ids[0], flow_ids[1]]
            session.execute(update(DnsRecord).where(DnsRecord.flow_id.in_(stale_ids)).values(flow_id=None))
            session.execute(update(TlsSession).where(TlsSession.flow_id.in_(stale_ids)).values(flow_id=None))
            session.execute(delete(Flow).where(Flow.id.in_(stale_ids)))
            session.commit()
            assert session.get(Flow, stale_ids[0]) is None
            assert session.scalar(select(func.count()).select_from(Flow)) == 4
            assert session.scalar(select(func.count()).select_from(DnsRecord).where(DnsRecord.flow_id.is_(None))) == 2
            assert session.scalar(select(func.count()).select_from(DnsRecord).where(DnsRecord.flow_id == flow_ids[2])) == 1
            assert session.scalar(select(func.count()).select_from(TlsSession).where(TlsSession.flow_id.is_(None))) == 2

            # Log source deletion (logs/service.py) removes entries first; the
            # explicit order still works without the source_id FK.
            session.execute(delete(LogEntry).where(LogEntry.source_id == source_id))
            session.execute(delete(LogSource).where(LogSource.id == source_id))
            session.commit()
            assert session.scalar(select(func.count()).select_from(LogEntry)) == 0
            assert session.get(LogSource, source_id) is None

            # batch_persist.py reserves ids with pg_get_serial_sequence + nextval
            # and inserts explicit ids through Core executemany; both still work
            # after the PK constraint (and its implicit unique index) is gone.
            reserved = [int(v) for v in session.execute(
                text("SELECT nextval(pg_get_serial_sequence('flows', 'id')) FROM generate_series(1, :n)"),
                {"n": 2},
            ).scalars().all()]
            assert reserved == [max(flow_ids) + 2, max(flow_ids) + 3]
            now = datetime.now(timezone.utc)
            rows = [
                {
                    "id": flow_id,
                    "src_ip": "10.7.7.7",
                    "dst_ip": "10.6.6.6",
                    "src_port": 0,
                    "dst_port": 0,
                    "protocol": "TCP",
                    "app_protocol": "Unknown",
                    "direction": "unknown",
                    "start_time": BASE_TIME + timedelta(hours=11 + index),
                    "duration_ms": 0.0,
                    "packets_fwd": 0,
                    "packets_rev": 0,
                    "bytes_fwd": 0,
                    "bytes_rev": 0,
                    "packets_total": 0,
                    "bytes_total": 0,
                    "alert_count": 0,
                    "risk_score": 0.0,
                    "metadata": {},
                    "created_at": now,
                    "updated_at": now,
                }
                for index, flow_id in enumerate(reserved)
            ]
            session.execute(insert(Flow.__table__), rows)
            session.commit()
            assert session.scalars(select(Flow.id).where(Flow.id.in_(reserved)).order_by(Flow.id)).all() == reserved
            assert session.scalar(select(func.count()).select_from(Flow)) == 6
    finally:
        engine.dispose()
