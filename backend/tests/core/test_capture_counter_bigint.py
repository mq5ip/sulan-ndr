"""t21 regression tests: lifetime CaptureTask counters must be BIGINT.

The production live task overflowed capture_tasks.bytes_captured at 2 GiB:
PostgreSQL raised NumericValueOutOfRange and rolled back the whole capture
flush transaction.  These tests cover the ORM declaration, a SQLite model
roundtrip (not a backend database mode), a real PostgreSQL 16 legacy-schema
ALTER, idempotence, and the best-effort startup path under lock contention.
"""
from __future__ import annotations

import threading
from time import monotonic

from sqlalchemy import BigInteger, create_engine, event, inspect, text
from sqlalchemy.orm import Session

from app.models import Base
from app.models.traffic import CaptureTask

COUNTER_COLUMNS = (
    "packets_captured",
    "bytes_captured",
    "flows_parsed",
    "alerts_generated",
)
INT4_MAX = 2_147_483_647


def _counter_values(**overrides):
    values = dict(zip(COUNTER_COLUMNS, (INT4_MAX, INT4_MAX, INT4_MAX, 7)))
    values.update(overrides)
    return values


def _column_types(engine):
    return {
        column["name"]: str(column["type"]).upper()
        for column in inspect(engine).get_columns("capture_tasks")
    }


def _downgrade_counters_to_int4(engine) -> None:
    """Turn a freshly created (BIGINT) table into the legacy v1.0.15 layout."""
    clauses = ", ".join(
        f"ALTER COLUMN {name} TYPE INTEGER USING {name}::integer"
        for name in COUNTER_COLUMNS
    )
    with engine.begin() as conn:
        conn.exec_driver_sql(f"ALTER TABLE capture_tasks {clauses}")


def test_capture_task_counter_columns_declare_bigint():
    for name in COUNTER_COLUMNS:
        column_type = CaptureTask.__table__.c[name].type
        assert isinstance(column_type, BigInteger), (name, column_type)
    # Adjacent, non-lifetime limits stay as they were.
    for name in ("packet_limit", "duration_seconds"):
        assert not isinstance(CaptureTask.__table__.c[name].type, BigInteger), name


def test_capture_task_bigint_counters_roundtrip_on_sqlite():
    """The portable BigInteger type stays usable by isolated SQLite model tests."""
    sqlite_engine = create_engine("sqlite://")
    try:
        CaptureTask.__table__.create(sqlite_engine)
        wide = dict(zip(COUNTER_COLUMNS, (2**31, 2**31 + 1, 2**31 + 2, 2**31 + 3)))
        with Session(sqlite_engine) as session:
            task = CaptureTask(name="sqlite-wide-counters", **wide)
            session.add(task)
            session.commit()
            task_id = task.id
        with Session(sqlite_engine) as session:
            stored = session.get(CaptureTask, task_id)
            assert stored is not None
            assert {name: getattr(stored, name) for name in COUNTER_COLUMNS} == wide
    finally:
        sqlite_engine.dispose()


def test_schema_compat_widens_legacy_capture_counters_once_on_pg16(
    pg_database_url, monkeypatch
):
    from app.core import db as db_module

    engine = create_engine(pg_database_url, future=True)
    try:
        Base.metadata.create_all(engine)
        with Session(engine) as session:
            task = CaptureTask(name="legacy-int4-counters", **_counter_values())
            session.add(task)
            session.commit()
            task_id = task.id
        _downgrade_counters_to_int4(engine)
        assert all(_column_types(engine)[name] == "INTEGER" for name in COUNTER_COLUMNS)

        statements: list[str] = []
        owner_thread = threading.get_ident()

        def capture(_conn, _cursor, statement, _parameters, _context, _executemany):
            if threading.get_ident() != owner_thread:
                return
            statements.append(statement)

        event.listen(engine, "before_cursor_execute", capture)
        monkeypatch.setattr(db_module, "engine", engine)
        try:
            db_module._ensure_schema_compat()
        finally:
            event.remove(engine, "before_cursor_execute", capture)

        alters = [s for s in statements if "ALTER TABLE capture_tasks" in s]
        assert len(alters) == 1, alters
        assert "TYPE BIGINT" in alters[0].upper()
        assert all(f"ALTER COLUMN {name} TYPE BIGINT" in alters[0] for name in COUNTER_COLUMNS)
        assert any("SET LOCAL lock_timeout" in s for s in statements), statements
        types_after = _column_types(engine)
        assert all(types_after[name] == "BIGINT" for name in COUNTER_COLUMNS), types_after

        # Existing count at int4 max survives the rewrite, and all four columns
        # can now store the next value without NumericValueOutOfRange.
        with Session(engine) as session:
            row = session.get(CaptureTask, task_id)
            assert row is not None
            assert {name: getattr(row, name) for name in COUNTER_COLUMNS} == _counter_values()
            wide = {name: 2**31 + index for index, name in enumerate(COUNTER_COLUMNS)}
            for name, value in wide.items():
                setattr(row, name, value)
            session.commit()
        with Session(engine) as session:
            row = session.get(CaptureTask, task_id)
            assert row is not None
            assert {name: getattr(row, name) for name in COUNTER_COLUMNS} == wide

        # Second startup inspects BIGINT and emits no further DDL.
        second: list[str] = []
        owner_thread = threading.get_ident()

        def capture_second(_conn, _cursor, statement, _parameters, _context, _executemany):
            if threading.get_ident() != owner_thread:
                return
            second.append(statement)

        event.listen(engine, "before_cursor_execute", capture_second)
        try:
            db_module._ensure_schema_compat()
        finally:
            event.remove(engine, "before_cursor_execute", capture_second)
        assert not [s for s in second if "ALTER TABLE capture_tasks" in s], second
        assert _column_types(engine) == types_after
    finally:
        engine.dispose()


def test_capture_counter_widening_is_best_effort_and_retries_after_lock(
    pg_database_url, monkeypatch
):
    from app.core import db as db_module

    engine = create_engine(pg_database_url, future=True)
    blocker = create_engine(pg_database_url, future=True)
    try:
        Base.metadata.create_all(engine)
        _downgrade_counters_to_int4(engine)
        # Remove a different legacy column to prove an ALTER timeout does not
        # abort the remaining additive compatibility migrations.
        with engine.begin() as conn:
            conn.exec_driver_sql("ALTER TABLE tls_sessions DROP COLUMN decrypt_error")
        monkeypatch.setattr(db_module, "engine", engine)
        monkeypatch.setattr(db_module, "_CAPTURE_TASK_COUNTER_LOCK_TIMEOUT_MS", 100)

        with blocker.connect() as lock_conn:
            lock_tx = lock_conn.begin()
            lock_conn.exec_driver_sql("LOCK TABLE capture_tasks IN ACCESS SHARE MODE")
            try:
                started = monotonic()
                db_module._ensure_schema_compat()  # must not raise
                elapsed = monotonic() - started
            finally:
                lock_tx.rollback()
            assert elapsed < 3.0, elapsed

        # The locked DDL was skipped atomically and the next startup can retry.
        still_narrow = _column_types(engine)
        assert all(still_narrow[name] == "INTEGER" for name in COUNTER_COLUMNS)
        tls_columns = {c["name"] for c in inspect(engine).get_columns("tls_sessions")}
        assert "decrypt_error" in tls_columns

        monkeypatch.setattr(db_module, "_CAPTURE_TASK_COUNTER_LOCK_TIMEOUT_MS", 5000)
        db_module._ensure_schema_compat()
        after_retry = _column_types(engine)
        assert all(after_retry[name] == "BIGINT" for name in COUNTER_COLUMNS), after_retry
    finally:
        blocker.dispose()
        engine.dispose()
