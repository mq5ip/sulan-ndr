"""Database engine, session management and bootstrap helpers.

The backend targets PostgreSQL only (t31), using the psycopg 3 driver.  A
SQLite URL is rejected at startup: configure DATABASE_URL / NDR_DATABASE_URL
as postgresql+psycopg://user:pass@host:port/db, or the NDR_PG_* components.
"""
from __future__ import annotations

import json
import logging
import os
import sys
import time
import contextvars
from contextlib import contextmanager
from typing import Any, Iterator

from sqlalchemy import create_engine, event as sa_event
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from .config import settings

logger = logging.getLogger("ndr.db")

_POSTGRES_PREFIX = "postgresql+psycopg://"


def _prepare_threshold_from_env() -> int | None:
    """Parse psycopg's auto-prepare threshold (t50).

    Unset keeps the driver default.  An empty value or ``none`` explicitly
    disables automatic server-side preparation; other values must be plain
    non-negative decimal integers.  Reject bad configuration at engine
    creation instead of silently falling back to a different driver mode.
    """
    raw = os.environ.get("NDR_DB_PREPARE_THRESHOLD")
    if raw is None:
        return 5
    value = raw.strip().lower()
    if value in ("", "none"):
        return None
    if not (value.isascii() and value.isdigit()):
        raise ValueError(
            "NDR_DB_PREPARE_THRESHOLD must be a non-negative integer, 'none', or empty"
        )
    return int(value)


def _make_engine(url: str):
    if not url.startswith(_POSTGRES_PREFIX):
        scheme = url.split("://", 1)[0] if "://" in url else (url or "<empty>")
        raise RuntimeError(
            "The NDR backend requires PostgreSQL (t31): database URL must start "
            f"with {_POSTGRES_PREFIX!r}, got scheme {scheme!r}"
        )
    kwargs: dict = {
        "pool_pre_ping": True,
        "future": True,
        "pool_size": max(2, int(os.environ.get("NDR_DB_POOL_SIZE", "16") or 16)),
        "max_overflow": max(0, int(os.environ.get("NDR_DB_MAX_OVERFLOW", "16") or 16)),
        "pool_timeout": 30,
        "pool_recycle": 1800,
        "connect_args": {
            "application_name": "sulan-ndr",
            "connect_timeout": max(1, int(os.environ.get("NDR_DB_CONNECT_TIMEOUT", "10") or 10)),
            "prepare_threshold": _prepare_threshold_from_env(),
        },
    }
    return create_engine(url, **kwargs)


engine = _make_engine(settings.database_url or "")

SessionLocal = sessionmaker(
    bind=engine,
    autoflush=False,
    autocommit=False,
    expire_on_commit=False,
    class_=Session,
)


def get_db() -> Iterator[Session]:
    """FastAPI dependency yielding a request-scoped session."""
    db = SessionLocal()
    try:
        yield db
    except Exception:
        try:
            db.rollback()
        except Exception:  # pragma: no cover
            pass
        raise
    finally:
        db.close()


@contextmanager
def session_scope() -> Iterator[Session]:
    """Context manager for background threads/services: commit or rollback."""
    scope = _BATCH_SCOPE.get()
    if scope is not None and not scope.closed:
        # r15: inside one EventBus dispatch cycle the per-event / per-rule
        # scopes become SAVEPOINTs of the cycle's single Session.  The outer
        # cycle commits once (group commit); a failing scope only rolls back
        # its own savepoint and discards the events it queued for publication.
        with scope.savepoint_scope() as db:
            yield db
        return
    db = SessionLocal()
    try:
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


# r15 event-bus transaction batching -----------------------------------------
#
# Every ``session_scope()`` in a downstream subscriber (incidents per-event and
# per-rule, response, notifications, intel matcher) used to open its own
# Session and COMMIT -> one WAL fsync each.  The EventBus worker now opens one
# ambient ``EventBatchScope`` for the whole dispatch cascade: subscriber scopes
# become SAVEPOINTs on a shared Session, the cycle commits the shared Session
# once when it actually wrote something, and read-only cycles roll back.
# Scopes opened outside the EventBus worker (HTTP requests, direct test calls,
# startup sw sweeps) are completely unchanged.
_BATCH_SCOPE: contextvars.ContextVar[Any] = contextvars.ContextVar(
    "ndr_event_batch_scope", default=None
)
_PENDING_EVENTS_KEY = "_ndr_pending_events"  # keep in sync with core.events.PENDING_EVENTS_KEY


def _scope_profile_enabled() -> bool:
    return bool(os.environ.get("NDR_EVENT_BATCH_PROFILE"))


def _scope_caller_key() -> str:
    """Nearest application frame outside db.py (profiling aid only)."""
    try:
        frame = sys._getframe(2)
        while frame is not None and (
            frame.f_code.co_filename == __file__
            or os.path.basename(frame.f_code.co_filename) == "contextlib.py"
        ):
            frame = frame.f_back
        if frame is None:
            return "?"
        return f"{os.path.basename(frame.f_code.co_filename)}:{frame.f_code.co_name}:{frame.f_lineno}"
    except Exception:  # pragma: no cover - defensive
        return "?"


class EventBatchScope:
    """One EventBus dispatch cascade on one shared Session."""

    def __init__(self, label: str = "event_bus") -> None:
        self.label = label
        self.db = SessionLocal()
        self.closed = False
        self.wrote = False
        self.rounds = 0
        self.commits = 0
        self.commit_failures = 0
        self.readonly_rounds = 0
        self.savepoints = 0
        self.rollback_savepoints = 0
        self.scope_calls = 0
        self.scope_ms: dict[str, float] = {}
        self.profile = _scope_profile_enabled()
        self.callbacks: list[Any] = []
        self.ms: dict[str, float] = {"commit": 0.0, "commit_failed": 0.0}

    # -- per-event / per-rule scope (replaces the independent COMMIT) --------
    @contextmanager
    def savepoint_scope(self) -> Iterator[Session]:
        self.scope_calls += 1
        pending = self.db.info.get(_PENDING_EVENTS_KEY)
        mark = len(pending) if pending else 0
        self.savepoints += 1
        sp = self.db.begin_nested()
        started = time.perf_counter() if self.profile else 0.0
        try:
            yield self.db
            sp.commit()
            if self.profile:
                key = _scope_caller_key()
                self.scope_ms[key] = self.scope_ms.get(key, 0.0) + (time.perf_counter() - started) * 1000.0
        except Exception:
            self.rollback_savepoints += 1
            try:
                sp.rollback()
            finally:
                # Anything the failed scope queued with publish_after_commit
                # must never be announced: truncate back to the savepoint mark.
                current = self.db.info.get(_PENDING_EVENTS_KEY)
                if current:
                    if mark <= 0:
                        current.clear()
                    elif len(current) > mark:
                        del current[mark:]
            raise

    def mark_dirty(self) -> None:
        self.wrote = True

    def add_after_commit(self, callback: Any) -> None:
        self.callbacks.append(callback)

    def _discard_callbacks(self) -> None:
        self.callbacks.clear()

    def _run_callbacks(self) -> None:
        callbacks = self.callbacks
        self.callbacks = []
        for callback in callbacks:
            try:
                callback()
            except Exception:  # pragma: no cover - defensive
                logger.exception("event batch after-commit callback failed")

    def finish_round(self) -> bool:
        """Commit the cycle's shared transaction if it wrote, else roll back.

        Returns True when a real COMMIT happened.  The Session may be reused
        for following cascade generations (pending events were published by
        the after_commit listener, so the queue can now be drained again).
        """
        pending = self.db.info.get(_PENDING_EVENTS_KEY)
        if not self.wrote and (self.db.new or self.db.dirty or self.db.deleted):
            self.wrote = True
        should_commit = bool(self.wrote or pending)
        self.wrote = False
        self.rounds += 1
        if not should_commit:
            self.db.rollback()
            self.readonly_rounds += 1
            self._discard_callbacks()
            self.db.expunge_all()
            return False
        started = time.perf_counter()
        try:
            self.db.commit()
        except Exception:
            self.commit_failures += 1
            self.ms["commit_failed"] += (time.perf_counter() - started) * 1000.0
            self._discard_callbacks()
            try:
                self.db.rollback()
            except Exception:  # pragma: no cover - defensive
                logger.exception("event batch rollback after failed commit failed")
            raise
        self.commits += 1
        self.ms["commit"] += (time.perf_counter() - started) * 1000.0
        # A fresh round must not see ORM instances mutated/loaded in the
        # previous round (the old code had a brand-new Session per scope).
        self.db.expunge_all()
        self._run_callbacks()
        return True

    def abort(self) -> None:
        """Roll back an unfinished round (unexpected dispatch error/shutdown)."""
        try:
            self.db.rollback()
        except Exception:  # pragma: no cover - defensive
            logger.exception("event batch abort rollback failed")
        finally:
            self._discard_callbacks()
            self.wrote = False

    def close(self) -> None:
        self.closed = True
        try:
            self.db.close()
        except Exception:  # pragma: no cover - defensive
            logger.exception("event batch session close failed")

    def snapshot(self) -> dict[str, Any]:
        return {
            "rounds": self.rounds,
            "commits": self.commits,
            "commit_failures": self.commit_failures,
            "readonly_rounds": self.readonly_rounds,
            "savepoints": self.savepoints,
            "rollback_savepoints": self.rollback_savepoints,
            "scope_calls": self.scope_calls,
            "scope_ms": dict(self.scope_ms) if self.profile else {},
            "ms": dict(self.ms),
        }


def register_after_batch_commit(callback: Any) -> bool:
    """Defer an external side effect (e.g. delivery wake-up) to the real commit.

    Returns False when no batch scope is active, so the caller runs the
    callback immediately exactly as before.
    """
    scope = _BATCH_SCOPE.get()
    if scope is None or scope.closed:
        return False
    scope.add_after_commit(callback)
    return True


@contextmanager
def event_batch_scope(label: str = "event_bus") -> Iterator[EventBatchScope]:
    scope = EventBatchScope(label=label)
    token = _BATCH_SCOPE.set(scope)
    try:
        yield scope
    finally:
        try:
            _BATCH_SCOPE.reset(token)
        finally:
            scope.close()


@sa_event.listens_for(Session, "before_flush")
def _mark_batch_scope_wrote(session: Session, flush_context: Any, instances: Any) -> None:
    scope = _BATCH_SCOPE.get()
    if scope is not None and session is scope.db and not scope.closed:
        if session.new or session.dirty or session.deleted:
            scope.mark_dirty()


@sa_event.listens_for(Engine, "after_cursor_execute")
def _mark_batch_scope_dml_wrote(
    conn: Any,
    cursor: Any,
    statement: str,
    parameters: Any,
    context: Any,
    executemany: bool,
) -> None:
    """Mark a shared EventBatchScope transaction dirty for Core DML too.

    r15 only watched ``before_flush``.  Set-based Core statements (notably
    ``merge_jsonb_columns`` / ``persist_app_annotations`` updating ``flows.meta``)
    never reach the ORM unit-of-work flush hook, so a deferred detection commit
    could be mistaken for a read-only round and rolled back.  Observe executed
    statements on the Session's own connection: successful INSERT/UPDATE/DELETE
    (including ORM-emitted DML, Core constructs and textual DML) and DDL mark
    the round dirty; SELECT and other read statements never do.
    """
    scope = _BATCH_SCOPE.get()
    if scope is None or scope.closed or scope.wrote:
        return
    writes = (
        getattr(context, "isinsert", False)
        or getattr(context, "isupdate", False)
        or getattr(context, "isdelete", False)
        or getattr(context, "isddl", False)
    )
    if not writes:
        # Core text("UPDATE ...") has none of the compiled DML flags.  Match a
        # leading write keyword only; false positives here could only turn a
        # read into a harmless empty commit, while false negatives lose writes.
        head = (statement or "").lstrip().upper()
        writes = head.startswith((
            "INSERT ", "UPDATE ", "DELETE ", "MERGE ", "TRUNCATE ", "COPY ",
            "ALTER ", "CREATE ", "DROP ", "GRANT ", "REVOKE ", "COMMENT ",
        ))
    if not writes:
        return
    try:
        session = scope.db
        if session.in_transaction() and conn is session.connection():
            scope.mark_dirty()
    except Exception:  # pragma: no cover - defensive during teardown
        logger.debug("could not attribute event-batch DML statement", exc_info=True)


# Retryable PostgreSQL transaction failures (t31 replaces SQLite lock text).
_RETRYABLE_SQLSTATES = {
    "40001",  # serialization_failure
    "40P01",  # deadlock_detected
    "55P03",  # lock_not_available (lock_timeout / NOWAIT)
}


def is_locked_error(exc: BaseException) -> bool:
    """True when *exc* is a transient PostgreSQL contention/deadlock error."""
    from sqlalchemy.exc import DBAPIError, OperationalError

    orig = getattr(exc, "orig", None)
    sqlstate = getattr(orig, "sqlstate", None) or getattr(orig, "pgcode", None)
    if sqlstate in _RETRYABLE_SQLSTATES:
        return True
    if not isinstance(exc, (DBAPIError, OperationalError)):
        return False
    text = str(orig if orig is not None else exc).lower()
    return (
        "deadlock detected" in text
        or "could not serialize access" in text
        or "canceling statement due to lock timeout" in text
        or "lock timeout" in text
        or "could not obtain lock" in text
    )


def merge_jsonb_columns(
    db: Session,
    model: Any,
    pk: int,
    patch: dict[str, Any],
    column: str = "meta",
    *,
    time_column: Any = None,
    time_value: Any = None,
) -> int:
    """Atomically merge top-level JSON keys into one row (JSONB concat).

    SQLite used json_set for this (t6).  PostgreSQL's json column has no
    equality/merge operator, so the statement casts to JSONB, merges with the
    JSONB concatenation operator and casts back.  The database evaluates it
    against the latest committed row while holding the row write lock, so
    concurrent writers cannot drop each other's keys.  Returns the affected
    row count (0 when the row vanished).
    """
    from sqlalchemy import cast, literal, update
    from sqlalchemy.dialects.postgresql import JSONB
    from sqlalchemy.types import JSON

    target = getattr(model, column)
    payload = json.dumps(patch, ensure_ascii=False, separators=(",", ":"))
    merged = cast(cast(target, JSONB).op("||")(cast(literal(payload), JSONB)), JSON)
    conditions = [model.id == pk]
    # TimescaleDB hypertables: constrain the partition time column so the
    # planner can exclude compressed/older chunks.  Without this a single-row
    # UPDATE still has to decompress a compressed chunk and can fail with
    # "tuple decompression limit exceeded".
    if time_column is not None and time_value is not None:
        conditions.append(time_column == time_value)
    stmt = (
        update(model)
        .where(*conditions)
        .values({column: merged})
        .execution_options(synchronize_session=False)
    )
    return int(db.execute(stmt).rowcount or 0)


# Perf indexes declared on models (t3). Existing databases get them via
# CREATE INDEX IF NOT EXISTS at startup; new databases get them from create_all.
# t21: these four CaptureTask values accumulate for the lifetime of a running
# capture task.  INTEGER overflows after 2 GiB and rolled back the entire
# capture flush transaction, so legacy databases must be widened in place.
_CAPTURE_TASK_COUNTER_COLUMNS = (
    "packets_captured", "bytes_captured", "flows_parsed", "alerts_generated",
)
_CAPTURE_TASK_COUNTER_LOCK_TIMEOUT_MS = 5000

_PERF_INDEXES: dict[str, tuple[str, ...]] = {
    "alerts": (
        "ix_alerts_first_seen",
        "ix_alerts_first_seen_id",
        "ix_alerts_last_seen_id",
        "ix_alerts_updated_at",
        "ix_alerts_status_severity",
        "ix_alerts_probe_created_at",
    ),
    "incidents": (
        "ix_incidents_updated_at",
        "ix_incidents_first_seen",
        "ix_incidents_last_seen_id",
        "ix_incidents_open_group_key",
    ),
    "attack_chains": ("ix_attack_chains_generated_at", "ix_attack_chains_updated_at"),
    "recovered_files": (
        "ix_recovered_files_first_seen", "ix_recovered_files_first_seen_id",
        "ix_recovered_files_probe_created_at",
    ),
    "iocs": ("ix_iocs_updated_at", "ix_iocs_last_seen_id"),
    "assets": ("ix_assets_updated_at",),
    "flows": (
        "ix_flows_start_time_id", "ix_flows_geo_cover", "ix_flows_topology_cover",
        "ix_flows_traffic_cover", "ix_flows_probe_created_at",
    ),
    "dns_records": ("ix_dns_records_query_time_id", "ix_dns_records_probe_created_at"),
    "tls_sessions": ("ix_tls_sessions_handshake_time_id", "ix_tls_sessions_probe_created_at"),
    "log_entries": ("ix_log_entries_event_time_id", "ix_log_entries_probe_created_at"),
    "ingest_batches": ("ix_ingest_batches_received_at",),
    "broadcasts": ("ix_broadcasts_status_expires",),
}


def _ensure_perf_indexes(insp, table_names: set[str], bind=None) -> None:
    """Create perf indexes missing from databases made by older versions.

    Each index is attempted independently: a lock timeout or odd catalog state
    on one table must not stop the remaining indexes (on the real host the old
    all-or-nothing loop silently left alerts/incidents without their window
    indexes).  Index creation is best-effort and retried on the next startup.
    """
    from app.models import Base

    bind = bind or engine
    for table_name, index_names in _PERF_INDEXES.items():
        if table_name not in table_names:
            continue
        table = Base.metadata.tables.get(table_name)
        if table is None:
            continue
        try:
            existing = {ix["name"] for ix in insp.get_indexes(table_name)}
        except Exception:
            logger.warning("schema migration: could not inspect indexes on %s", table_name, exc_info=True)
            existing = set()
        for ix_name in index_names:
            if ix_name in existing:
                continue
            ix = next((i for i in table.indexes if i.name == ix_name), None)
            if ix is None:
                continue
            try:
                # Bound the wait for a table lock so a busy production startup
                # never hangs indefinitely; the next startup retries.
                with bind.begin() as conn:
                    conn.exec_driver_sql("SET LOCAL lock_timeout = '8000ms'")
                    ix.create(bind=conn, checkfirst=True)
                logger.info("schema migration: created index %s", ix_name)
            except Exception:
                logger.warning(
                    "schema migration: index %s on %s deferred (will retry on next startup)",
                    ix_name, table_name, exc_info=True,
                )


def _ensure_schema_compat() -> None:
    """Best-effort additive migration for databases created by older versions.

    PostgreSQL only: adds nullable/defaulted columns, new tables and indexes.
    Never drops data.
    """
    from sqlalchemy import BigInteger, Integer, inspect, text

    try:
        insp = inspect(engine)
        table_names = set(insp.get_table_names())
        if "users" in table_names:
            cols = {c["name"] for c in insp.get_columns("users")}
            additions = {
                "token_version": "INTEGER NOT NULL DEFAULT 0",
                "totp_secret": "TEXT",
                "totp_enabled": "BOOLEAN NOT NULL DEFAULT FALSE",
                "totp_confirmed_at": "TIMESTAMP WITH TIME ZONE",
                "totp_recovery_hashes": "JSON",
                "totp_last_used_step": "INTEGER",
            }
            missing = [name for name in additions if name not in cols]
            if missing:
                with engine.begin() as conn:
                    for name in missing:
                        conn.execute(text(
                            f"ALTER TABLE users ADD COLUMN {name} {additions[name]}"
                        ))
                        logger.info("schema migration: added users.%s", name)
        if "capture_tasks" in table_names:
            task_columns = insp.get_columns("capture_tasks")
            task_cols = {c["name"] for c in task_columns}
            task_types = {c["name"]: c["type"] for c in task_columns}
            if "restart_policy" not in task_cols:
                with engine.begin() as conn:
                    conn.execute(text(
                        "ALTER TABLE capture_tasks ADD COLUMN restart_policy VARCHAR(16) NOT NULL DEFAULT 'none'"
                    ))
                    # Legacy rows that were genuinely running live capture when
                    # the old service stopped are the only ones eligible for
                    # boot restore; paused/failed/pending/stopped stay as-is.
                    conn.execute(text(
                        "UPDATE capture_tasks SET restart_policy = 'on_boot' "
                        "WHERE mode = 'live' AND status = 'running' "
                        "AND is_simulated = FALSE"
                    ))
                logger.info("schema migration: added capture_tasks.restart_policy")
            # Legacy databases were created with INTEGER (int4) for all four
            # counters.  Widen only those still narrow, in one short transaction
            # and all-or-nothing.  lock_timeout bounds the ACCESS EXCLUSIVE wait
            # so a busy legacy database is retried on the next startup instead of
            # blocking startup indefinitely.  The table holds one capture task in
            # the production topology, so the rewrite is tiny.  Fresh databases
            # already get BIGINT from CaptureTask's model and skip this branch.
            narrow_counters = [
                name for name in _CAPTURE_TASK_COUNTER_COLUMNS
                if isinstance(task_types.get(name), Integer)
                and not isinstance(task_types.get(name), BigInteger)
            ]
            if narrow_counters:
                try:
                    lock_ms = max(1, int(_CAPTURE_TASK_COUNTER_LOCK_TIMEOUT_MS))
                    clauses = ", ".join(
                        f"ALTER COLUMN {name} TYPE BIGINT" for name in narrow_counters
                    )
                    with engine.begin() as conn:
                        conn.exec_driver_sql(
                            f"SET LOCAL lock_timeout = '{lock_ms}ms'"
                        )
                        conn.exec_driver_sql(
                            f"ALTER TABLE capture_tasks {clauses}"
                        )
                    logger.info(
                        "schema migration: widened capture_tasks counters to BIGINT: %s",
                        ", ".join(narrow_counters),
                    )
                except Exception:
                    # Best effort: leave the legacy types intact and let other
                    # additive migrations proceed; a later startup retries.
                    logger.exception(
                        "schema migration: capture_tasks counter widening skipped"
                    )
        if "flows" in table_names:
            flow_cols = {c["name"] for c in insp.get_columns("flows")}
            flow_additions = {
                "src_mac": "VARCHAR(17)",
                "dst_mac": "VARCHAR(17)",
            }
            missing_flow = [name for name in flow_additions if name not in flow_cols]
            if missing_flow:
                with engine.begin() as conn:
                    for name in missing_flow:
                        conn.execute(text(
                            f"ALTER TABLE flows ADD COLUMN {name} {flow_additions[name]}"
                        ))
                        logger.info("schema migration: added flows.%s", name)
        if "tls_sessions" in table_names:
            tls_cols = {c["name"] for c in insp.get_columns("tls_sessions")}
            tls_additions = {
                "decrypt_status": "VARCHAR(32) NOT NULL DEFAULT 'not_attempted'",
                "decrypted_protocol": "VARCHAR(16)",
                "decrypt_error": "VARCHAR(128)",
            }
            missing_tls = [name for name in tls_additions if name not in tls_cols]
            if missing_tls:
                with engine.begin() as conn:
                    for name in missing_tls:
                        conn.execute(text(
                            f"ALTER TABLE tls_sessions ADD COLUMN {name} {tls_additions[name]}"
                        ))
                        logger.info("schema migration: added tls_sessions.%s", name)
        if "tls_session_keys" not in table_names:
            from app.models import Base

            Base.metadata.tables["tls_session_keys"].create(bind=engine, checkfirst=True)
            logger.info("schema migration: created table tls_session_keys")
        if "ioc_sources" not in table_names:
            from app.models import Base

            Base.metadata.tables["ioc_sources"].create(bind=engine, checkfirst=True)
            logger.info("schema migration: created table ioc_sources")
        if "app_signatures" not in table_names:
            from app.models import Base

            Base.metadata.tables["app_signatures"].create(bind=engine, checkfirst=True)
            logger.info("schema migration: created table app_signatures")
        _ensure_perf_indexes(insp, table_names, bind=engine)
    except Exception:  # pragma: no cover - never block startup on migration probe
        logger.exception("schema compatibility check failed")


def init_db() -> None:
    """Create tables and seed default settings and the initial admin user."""
    from app import models  # noqa: F401  (register all mappers)
    from app.models import Base
    from .bootstrap import ensure_default_admin
    from .settings_service import ensure_defaults

    Base.metadata.create_all(bind=engine)
    _ensure_schema_compat()
    # t32: CREATE EXTENSION + create_hypertable run after create_all so they
    # also convert tables of an existing deployment (migrate_data => TRUE).
    # Disabled explicitly with NDR_TSDB_ENABLED=0; enabled failures are fatal.
    from .tsdb import ensure_tsdb

    ensure_tsdb(engine)
    with session_scope() as db:
        ensure_defaults(db)
        ensure_default_admin(db)


_SCHEMA_READY = False


def _truncate_sql() -> str:
    from app.models import Base

    tables = ", ".join(f'"{table.name}"' for table in Base.metadata.sorted_tables)
    return f"TRUNCATE TABLE {tables} RESTART IDENTITY CASCADE"


def reset_db() -> None:
    """Empty every table and reseed defaults (tests / demo reset only).

    PostgreSQL TRUNCATE ... RESTART IDENTITY CASCADE replaces the old
    drop_all/create_all cycle: one statement, keeps schema and indexes, and
    resets identity sequences so per-test ids stay deterministic.
    """
    global _SCHEMA_READY
    from app import models  # noqa: F401
    from app.models import Base
    from .bootstrap import ensure_default_admin
    from .settings_service import ensure_defaults

    if not _SCHEMA_READY:
        Base.metadata.create_all(bind=engine)
        _ensure_schema_compat()
        _SCHEMA_READY = True
    sql = _truncate_sql()
    for attempt in range(3):
        try:
            with engine.begin() as conn:
                conn.exec_driver_sql("SET LOCAL lock_timeout = '15000ms'")
                conn.exec_driver_sql(sql)
            break
        except Exception as exc:  # noqa: BLE001
            if attempt >= 2 or not is_locked_error(exc):
                raise
            logger.warning("reset_db truncate hit contention (attempt %s/3): %s", attempt + 1, exc)
    with session_scope() as db:
        ensure_defaults(db)
        ensure_default_admin(db)
    # Probe caches in /system/info (upgrade availability, raw capture) are
    # process-wide; a test that monkeypatches those probes expects a fresh
    # read after reset_db().
    try:
        from app.domains.system import info as _system_info

        _system_info.clear_probe_cache()
    except Exception:
        pass


def dispose_engine() -> None:
    engine.dispose()
