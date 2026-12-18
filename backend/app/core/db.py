"""Database engine, session management and bootstrap helpers.

Default is SQLite (WAL mode) under NDR_DATA_DIR; DATABASE_URL can point to
PostgreSQL (psycopg driver) without code changes.
"""
from __future__ import annotations

import logging
import os
from contextlib import contextmanager
from typing import Iterator

from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from .config import settings

logger = logging.getLogger("ndr.db")


def _make_engine(url: str):
    is_sqlite = url.startswith("sqlite")
    kwargs: dict = {"pool_pre_ping": True, "future": True}
    is_memory = False
    if is_sqlite:
        is_memory = ":memory:" in url or url in ("sqlite://", "sqlite:///:memory:")
        kwargs["connect_args"] = {"check_same_thread": False, "timeout": 30}
        if is_memory:
            kwargs["poolclass"] = StaticPool
        else:
            # Under concurrent dashboard polling, a larger pool lets sync
            # endpoints overlap SQLite WAL reads instead of queueing on the
            # default 5-connection pool.
            kwargs["pool_size"] = max(2, int(os.environ.get("NDR_DB_POOL_SIZE", "16") or 16))
            kwargs["max_overflow"] = max(0, int(os.environ.get("NDR_DB_MAX_OVERFLOW", "16") or 16))
            kwargs["pool_timeout"] = 30
            kwargs["pool_recycle"] = 1800
    else:
        kwargs["pool_size"] = max(2, int(os.environ.get("NDR_DB_POOL_SIZE", "16") or 16))
        kwargs["max_overflow"] = max(0, int(os.environ.get("NDR_DB_MAX_OVERFLOW", "16") or 16))
        kwargs["pool_timeout"] = 30
        kwargs["pool_recycle"] = 1800
    eng = create_engine(url, **kwargs)
    if is_sqlite:

        @event.listens_for(eng, "connect")
        def _set_sqlite_pragma(dbapi_conn, _record):  # pragma: no cover - driver hook
            cursor = dbapi_conn.cursor()
            try:
                cursor.execute("PRAGMA foreign_keys=ON")
                cursor.execute("PRAGMA busy_timeout=30000")
                if not is_memory:
                    cursor.execute("PRAGMA journal_mode=WAL")
                    cursor.execute("PRAGMA synchronous=NORMAL")
            finally:
                cursor.close()

    return eng


engine = _make_engine(settings.database_url or "sqlite://")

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
    db = SessionLocal()
    try:
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def is_locked_error(exc: BaseException) -> bool:
    """True when *exc* is SQLite lock contention (database is locked / busy)."""
    from sqlalchemy.exc import OperationalError

    if not isinstance(exc, OperationalError):
        return False
    text = str(getattr(exc, "orig", exc)).lower()
    return "locked" in text or "busy" in text


# Perf indexes declared on models (t3). Existing databases get them via
# CREATE INDEX IF NOT EXISTS at startup; new databases get them from create_all.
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
}


def _ensure_perf_indexes(insp, table_names: set[str], bind=None) -> None:
    """Create perf indexes missing from databases made by older versions."""
    from app.models import Base

    bind = bind or engine
    for table_name, index_names in _PERF_INDEXES.items():
        if table_name not in table_names:
            continue
        table = Base.metadata.tables.get(table_name)
        if table is None:
            continue
        existing = {ix["name"] for ix in insp.get_indexes(table_name)}
        for ix_name in index_names:
            if ix_name in existing:
                continue
            ix = next((i for i in table.indexes if i.name == ix_name), None)
            if ix is None:
                continue
            ix.create(bind=bind, checkfirst=True)
            logger.info("schema migration: created index %s", ix_name)


def _ensure_schema_compat() -> None:
    """Best-effort additive migration for databases created by older versions.

    Only adds nullable/defaulted columns or new tables; never drops data.
    """
    from sqlalchemy import inspect, text

    try:
        insp = inspect(engine)
        table_names = set(insp.get_table_names())
        is_postgres = engine.dialect.name == "postgresql"
        bool_false = "FALSE" if is_postgres else "0"
        timestamp_sql = "TIMESTAMP WITH TIME ZONE" if is_postgres else "DATETIME"
        if "users" in table_names:
            cols = {c["name"] for c in insp.get_columns("users")}
            additions = {
                "token_version": "INTEGER NOT NULL DEFAULT 0",
                "totp_secret": "TEXT",
                "totp_enabled": f"BOOLEAN NOT NULL DEFAULT {bool_false}",
                "totp_confirmed_at": timestamp_sql,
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
            task_cols = {c["name"] for c in insp.get_columns("capture_tasks")}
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
                        f"AND is_simulated = {bool_false}"
                    ))
                logger.info("schema migration: added capture_tasks.restart_policy")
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
    with session_scope() as db:
        ensure_defaults(db)
        ensure_default_admin(db)


def reset_db() -> None:
    """Drop and recreate every table (tests / demo reset only)."""
    from app import models  # noqa: F401
    from app.models import Base

    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    with session_scope() as db:
        from .bootstrap import ensure_default_admin
        from .settings_service import ensure_defaults

        ensure_defaults(db)
        ensure_default_admin(db)


def dispose_engine() -> None:
    engine.dispose()
