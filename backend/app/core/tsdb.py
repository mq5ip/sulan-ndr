"""TimescaleDB integration for the large telemetry tables (t32).

PostgreSQL remains the only database.  When ``NDR_TSDB_ENABLED`` is on (the
default), ``init_db`` installs the extension and turns four append-heavy tables
into hypertables.  Startup fails fast with an actionable RuntimeError when the
extension cannot be provisioned; plain-PG installs must opt out explicitly.

Design notes:
* ``flows(start_time)``, ``dns_records(query_time)``, ``tls_sessions(created_at)``
  and ``log_entries(event_time)`` are partitioned by their non-null time column.
  TLS uses ingestion time (created_at) because handshake_time is nullable.
* TimescaleDB requires every unique index to include the partition column.  The
  single-column primary-key *constraints* are therefore dropped from the four
  tables, as are all foreign keys that touch them.  The SQLAlchemy model keeps
  its ``id`` primary key metadata, so ORM identity and ``db.get(Flow, id)`` keep
  working; the serial default is left intact.  Referential integrity for these
  four tables is application-enforced (e.g. log source deletion already removes
  its entries first).  Non-unique id/time indexes provide fast id lookup.
* Compression policies only touch chunks older than the configured threshold.
  Retention is opt-in (0 disables it).  Policy thresholds of 0 remove an existing
  policy so the automatic action is disabled.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any

from sqlalchemy import bindparam, text

from .config import settings

logger = logging.getLogger("ndr.tsdb")


@dataclass(frozen=True)
class HypertableSpec:
    table: str
    partition_column: str
    segment_by: tuple[str, ...]
    order_by: tuple[str, ...]
    id_index: str
    extra_time_index: str | None = None


# Low-cardinality segment keys keep compression batches bounded; order_by starts
# with the partition time (plus id as tie-breaker).
TSDB_TABLES: tuple[HypertableSpec, ...] = (
    HypertableSpec(
        "flows", "start_time", ("protocol", "direction"),
        ("start_time DESC", "id DESC"), "ix_tsdb_flows_id_start_time",
    ),
    HypertableSpec(
        "dns_records", "query_time", ("query_type", "response_code"),
        ("query_time DESC", "id DESC"), "ix_tsdb_dns_records_id_query_time",
    ),
    HypertableSpec(
        "tls_sessions", "created_at", ("tls_version",),
        ("created_at DESC", "id DESC"), "ix_tsdb_tls_sessions_id_created_at",
        "ix_tsdb_tls_sessions_created_at_id",
    ),
    HypertableSpec(
        "log_entries", "event_time", ("severity", "log_type"),
        ("event_time DESC", "id DESC"), "ix_tsdb_log_entries_id_event_time",
    ),
)
TSDB_TABLE_NAMES: tuple[str, ...] = tuple(spec.table for spec in TSDB_TABLES)
_SPECS_BY_NAME = {spec.table: spec for spec in TSDB_TABLES}

CREATE_EXTENSION_SQL = "CREATE EXTENSION IF NOT EXISTS timescaledb"


def _ident(value: str) -> str:
    """Quote a PostgreSQL identifier from our fixed spec catalog."""
    return '"' + str(value).replace('"', '""') + '"'


def _qualified(table: str, schema: str | None = None) -> str:
    return f"{_ident(schema)}.{_ident(table)}" if schema else _ident(table)


def _days(days: int) -> str:
    """Build an interval literal from a validated integer (never raw user text)."""
    return f"INTERVAL '{int(days)} days'"


def create_hypertable_sql(spec: HypertableSpec, chunk_days: int) -> str:
    return (
        "SELECT create_hypertable(CAST(:relation AS regclass), "
        "CAST(:time_column AS name), "
        f"chunk_time_interval => {_days(chunk_days)}, "
        "if_not_exists => TRUE, migrate_data => TRUE)"
    )


def compression_settings_sql(spec: HypertableSpec, schema: str | None = None) -> str:
    relation = _qualified(spec.table, schema)
    segment_by = ", ".join(spec.segment_by)
    order_by = ", ".join(spec.order_by)
    return (
        f"ALTER TABLE {relation} SET (timescaledb.compress, "
        f"timescaledb.compress_segmentby = '{segment_by}', "
        f"timescaledb.compress_orderby = '{order_by}')"
    )


def create_index_statements(spec: HypertableSpec, schema: str | None = None) -> list[str]:
    """Non-unique lookup indexes replacing the dropped primary-key index."""
    relation = _qualified(spec.table, schema)
    id_cols = ", ".join(_ident(name) for name in ("id", spec.partition_column))
    statements = [
        f"CREATE INDEX IF NOT EXISTS {_ident(spec.id_index)} ON {relation} ({id_cols})"
    ]
    if spec.extra_time_index:
        time_cols = ", ".join(_ident(name) for name in (spec.partition_column, "id"))
        statements.append(
            f"CREATE INDEX IF NOT EXISTS {_ident(spec.extra_time_index)} ON {relation} ({time_cols})"
        )
    return statements


def policy_statements(
    spec: HypertableSpec, compress_after_days: int, retention_days: int
) -> list[str]:
    """Idempotent compression/retention policy statements; 0 removes the policy."""
    rel = "CAST(:relation AS regclass)"
    compress_days = int(compress_after_days)
    retain_days = int(retention_days)
    if compress_days > 0:
        compress = (
            f"SELECT add_compression_policy({rel}, "
            f"compress_after => {_days(compress_days)}, if_not_exists => TRUE)"
        )
    else:
        compress = f"SELECT remove_compression_policy({rel}, if_exists => TRUE)"
    if retain_days > 0:
        retention = (
            f"SELECT add_retention_policy({rel}, "
            f"drop_after => {_days(retain_days)}, if_not_exists => TRUE)"
        )
    else:
        retention = f"SELECT remove_retention_policy({rel}, if_exists => TRUE)"
    return [compress, retention]


# Constraints that block TimescaleDB conversion/compression: the four PKs and
# every FK whose owning or referenced table is one of the hypertables.
_CONSTRAINT_SQL = text("""
    SELECT n.nspname AS schema_name, c.relname AS table_name,
           con.conname AS constraint_name, con.contype AS constraint_type
    FROM pg_constraint con
    JOIN pg_class c ON c.oid = con.conrelid
    JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE con.contype IN ('p', 'f')
      AND (con.conrelid = CAST(:relation AS regclass)
           OR (con.contype = 'f' AND con.confrelid = CAST(:relation AS regclass)))
    ORDER BY con.contype, con.conname
""")

_COMPRESSION_ENABLED_SQL = text("""
    SELECT compression_enabled, primary_dimension
    FROM timescaledb_information.hypertables
    WHERE hypertable_name = :table AND hypertable_schema = current_schema()
""")


def _drop_replaced_constraints(conn, spec: HypertableSpec) -> int:
    rows = conn.execute(_CONSTRAINT_SQL, {"relation": spec.table}).mappings().all()
    dropped = 0
    for row in rows:
        relation = _qualified(row["table_name"], row["schema_name"])
        conn.exec_driver_sql(
            f"ALTER TABLE {relation} DROP CONSTRAINT IF EXISTS {_ident(row['constraint_name'])}"
        )
        dropped += 1
        logger.info(
            "TimescaleDB: dropped %s constraint %s on %s",
            "primary-key" if row["constraint_type"] == "p" else "foreign-key",
            row["constraint_name"], relation,
        )
    return dropped


def _engine():
    from .db import engine

    return engine


def ensure_tsdb(bind=None, *, settings_obj: Any = None) -> bool:
    """Install TimescaleDB and convert the four telemetry tables (idempotent).

    Returns True when the TSDB setup ran, False when explicitly disabled.  Any
    failure while enabled is raised as RuntimeError so startup fails fast; a
    silent fallback to plain tables would misrepresent the configured topology.
    """
    cfg = settings_obj or settings
    if not bool(cfg.tsdb_enabled):
        logger.info("TimescaleDB disabled by configuration (NDR_TSDB_ENABLED=0)")
        return False
    target = bind if bind is not None else _engine()
    chunk_days = int(cfg.tsdb_chunk_days)
    compress_days = int(cfg.tsdb_compress_after_days)
    retain_days = int(cfg.tsdb_retention_days)
    try:
        with target.begin() as conn:
            conn.exec_driver_sql(CREATE_EXTENSION_SQL)
            version = conn.execute(text(
                "SELECT extversion FROM pg_extension WHERE extname = 'timescaledb'"
            )).scalar_one_or_none()
            if not version:
                raise RuntimeError("timescaledb extension did not register")
            for spec in TSDB_TABLES:
                _drop_replaced_constraints(conn, spec)
                conn.execute(
                    text(create_hypertable_sql(spec, chunk_days)),
                    {"relation": spec.table, "time_column": spec.partition_column},
                )
                for statement in create_index_statements(spec):
                    conn.exec_driver_sql(statement)
                info = conn.execute(
                    _COMPRESSION_ENABLED_SQL, {"table": spec.table}
                ).mappings().first()
                if info is None:
                    raise RuntimeError(f"hypertable was not created: {spec.table}")
                actual_partition = info.get("primary_dimension")
                if actual_partition and actual_partition != spec.partition_column:
                    raise RuntimeError(
                        f"hypertable {spec.table} is partitioned by {actual_partition}, "
                        f"expected {spec.partition_column}"
                    )
                if compress_days > 0 and not bool(info["compression_enabled"]):
                    conn.exec_driver_sql(compression_settings_sql(spec))
                for statement in policy_statements(spec, compress_days, retain_days):
                    conn.execute(text(statement), {"relation": spec.table})
        logger.info(
            "TimescaleDB ready: version=%s chunk_days=%s compress_after_days=%s retention_days=%s",
            version, chunk_days, compress_days, retain_days,
        )
        return True
    except Exception as exc:
        # Keep credentials/DSN out of logs and HTTP responses; the original
        # exception is chained for operators diagnosing startup in the console.
        logger.error("TimescaleDB initialization failed: %s", type(exc).__name__)
        raise RuntimeError(
            "TimescaleDB initialization failed (t32). PostgreSQL must provide the "
            "timescaledb extension (shared_preload_libraries=timescaledb); for a "
            "plain PostgreSQL test/development database set NDR_TSDB_ENABLED=0."
        ) from exc


_EXT_STATUS_SQL = text("""
    SELECT (SELECT extversion FROM pg_extension WHERE extname = 'timescaledb') AS installed_version,
           (SELECT default_version FROM pg_available_extensions WHERE name = 'timescaledb') AS available_version
""")
_HYPERTABLES_SQL = text("""
    SELECT hypertable_name, num_chunks, compression_enabled, primary_dimension
    FROM timescaledb_information.hypertables
    WHERE hypertable_name IN :names
""").bindparams(bindparam("names", expanding=True))
_JOBS_SQL = text("""
    SELECT job_id, proc_name, hypertable_name, scheduled
    FROM timescaledb_information.jobs
    WHERE proc_name IN ('policy_compression', 'policy_retention')
      AND hypertable_name IN :names
    ORDER BY job_id
""").bindparams(bindparam("names", expanding=True))


def _empty_status(cfg: Any) -> dict[str, Any]:
    enabled = bool(cfg.tsdb_enabled)
    return {
        "enabled": enabled,
        "ready": False,
        "status": "disabled" if not enabled else "error",
        "extension_available": False,
        "extension_installable": False,
        "version": None,
        "available_version": None,
        "chunk_days": int(cfg.tsdb_chunk_days),
        "compress_after_days": int(cfg.tsdb_compress_after_days),
        "retention_days": int(cfg.tsdb_retention_days),
        "hypertables": [],
        "policies": {"compression": [], "retention": []},
        "error": None,
    }


def _populate_status(conn, result: dict[str, Any]) -> dict[str, Any]:
    ext = conn.execute(_EXT_STATUS_SQL).mappings().one()
    installed = ext["installed_version"]
    available = ext["available_version"]
    result["version"] = installed
    result["available_version"] = available
    result["extension_available"] = bool(installed)
    result["extension_installable"] = bool(available or installed)
    if not result["enabled"]:
        return result
    if not installed:
        result["error"] = "extension_not_installed"
        return result

    names = list(TSDB_TABLE_NAMES)
    rows = {row["hypertable_name"]: row for row in conn.execute(_HYPERTABLES_SQL, {"names": names}).mappings()}
    hypertables: list[dict[str, Any]] = []
    all_installed = True
    for spec in TSDB_TABLES:
        row = rows.get(spec.table)
        is_installed = row is not None
        all_installed = all_installed and is_installed
        hypertables.append({
            "name": spec.table,
            "partition_column": row["primary_dimension"] if is_installed else spec.partition_column,
            "installed": is_installed,
            "num_chunks": int(row["num_chunks"] or 0) if is_installed else 0,
            "compression_enabled": bool(row["compression_enabled"]) if is_installed else False,
        })
    policies: dict[str, list[dict[str, Any]]] = {"compression": [], "retention": []}
    for row in conn.execute(_JOBS_SQL, {"names": names}).mappings():
        kind = "compression" if row["proc_name"] == "policy_compression" else "retention"
        policies[kind].append({
            "table": row["hypertable_name"],
            "job_id": int(row["job_id"]),
            "scheduled": bool(row["scheduled"]),
        })
    result["hypertables"] = hypertables
    result["policies"] = policies
    if all_installed:
        result["ready"] = True
        result["status"] = "ok"
    else:
        result["status"] = "degraded"
        result["error"] = "hypertables_missing"
    return result


def tsdb_status(db=None, *, settings_obj: Any = None) -> dict[str, Any]:
    """Return a JSON-safe, non-throwing profile of TimescaleDB readiness."""
    cfg = settings_obj or settings
    result = _empty_status(cfg)
    try:
        if db is not None:
            return _populate_status(db, result)
        with _engine().connect() as conn:
            return _populate_status(conn, result)
    except Exception as exc:  # health must degrade structurally, never 500
        logger.debug("TimescaleDB status probe failed: %s", type(exc).__name__)
        result["error"] = "database_unavailable"
        result["status"] = "error" if result["enabled"] else "disabled"
        return result


def hypertable_specs() -> tuple[HypertableSpec, ...]:
    """Public read-only catalog used by documentation/tests."""
    return TSDB_TABLES
