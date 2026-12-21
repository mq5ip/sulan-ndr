"""TimescaleDB configuration, DDL contract and truthful status tests (t32).

The local test PostgreSQL intentionally has no timescaledb extension, so these
tests validate configuration, generated SQL and orchestration through a stateful
fake connection.  Real-PostgreSQL endpoint tests cover the disabled profile.
"""
from __future__ import annotations

from contextlib import contextmanager
from types import SimpleNamespace

import pytest
from pydantic import ValidationError

from app.core import tsdb
from app.core.config import Settings

_TSDB_ENV = (
    "NDR_TSDB_ENABLED",
    "NDR_TSDB_CHUNK_DAYS",
    "NDR_TSDB_COMPRESS_AFTER_DAYS",
    "NDR_TSDB_RETENTION_DAYS",
)


@pytest.fixture(autouse=True)
def _clean_tsdb_env(monkeypatch):
    for name in _TSDB_ENV:
        monkeypatch.delenv(name, raising=False)


def _settings(tmp_path, **overrides):
    values = {"NDR_DATA_DIR": str(tmp_path), "NDR_SECRET_KEY": "t" * 40}
    values.update(overrides)
    return Settings(_env_file=None, **values)


def _cfg(**overrides):
    values = {
        "tsdb_enabled": True,
        "tsdb_chunk_days": 1,
        "tsdb_compress_after_days": 7,
        "tsdb_retention_days": 0,
    }
    values.update(overrides)
    return SimpleNamespace(**values)


class _FakeExtensionUnavailable(Exception):
    pass


class _Mappings:
    def __init__(self, rows):
        self._rows = [dict(row) for row in rows]

    def all(self):
        return list(self._rows)

    def first(self):
        return self._rows[0] if self._rows else None

    def one(self):
        assert len(self._rows) == 1, self._rows
        return self._rows[0]

    def __iter__(self):
        return iter(self._rows)


class _Result:
    def __init__(self, *, scalar=None, rows=()):
        self._scalar = scalar
        self._rows = list(rows)

    def scalar_one_or_none(self):
        return self._scalar

    def mappings(self):
        return _Mappings(self._rows)


class _FakeEngine:
    """Small stateful stand-in for an Engine/Connection + Timescale catalog."""

    def __init__(self, *, installed_version="2.17.2", fail_create=None):
        self.installed_version = installed_version
        self.fail_create = fail_create
        self.calls = []
        self.hypertables = {}
        self.constraints = {
            "flows": [
                {"schema_name": "public", "table_name": "flows", "constraint_name": "flows_pkey", "constraint_type": "p"},
                {"schema_name": "public", "table_name": "dns_records", "constraint_name": "dns_records_flow_id_fkey", "constraint_type": "f"},
                {"schema_name": "public", "table_name": "tls_sessions", "constraint_name": "tls_sessions_flow_id_fkey", "constraint_type": "f"},
                {"schema_name": "public", "table_name": "recovered_files", "constraint_name": "recovered_files_flow_id_fkey", "constraint_type": "f"},
            ],
            "dns_records": [
                {"schema_name": "public", "table_name": "dns_records", "constraint_name": "dns_records_pkey", "constraint_type": "p"},
            ],
            "tls_sessions": [
                {"schema_name": "public", "table_name": "tls_sessions", "constraint_name": "tls_sessions_pkey", "constraint_type": "p"},
            ],
            "log_entries": [
                {"schema_name": "public", "table_name": "log_entries", "constraint_name": "log_entries_pkey", "constraint_type": "p"},
                {"schema_name": "public", "table_name": "log_entries", "constraint_name": "log_entries_source_id_fkey", "constraint_type": "f"},
            ],
        }
        self.in_transaction = False
        self.begin_count = 0

    @contextmanager
    def begin(self):
        self.begin_count += 1
        self.in_transaction = True
        try:
            yield self
        finally:
            self.in_transaction = False

    def exec_driver_sql(self, sql, parameters=None):
        self.calls.append(("driver", sql, parameters))
        assert self.in_transaction, sql
        if sql == tsdb.CREATE_EXTENSION_SQL and self.fail_create is not None:
            raise self.fail_create
        if "timesscaledb" in sql:  # pragma: no cover - guards a typo in the catalog SQL
            raise AssertionError(sql)
        if "timescaledb.compress_segmentby" in sql:
            for name, row in self.hypertables.items():
                if f'"{name}" SET' in sql:
                    row["compression_enabled"] = True
        return _Result()

    def execute(self, statement, params=None):
        sql = str(statement)
        params = dict(params or {})
        self.calls.append(("exec", sql, params))
        assert self.in_transaction, sql
        if sql.strip() == "SELECT extversion FROM pg_extension WHERE extname = 'timescaledb'":
            return _Result(scalar=self.installed_version)
        if "FROM pg_constraint" in sql:
            return _Result(rows=self.constraints.pop(params["relation"], []))
        if "create_hypertable(" in sql:
            table = params["relation"]
            current = self.hypertables.setdefault(
                table, {"primary_dimension": params["time_column"], "compression_enabled": False}
            )
            # if_not_exists => TRUE: an existing hypertable keeps its settings.
            current.setdefault("primary_dimension", params["time_column"])
            return _Result()
        if "compression_enabled, primary_dimension" in sql:
            row = self.hypertables.get(params["table"])
            if row is None:
                return _Result(rows=[])
            return _Result(rows=[{
                "compression_enabled": row["compression_enabled"],
                "primary_dimension": row["primary_dimension"],
            }])
        if "add_compression_policy" in sql or "remove_compression_policy" in sql or "add_retention_policy" in sql or "remove_retention_policy" in sql:
            return _Result()
        raise AssertionError(f"unexpected SQL in fake: {sql}")


class _StatusConnection:
    def __init__(self, *, installed="2.17.2", available="2.17.2", hypers=None, jobs=None, fail=False):
        self.installed = installed
        self.available = available
        self.hypers = list(hypers or [])
        self.jobs = list(jobs or [])
        self.fail = fail
        self.queries = []

    def execute(self, statement, params=None):
        sql = str(statement)
        self.queries.append((sql, dict(params or {})))
        if self.fail:
            raise RuntimeError("connection failed at postgresql://user:super-secret@db.internal/ndr")
        if "installed_version" in sql and "available_version" in sql:
            return _Result(rows=[{"installed_version": self.installed, "available_version": self.available}])
        if "FROM timescaledb_information.hypertables" in sql:
            return _Result(rows=self.hypers)
        if "FROM timescaledb_information.jobs" in sql:
            return _Result(rows=self.jobs)
        raise AssertionError(f"unexpected status SQL: {sql}")


# ---------------------------------------------------------------------------
# settings
# ---------------------------------------------------------------------------
def test_tsdb_settings_defaults(tmp_path):
    cfg = _settings(tmp_path)
    assert cfg.tsdb_enabled is True
    assert cfg.tsdb_chunk_days == 1
    assert cfg.tsdb_compress_after_days == 7
    assert cfg.tsdb_retention_days == 0


def test_tsdb_settings_env_aliases(tmp_path):
    cfg = _settings(
        tmp_path,
        NDR_TSDB_ENABLED="0",
        NDR_TSDB_CHUNK_DAYS="7",
        NDR_TSDB_COMPRESS_AFTER_DAYS="30",
        NDR_TSDB_RETENTION_DAYS="90",
    )
    assert cfg.tsdb_enabled is False
    assert cfg.tsdb_chunk_days == 7
    assert cfg.tsdb_compress_after_days == 30
    assert cfg.tsdb_retention_days == 90


def test_tsdb_settings_boolean_text_and_bounds(tmp_path):
    assert _settings(tmp_path, NDR_TSDB_ENABLED="false").tsdb_enabled is False
    assert _settings(tmp_path, NDR_TSDB_ENABLED="true").tsdb_enabled is True
    for key, value in (
        ("NDR_TSDB_CHUNK_DAYS", "0"),
        ("NDR_TSDB_CHUNK_DAYS", "3651"),
        ("NDR_TSDB_COMPRESS_AFTER_DAYS", "-1"),
        ("NDR_TSDB_COMPRESS_AFTER_DAYS", "3651"),
        ("NDR_TSDB_RETENTION_DAYS", "-1"),
        ("NDR_TSDB_RETENTION_DAYS", "36501"),
    ):
        with pytest.raises(ValidationError):
            _settings(tmp_path, **{key: value})


# ---------------------------------------------------------------------------
# SQL contract
# ---------------------------------------------------------------------------
def _spec(table):
    return next(spec for spec in tsdb.hypertable_specs() if spec.table == table)


def test_timescale_hypertable_catalog_is_exact():
    specs = tsdb.hypertable_specs()
    assert [(s.table, s.partition_column) for s in specs] == [
        ("flows", "start_time"),
        ("dns_records", "query_time"),
        ("tls_sessions", "created_at"),
        ("log_entries", "event_time"),
    ]
    for spec in specs:
        assert spec.segment_by
        assert spec.order_by[0].startswith(spec.partition_column + " DESC")
        assert spec.order_by[-1] == "id DESC"
        if spec.table == "tls_sessions":
            assert spec.extra_time_index == "ix_tsdb_tls_sessions_created_at_id"
        else:
            assert spec.extra_time_index is None


def test_create_hypertable_sql_is_idempotent_and_migrates_data():
    for spec in tsdb.hypertable_specs():
        sql = tsdb.create_hypertable_sql(spec, 7)
        assert "create_hypertable(CAST(:relation AS regclass), CAST(:time_column AS name)" in sql
        assert "chunk_time_interval => INTERVAL '7 days'" in sql
        assert "if_not_exists => TRUE" in sql
        assert "migrate_data => TRUE" in sql


def test_compression_settings_use_partition_time_and_low_cardinality_segments():
    flows = tsdb.compression_settings_sql(_spec("flows"))
    assert flows.startswith('ALTER TABLE "flows" SET (timescaledb.compress, ')
    assert "timescaledb.compress_segmentby = 'protocol, direction'" in flows
    assert "timescaledb.compress_orderby = 'start_time DESC, id DESC'" in flows
    dns = tsdb.compression_settings_sql(_spec("dns_records"))
    assert "timescaledb.compress_segmentby = 'query_type, response_code'" in dns
    assert "timescaledb.compress_orderby = 'query_time DESC, id DESC'" in dns
    tls = tsdb.compression_settings_sql(_spec("tls_sessions"))
    assert "timescaledb.compress_segmentby = 'tls_version'" in tls
    assert "timescaledb.compress_orderby = 'created_at DESC, id DESC'" in tls
    logs = tsdb.compression_settings_sql(_spec("log_entries"), schema="public")
    assert logs.startswith('ALTER TABLE "public"."log_entries" SET')
    assert "timescaledb.compress_segmentby = 'severity, log_type'" in logs
    assert "timescaledb.compress_orderby = 'event_time DESC, id DESC'" in logs


def test_replacement_indexes_are_non_unique_and_include_partition_column():
    names = []
    total = 0
    for spec in tsdb.hypertable_specs():
        statements = tsdb.create_index_statements(spec)
        total += len(statements)
        names.extend(spec.id_index for _ in [0])
        for sql in statements:
            assert sql.startswith("CREATE INDEX IF NOT EXISTS ")
            assert " UNIQUE " not in sql
        primary = statements[0]
        assert spec.id_index in primary
        assert f'({chr(34)}id{chr(34)}, {chr(34)}{spec.partition_column}{chr(34)})' in primary
    assert len(names) == len(set(names)) == 4
    assert total == 5  # four id indexes + TLS created_at/id for partition-time scans
    tls = tsdb.create_index_statements(_spec("tls_sessions"))
    assert any("ix_tsdb_tls_sessions_created_at_id" in s and '("created_at", "id")' in s for s in tls)
    logs = tsdb.create_index_statements(_spec("log_entries"))
    assert any('("id", "event_time")' in s for s in logs)


def test_policy_thresholds_are_idempotent_and_zero_disables():
    spec = _spec("flows")
    statements = tsdb.policy_statements(spec, 7, 0)
    assert len(statements) == 2
    assert "add_compression_policy(CAST(:relation AS regclass)" in statements[0]
    assert "compress_after => INTERVAL '7 days'" in statements[0]
    assert "if_not_exists => TRUE" in statements[0]
    assert statements[1].startswith("SELECT remove_retention_policy(")
    assert "if_exists => TRUE" in statements[1]

    disabled = tsdb.policy_statements(spec, 0, 90)
    assert disabled[0].startswith("SELECT remove_compression_policy(")
    assert "if_exists => TRUE" in disabled[0]
    assert "add_retention_policy(CAST(:relation AS regclass)" in disabled[1]
    assert "drop_after => INTERVAL '90 days'" in disabled[1]
    assert "if_not_exists => TRUE" in disabled[1]

    neither = tsdb.policy_statements(spec, 0, 0)
    assert all("remove_" in s and "if_exists => TRUE" in s for s in neither)


# ---------------------------------------------------------------------------
# orchestration
# ---------------------------------------------------------------------------
def test_ensure_tsdb_disabled_is_a_pure_noop():
    fake = _FakeEngine()
    assert tsdb.ensure_tsdb(fake, settings_obj=_cfg(tsdb_enabled=False)) is False
    assert fake.calls == []
    assert fake.begin_count == 0


def test_ensure_tsdb_runs_full_idempotent_conversion():
    fake = _FakeEngine()
    assert tsdb.ensure_tsdb(fake, settings_obj=_cfg()) is True
    assert fake.in_transaction is False
    drivers = [sql for kind, sql, _params in fake.calls if kind == "driver"]
    assert drivers[0] == tsdb.CREATE_EXTENSION_SQL
    drops = [sql for sql in drivers if "DROP CONSTRAINT IF EXISTS" in sql]
    # three flows-related FKs + four primary keys + the log source FK
    assert len(drops) == 8
    assert any('"flows" DROP CONSTRAINT IF EXISTS "flows_pkey"' in s for s in drops)
    assert any('"dns_records" DROP CONSTRAINT IF EXISTS "dns_records_flow_id_fkey"' in s for s in drops)
    assert any('"tls_sessions" DROP CONSTRAINT IF EXISTS "tls_sessions_flow_id_fkey"' in s for s in drops)
    assert any('"recovered_files" DROP CONSTRAINT IF EXISTS "recovered_files_flow_id_fkey"' in s for s in drops)
    assert any('"log_entries" DROP CONSTRAINT IF EXISTS "log_entries_pkey"' in s for s in drops)
    assert any('"log_entries" DROP CONSTRAINT IF EXISTS "log_entries_source_id_fkey"' in s for s in drops)
    altered = [sql for sql in drivers if "timescaledb.compress_segmentby" in sql]
    assert len(altered) == 4
    indexes = [sql for sql in drivers if sql.startswith("CREATE INDEX IF NOT EXISTS")]
    assert len(indexes) == 5
    assert all(" UNIQUE " not in sql for sql in indexes)

    hypertable_calls = [c for c in fake.calls if c[0] == "exec" and "create_hypertable(" in c[1]]
    assert [(c[2]["relation"], c[2]["time_column"]) for c in hypertable_calls] == [
        (s.table, s.partition_column) for s in tsdb.hypertable_specs()
    ]
    assert all("if_not_exists => TRUE" in c[1] and "migrate_data => TRUE" in c[1] for c in hypertable_calls)
    assert all(c[2]["relation"] in fake.hypertables for c in hypertable_calls)

    added_compression = [c for c in fake.calls if c[0] == "exec" and "add_compression_policy" in c[1]]
    removed_compression = [c for c in fake.calls if c[0] == "exec" and "remove_compression_policy" in c[1]]
    added_retention = [c for c in fake.calls if c[0] == "exec" and "add_retention_policy" in c[1]]
    removed_retention = [c for c in fake.calls if c[0] == "exec" and "remove_retention_policy" in c[1]]
    assert len(added_compression) == 4 and not removed_compression
    assert len(removed_retention) == 4 and not added_retention
    assert all("if_not_exists => TRUE" in c[1] and "INTERVAL '7 days'" in c[1] for c in added_compression)
    assert all("if_exists => TRUE" in c[1] for c in removed_retention)


def test_ensure_tsdb_is_idempotent_on_second_run():
    fake = _FakeEngine()
    cfg = _cfg()
    assert tsdb.ensure_tsdb(fake, settings_obj=cfg) is True
    first_drop_count = sum(1 for k, s, _ in fake.calls if k == "driver" and "DROP CONSTRAINT" in s)
    first_alter_count = sum(1 for k, s, _ in fake.calls if k == "driver" and "compress_segmentby" in s)
    assert first_drop_count == 8 and first_alter_count == 4
    assert all(row["compression_enabled"] for row in fake.hypertables.values())

    assert tsdb.ensure_tsdb(fake, settings_obj=cfg) is True
    second = fake.calls[1 + 0:]  # keep all; counts below are absolute assertions
    total_drops = sum(1 for k, s, _ in fake.calls if k == "driver" and "DROP CONSTRAINT" in s)
    total_alters = sum(1 for k, s, _ in fake.calls if k == "driver" and "compress_segmentby" in s)
    total_creation = sum(1 for k, s, _ in fake.calls if k == "driver" and s == tsdb.CREATE_EXTENSION_SQL)
    assert total_drops == 8
    assert total_drops == first_drop_count
    assert total_alters == 4
    assert total_alters == first_alter_count
    assert total_creation == 2  # IF NOT EXISTS on every startup
    assert second  # non-empty record retained for debugging on failure
    assert fake.begin_count == 2
    # create_hypertable is called again but is a no-op in the database because
    # of if_not_exists => TRUE; our fake preserves the existing partition info.
    assert all(row["primary_dimension"] for row in fake.hypertables.values())


def test_ensure_tsdb_zero_compression_removes_policy_without_altering_table():
    fake = _FakeEngine()
    cfg = _cfg(tsdb_compress_after_days=0, tsdb_retention_days=30)
    assert tsdb.ensure_tsdb(fake, settings_obj=cfg) is True
    drivers = [s for k, s, _ in fake.calls if k == "driver"]
    assert not any("timescaledb.compress_segmentby" in s for s in drivers)
    removes = [c for c in fake.calls if c[0] == "exec" and "remove_compression_policy" in c[1]]
    adds = [c for c in fake.calls if c[0] == "exec" and "add_compression_policy" in c[1]]
    assert len(removes) == 4 and not adds
    retention_adds = [c for c in fake.calls if c[0] == "exec" and "add_retention_policy" in c[1]]
    assert len(retention_adds) == 4
    assert all("drop_after => INTERVAL '30 days'" in c[1] for c in retention_adds)
    assert not any(row["compression_enabled"] for row in fake.hypertables.values())


def test_ensure_tsdb_keeps_already_compressed_table_settings():
    fake = _FakeEngine()
    # Simulate an existing hypertable that already has compression enabled.
    fake.hypertables["flows"] = {"primary_dimension": "start_time", "compression_enabled": True}
    cfg = _cfg(tsdb_retention_days=14)
    assert tsdb.ensure_tsdb(fake, settings_obj=cfg) is True
    alters = [s for k, s, _ in fake.calls if k == "driver" and "timescaledb.compress_segmentby" in s]
    assert len(alters) == 3  # flows keeps its existing compression configuration
    commands = [s for k, s, _ in fake.calls if k == "driver" and "compress_segmentby" in s]
    assert all('"flows" SET' not in s for s in commands)
    retention = [c for c in fake.calls if c[0] == "exec" and "add_retention_policy" in c[1]]
    assert len(retention) == 4 and all("INTERVAL '14 days'" in c[1] for c in retention)


def test_ensure_tsdb_missing_extension_fails_fast_with_actionable_error():
    cause = _FakeExtensionUnavailable("extension timescaledb is not available")
    fake = _FakeEngine(fail_create=cause)
    with pytest.raises(RuntimeError) as excinfo:
        tsdb.ensure_tsdb(fake, settings_obj=_cfg())
    message = str(excinfo.value)
    assert "TimescaleDB initialization failed" in message
    assert "shared_preload_libraries=timescaledb" in message
    assert "NDR_TSDB_ENABLED=0" in message
    assert excinfo.value.__cause__ is cause
    assert fake.in_transaction is False
    # It never proceeds to convert tables or silently fall back to plain PG.
    assert not any("create_hypertable(" in s for k, s, _ in fake.calls if k == "exec")


def test_ensure_tsdb_missing_registered_version_is_also_fatal():
    fake = _FakeEngine(installed_version=None)
    with pytest.raises(RuntimeError, match="NDR_TSDB_ENABLED=0") as excinfo:
        tsdb.ensure_tsdb(fake, settings_obj=_cfg())
    assert isinstance(excinfo.value.__cause__, RuntimeError)
    assert "did not register" in str(excinfo.value.__cause__)


def test_ensure_tsdb_wraps_midway_conversion_errors():
    fake = _FakeEngine()

    original_execute = fake.execute

    def failing_execute(statement, params=None):
        sql = str(statement)
        if "add_retention_policy" in sql:
            raise ValueError("policy scheduler refused secret-token=do-not-expose")
        return original_execute(statement, params)

    fake.execute = failing_execute
    with pytest.raises(RuntimeError) as excinfo:
        tsdb.ensure_tsdb(fake, settings_obj=_cfg(tsdb_retention_days=30))
    assert "NDR_TSDB_ENABLED=0" in str(excinfo.value)
    assert "do-not-expose" not in str(excinfo.value)
    assert isinstance(excinfo.value.__cause__, ValueError)


# ---------------------------------------------------------------------------
# truthful status
# ---------------------------------------------------------------------------
def _status_hypers(missing=()):
    rows = []
    for i, spec in enumerate(tsdb.hypertable_specs(), start=1):
        if spec.table in missing:
            continue
        rows.append({
            "hypertable_name": spec.table,
            "num_chunks": i * 3,
            "compression_enabled": spec.table in ("flows", "log_entries"),
            "primary_dimension": spec.partition_column,
        })
    return rows


def _status_jobs():
    return [
        {"job_id": 1001, "proc_name": "policy_compression", "hypertable_name": "flows", "scheduled": True},
        {"job_id": 1004, "proc_name": "policy_retention", "hypertable_name": "log_entries", "scheduled": False},
    ]


def test_status_disabled_reports_config_without_claiming_hypertables():
    conn = _StatusConnection()
    status = tsdb.tsdb_status(conn, settings_obj=_cfg(tsdb_enabled=False))
    assert status["enabled"] is False and status["ready"] is False
    assert status["status"] == "disabled"
    assert status["hypertables"] == []
    assert status["policies"] == {"compression": [], "retention": []}
    assert status["chunk_days"] == 1 and status["compress_after_days"] == 7 and status["retention_days"] == 0
    assert len(conn.queries) == 1  # only the extension probe; no Timescale catalogs
    assert "hypertables" not in conn.queries[0][0]


def test_status_disabled_still_reports_installed_extension_truthfully():
    conn = _StatusConnection(installed="2.17.2", available="2.17.2")
    status = tsdb.tsdb_status(conn, settings_obj=_cfg(tsdb_enabled=False))
    assert status["status"] == "disabled" and status["ready"] is False
    assert status["extension_available"] is True
    assert status["extension_installable"] is True
    assert status["version"] == "2.17.2"


def test_status_enabled_ok_lists_hypertables_policies_and_config():
    conn = _StatusConnection(hypers=_status_hypers(), jobs=_status_jobs())
    status = tsdb.tsdb_status(conn, settings_obj=_cfg(tsdb_chunk_days=2, tsdb_retention_days=30))
    assert status["enabled"] is True and status["ready"] is True
    assert status["status"] == "ok" and status["error"] is None
    assert status["extension_available"] is True and status["extension_installable"] is True
    assert status["version"] == "2.17.2" and status["available_version"] == "2.17.2"
    assert status["chunk_days"] == 2 and status["compress_after_days"] == 7 and status["retention_days"] == 30
    assert [h["name"] for h in status["hypertables"]] == [s.table for s in tsdb.hypertable_specs()]
    flows = status["hypertables"][0]
    assert flows == {"name": "flows", "partition_column": "start_time", "installed": True, "num_chunks": 3, "compression_enabled": True}
    tls = next(h for h in status["hypertables"] if h["name"] == "tls_sessions")
    assert tls["compression_enabled"] is False and tls["num_chunks"] == 9
    assert tls["partition_column"] == "created_at"
    assert status["policies"]["compression"] == [{"table": "flows", "job_id": 1001, "scheduled": True}]
    assert status["policies"]["retention"] == [{"table": "log_entries", "job_id": 1004, "scheduled": False}]
    hyper_query = next(q for q in conn.queries if "FROM timescaledb_information.hypertables" in q[0])
    assert hyper_query[1]["names"] == [s.table for s in tsdb.hypertable_specs()]


def test_status_enabled_missing_extension_is_error_not_ready():
    conn = _StatusConnection(installed=None, available=None)
    status = tsdb.tsdb_status(conn, settings_obj=_cfg())
    assert status["enabled"] is True and status["ready"] is False
    assert status["status"] == "error" and status["error"] == "extension_not_installed"
    assert status["extension_available"] is False and status["extension_installable"] is False
    assert status["version"] is None and status["hypertables"] == []
    assert len(conn.queries) == 1


def test_status_enabled_installable_but_not_installed_distinguishes_flags():
    conn = _StatusConnection(installed=None, available="2.17.2")
    status = tsdb.tsdb_status(conn, settings_obj=_cfg())
    assert status["status"] == "error" and status["error"] == "extension_not_installed"
    assert status["extension_available"] is False
    assert status["extension_installable"] is True
    assert status["available_version"] == "2.17.2"


def test_status_enabled_partial_hypertables_is_degraded():
    conn = _StatusConnection(hypers=_status_hypers(missing=("tls_sessions", "log_entries")), jobs=[])
    status = tsdb.tsdb_status(conn, settings_obj=_cfg())
    assert status["status"] == "degraded" and status["ready"] is False
    assert status["error"] == "hypertables_missing"
    by_name = {h["name"]: h for h in status["hypertables"]}
    assert len(by_name) == 4 and all("installed" in h for h in by_name.values())
    assert by_name["flows"]["installed"] is True
    assert by_name["tls_sessions"]["installed"] is False
    assert by_name["tls_sessions"]["num_chunks"] == 0
    assert by_name["log_entries"]["installed"] is False
    assert by_name["log_entries"]["compression_enabled"] is False


def test_status_probe_errors_never_raise_or_leak_sensitive_details():
    conn = _StatusConnection(fail=True)
    enabled = tsdb.tsdb_status(conn, settings_obj=_cfg())
    assert enabled["ready"] is False and enabled["status"] == "error"
    assert enabled["error"] == "database_unavailable"
    assert enabled["hypertables"] == []
    rendered = repr(enabled)
    assert "super-secret" not in rendered and "db.internal" not in rendered and "connection failed" not in rendered
    disabled = tsdb.tsdb_status(conn, settings_obj=_cfg(tsdb_enabled=False))
    assert disabled["enabled"] is False and disabled["status"] == "disabled"
    assert disabled["error"] == "database_unavailable"
    assert "super-secret" not in repr(disabled)


# ---------------------------------------------------------------------------
# real FastAPI/PG endpoint contract when TSDB is disabled by the test env
# ---------------------------------------------------------------------------
def test_health_exposes_additive_tsdb_component(client):
    body = client.get("/api/v1/health").json()
    assert body["status"] == "ok"
    tsdb_info = body["components"]["tsdb"]
    assert tsdb_info["enabled"] is False
    assert tsdb_info["ready"] is False
    assert tsdb_info["status"] == "disabled"
    assert isinstance(tsdb_info["extension_available"], bool)
    assert isinstance(tsdb_info["extension_installable"], bool)
    assert tsdb_info["version"] is None or isinstance(tsdb_info["version"], str)
    assert tsdb_info["chunk_days"] == 1
    assert tsdb_info["compress_after_days"] == 7
    assert tsdb_info["retention_days"] == 0
    assert tsdb_info["hypertables"] == []
    assert tsdb_info["policies"] == {"compression": [], "retention": []}


def test_system_info_exposes_same_tsdb_profile(client, viewer_headers):
    health = client.get("/api/v1/health").json()["components"]["tsdb"]
    resp = client.get("/api/v1/system/info", headers=viewer_headers)
    assert resp.status_code == 200, resp.text
    info_tsdb = resp.json()["tsdb"]
    assert info_tsdb == health


def test_tsdb_status_uses_live_settings_singleton(monkeypatch):
    import app.core.tsdb as tsdb_module

    seen = {}

    class _Conn:
        def execute(self, statement, params=None):
            seen["called"] = True
            return _StatusConnection().execute(statement, params)

    fake_settings = _cfg(tsdb_enabled=False, tsdb_compress_after_days=9)
    monkeypatch.setattr(tsdb_module, "settings", fake_settings)
    status = tsdb.tsdb_status(_Conn())
    assert seen["called"] is True
    assert status["enabled"] is False and status["compress_after_days"] == 9
    # restoring is handled by monkeypatch; the module-level singleton is untouched
    assert tsdb_module.settings is fake_settings
