"""Index/migration regression coverage for the t3/t31 backend performance work."""
from __future__ import annotations

from sqlalchemy import create_engine, inspect, text

from app.core.db import _PERF_INDEXES, _ensure_perf_indexes
from app.models import Base  # noqa: F401 - imports register every mapper


def test_model_table_count_unchanged() -> None:
    """Adding perf indexes must not add or remove tables."""
    assert len(Base.metadata.tables) == 62


def test_flow_covering_indexes_declare_the_aggregated_columns() -> None:
    """Geo/topology/traffic indexes can answer their GROUP BY without heap reads.

    t31: SQLite's "COVERING INDEX" planner hint is gone.  The equivalent
    guarantee on PostgreSQL is that each covering index actually carries the
    aggregated columns, so an index-only scan is possible.
    """
    from app.core.db import engine

    insp = inspect(engine)
    index_defs = {ix["name"]: set(ix.get("column_names") or []) for ix in insp.get_indexes("flows")}
    assert {"ix_flows_geo_cover", "ix_flows_topology_cover", "ix_flows_traffic_cover"} <= set(index_defs)
    assert {"start_time", "src_ip", "dst_ip", "bytes_total"} <= index_defs["ix_flows_geo_cover"]
    assert {"start_time", "src_ip", "dst_ip", "protocol", "app_protocol", "direction"} <= index_defs["ix_flows_topology_cover"]
    assert {"start_time", "bytes_total", "packets_total"} <= index_defs["ix_flows_traffic_cover"]


def test_perf_indexes_are_declared_and_migration_recreates_missing(pg_database_url) -> None:
    """New databases ship the composite indexes; old ones get them on startup."""
    engine = create_engine(pg_database_url, future=True)
    try:
        Base.metadata.create_all(engine)
        insp = inspect(engine)

        for table_name, expected in _PERF_INDEXES.items():
            assert table_name in insp.get_table_names()
            existing = {ix["name"] for ix in insp.get_indexes(table_name)}
            assert set(expected).issubset(existing), (table_name, set(expected) - existing)

        with engine.begin() as conn:
            conn.execute(text("DROP INDEX ix_alerts_first_seen_id"))
        insp = inspect(engine)
        assert "ix_alerts_first_seen_id" not in {ix["name"] for ix in insp.get_indexes("alerts")}

        _ensure_perf_indexes(insp, set(insp.get_table_names()), bind=engine)
        insp = inspect(engine)
        assert "ix_alerts_first_seen_id" in {ix["name"] for ix in insp.get_indexes("alerts")}
    finally:
        engine.dispose()
