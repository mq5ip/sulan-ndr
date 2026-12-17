"""Index/migration regression coverage for the t3 backend performance work."""
from __future__ import annotations

from sqlalchemy import create_engine, inspect, text

from app.core.db import _PERF_INDEXES, _ensure_perf_indexes
from app.models import Base  # noqa: F401 - imports register every mapper


def test_model_table_count_unchanged() -> None:
    """Adding perf indexes must not add or remove tables."""
    assert len(Base.metadata.tables) == 60


def test_perf_indexes_are_declared_and_migration_recreates_missing() -> None:
    """New databases ship the composite indexes; old ones get them on startup."""
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    insp = inspect(engine)

    for table_name, expected in _PERF_INDEXES.items():
        assert table_name in insp.get_table_names()
        existing = {ix["name"] for ix in insp.get_indexes(table_name)}
        assert set(expected).issubset(existing)

    with engine.begin() as conn:
        conn.execute(text("DROP INDEX ix_alerts_first_seen_id"))
    insp = inspect(engine)
    assert "ix_alerts_first_seen_id" not in {ix["name"] for ix in insp.get_indexes("alerts")}

    _ensure_perf_indexes(insp, set(insp.get_table_names()), bind=engine)
    insp = inspect(engine)
    assert "ix_alerts_first_seen_id" in {ix["name"] for ix in insp.get_indexes("alerts")}
    engine.dispose()
