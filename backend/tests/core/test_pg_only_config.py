"""PostgreSQL-only configuration contract (t31).

The backend no longer runs on SQLite: DATABASE_URL/NDR_DATABASE_URL must name a
PostgreSQL URL, while NDR_PG_* components build a postgresql+psycopg URL.
"""
from __future__ import annotations

import pytest

from app.core.config import Settings


def _settings(tmp_path, **overrides):
    values = {
        "NDR_DATA_DIR": str(tmp_path),
        "NDR_SECRET_KEY": "t" * 40,
    }
    values.update(overrides)
    return Settings(_env_file=None, **values)


def test_sqlite_database_urls_are_rejected(tmp_path):
    for url in ("sqlite:///./data/ndr.db", "sqlite+pysqlite:///ndr.db", "sqlite+aiosqlite:///ndr.db"):
        with pytest.raises(ValueError, match="SQLite is no longer supported"):
            _settings(tmp_path, DATABASE_URL=url)
    # NDR_DATABASE_URL is the documented alias and must be validated too.
    with pytest.raises(ValueError, match="SQLite is no longer supported"):
        _settings(tmp_path, NDR_DATABASE_URL="sqlite:///ndr.db")


def test_pg_components_default_to_psycopg3_and_quote_credentials(tmp_path):
    cfg = _settings(
        tmp_path,
        DATABASE_URL="",  # empty explicit URL -> build from NDR_PG_* (URL wins when set)
        NDR_PG_HOST="db.example.test",
        NDR_PG_PORT=6432,
        NDR_PG_USER="ndr:user",
        NDR_PG_PASSWORD="p@ss word",
        NDR_PG_DB="sulan ndr",
    )
    assert cfg.database_url == "postgresql+psycopg://ndr%3Auser:p%40ss%20word@db.example.test:6432/sulan%20ndr"


def test_explicit_postgresql_url_wins_over_components(tmp_path):
    cfg = _settings(
        tmp_path,
        DATABASE_URL="postgresql+psycopg://app:secret@127.0.0.1:5432/sulan_ndr",
        NDR_PG_HOST="ignored.example.test",
        NDR_PG_PORT=9999,
        NDR_PG_DB="ignored",
    )
    assert cfg.database_url == "postgresql+psycopg://app:secret@127.0.0.1:5432/sulan_ndr"
    assert cfg.pg_host == "ignored.example.test"  # components remain readable, unused


def test_default_components_use_loopback_postgres_psycopg(tmp_path, monkeypatch):
    for name in ("NDR_PG_HOST", "NDR_PG_PORT", "NDR_PG_USER", "NDR_PG_PASSWORD", "NDR_PG_DB"):
        monkeypatch.delenv(name, raising=False)
    cfg = _settings(tmp_path, DATABASE_URL="")
    assert cfg.database_url == "postgresql+psycopg://postgres@127.0.0.1:5432/sulan_ndr"
