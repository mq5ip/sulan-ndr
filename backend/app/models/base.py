"""Shared SQLAlchemy 2 declarative base, mixins and helpers.

All timestamps are stored as timezone-aware UTC datetimes. PostgreSQL returns
timestamptz values with their offset; the application layer still treats any
legacy naive value as UTC (see docs/API.md, "时间格式").
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import DateTime
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


def utcnow() -> datetime:
    """Return the current time as a timezone-aware UTC datetime."""
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    """Declarative base for every Sulan NDR ORM model."""

    def to_dict(self) -> dict[str, Any]:
        """Return a shallow column dictionary (secrets must be stripped by API layer)."""
        return {c.name: getattr(self, c.name) for c in self.__table__.columns}


class CreatedAtMixin:
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )


class TimestampMixin(CreatedAtMixin):
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )
