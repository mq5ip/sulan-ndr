"""Seed step: one HTTP-style JSON log source with ten recent security log lines."""
from __future__ import annotations

from sqlalchemy import func, select

from app.core.db import session_scope
from app.core.time import utcnow
from app.models import LogEntry, LogSource

from .common import seed_user
from .data import DEMO_LOG_SOURCE, build_demo_log_lines


def seed_logs() -> dict:
    from app.domains.logs import service as log_service

    source_created = False
    with session_scope() as db:
        user = seed_user(db)
        source = db.scalar(select(LogSource).where(LogSource.name == DEMO_LOG_SOURCE["name"]).limit(1))
        if source is None:
            source = log_service.create_source(db, dict(DEMO_LOG_SOURCE), user=user)
            source_created = True
        source_id = int(source.id)
        existing_entries = int(
            db.scalar(select(func.count()).select_from(LogEntry).where(LogEntry.source_id == source_id)) or 0
        )

    received = parsed = failed = 0
    if existing_entries == 0:
        lines = build_demo_log_lines(utcnow())
        with session_scope() as db:
            source = db.get(LogSource, source_id)
            outcome = log_service.ingest_text(db, source, "\n".join(lines), fmt="json")
            db.commit()
            received = int(getattr(outcome, "received", 0) or 0)
            parsed = int(getattr(outcome, "parsed", 0) or 0)
            failed = int(getattr(outcome, "failed", 0) or 0)
    with session_scope() as db:
        total_entries = int(
            db.scalar(select(func.count()).select_from(LogEntry).where(LogEntry.source_id == source_id)) or 0
        )
    return {
        "source_id": source_id,
        "source_name": DEMO_LOG_SOURCE["name"],
        "source_created": source_created,
        "received": received,
        "parsed": parsed,
        "failed": failed,
        "total_entries": total_entries,
    }
