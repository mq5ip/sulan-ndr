"""Seed step: demo threat-intelligence IOCs (source=demo, idempotent by value)."""
from __future__ import annotations

from app.core.db import session_scope
from app.core.errors import ConflictError

from .common import seed_user
from .data import DEMO_IOCS


def seed_iocs() -> dict:
    from app.domains.intel import ioc_service

    created = 0
    existing = 0
    for item in DEMO_IOCS:
        payload = dict(item)
        payload.setdefault("source", "demo")
        payload.setdefault("source_ref", "seed:v1")
        try:
            with session_scope() as db:
                user = seed_user(db)
                ioc_service.create_ioc(
                    db, payload, user=user, default_source="demo", audit=True, commit=True,
                )
            created += 1
        except ConflictError:
            existing += 1
    return {"created": created, "existing": existing}
