"""Seed step: demo business assets (idempotent by IP)."""
from __future__ import annotations

from sqlalchemy import select

from app.core.db import session_scope
from app.core.errors import ConflictError
from app.models import Asset

from .common import seed_user
from .data import DEMO_ASSETS


def seed_assets() -> dict:
    from app.domains.assets import service as asset_service
    from app.domains.assets.schemas import AssetCreate

    created = 0
    existing = 0
    for item in DEMO_ASSETS:
        payload = dict(item)
        payload.setdefault("status", "confirmed")
        payload.setdefault("discovery_sources", ["demo_seed"])
        payload.setdefault("is_internal", True)
        try:
            with session_scope() as db:
                user = seed_user(db)
                asset_service.create_asset(db, AssetCreate(**payload), user=user)
            created += 1
        except ConflictError:
            existing += 1
    with session_scope() as db:
        total = len(db.scalars(select(Asset.id)).all())
    return {"created": created, "existing": existing, "total": total}
