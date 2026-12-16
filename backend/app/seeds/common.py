"""Small helpers shared by the demo seed step modules."""
from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import User

SEED_ACTOR_USERNAME = "admin"


def seed_user(db: Session) -> User | None:
    """The default admin account used as the actor for seeded writes (may be None)."""
    return db.scalar(select(User).where(User.username == SEED_ACTOR_USERNAME).limit(1))
