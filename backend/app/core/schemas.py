"""Shared Pydantic helpers for API schemas."""
from __future__ import annotations

from datetime import datetime
from typing import Annotated

from pydantic import BaseModel, ConfigDict, PlainSerializer

from .time import to_iso


def _serialize_dt(dt: datetime | None) -> str | None:
    return to_iso(dt)


#: datetime that always serialises as UTC ISO-8601 ending in Z
UTCDateTime = Annotated[
    datetime, PlainSerializer(_serialize_dt, return_type=str | None, when_used="json")
]
OptionalUTCDateTime = Annotated[
    datetime | None, PlainSerializer(_serialize_dt, return_type=str | None, when_used="json")
]


class APIModel(BaseModel):
    """Base for response schemas: ORM validation enabled."""

    model_config = ConfigDict(from_attributes=True)


class ORMModel(APIModel):
    pass


class MessageOut(APIModel):
    ok: bool = True
    message: str | None = None
