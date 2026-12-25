"""Shared Pydantic helpers for API schemas."""
from __future__ import annotations

from datetime import datetime
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, PlainSerializer, field_validator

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


class BatchDeleteIn(BaseModel):
    """Shared request body for batch-delete endpoints: 1–500 unique positive ids."""

    model_config = ConfigDict(extra="forbid")

    ids: list[int] = Field(min_length=1, max_length=500)

    @field_validator("ids")
    @classmethod
    def _v_ids(cls, value: list[int]) -> list[int]:
        out: list[int] = []
        for item in value:
            if item < 1:
                raise ValueError("ids 必须为正整数")
            if item not in out:
                out.append(item)
        if not out:
            raise ValueError("ids 不能为空")
        return out
