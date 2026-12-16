"""Request schemas for the signature lifecycle API."""
from __future__ import annotations

from pydantic import BaseModel, ConfigDict


class UpgradeSourceCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    kind: str = "all"
    url: str
    mirror_url: str | None = None
    enabled: bool = True
    auto_update: bool = True
    interval_minutes: int | None = None
    auth_type: str = "none"
    auth_token: str | None = None
    proxy: str | None = None
    verify_tls: bool = True


class UpgradeSourceUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str | None = None
    kind: str | None = None
    url: str | None = None
    mirror_url: str | None = None
    enabled: bool | None = None
    auto_update: bool | None = None
    interval_minutes: int | None = None
    auth_type: str | None = None
    auth_token: str | None = None
    proxy: str | None = None
    verify_tls: bool | None = None


class UpgradeRunIn(BaseModel):
    model_config = ConfigDict(extra="ignore")

    kind: str = "all"
    source_id: int | None = None


class UpgradeCheckIn(BaseModel):
    model_config = ConfigDict(extra="ignore")

    source_id: int | None = None
