"""Request schemas for the network domain."""
from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, StrictBool


class InterfaceUpdateIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    alias: str | None = Field(default=None, max_length=128)
    role: Literal["management", "capture", "other"] | None = None
    capture_enabled: StrictBool | None = None
    promiscuous: StrictBool | None = None
    description: str | None = Field(default=None, max_length=1000)
    is_management: StrictBool | None = None
    mode: Literal["dhcp", "static"] | None = None
    ipv4_address: str | None = Field(default=None, max_length=64)
    prefix_len: int | None = Field(default=None, ge=1, le=32)
    gateway: str | None = Field(default=None, max_length=64)
    dns_servers: list[str] | None = Field(default=None, max_length=8)
    dry_run: StrictBool = False
    allow_reconnect: StrictBool = False
    confirm_token: str | None = Field(default=None, max_length=256)


class RouteCreateIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    destination: str = Field(min_length=1, max_length=64)
    prefix_len: int = Field(ge=0, le=32)
    gateway: str | None = Field(default=None, max_length=64)
    interface: str | None = Field(default=None, max_length=64)
    metric: int = Field(default=100, ge=0, le=65535)
    enabled: StrictBool = True
    description: str | None = Field(default=None, max_length=1000)


class RouteUpdateIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    destination: str | None = Field(default=None, min_length=1, max_length=64)
    prefix_len: int | None = Field(default=None, ge=0, le=32)
    gateway: str | None = Field(default=None, max_length=64)
    interface: str | None = Field(default=None, max_length=64)
    metric: int | None = Field(default=None, ge=0, le=65535)
    enabled: StrictBool | None = None
    description: str | None = Field(default=None, max_length=1000)


class RoutesApplyIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    route_ids: list[int] | None = Field(default=None, max_length=500)
    confirm_token: str | None = Field(default=None, max_length=256)
    dry_run: StrictBool = False


class DnsUpdateIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    servers: list[str] = Field(min_length=1, max_length=5)
    search_domains: list[str] | None = Field(default=None, max_length=8)
    confirm_token: str | None = Field(default=None, max_length=256)
    dry_run: StrictBool = False
