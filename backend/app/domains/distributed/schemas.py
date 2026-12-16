"""Pydantic request bodies for the distributed / probe domain."""
from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

CommandName = Literal[
    "reload_config",
    "restart_capture",
    "start_capture",
    "stop_capture",
    "sync_now",
    "upgrade",
    "ping",
]


class EnrollIn(BaseModel):
    model_config = ConfigDict(extra="ignore")

    name: str = Field(min_length=1, max_length=128)
    hostname: str | None = Field(default=None, max_length=128)
    ip_address: str | None = Field(default=None, max_length=64)
    platform: str | None = Field(default=None, max_length=64)
    version: str | None = Field(default=None, max_length=32)
    capture_interface: str | None = Field(default=None, max_length=64)
    group_name: str | None = Field(default=None, max_length=128)


class NodeUpdateIn(BaseModel):
    model_config = ConfigDict(extra="ignore")

    name: str | None = Field(default=None, min_length=1, max_length=128)
    group_name: str | None = Field(default=None, max_length=128)
    description: str | None = None
    enabled: bool | None = None
    capture_interface: str | None = Field(default=None, max_length=64)
    bpf_filter: str | None = Field(default=None, max_length=512)
    sampling_rate: float | None = Field(default=None, ge=0.01, le=1.0)
    tags: list[str] | None = None
    config: dict[str, Any] | None = None


class EnrollmentTokenCreateIn(BaseModel):
    model_config = ConfigDict(extra="ignore")

    description: str | None = Field(default=None, max_length=255)
    group_name: str | None = Field(default=None, max_length=128)
    max_uses: int = Field(default=1, ge=1, le=1000)
    expires_in_hours: int = Field(default=24, ge=1, le=720)


class CommandCreateIn(BaseModel):
    model_config = ConfigDict(extra="ignore")

    command: CommandName
    payload: dict[str, Any] | None = None
    expires_in_seconds: int = Field(default=300, ge=30, le=3600)


class HeartbeatIn(BaseModel):
    model_config = ConfigDict(extra="ignore")

    version: str | None = Field(default=None, max_length=32)
    uptime_seconds: float | None = None
    cpu_usage: float | None = None
    memory_usage: float | None = None
    disk_usage: float | None = None
    backlog_count: int | None = None
    backlog_bytes: int | None = None
    dropped_count: int | None = None
    sent_count: int | None = None
    capture_packets: int | None = None
    capture_bytes: int | None = None
    clock_offset_ms: int | None = None
    config_version: int | None = None
    interfaces: list[dict[str, Any]] | None = None
    last_error: str | None = None


class CommandAckIn(BaseModel):
    model_config = ConfigDict(extra="ignore")

    status: Literal["success", "failed"]
    result: dict[str, Any] | None = None
    error: str | None = Field(default=None, max_length=2000)


class ProbeIngestEnvelope(BaseModel):
    """Loose validation of the probe ingest payload (records are validated per record)."""

    model_config = ConfigDict(extra="ignore")

    batch_id: str = Field(min_length=1, max_length=64)
    checksum_sha256: str = Field(min_length=32, max_length=64)
    records: list[Any] = Field(default_factory=list)
    seq_start: int | None = None
    seq_end: int | None = None
    sent_at: str | None = None
    probe_version: str | None = None
