"""Pydantic request schemas for the logs domain (prefix /logs)."""
from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

SourceType = Literal["syslog_udp", "syslog_tcp", "http", "file", "demo"]
LogFormat = Literal["auto", "rfc3164", "rfc5424", "cef", "leef", "json", "kv"]


class SourceCreate(BaseModel):
    """POST /logs/sources body."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=128)
    description: str | None = Field(default=None, max_length=1000)
    source_type: SourceType
    enabled: bool = True
    bind_host: str = Field(default="0.0.0.0", max_length=64)
    port: int | None = None
    format: LogFormat = "auto"
    file_path: str | None = Field(default=None, max_length=1024)
    config: dict[str, Any] = Field(default_factory=dict)


class SourceUpdate(BaseModel):
    """PATCH /logs/sources/{id} body (partial). source_type/bind_host/port only when stopped."""

    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=1, max_length=128)
    description: str | None = Field(default=None, max_length=1000)
    enabled: bool | None = None
    source_type: SourceType | None = None
    bind_host: str | None = Field(default=None, max_length=64)
    port: int | None = None
    format: LogFormat | None = None
    file_path: str | None = Field(default=None, max_length=1024)
    config: dict[str, Any] | None = None


class ParsePreviewRequest(BaseModel):
    """POST /logs/parse/preview body: raw text or up to 50 lines."""

    model_config = ConfigDict(extra="forbid")

    raw: str | None = None
    lines: list[str] | None = None
    format: LogFormat = "auto"

    @model_validator(mode="after")
    def _need_content(self) -> "ParsePreviewRequest":
        if self.raw and self.lines:
            raise ValueError("raw 与 lines 只能提供其一")
        if not self.raw and not self.lines:
            raise ValueError("请提供 raw 或 lines")
        if self.lines is not None and len(self.lines) > 50:
            raise ValueError("lines 最多 50 条")
        return self


class ImportDirRequest(BaseModel):
    """POST /logs/import/dir body (server-side directory inside the logs data dir)."""

    model_config = ConfigDict(extra="forbid")

    path: str = Field(min_length=1, max_length=1024)
    format: LogFormat | None = None
    source_id: int | None = None
