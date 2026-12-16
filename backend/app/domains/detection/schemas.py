"""Request schemas for the detection domain."""
from __future__ import annotations

from typing import Any, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, StrictBool


class EnginePatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: StrictBool


class RescanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    scope: Literal["all", "unscanned", "since"] = "all"
    since: Optional[str] = None
    limit: Optional[int] = Field(default=None, ge=1, le=5000)
    file_ids: Optional[list[int]] = None


class RuleImportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    rules: list[Any]
    mode: Literal["skip", "upsert"] = "skip"
    dry_run: bool = False
