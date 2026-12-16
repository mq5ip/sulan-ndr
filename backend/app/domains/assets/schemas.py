"""Pydantic request schemas and serializers for the assets domain (/assets)."""
from __future__ import annotations

import ipaddress
import re
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.core import to_iso

DeviceType = Literal["server", "workstation", "network_device", "security_device", "iot", "printer", "unknown"]
Importance = Literal["critical", "high", "medium", "low"]
AssetStatus = Literal["discovered", "confirmed", "ignored", "merged"]
EditableStatus = Literal["discovered", "confirmed", "ignored"]
DiscoverySource = Literal["flows", "dns", "tls", "logs"]

_MAC_RE = re.compile(r"^[0-9a-fA-F]{2}([:-][0-9a-fA-F]{2}){5}$")
_MAX_TAGS = 64


def clean_ip(value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("ip 必须为非空 IP 地址")
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        raise ValueError(f"ip 地址非法: {str(value)[:64]}") from None


def clean_mac(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    if not _MAC_RE.match(text):
        raise ValueError("mac 地址格式非法（示例 00:11:22:33:44:55）")
    return text.replace("-", ":").lower()


def clean_tags(value: Any) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, (list, tuple)):
        raise ValueError("tags 必须为字符串数组")
    out: list[str] = []
    for item in value:
        if item is None:
            continue
        tag = str(item).strip()
        if not tag:
            continue
        if len(tag) > 64:
            raise ValueError("单个标签长度不得超过 64")
        if tag not in out:
            out.append(tag)
    if len(out) > _MAX_TAGS:
        raise ValueError(f"标签数量不得超过 {_MAX_TAGS}")
    return out


class AssetCreate(BaseModel):
    """POST /assets body."""

    model_config = ConfigDict(extra="forbid")

    ip: str = Field(min_length=1, max_length=64)
    mac: str | None = Field(default=None, max_length=32)
    hostname: str | None = Field(default=None, max_length=255)
    os_guess: str | None = Field(default=None, max_length=128)
    device_type: DeviceType = "unknown"
    vendor: str | None = Field(default=None, max_length=128)
    model: str | None = Field(default=None, max_length=128)
    importance: Importance = "medium"
    owner: str | None = Field(default=None, max_length=128)
    department: str | None = Field(default=None, max_length=128)
    group_name: str | None = Field(default=None, max_length=128)
    tags: list[str] = Field(default_factory=list)
    is_internal: bool | None = None
    status: EditableStatus = "confirmed"
    discovery_sources: list[str] = Field(default_factory=list)
    services: list[Any] = Field(default_factory=list)
    notes: str | None = Field(default=None, max_length=4000)
    extra: dict[str, Any] = Field(default_factory=dict)

    @field_validator("ip")
    @classmethod
    def _v_ip(cls, v: str) -> str:
        return clean_ip(v)

    @field_validator("mac")
    @classmethod
    def _v_mac(cls, v: str | None) -> str | None:
        return clean_mac(v)

    @field_validator("tags")
    @classmethod
    def _v_tags(cls, v: list[str]) -> list[str]:
        return clean_tags(v)


class AssetUpdate(BaseModel):
    """PATCH /assets/{id} body. The ip field is immutable (sending it is a 422)."""

    model_config = ConfigDict(extra="forbid")

    mac: str | None = Field(default=None, max_length=32)
    hostname: str | None = Field(default=None, max_length=255)
    os_guess: str | None = Field(default=None, max_length=128)
    device_type: DeviceType | None = None
    vendor: str | None = Field(default=None, max_length=128)
    model: str | None = Field(default=None, max_length=128)
    importance: Importance | None = None
    owner: str | None = Field(default=None, max_length=128)
    department: str | None = Field(default=None, max_length=128)
    group_name: str | None = Field(default=None, max_length=128)
    tags: list[str] | None = None
    is_internal: bool | None = None
    status: EditableStatus | None = None
    discovery_sources: list[str] | None = None
    services: list[Any] | None = None
    notes: str | None = Field(default=None, max_length=4000)
    extra: dict[str, Any] | None = None

    @field_validator("mac")
    @classmethod
    def _v_mac(cls, v: str | None) -> str | None:
        return clean_mac(v)

    @field_validator("tags")
    @classmethod
    def _v_tags(cls, v: list[str] | None) -> list[str] | None:
        if v is None:
            return None
        return clean_tags(v)


class ImportRequest(BaseModel):
    """POST /assets/import body."""

    model_config = ConfigDict(extra="forbid")

    format: Literal["csv", "json"] = "csv"
    content: str = Field(max_length=4 * 1024 * 1024)
    mode: Literal["skip", "upsert"] = "skip"
    dry_run: bool = False


class MergeRequest(BaseModel):
    """POST /assets/{id}/merge body."""

    model_config = ConfigDict(extra="forbid")

    merge_asset_ids: list[int] = Field(min_length=1, max_length=50)

    @field_validator("merge_asset_ids")
    @classmethod
    def _v_ids(cls, v: list[int]) -> list[int]:
        if any((not isinstance(i, int)) or i <= 0 for i in v):
            raise ValueError("merge_asset_ids 必须为正整数数组")
        if len(set(v)) != len(v):
            raise ValueError("merge_asset_ids 不允许重复")
        return v


class ConfirmRequest(BaseModel):
    """POST /assets/discovery-candidates/{id}/confirm body."""

    model_config = ConfigDict(extra="forbid")

    asset_id: int | None = Field(default=None, ge=1)
    importance: Importance | None = None
    owner: str | None = Field(default=None, max_length=128)
    department: str | None = Field(default=None, max_length=128)
    group_name: str | None = Field(default=None, max_length=128)
    tags: list[str] | None = None
    device_type: DeviceType | None = None
    notes: str | None = Field(default=None, max_length=4000)

    @field_validator("tags")
    @classmethod
    def _v_tags(cls, v: list[str] | None) -> list[str] | None:
        if v is None:
            return None
        return clean_tags(v)


class IgnoreRequest(BaseModel):
    """POST /assets/discovery-candidates/{id}/ignore body."""

    model_config = ConfigDict(extra="forbid")

    reason: str | None = Field(default=None, max_length=500)


class DiscoveryRunRequest(BaseModel):
    """POST /assets/discovery/run body."""

    model_config = ConfigDict(extra="forbid")

    lookback_hours: int = Field(default=24, ge=1, le=720)
    sources: list[DiscoverySource] | None = None


class NetworkSettingsUpdate(BaseModel):
    """PUT /assets/network-settings body (extension; see CONTRACT_CHANGES)."""

    model_config = ConfigDict(extra="forbid")

    internal_cidrs: list[str] | None = None
    exclude_cidrs: list[str] | None = None


def asset_to_dict(asset: Any) -> dict[str, Any]:
    return {
        "id": asset.id,
        "ip": asset.ip,
        "mac": asset.mac,
        "hostname": asset.hostname,
        "os_guess": asset.os_guess,
        "device_type": asset.device_type or "unknown",
        "vendor": asset.vendor,
        "model": asset.model,
        "importance": asset.importance,
        "owner": asset.owner,
        "department": asset.department,
        "group_name": asset.group_name,
        "tags": asset.tags or [],
        "is_internal": bool(asset.is_internal),
        "status": asset.status,
        "discovery_sources": asset.discovery_sources or [],
        "services": asset.services or [],
        "risk_score": round(float(asset.risk_score or 0.0), 1),
        "risk_level": asset.risk_level or "low",
        "first_seen": to_iso(asset.first_seen),
        "last_seen": to_iso(asset.last_seen),
        "last_alert_at": to_iso(asset.last_alert_at),
        "alert_count": int(asset.alert_count or 0),
        "incident_count": int(asset.incident_count or 0),
        "merged_into_id": asset.merged_into_id,
        "notes": asset.notes,
        "extra": asset.extra or {},
        "created_at": to_iso(asset.created_at),
        "updated_at": to_iso(asset.updated_at),
    }


def candidate_to_dict(candidate: Any) -> dict[str, Any]:
    return {
        "id": candidate.id,
        "ip": candidate.ip,
        "mac": candidate.mac,
        "hostname": candidate.hostname,
        "suggested_fields": candidate.suggested_fields or {},
        "source": candidate.source,
        "status": candidate.status,
        "asset_id": candidate.asset_id,
        "first_seen": to_iso(candidate.first_seen),
        "last_seen": to_iso(candidate.last_seen),
        "seen_count": int(candidate.seen_count or 0),
        "created_at": to_iso(candidate.created_at),
    }
