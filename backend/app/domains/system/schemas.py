"""Request schemas for the system domain (GeoIP, confirmations, host reboot)."""
from __future__ import annotations

import re
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt, field_validator

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


class GeoIpCreateIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    cidr: str = Field(min_length=1, max_length=64)
    country_code: str = Field(min_length=1, max_length=8)
    country_name: str | None = Field(default=None, max_length=128)
    region: str | None = Field(default=None, max_length=128)
    city: str | None = Field(default=None, max_length=128)
    latitude: float | None = None
    longitude: float | None = None
    asn: str | None = Field(default=None, max_length=32)
    as_org: str | None = Field(default=None, max_length=255)
    source: str | None = Field(default=None, max_length=32)
    is_demo: bool = False


class GeoIpUpdateIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    cidr: str | None = Field(default=None, min_length=1, max_length=64)
    country_code: str | None = Field(default=None, min_length=1, max_length=8)
    country_name: str | None = Field(default=None, max_length=128)
    region: str | None = Field(default=None, max_length=128)
    city: str | None = Field(default=None, max_length=128)
    latitude: float | None = None
    longitude: float | None = None
    asn: str | None = Field(default=None, max_length=32)
    as_org: str | None = Field(default=None, max_length=255)
    source: str | None = Field(default=None, max_length=32)
    is_demo: bool | None = None


class GeoIpImportIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    format: Literal["csv", "json"]
    content: str
    mode: Literal["skip", "upsert"] = "skip"


class GeoIpConfigIn(BaseModel):
    """Auto-update configuration for GeoIP datasets (PUT /system/geoip/config)."""

    model_config = ConfigDict(extra="forbid")

    auto_update_enabled: StrictBool | None = None
    interval_minutes: StrictInt | None = Field(default=None, ge=5, le=10080)


def _normalize_optional_sha256(value: str | None) -> str | None:
    if value is None:
        return None
    candidate = value.strip().lower()
    if not candidate:
        return None
    if not _SHA256_HEX_RE.fullmatch(candidate):
        raise ValueError("sha256 必须为 64 位十六进制字符串")
    return candidate


class GeoIpSourceCreateIn(BaseModel):
    """Create a GeoIP upgrade source (POST /system/geoip/sources)."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=128)
    url: str = Field(min_length=1, max_length=2048)
    format: Literal["auto", "csv", "json"] = "auto"
    enabled: StrictBool = True
    verify_tls: StrictBool = True
    sha256: str | None = None

    @field_validator("name")
    @classmethod
    def _name_not_blank(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("name 不能为空")
        return value

    @field_validator("url")
    @classmethod
    def _url_not_blank(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("url 不能为空")
        return value

    @field_validator("sha256")
    @classmethod
    def _sha256_format(cls, value: str | None) -> str | None:
        return _normalize_optional_sha256(value)


class GeoIpSourceUpdateIn(BaseModel):
    """Partially update a GeoIP upgrade source (PATCH /system/geoip/sources/{id})."""

    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, max_length=128)
    url: str | None = Field(default=None, max_length=2048)
    format: Literal["auto", "csv", "json"] | None = None
    enabled: StrictBool | None = None
    verify_tls: StrictBool | None = None
    sha256: str | None = None

    @field_validator("name")
    @classmethod
    def _name_trim(cls, value: str | None) -> str | None:
        return value.strip() if isinstance(value, str) else value

    @field_validator("url")
    @classmethod
    def _url_trim(cls, value: str | None) -> str | None:
        return value.strip() if isinstance(value, str) else value

    @field_validator("sha256")
    @classmethod
    def _sha256_format(cls, value: str | None) -> str | None:
        return _normalize_optional_sha256(value)


class GeoIpUpgradeIn(BaseModel):
    """Optional body for POST /system/geoip/upgrade."""

    model_config = ConfigDict(extra="forbid")

    source_id: StrictInt | None = Field(default=None, ge=1)


class ConfirmationCreateIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action: str = Field(min_length=1, max_length=32)
    target: str = Field(min_length=1, max_length=200)
    purpose: str = Field(default="host_action", max_length=200)

    @field_validator("target")
    @classmethod
    def _target_not_blank(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("target 不能为空")
        return value

    @field_validator("action")
    @classmethod
    def _action_not_blank(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("action 不能为空")
        return value

    @field_validator("purpose")
    @classmethod
    def _purpose_not_blank(cls, value: str) -> str:
        value = (value or "").strip()
        return value or "host_action"


class HostRebootIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    delay_seconds: int = Field(default=3, ge=0, le=300)
    confirm_token: str | None = Field(default=None, max_length=256)


class ServiceRestartIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    confirm_token: str | None = Field(default=None, max_length=256)
