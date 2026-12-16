"""Pydantic schemas for authentication, users, API tokens and audit logs."""
from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from app.core.schemas import APIModel, OptionalUTCDateTime, UTCDateTime


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)
    captcha_id: str | None = Field(default=None, max_length=64)
    captcha_code: str | None = Field(default=None, max_length=32)


class TwoFactorChallenge(APIModel):
    two_factor_required: bool = True
    two_factor_token: str
    expires_in: int = 300
    methods: list[str] = Field(default_factory=lambda: ["totp", "recovery_code"])


class LoginTwoFactorRequest(BaseModel):
    two_factor_token: str = Field(min_length=1, max_length=4096)
    code: str = Field(min_length=1, max_length=64)


class CaptchaOut(APIModel):
    captcha_id: str
    image_svg: str
    expires_in: int
    length: int


class TwoFactorStatusOut(APIModel):
    enabled: bool
    available: bool
    setup_pending: bool
    recovery_codes_remaining: int
    issuer: str


class TwoFactorSetupOut(APIModel):
    secret: str
    otpauth_uri: str
    issuer: str
    account: str
    digits: int = 6
    period: int = 30
    algorithm: str = "SHA1"


class TwoFactorEnableRequest(BaseModel):
    code: str = Field(min_length=1, max_length=32)


class TwoFactorEnableOut(APIModel):
    enabled: bool
    recovery_codes: list[str]
    recovery_codes_remaining: int
    confirmed_at: OptionalUTCDateTime = None


class TwoFactorDisableRequest(BaseModel):
    password: str = Field(min_length=1, max_length=256)
    code: str = Field(min_length=1, max_length=64)


class TwoFactorDisableOut(APIModel):
    enabled: bool = False
    disabled: bool = True


class RecoveryRegenerateRequest(BaseModel):
    password: str = Field(min_length=1, max_length=256)
    code: str = Field(min_length=1, max_length=64)


class RecoveryRegenerateOut(APIModel):
    recovery_codes: list[str]
    recovery_codes_remaining: int


class TwoFactorResetOut(APIModel):
    ok: bool = True
    user_id: int
    username: str
    two_factor_enabled: bool = False


class RefreshRequest(BaseModel):
    refresh_token: str = Field(min_length=8, max_length=4096)


class LogoutRequest(BaseModel):
    refresh_token: str | None = Field(default=None, max_length=4096)


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(min_length=1, max_length=256)
    new_password: str = Field(min_length=1, max_length=256)


class UserOut(APIModel):
    id: int
    username: str
    email: str | None = None
    display_name: str | None = None
    role: str
    is_active: bool
    must_change_password: bool
    failed_login_count: int
    locked_until: OptionalUTCDateTime = None
    last_login_at: OptionalUTCDateTime = None
    last_login_ip: str | None = None
    created_at: UTCDateTime
    updated_at: UTCDateTime


class TokenResponse(APIModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int
    refresh_token: str
    refresh_expires_in: int
    must_change_password: bool
    user: UserOut


class UserCreate(BaseModel):
    username: str = Field(min_length=3, max_length=64, pattern=r"^[A-Za-z0-9_.\-]+$")
    password: str = Field(min_length=1, max_length=256)
    role: str = "viewer"
    is_active: bool = True
    must_change_password: bool = True
    email: str | None = Field(default=None, max_length=255)
    display_name: str | None = Field(default=None, max_length=128)


class UserUpdate(BaseModel):
    role: str | None = None
    is_active: bool | None = None
    must_change_password: bool | None = None
    password: str | None = Field(default=None, max_length=256)
    email: str | None = Field(default=None, max_length=255)
    display_name: str | None = Field(default=None, max_length=128)


class UserListOut(APIModel):
    items: list[UserOut]
    total: int
    page: int
    page_size: int
    pages: int


class ApiTokenCreate(BaseModel):
    name: str | None = Field(default=None, max_length=128)
    user_id: int | None = None
    role: str | None = None
    scopes: list[str] | None = None
    expires_in_days: int | None = Field(default=None, ge=1, le=365)
    expires_at: datetime | None = None


class ApiTokenOut(APIModel):
    id: int
    name: str
    token_prefix: str
    user_id: int
    username: str | None = None
    role: str
    scopes: list[str]
    is_active: bool
    expires_at: OptionalUTCDateTime = None
    last_used_at: OptionalUTCDateTime = None
    last_used_ip: str | None = None
    revoked_at: OptionalUTCDateTime = None
    created_by: int | None = None
    created_at: UTCDateTime


class ApiTokenCreated(ApiTokenOut):
    token: str


class ApiTokenListOut(APIModel):
    items: list[ApiTokenOut]
    total: int
    page: int
    page_size: int
    pages: int


class AuditLogOut(APIModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    request_id: str | None = None
    user_id: int | None = None
    username: str | None = None
    actor_type: str
    action: str
    resource_type: str | None = None
    resource_id: str | None = None
    method: str | None = None
    path: str | None = None
    status_code: int | None = None
    ip: str | None = None
    user_agent: str | None = None
    outcome: str
    detail: Any = None
    created_at: UTCDateTime


class AuditLogListOut(APIModel):
    items: list[AuditLogOut]
    total: int
    page: int
    page_size: int
    pages: int
