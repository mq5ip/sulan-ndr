"""FastAPI dependencies: authentication, RBAC, API-token scopes."""
from __future__ import annotations

import hmac
import logging
from datetime import datetime, timezone
from typing import Any, Callable

from fastapi import Depends, Header, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.auth import ApiToken, User

from .audit import client_ip as _client_ip
from .db import get_db
from .errors import AppError, ForbiddenError, UnauthorizedError
from .security import decode_token, hash_token
from .time import ensure_utc, utcnow
from . import token_usage

logger = logging.getLogger("ndr.auth")

ROLE_RANK: dict[str, int] = {"viewer": 0, "analyst": 1, "admin": 2}

PASSWORD_CHANGE_REASON = "password_change_required"

# Paths (relative to /api/v1) a user with must_change_password may still call.
_PASSWORD_CHANGE_ALLOWED = {
    "/auth/me",
    "/auth/change-password",
    "/auth/refresh",
    "/auth/logout",
}

# Path prefix -> resources accepted for API token scopes (most specific first).
_SCOPE_RESOURCE_MAP: tuple[tuple[str, frozenset[str]], ...] = (
    ("/capture/flows", frozenset({"flows", "capture"})),
    ("/capture", frozenset({"capture"})),
    ("/detection", frozenset({"detection"})),
    ("/signatures", frozenset({"signatures"})),
    ("/analytics", frozenset({"analytics"})),
    ("/intel", frozenset({"intel"})),
    ("/logs", frozenset({"logs"})),
    ("/distributed", frozenset({"distributed"})),
    ("/probe", frozenset({"distributed"})),
    ("/assets", frozenset({"assets"})),
    ("/search", frozenset({"search"})),
    ("/alerts", frozenset({"alerts"})),
    ("/incidents", frozenset({"incidents"})),
    ("/attack-chains", frozenset({"incidents"})),
    ("/correlation-rules", frozenset({"incidents"})),
    ("/dashboards", frozenset({"dashboards"})),
    ("/response", frozenset({"response"})),
    ("/notifications", frozenset({"notifications"})),
    ("/broadcasts", frozenset({"broadcasts"})),
    ("/ai", frozenset({"ai"})),
    ("/system", frozenset({"system"})),
    ("/network", frozenset({"network"})),
    ("/users", frozenset({"users"})),
    ("/api-tokens", frozenset({"tokens"})),
    ("/audit-logs", frozenset({"audit"})),
)

SCOPE_RESOURCES: tuple[str, ...] = (
    "capture", "flows", "detection", "signatures", "analytics", "intel", "logs",
    "distributed", "assets", "search", "alerts", "incidents", "dashboards",
    "response", "notifications", "broadcasts", "ai", "system", "network",
    "audit", "users", "tokens",
)

SCOPE_PATTERN_DESCRIPTION = "<resource>:read|write 或 *"

# WebSocket topic -> resource scopes required to receive it.
_WS_TOPIC_SCOPES: dict[str, frozenset[str]] = {
    "alerts": frozenset({"alerts"}),
    "incidents": frozenset({"incidents"}),
    "broadcasts": frozenset({"broadcasts"}),
    "probes": frozenset({"distributed"}),
    "capture": frozenset({"capture"}),
    "responses": frozenset({"response"}),
    "notifications": frozenset({"notifications"}),
    "ai": frozenset({"ai"}),
    "stats": frozenset({"dashboards"}),
    "signatures": frozenset({"signatures"}),
    "logs": frozenset({"logs"}),
}


def _api_v1_relative(path: str) -> str | None:
    if not path.startswith("/api/v1"):
        return None
    rel = path[len("/api/v1"):]
    if not rel.startswith("/"):
        rel = "/" + rel
    return rel


# Sentinel resource used to fail closed for API paths without an explicit
# scope mapping (T31 Q-02). No token scope can ever grant this resource.
UNMAPPED_SCOPE_RESOURCE = "__unmapped__"


def required_scope_for_request(path: str, method: str) -> tuple[frozenset[str], str] | None:
    """Return (resources, required_action) for a request path, or None if unscoped.

    Paths under /api/v1 that are not explicitly whitelisted and not present in
    _SCOPE_RESOURCE_MAP fail closed: they map to a sentinel resource that no
    token scope can satisfy.
    """
    rel = _api_v1_relative(path)
    if rel is None:
        return None
    if rel == "/ws" or rel.startswith("/auth/") or rel in ("/health", "/ready", "/version"):
        return None
    action = "read" if method.upper() in ("GET", "HEAD", "OPTIONS") else "write"
    for prefix, resources in _SCOPE_RESOURCE_MAP:
        if rel == prefix or rel.startswith(prefix + "/"):
            return resources, action
    return frozenset({UNMAPPED_SCOPE_RESOURCE}), action


def scope_allows(scopes: list[str] | tuple[str, ...] | None, resource: str, action: str) -> bool:
    scopes = list(scopes or [])
    # T31 Q-02: the fail-closed sentinel can never be granted, not even by a wildcard.
    if resource == UNMAPPED_SCOPE_RESOURCE:
        return False
    if "*" in scopes:
        return True
    if f"{resource}:{action}" in scopes:
        return True
    if action == "read" and f"{resource}:write" in scopes:
        return True
    return False


def _resolve_client_ip(request: Request) -> str | None:
    return _client_ip(request)


def authenticate_jwt(db: Session, token: str) -> tuple[User, dict[str, Any]]:
    payload = decode_token(token, expected_type="access")
    try:
        uid = int(str(payload.get("sub")))
    except (TypeError, ValueError):
        raise UnauthorizedError("令牌无效", details={"reason": "invalid_token"}) from None
    user = db.get(User, uid)
    if user is None or not user.is_active:
        raise UnauthorizedError("账号不存在或已停用", details={"reason": "user_inactive"})
    # Token version check (T30 F-06 / T31 S-11): logout, password change/reset,
    # deactivation and role changes bump users.token_version, invalidating every
    # previously issued access/refresh token for that user.
    token_tv = payload.get("tv", 0)
    try:
        token_tv_int = int(token_tv)
    except (TypeError, ValueError):
        token_tv_int = -1
    if token_tv_int != int(getattr(user, "token_version", 0) or 0):
        raise UnauthorizedError("会话已失效，请重新登录", details={"reason": "token_revoked"})
    return user, payload


def _token_payload_expiry(payload: dict[str, Any]) -> datetime | None:
    exp = payload.get("exp")
    try:
        return datetime.fromtimestamp(int(exp), tz=timezone.utc)
    except (TypeError, ValueError, OverflowError):
        return None


def build_auth_context(db: Session, kind: str, token: str, ip: str | None = None) -> dict[str, Any]:
    """Authenticate a JWT or API token and return a normalized auth context.

    Shared by the HTTP dependency and the WebSocket handshake so both enforce
    identical role capping, token-version and password-change rules.
    """
    if kind == "api":
        user, token_row = authenticate_api_token(db, token, ip=ip)
        effective_role = token_row.role
        if ROLE_RANK.get(effective_role, -1) > ROLE_RANK.get(user.role, -1):
            effective_role = user.role
        return {
            "user": user,
            "auth_kind": "api_token",
            "role": effective_role,
            "scopes": list(token_row.scopes or []),
            "api_token_id": token_row.id,
            "token_version": int(getattr(user, "token_version", 0) or 0),
            "access_exp": None,
        }
    user, payload = authenticate_jwt(db, token)
    return {
        "user": user,
        "auth_kind": "jwt",
        "role": user.role,
        "scopes": ["*"],
        "api_token_id": None,
        "token_version": int(getattr(user, "token_version", 0) or 0),
        "access_exp": _token_payload_expiry(payload),
    }


def password_change_allowed(path: str) -> bool:
    rel = _api_v1_relative(path) or ""
    return rel in _PASSWORD_CHANGE_ALLOWED


def ws_topic_resources(topic: str) -> frozenset[str]:
    """Resource scopes required to receive a WebSocket topic."""
    return _WS_TOPIC_SCOPES.get(topic, frozenset({UNMAPPED_SCOPE_RESOURCE}))


def can_access_topic(role: str | None, scopes: list[str] | None, topic: str) -> bool:
    """Return True when the role and scopes (or wildcard) allow the topic."""
    if topic not in _WS_TOPIC_SCOPES:
        return False
    resources = ws_topic_resources(topic)
    # Every topic maps to at least one resource; a user must hold at least one
    # of the mapped resources (the mapping is a single resource per topic today).
    return any(scope_allows(scopes or [], res, "read") for res in resources)


def authenticate_api_token(
    db: Session, plain: str, ip: str | None = None
) -> tuple[User, ApiToken]:
    if not plain or not plain.startswith("tj_"):
        raise UnauthorizedError("API 令牌无效", details={"reason": "invalid_token"})
    parts = plain.split("_", 2)
    if len(parts) != 3 or not parts[1] or not parts[2]:
        raise UnauthorizedError("API 令牌无效", details={"reason": "invalid_token"})
    token_prefix = parts[1]
    row = db.scalar(select(ApiToken).where(ApiToken.token_prefix == token_prefix))
    now = utcnow()
    if row is None or not hmac.compare_digest(row.token_hash, hash_token(plain)):
        raise UnauthorizedError("API 令牌无效", details={"reason": "invalid_token"})
    if not row.is_active or row.revoked_at is not None:
        raise UnauthorizedError("API 令牌已吊销", details={"reason": "token_revoked"})
    if row.expires_at is not None and ensure_utc(row.expires_at) <= now:
        raise UnauthorizedError("API 令牌已过期", details={"reason": "token_expired"})
    user = db.get(User, row.user_id)
    if user is None or not user.is_active:
        raise UnauthorizedError("账号不存在或已停用", details={"reason": "user_inactive"})
    # t21: usage metadata is written off the request path (throttled + coalesced
    # by a daemon worker with its own session).  Successful auth must never
    # block on an auxiliary UPDATE, and a metadata failure must not affect it.
    try:
        token_usage.schedule_api_token_usage(int(row.id), str(row.token_prefix), now, ip)
    except Exception:  # pragma: no cover - schedule already catches; defence in depth
        logger.warning("failed to schedule api token last_used_at update", exc_info=True)
    return user, row


def _extract_credentials(
    authorization: str | None, x_api_key: str | None
) -> tuple[str | None, str | None]:
    """Return (kind, token) where kind is 'jwt' or 'api'."""
    token: str | None = None
    if authorization:
        parts = authorization.strip().split(None, 1)
        if len(parts) == 2 and parts[0].lower() == "bearer":
            token = parts[1].strip()
    if not token and x_api_key:
        token = x_api_key.strip()
    if not token:
        return None, None
    if token.startswith("tj_"):
        return "api", token
    return "jwt", token


def get_current_user(
    request: Request,
    db: Session = Depends(get_db),
    authorization: str | None = Header(default=None),
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
) -> User:
    kind, token = _extract_credentials(authorization, x_api_key)
    if not token or not kind:
        raise UnauthorizedError(
            "未提供认证凭证", details={"reason": "missing_credentials"}
        )
    ctx = build_auth_context(db, kind, token, ip=_resolve_client_ip(request))
    user = ctx["user"]
    # Password-change gate applies to BOTH JWTs and API tokens (T30 F-05 /
    # T31 Q-04): a compromised password that has not been rotated must not be
    # usable through a long-lived API token either.
    if user.must_change_password and not password_change_allowed(request.url.path):
        raise ForbiddenError(
            "首次登录或密码被重置后必须修改密码",
            details={"reason": PASSWORD_CHANGE_REASON},
        )
    request.state.auth_kind = ctx["auth_kind"]
    request.state.scopes = list(ctx["scopes"])
    request.state.api_token_id = ctx["api_token_id"]
    request.state.role = ctx["role"]
    request.state.user_id = user.id
    request.state.username = user.username
    request.state.access_exp = ctx["access_exp"]
    request.state.token_version = ctx["token_version"]
    request.state.auth_error = None
    if ctx["auth_kind"] == "api_token":
        req_scope = required_scope_for_request(request.url.path, request.method)
        if req_scope is not None:
            resources, action = req_scope
            if not any(scope_allows(request.state.scopes, res, action) for res in resources):
                if UNMAPPED_SCOPE_RESOURCE in resources:
                    raise ForbiddenError(
                        "API 令牌无权访问未受控路径",
                        details={"reason": "insufficient_scope", "required": [f"mapped:{action}"]},
                    )
                raise ForbiddenError(
                    "API 令牌权限范围不足",
                    details={
                        "reason": "insufficient_scope",
                        "required": [f"{r}:{action}" for r in sorted(resources)],
                    },
                )
    return user


def get_optional_user(
    request: Request,
    db: Session = Depends(get_db),
    authorization: str | None = Header(default=None),
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
) -> User | None:
    kind, token = _extract_credentials(authorization, x_api_key)
    if not token or not kind:
        return None
    try:
        return get_current_user(request, db, authorization, x_api_key)
    except AppError:
        return None


def effective_role(request: Request, user: User) -> str:
    role = getattr(request.state, "role", None)
    return role or user.role


def require_role(*roles: str) -> Callable[..., User]:
    """Build a dependency requiring a role.

    - Single role: hierarchical threshold, e.g. require_role("analyst") accepts
      analyst and admin (viewer < analyst < admin).
    - Multiple roles: explicit any-of, the effective role must be one of the
      listed roles (T31 Q-03).
    """
    role_tuple = tuple(r for r in roles if r)
    single = len(role_tuple) == 1
    threshold = ROLE_RANK.get(role_tuple[0], 99) if single else -1

    def _dependency(request: Request, user: User = Depends(get_current_user)) -> User:
        role = effective_role(request, user)
        if single:
            allowed = ROLE_RANK.get(role, -1) >= threshold
        else:
            allowed = (not role_tuple) or role in role_tuple
        if not allowed:
            raise ForbiddenError(
                "权限不足",
                details={"required": list(role_tuple), "actual_role": role},
            )
        return user

    _dependency.__name__ = "require_" + "_or_".join(roles or ("any",))
    return _dependency


require_roles = require_role
require_admin = require_role("admin")
require_analyst = require_role("analyst")


def get_client_ip(request: Request) -> str | None:
    return _client_ip(request)
