"""Auth / users / API tokens / audit services."""
from __future__ import annotations

import csv
import io
import json
import logging
import threading
import time
from collections import deque
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import func, or_, select, update
from sqlalchemy.orm import Session

from app.core.audit import write_audit
from app.core.config import settings
from app.core.db import is_locked_error
from app.core.deps import ROLE_RANK, SCOPE_RESOURCES, authenticate_jwt, get_client_ip
from app.core import ws_tickets as _ws_ticket_store
from app.core.outbound import safe_csv_cell
from app.core.errors import (
    AppError,
    ConflictError,
    ForbiddenError,
    NotFoundError,
    RateLimitedError,
    UnauthorizedError,
    ValidationAppError,
)
from app.core.events import publish_after_commit
from app.core.crypto import encrypt_secret
from app.core.totp import generate_totp_secret
from app.core.pagination import PageParams, page_response
from app.core.security import (
    create_access_token,
    create_refresh_token,
    create_two_factor_token,
    decode_token,
    generate_api_token,
    hash_password,
    validate_password_or_422,
    verify_password,
)
from app.core.settings_service import get_setting
from app.core.time import ensure_utc, parse_datetime, to_iso, utcnow
from app.models.auth import ApiToken, AuditLog, RefreshToken, User
from app.models.enums import Role

from .schemas import (
    ApiTokenCreate,
    ApiTokenOut,
    AuditLogOut,
    ChangePasswordRequest,
    LoginTwoFactorRequest,
    LoginRequest,
    TokenResponse,
    TwoFactorChallenge,
    UserCreate,
    UserOut,
    UserUpdate,
)
from . import captcha as captcha_module
from . import two_factor

logger = logging.getLogger("ndr.auth")

# ---------------------------------------------------------------------------
# Login rate limiting (fixed 10 attempts / minute per IP + account)
# ---------------------------------------------------------------------------
LOGIN_RATE_LIMIT = 10
LOGIN_RATE_WINDOW_SECONDS = 60.0
LOGIN_RATE_MAX_KEYS = 10000
LOGIN_USERNAME_MAX_LEN = 128


class LoginRateLimiter:
    """Per-key sliding-window limiter with bounded memory (T31 S-03).

    Keys are evicted once their whole window is stale; when the table is still
    at capacity the least-recently-seen keys are dropped first, so an attacker
    cycling random usernames/IPs cannot grow the dictionary without bound.
    """

    def __init__(
        self,
        limit: int = LOGIN_RATE_LIMIT,
        window: float = LOGIN_RATE_WINDOW_SECONDS,
        max_keys: int = LOGIN_RATE_MAX_KEYS,
    ) -> None:
        self.limit = limit
        self.window = window
        self.max_keys = max(1, int(max_keys))
        self._hits: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def _prune_locked(self, now: float) -> None:
        stale = [k for k, dq in self._hits.items() if not dq or now - dq[-1] > self.window]
        for k in stale:
            self._hits.pop(k, None)

    def _evict_oldest_locked(self, count: int) -> None:
        if count <= 0:
            return
        ordered = sorted(self._hits.items(), key=lambda kv: kv[1][-1] if kv[1] else 0.0)
        for k, _ in ordered[:count]:
            self._hits.pop(k, None)

    def check(self, key: str) -> None:
        key = key[: LOGIN_USERNAME_MAX_LEN * 2 + 64]
        now = time.monotonic()
        with self._lock:
            if len(self._hits) >= self.max_keys:
                self._prune_locked(now)
            if len(self._hits) >= self.max_keys and key not in self._hits:
                self._evict_oldest_locked(len(self._hits) - self.max_keys + 1)
            dq = self._hits.get(key)
            if dq is None:
                dq = deque()
                self._hits[key] = dq
            while dq and now - dq[0] > self.window:
                dq.popleft()
            if len(dq) >= self.limit:
                retry = max(1, int(self.window - (now - dq[0])))
                raise RateLimitedError(
                    "登录尝试过于频繁，请稍后再试",
                    retry_after=retry,
                    details={"retry_after": retry},
                )
            dq.append(now)

    def reset(self, key: str | None = None) -> None:
        with self._lock:
            if key is None:
                self._hits.clear()
            else:
                self._hits.pop(key, None)

    def __len__(self) -> int:
        with self._lock:
            return len(self._hits)


login_rate_limiter = LoginRateLimiter()
captcha_rate_limiter = LoginRateLimiter(limit=30, window=60.0)
two_factor_rate_limiter = LoginRateLimiter(limit=20, window=60.0)
two_factor_user_limiter = LoginRateLimiter(limit=10, window=60.0)
two_factor_manage_limiter = LoginRateLimiter(limit=10, window=60.0)

TWO_FACTOR_CHALLENGE_SECONDS = 300


class LoginFailureTracker:
    """Per (client_ip, username) failed-login counter driving CAPTCHA (T35).

    Independent from the account lockout counter in ``users.failed_login_count``
    so unknown usernames are counted too, yet bounded in memory like
    :class:`LoginRateLimiter` (stale entries and least-recently-seen keys are
    evicted).
    """

    def __init__(
        self,
        max_keys: int = LOGIN_RATE_MAX_KEYS,
        stale_seconds: float = 86400.0,
        clock: Any = None,
    ) -> None:
        self.max_keys = max(1, int(max_keys))
        self.stale_seconds = float(stale_seconds)
        self._clock = clock or time.monotonic
        self._items: dict[str, tuple[int, float]] = {}
        self._lock = threading.Lock()

    @staticmethod
    def _key(key: str) -> str:
        return key[: LOGIN_USERNAME_MAX_LEN * 2 + 64]

    def _prune_locked(self, now: float) -> None:
        stale = [k for k, (_c, ts) in self._items.items() if now - ts > self.stale_seconds]
        for k in stale:
            self._items.pop(k, None)

    def _evict_oldest_locked(self, count: int) -> None:
        if count <= 0:
            return
        ordered = sorted(self._items.items(), key=lambda kv: kv[1][1])
        for k, _v in ordered[:count]:
            self._items.pop(k, None)

    def get(self, key: str) -> int:
        key = self._key(key)
        now = self._clock()
        with self._lock:
            self._prune_locked(now)
            item = self._items.get(key)
            return int(item[0]) if item else 0

    def record_failure(self, key: str) -> int:
        key = self._key(key)
        now = self._clock()
        with self._lock:
            if len(self._items) >= self.max_keys:
                self._prune_locked(now)
            if len(self._items) >= self.max_keys and key not in self._items:
                self._evict_oldest_locked(len(self._items) - self.max_keys + 1)
            count = int(self._items.get(key, (0, now))[0]) + 1
            self._items[key] = (count, now)
            return count

    def reset(self, key: str | None = None) -> None:
        with self._lock:
            if key is None:
                self._items.clear()
            else:
                self._items.pop(self._key(key), None)

    def __len__(self) -> int:
        with self._lock:
            return len(self._items)


login_failure_tracker = LoginFailureTracker()

# One-time two-factor challenge token ids (jti -> exp epoch). Tokens are
# short-lived (300 s); entries expire with the token.
_used_2fa_jti: dict[str, float] = {}
_used_2fa_lock = threading.Lock()


def _2fa_jti_used(jti: str) -> bool:
    now = time.time()
    with _used_2fa_lock:
        expired = [k for k, exp in _used_2fa_jti.items() if exp <= now]
        for k in expired:
            _used_2fa_jti.pop(k, None)
        return jti in _used_2fa_jti


def _consume_2fa_jti(jti: str, exp: float) -> bool:
    now = time.time()
    with _used_2fa_lock:
        expired = [k for k, e in _used_2fa_jti.items() if e <= now]
        for k in expired:
            _used_2fa_jti.pop(k, None)
        if jti in _used_2fa_jti:
            return False
        if len(_used_2fa_jti) >= LOGIN_RATE_MAX_KEYS:
            oldest = min(_used_2fa_jti.items(), key=lambda kv: kv[1])[0]
            _used_2fa_jti.pop(oldest, None)
        _used_2fa_jti[jti] = max(float(exp or 0), now + 1.0)
        return True


def reset_login_rate_limiter() -> None:
    login_rate_limiter.reset()
    captcha_rate_limiter.reset()
    two_factor_rate_limiter.reset()
    two_factor_user_limiter.reset()
    two_factor_manage_limiter.reset()
    login_failure_tracker.reset()
    captcha_module.captcha_store.clear()
    with _used_2fa_lock:
        _used_2fa_jti.clear()


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _audit(
    db: Session,
    request: Any,
    action: str,
    resource_type: str,
    *,
    user: Any = None,
    resource_id: Any = None,
    outcome: str = "success",
    detail: dict[str, Any] | None = None,
    status_code: int | None = None,
    username: str | None = None,
    actor_type: str = "user",
) -> None:
    write_audit(
        db,
        request=request,
        user=user,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        outcome=outcome,
        detail=detail,
        status_code=status_code,
        username=username,
        actor_type=actor_type,
    )


def _user_out(user: User) -> UserOut:
    return UserOut.model_validate(user)


def _issue_tokens(db: Session, user: User, request: Any = None) -> tuple[TokenResponse, str]:
    access_minutes = int(get_setting(db, "security.session.access_minutes", 15))
    refresh_days = int(get_setting(db, "security.session.refresh_days", 7))
    access_token = create_access_token(user, expires_minutes=access_minutes)
    refresh_token = create_refresh_token(user, expires_days=refresh_days)
    payload = decode_token(refresh_token, expected_type="refresh")
    jti = str(payload["jti"])
    exp = datetime.fromtimestamp(int(payload["exp"]), tz=timezone.utc)
    ua = None
    ip = None
    if request is not None:
        try:
            ua = (request.headers.get("user-agent") or "")[:255] or None
        except Exception:  # pragma: no cover
            ua = None
        ip = get_client_ip(request)
    db.add(
        RefreshToken(
            jti=jti,
            user_id=user.id,
            expires_at=exp,
            user_agent=ua,
            ip=ip,
        )
    )
    db.flush()
    response = TokenResponse(
        access_token=access_token,
        token_type="bearer",
        expires_in=access_minutes * 60,
        refresh_token=refresh_token,
        refresh_expires_in=refresh_days * 86400,
        must_change_password=bool(user.must_change_password),
        user=_user_out(user),
    )
    return response, jti


def _revoke_all_refresh(db: Session, user_id: int, now: datetime) -> None:
    db.execute(
        update(RefreshToken)
        .where(RefreshToken.user_id == user_id, RefreshToken.revoked_at.is_(None))
        .values(revoked_at=now)
    )


def _revoke_all_api_tokens(db: Session, user_id: int, now: datetime) -> None:
    db.execute(
        update(ApiToken)
        .where(ApiToken.user_id == user_id, ApiToken.is_active.is_(True))
        .values(is_active=False, revoked_at=now)
    )


# ---------------------------------------------------------------------------
# Authentication flow
# ---------------------------------------------------------------------------
def _captcha_settings(db: Session) -> tuple[bool, int]:
    enabled = bool(get_setting(db, "security.login.captcha_enabled", True))
    try:
        threshold = int(get_setting(db, "security.login.captcha_after_failures", 3))
    except (TypeError, ValueError):
        threshold = 3
    threshold = max(1, min(10, threshold))
    return enabled, threshold


def _two_factor_settings(db: Session) -> tuple[bool, str, int]:
    enabled = bool(get_setting(db, "security.two_factor.enabled", True))
    issuer = str(get_setting(db, "security.two_factor.issuer", "溯澜 NDR") or "溯澜 NDR")
    try:
        window = int(get_setting(db, "security.two_factor.window", 1))
    except (TypeError, ValueError):
        window = 1
    window = max(0, min(2, window))
    return enabled, issuer, window


def issue_captcha(request: Any = None) -> dict[str, Any]:
    """Issue a one-time SVG CAPTCHA (answer never leaves the server)."""
    ip = get_client_ip(request) or "unknown"
    captcha_rate_limiter.check(f"captcha|{ip}")
    return captcha_module.captcha_store.issue(ip=ip)


def login(db: Session, body: LoginRequest, request: Any = None) -> TokenResponse | TwoFactorChallenge:
    ip = get_client_ip(request) or "unknown"
    username = (body.username or "").strip()
    dim = f"{ip}|{username.lower()}"
    login_rate_limiter.check(dim)
    captcha_enabled, captcha_threshold = _captcha_settings(db)
    if captcha_enabled and login_failure_tracker.get(dim) >= captcha_threshold:
        captcha_id = (body.captcha_id or "").strip()
        captcha_code = (body.captcha_code or "").strip()
        if not captcha_id or not captcha_code:
            _audit(
                db, request, "auth.login", "auth", outcome="failure", status_code=400,
                username=username, actor_type="anonymous",
                detail={"username": username, "reason": "captcha_required"},
            )
            db.commit()
            raise AppError(
                400, "CAPTCHA_REQUIRED", "请输入验证码",
                details={"captcha_required": True, "reason": "captcha_required"},
            )
        verdict = captcha_module.captcha_store.verify(captcha_id, captcha_code)
        if verdict != "ok":
            _audit(
                db, request, "auth.login", "auth", outcome="failure", status_code=400,
                username=username, actor_type="anonymous",
                detail={"username": username, "reason": "captcha_invalid", "captcha_verdict": verdict},
            )
            db.commit()
            raise AppError(
                400, "CAPTCHA_REQUIRED", "验证码错误或已过期，请刷新后重试",
                details={"captcha_required": True, "reason": "captcha_invalid"},
            )
    user = db.scalar(select(User).where(func.lower(User.username) == username.lower()))
    now = utcnow()
    if user is None:
        count = login_failure_tracker.record_failure(dim)
        extra = {"captcha_required": True} if (captcha_enabled and count >= captcha_threshold) else {}
        _audit(
            db, request, "auth.login", "auth", outcome="failure", status_code=401,
            username=username, actor_type="anonymous",
            detail={"username": username, "reason": "invalid_credentials", "captcha_required": bool(extra)},
        )
        db.commit()
        raise UnauthorizedError("用户名或密码错误", details={"reason": "invalid_credentials", **extra})
    if user.locked_until is not None and ensure_utc(user.locked_until) > now:
        # Uniform response (T30 F-07): never disclose lock state or account existence.
        count = login_failure_tracker.record_failure(dim)
        extra = {"captcha_required": True} if (captcha_enabled and count >= captcha_threshold) else {}
        _audit(
            db, request, "auth.login", "auth", user=user, outcome="failure", status_code=401,
            detail={"username": username, "reason": "locked", "captcha_required": bool(extra)},
        )
        db.commit()
        raise UnauthorizedError("用户名或密码错误", details={"reason": "invalid_credentials", **extra})
    if not verify_password(body.password, user.password_hash):
        max_failures = int(get_setting(db, "security.login.max_failures", 5))
        lock_minutes = int(get_setting(db, "security.login.lock_minutes", 15))
        user.failed_login_count = int(user.failed_login_count or 0) + 1
        reason = "invalid_credentials"
        if user.failed_login_count >= max_failures:
            user.locked_until = now + timedelta(minutes=lock_minutes)
            reason = "locked"
        count = login_failure_tracker.record_failure(dim)
        extra = {"captcha_required": True} if (captcha_enabled and count >= captcha_threshold) else {}
        _audit(
            db, request, "auth.login", "auth", user=user, outcome="failure", status_code=401,
            detail={
                "username": username,
                "reason": reason,
                "failed_login_count": user.failed_login_count,
                "captcha_required": bool(extra),
            },
        )
        db.commit()
        raise UnauthorizedError("用户名或密码错误", details={"reason": "invalid_credentials", **extra})
    if not user.is_active:
        count = login_failure_tracker.record_failure(dim)
        extra = {"captcha_required": True} if (captcha_enabled and count >= captcha_threshold) else {}
        _audit(
            db, request, "auth.login", "auth", user=user, outcome="failure", status_code=401,
            detail={"username": username, "reason": "inactive", "captcha_required": bool(extra)},
        )
        db.commit()
        raise UnauthorizedError("用户名或密码错误", details={"reason": "invalid_credentials", **extra})
    # Password is correct: clear first-factor failure state.
    login_failure_tracker.reset(dim)
    user.failed_login_count = 0
    user.locked_until = None
    two_factor_enabled, _issuer, _window = _two_factor_settings(db)
    if two_factor_enabled and user.totp_enabled and user.totp_secret:
        challenge_token = create_two_factor_token(user, expires_seconds=TWO_FACTOR_CHALLENGE_SECONDS)
        _audit(
            db, request, "auth.2fa.challenge", "auth", user=user, outcome="success", status_code=200,
            detail={"username": user.username},
        )
        db.commit()
        return TwoFactorChallenge(
            two_factor_required=True,
            two_factor_token=challenge_token,
            expires_in=TWO_FACTOR_CHALLENGE_SECONDS,
            methods=["totp", "recovery_code"],
        )
    user.last_login_at = now
    user.last_login_ip = ip
    response, _jti = _issue_tokens(db, user, request)
    _audit(
        db, request, "auth.login", "auth", user=user, outcome="success", status_code=200,
        detail={"username": user.username},
    )
    db.commit()
    return response


def _two_factor_login_error(
    db: Session,
    request: Any,
    *,
    reason: str,
    user: User | None = None,
    username: str | None = None,
) -> None:
    """Audit and raise the uniform second-factor failure response."""
    _audit(
        db, request, "auth.2fa.login", "auth", user=user, outcome="failure", status_code=401,
        username=username or (user.username if user is not None else None),
        actor_type="user" if user is not None else "anonymous",
        detail={"username": username or (user.username if user is not None else None), "reason": reason},
    )
    db.commit()
    raise UnauthorizedError("二次验证失败或已过期", details={"reason": "invalid_two_factor"})


def login_two_factor(db: Session, body: LoginTwoFactorRequest, request: Any = None) -> TokenResponse:
    ip = get_client_ip(request) or "unknown"
    two_factor_rate_limiter.check(f"2fa|{ip}")
    try:
        payload = decode_token(body.two_factor_token, expected_type="two_factor")
    except AppError:
        _two_factor_login_error(db, request, reason="invalid_token")
    jti = str(payload.get("jti") or "")
    username_hint = payload.get("username") if isinstance(payload.get("username"), str) else None
    try:
        uid = int(payload.get("sub"))
    except (TypeError, ValueError):
        uid = None
    if not jti or uid is None:
        _two_factor_login_error(db, request, reason="invalid_token", username=username_hint)
    user = db.get(User, uid)
    if user is None:
        _two_factor_login_error(db, request, reason="user_missing", username=username_hint)
    now = utcnow()
    two_factor_enabled, _issuer, window = _two_factor_settings(db)
    if not two_factor_enabled:
        _two_factor_login_error(db, request, reason="feature_disabled", user=user)
    if not user.is_active:
        _two_factor_login_error(db, request, reason="user_inactive", user=user)
    if int(payload.get("tv", 0) or 0) != int(getattr(user, "token_version", 0) or 0):
        _two_factor_login_error(db, request, reason="token_revoked", user=user)
    if user.locked_until is not None and ensure_utc(user.locked_until) > now:
        _two_factor_login_error(db, request, reason="locked", user=user)
    if not user.totp_enabled or not user.totp_secret:
        _two_factor_login_error(db, request, reason="not_enabled", user=user)
    if _2fa_jti_used(jti):
        _two_factor_login_error(db, request, reason="token_replayed", user=user)
    two_factor_user_limiter.check(f"2fa|{ip}|{user.id}")
    ok, method, matched_step, reason = two_factor.verify_user_second_factor(user, body.code, window)
    if not ok:
        _two_factor_login_error(db, request, reason=reason or "invalid_code", user=user)
    try:
        exp_value = float(payload.get("exp"))
    except (TypeError, ValueError):
        exp_value = time.time() + TWO_FACTOR_CHALLENGE_SECONDS
    if not _consume_2fa_jti(jti, exp_value):
        _two_factor_login_error(db, request, reason="token_replayed", user=user)
    if method == "totp" and matched_step is not None:
        user.totp_last_used_step = int(matched_step)
    login_failure_tracker.reset(f"{ip}|{user.username.lower()}")
    user.failed_login_count = 0
    user.locked_until = None
    user.last_login_at = now
    user.last_login_ip = ip
    response, _jti = _issue_tokens(db, user, request)
    _audit(
        db, request, "auth.2fa.login", "auth", user=user, outcome="success", status_code=200,
        detail={"username": user.username, "method": method},
    )
    db.commit()
    return response


def two_factor_status(db: Session, user: User) -> dict[str, Any]:
    available, issuer, _window = _two_factor_settings(db)
    enabled = bool(user.totp_enabled and user.totp_secret)
    return {
        "enabled": enabled,
        "available": available,
        "setup_pending": bool((not enabled) and user.totp_secret),
        "recovery_codes_remaining": two_factor.recovery_codes_remaining(user) if enabled else 0,
        "issuer": issuer,
    }


def _manage_limit(request: Any, user: User) -> None:
    ip = get_client_ip(request) or "unknown"
    two_factor_manage_limiter.check(f"2fa-manage|{ip}|{user.id}")


def setup_two_factor(db: Session, user: User, request: Any = None) -> dict[str, Any]:
    _manage_limit(request, user)
    available, issuer, _window = _two_factor_settings(db)
    if not available:
        raise ConflictError("二次身份验证功能未启用", details={"reason": "two_factor_disabled"})
    if user.totp_enabled and user.totp_secret:
        raise ConflictError("二次身份验证已启用", details={"reason": "already_enabled"})
    secret = generate_totp_secret()
    user.totp_secret = encrypt_secret(secret)
    user.totp_enabled = False
    user.totp_confirmed_at = None
    user.totp_recovery_hashes = None
    user.totp_last_used_step = None
    _audit(
        db, request, "auth.2fa.setup", "user", user=user, resource_id=user.id,
        outcome="success", status_code=200, detail={"username": user.username},
    )
    db.commit()
    return {
        "secret": secret,
        "otpauth_uri": two_factor.build_otpauth_uri(issuer, user.username, secret),
        "issuer": issuer,
        "account": user.username,
        "digits": 6,
        "period": 30,
        "algorithm": "SHA1",
    }


def enable_two_factor(
    db: Session, user: User, body: Any, request: Any = None
) -> dict[str, Any]:
    _manage_limit(request, user)
    available, _issuer, window = _two_factor_settings(db)
    if not available:
        raise ConflictError("二次身份验证功能未启用", details={"reason": "two_factor_disabled"})
    if user.totp_enabled and user.totp_secret:
        raise ConflictError("二次身份验证已启用", details={"reason": "already_enabled"})
    if not user.totp_secret:
        raise ConflictError("请先开始设置二次身份验证", details={"reason": "setup_required"})
    ok, step, reason = two_factor.verify_totp_code(user, body.code, window)
    if not ok:
        _audit(
            db, request, "auth.2fa.enable", "user", user=user, resource_id=user.id,
            outcome="failure", status_code=400,
            detail={"username": user.username, "reason": reason or "invalid_code"},
        )
        db.commit()
        raise AppError(400, "BAD_REQUEST", "验证码不正确", details={"reason": "invalid_code"})
    codes = two_factor.generate_recovery_codes()
    hashes = [two_factor.hash_recovery_code(two_factor.normalize_recovery_code(c)) for c in codes]
    now = utcnow()
    user.totp_enabled = True
    user.totp_confirmed_at = now
    user.totp_last_used_step = int(step) if step is not None else None
    user.totp_recovery_hashes = hashes
    _audit(
        db, request, "auth.2fa.enable", "user", user=user, resource_id=user.id,
        outcome="success", status_code=200,
        detail={"username": user.username, "recovery_codes_remaining": len(hashes)},
    )
    db.commit()
    return {
        "enabled": True,
        "recovery_codes": codes,
        "recovery_codes_remaining": len(hashes),
        "confirmed_at": now,
    }


def _verify_second_factor_for_action(
    db: Session,
    request: Any,
    user: User,
    action: str,
    password: str,
    code: str,
) -> tuple[str, int | None]:
    """Password + TOTP/recovery-code check for sensitive 2FA management actions."""
    if not user.totp_enabled or not user.totp_secret:
        raise ConflictError("尚未启用二次身份验证", details={"reason": "not_enabled"})
    if not verify_password(password or "", user.password_hash):
        _audit(
            db, request, action, "user", user=user, resource_id=user.id,
            outcome="failure", status_code=400,
            detail={"username": user.username, "reason": "invalid_credentials"},
        )
        db.commit()
        raise AppError(400, "BAD_REQUEST", "密码或验证码不正确", details={"reason": "invalid_credentials"})
    _available, _issuer, window = _two_factor_settings(db)
    ok, method, step, reason = two_factor.verify_user_second_factor(user, code, window)
    if not ok:
        _audit(
            db, request, action, "user", user=user, resource_id=user.id,
            outcome="failure", status_code=400,
            detail={"username": user.username, "reason": reason or "invalid_code"},
        )
        db.commit()
        raise AppError(400, "BAD_REQUEST", "密码或验证码不正确", details={"reason": "invalid_code"})
    if method == "totp" and step is not None:
        user.totp_last_used_step = int(step)
    return method, step


def disable_two_factor(
    db: Session, user: User, body: Any, request: Any = None
) -> dict[str, Any]:
    _manage_limit(request, user)
    if not user.totp_enabled or not user.totp_secret:
        raise ConflictError("尚未启用二次身份验证", details={"reason": "not_enabled"})
    _verify_second_factor_for_action(db, request, user, "auth.2fa.disable", body.password, body.code)
    user.totp_secret = None
    user.totp_enabled = False
    user.totp_confirmed_at = None
    user.totp_recovery_hashes = None
    user.totp_last_used_step = None
    _audit(
        db, request, "auth.2fa.disable", "user", user=user, resource_id=user.id,
        outcome="success", status_code=200, detail={"username": user.username},
    )
    db.commit()
    return {"enabled": False, "disabled": True}


def regenerate_recovery_codes(
    db: Session, user: User, body: Any, request: Any = None
) -> dict[str, Any]:
    _manage_limit(request, user)
    if not user.totp_enabled or not user.totp_secret:
        raise ConflictError("尚未启用二次身份验证", details={"reason": "not_enabled"})
    _verify_second_factor_for_action(
        db, request, user, "auth.2fa.regenerate", body.password, body.code
    )
    codes = two_factor.generate_recovery_codes()
    hashes = [two_factor.hash_recovery_code(two_factor.normalize_recovery_code(c)) for c in codes]
    user.totp_recovery_hashes = hashes
    _audit(
        db, request, "auth.2fa.regenerate", "user", user=user, resource_id=user.id,
        outcome="success", status_code=200,
        detail={"username": user.username, "recovery_codes_remaining": len(hashes)},
    )
    db.commit()
    return {"recovery_codes": codes, "recovery_codes_remaining": len(hashes)}


def reset_two_factor(
    db: Session, target: User, actor: User, request: Any = None
) -> dict[str, Any]:
    target.totp_secret = None
    target.totp_enabled = False
    target.totp_confirmed_at = None
    target.totp_recovery_hashes = None
    target.totp_last_used_step = None
    _audit(
        db, request, "user.reset_2fa", "user", user=actor, resource_id=target.id,
        outcome="success", status_code=200,
        detail={"username": target.username, "by": actor.username},
    )
    db.commit()
    return {
        "ok": True,
        "user_id": target.id,
        "username": target.username,
        "two_factor_enabled": False,
    }


def refresh(db: Session, refresh_token: str, request: Any = None) -> TokenResponse:
    try:
        payload = decode_token(refresh_token, expected_type="refresh")
    except AppError as exc:
        _audit(
            db, request, "auth.refresh", "auth", outcome="failure", status_code=401,
            detail={"reason": (exc.details or {}).get("reason", "invalid_token")},
        )
        db.commit()
        raise
    jti = payload.get("jti")
    row = db.scalar(select(RefreshToken).where(RefreshToken.jti == jti)) if jti else None
    now = utcnow()
    if row is None:
        _audit(
            db, request, "auth.refresh", "auth", outcome="failure", status_code=401,
            detail={"reason": "invalid_token"},
        )
        db.commit()
        raise UnauthorizedError("刷新令牌无效", details={"reason": "invalid_token"})
    if row.revoked_at is not None:
        # Replay of a rotated/revoked refresh token -> revoke every refresh token.
        _revoke_all_refresh(db, row.user_id, now)
        _audit(
            db, request, "auth.refresh", "refresh_token", resource_id=row.id,
            outcome="failure", status_code=401,
            detail={"user_id": row.user_id, "reason": "replay"},
        )
        db.commit()
        raise UnauthorizedError("刷新令牌已失效（检测到重放）", details={"reason": "token_replayed"})
    if ensure_utc(row.expires_at) <= now:
        _audit(
            db, request, "auth.refresh", "refresh_token", resource_id=row.id,
            outcome="failure", status_code=401, detail={"reason": "expired"},
        )
        db.commit()
        raise UnauthorizedError("刷新令牌已过期", details={"reason": "token_expired"})
    user = db.get(User, row.user_id)
    if user is None or not user.is_active:
        _audit(
            db, request, "auth.refresh", "refresh_token", resource_id=row.id,
            outcome="failure", status_code=401, detail={"reason": "user_inactive"},
        )
        db.commit()
        raise UnauthorizedError("账号不存在或已停用", details={"reason": "user_inactive"})
    if int(payload.get("tv", 0) or 0) != int(getattr(user, "token_version", 0) or 0):
        _revoke_all_refresh(db, user.id, now)
        _audit(
            db, request, "auth.refresh", "refresh_token", resource_id=row.id,
            outcome="failure", status_code=401, detail={"reason": "token_revoked"},
        )
        db.commit()
        raise UnauthorizedError("会话已失效，请重新登录", details={"reason": "token_revoked"})
    response, new_jti = _issue_tokens(db, user, request)
    row.revoked_at = now
    row.replaced_by_jti = new_jti
    _audit(
        db, request, "auth.refresh", "refresh_token", user=user, resource_id=row.id,
        outcome="success", status_code=200,
    )
    db.commit()
    return response


def logout(db: Session, user: User, refresh_token: str | None, request: Any = None) -> None:
    now = utcnow()
    revoked = 0
    if refresh_token:
        try:
            payload = decode_token(refresh_token, expected_type="refresh", verify_exp=False)
        except AppError:
            payload = None
        jti = payload.get("jti") if payload else None
        if jti:
            row = db.scalar(
                select(RefreshToken).where(
                    RefreshToken.jti == jti, RefreshToken.user_id == user.id
                )
            )
            if row is not None and row.revoked_at is None:
                row.revoked_at = now
                revoked = 1
    if revoked == 0:
        result = db.execute(
            update(RefreshToken)
            .where(RefreshToken.user_id == user.id, RefreshToken.revoked_at.is_(None))
            .values(revoked_at=now)
        )
        revoked = int(result.rowcount or 0)
    # Invalidate all outstanding access tokens / API tokens for this user (T30 F-06).
    user.token_version = int(getattr(user, "token_version", 0) or 0) + 1
    _revoke_all_api_tokens(db, user.id, now)
    _audit(
        db, request, "auth.logout", "auth", user=user, outcome="success", status_code=204,
        detail={"revoked_refresh_tokens": revoked, "token_version": user.token_version},
    )
    db.commit()


def change_password(
    db: Session, user: User, body: ChangePasswordRequest, request: Any = None
) -> dict[str, Any]:
    if not verify_password(body.current_password, user.password_hash):
        _audit(
            db, request, "auth.change_password", "user", user=user, resource_id=user.id,
            outcome="failure", status_code=400, detail={"reason": "invalid_current_password"},
        )
        db.commit()
        raise AppError(400, "BAD_REQUEST", "当前密码不正确", details={"reason": "invalid_current_password"})
    min_length = int(get_setting(db, "security.password.min_length", 8))
    require_complexity = bool(get_setting(db, "security.password.require_complexity", True))
    validate_password_or_422(body.new_password, min_length, require_complexity, field="new_password")
    if verify_password(body.new_password, user.password_hash):
        raise ValidationAppError(
            "新密码不能与当前密码相同",
            details=[{"field": "new_password", "message": "新密码不能与当前密码相同"}],
        )
    now = utcnow()
    user.password_hash = hash_password(body.new_password)
    user.must_change_password = False
    user.token_version = int(getattr(user, "token_version", 0) or 0) + 1
    _revoke_all_refresh(db, user.id, now)
    _revoke_all_api_tokens(db, user.id, now)
    _audit(
        db, request, "auth.change_password", "user", user=user, resource_id=user.id,
        outcome="success", status_code=200, detail={"username": user.username},
    )
    db.commit()
    try:
        from app.core.bootstrap import remove_initial_password_file

        remove_initial_password_file()
    except Exception:  # pragma: no cover - best effort cleanup
        logger.debug("failed to remove initial password file", exc_info=True)
    return {"ok": True}


# ---------------------------------------------------------------------------
# Users
# ---------------------------------------------------------------------------
def _validate_role(role: str, field: str = "role") -> str:
    if role not in Role.ALL:
        raise ValidationAppError(
            "角色非法", details=[{"field": field, "message": f"必须为 {', '.join(Role.ALL)} 之一"}]
        )
    return role


def _password_settings(db: Session) -> tuple[int, bool]:
    return (
        int(get_setting(db, "security.password.min_length", 8)),
        bool(get_setting(db, "security.password.require_complexity", True)),
    )


def _active_admin_count(db: Session, exclude_id: int | None = None) -> int:
    stmt = select(func.count()).select_from(User).where(
        User.role == Role.ADMIN, User.is_active.is_(True)
    )
    if exclude_id is not None:
        stmt = stmt.where(User.id != exclude_id)
    return int(db.scalar(stmt) or 0)


def list_users(db: Session, params: PageParams, q: str | None = None, role: str | None = None, is_active: bool | None = None) -> dict[str, Any]:
    stmt = select(User)
    if q:
        like = f"%{q.strip().lower()}%"
        stmt = stmt.where(func.lower(User.username).like(like))
    if role:
        stmt = stmt.where(User.role == role)
    if is_active is not None:
        stmt = stmt.where(User.is_active.is_(is_active))
    stmt = stmt.order_by(User.id.asc())
    total = int(db.scalar(select(func.count()).select_from(stmt.subquery())) or 0)
    rows = db.scalars(stmt.offset(params.offset).limit(params.limit)).all()
    return page_response([_user_out(u) for u in rows], total, params.page, params.page_size)


def get_user(db: Session, user_id: int) -> User:
    user = db.get(User, user_id)
    if user is None:
        raise NotFoundError("用户不存在")
    return user


def create_user(db: Session, body: UserCreate, actor: User, request: Any = None) -> User:
    _validate_role(body.role)
    username = body.username.strip()
    existing = db.scalar(select(User).where(func.lower(User.username) == username.lower()))
    if existing is not None:
        raise ConflictError("用户名已存在", details={"existing_id": existing.id})
    min_length, require_complexity = _password_settings(db)
    validate_password_or_422(body.password, min_length, require_complexity, field="password")
    user = User(
        username=username,
        email=body.email,
        display_name=body.display_name,
        password_hash=hash_password(body.password),
        role=body.role,
        is_active=bool(body.is_active),
        must_change_password=bool(body.must_change_password),
    )
    db.add(user)
    db.flush()
    _audit(
        db, request, "user.create", "user", user=actor, resource_id=user.id,
        outcome="success", status_code=201,
        detail={"username": user.username, "role": user.role, "is_active": user.is_active},
    )
    db.commit()
    db.refresh(user)
    return user


def update_user(
    db: Session, target: User, body: UserUpdate, actor: User, request: Any = None
) -> User:
    changes = body.model_dump(exclude_unset=True)
    if not changes:
        raise ValidationAppError("没有可更新的字段", details=[{"field": "body", "message": "至少提供一个字段"}])
    now = utcnow()
    detail: dict[str, Any] = {}
    if "role" in changes and changes["role"] is not None:
        _validate_role(changes["role"])
        if target.id == actor.id and changes["role"] != target.role:
            raise ConflictError(
                "不能修改自己的角色", details={"reason": "self_modification"}
            )
        detail["role"] = {"from": target.role, "to": changes["role"]}
    if "is_active" in changes and changes["is_active"] is not None:
        if target.id == actor.id and changes["is_active"] is not True:
            raise ConflictError(
                "不能停用自己的账号", details={"reason": "self_modification"}
            )
        detail["is_active"] = {"from": target.is_active, "to": bool(changes["is_active"])}
    new_role = changes.get("role") if changes.get("role") is not None else target.role
    new_active = bool(changes["is_active"]) if changes.get("is_active") is not None else target.is_active
    revoke_sessions = False
    if target.role == Role.ADMIN and target.is_active and (new_role != Role.ADMIN or not new_active):
        if _active_admin_count(db, exclude_id=target.id) == 0:
            raise ConflictError(
                "不能停用或降级最后一个启用的管理员", details={"reason": "last_admin"}
            )
    if "password" in changes and changes["password"] is not None:
        min_length, require_complexity = _password_settings(db)
        validate_password_or_422(changes["password"], min_length, require_complexity, field="password")
        target.password_hash = hash_password(changes["password"])
        target.must_change_password = True
        if "must_change_password" not in changes:
            target.must_change_password = True
        _revoke_all_refresh(db, target.id, now)
        _revoke_all_api_tokens(db, target.id, now)
        revoke_sessions = True
        detail["password"] = "reset"
    if "role" in changes and changes["role"] is not None:
        if changes["role"] != target.role:
            revoke_sessions = True
        target.role = changes["role"]
    if "is_active" in changes and changes["is_active"] is not None:
        target.is_active = bool(changes["is_active"])
        if not target.is_active:
            _revoke_all_refresh(db, target.id, now)
            _revoke_all_api_tokens(db, target.id, now)
            revoke_sessions = True
    if "must_change_password" in changes and changes["must_change_password"] is not None:
        target.must_change_password = bool(changes["must_change_password"])
        detail["must_change_password"] = target.must_change_password
        if target.must_change_password:
            _revoke_all_refresh(db, target.id, now)
    if revoke_sessions:
        # Invalidate every outstanding access JWT for the target user (T30 F-06).
        target.token_version = int(getattr(target, "token_version", 0) or 0) + 1
    if "email" in changes:
        target.email = changes["email"]
        detail["email"] = "changed"
    if "display_name" in changes:
        target.display_name = changes["display_name"]
        detail["display_name"] = "changed"
    target.updated_at = now
    db.flush()
    _audit(
        db, request, "user.update", "user", user=actor, resource_id=target.id,
        outcome="success", status_code=200, detail={"username": target.username, "changes": detail},
    )
    db.commit()
    db.refresh(target)
    return target


def unlock_user(db: Session, target: User, actor: User, request: Any = None) -> User:
    target.failed_login_count = 0
    target.locked_until = None
    db.flush()
    _audit(
        db, request, "user.unlock", "user", user=actor, resource_id=target.id,
        outcome="success", status_code=200, detail={"username": target.username},
    )
    db.commit()
    db.refresh(target)
    return target


def delete_user(db: Session, target: User, actor: User, request: Any = None) -> None:
    if target.id == actor.id:
        raise ConflictError("不能删除自己的账号", details={"reason": "self_delete"})
    if target.role == Role.ADMIN and target.is_active and _active_admin_count(db, exclude_id=target.id) == 0:
        raise ConflictError("不能停用最后一个启用的管理员", details={"reason": "last_admin"})
    now = utcnow()
    target.is_active = False
    target.token_version = int(getattr(target, "token_version", 0) or 0) + 1
    _revoke_all_refresh(db, target.id, now)
    _revoke_all_api_tokens(db, target.id, now)
    db.flush()
    _audit(
        db, request, "user.delete", "user", user=actor, resource_id=target.id,
        outcome="success", status_code=204, detail={"username": target.username},
    )
    db.commit()


def batch_delete_users(db: Session, user_ids: list[int], actor: User, request: Any = None) -> dict[str, Any]:
    """Disable multiple users (admin); self / last-admin candidates are skipped."""
    ids: list[int] = []
    for raw in user_ids:
        try:
            value = int(raw)
        except (TypeError, ValueError):
            continue
        if value > 0 and value not in ids:
            ids.append(value)
    if not ids:
        raise ValidationAppError("ids 不能为空", details=[{"field": "ids", "message": "至少包含一项"}])
    found = {u.id: u for u in db.scalars(select(User).where(User.id.in_(ids))).all()}
    now = utcnow()
    deleted_ids: list[int] = []
    missing_ids: list[int] = []
    skipped: list[dict[str, Any]] = []
    disabled_admin = 0
    for uid in ids:
        target = found.get(uid)
        if target is None:
            missing_ids.append(uid)
            continue
        if target.id == actor.id:
            skipped.append({"id": uid, "reason": "self_delete"})
            continue
        if target.role == Role.ADMIN and target.is_active:
            remaining = _active_admin_count(db, exclude_id=target.id) - disabled_admin
            if remaining <= 0:
                skipped.append({"id": uid, "reason": "last_admin"})
                continue
        was_active = bool(target.is_active)
        if target.role == Role.ADMIN and was_active:
            disabled_admin += 1
        target.is_active = False
        target.token_version = int(getattr(target, "token_version", 0) or 0) + 1
        _revoke_all_refresh(db, target.id, now)
        _revoke_all_api_tokens(db, target.id, now)
        target.updated_at = now
        db.flush()
        _audit(
            db, request, "user.delete", "user", user=actor, resource_id=target.id,
            outcome="success", status_code=204, detail={"username": target.username, "batch": True},
        )
        deleted_ids.append(uid)
    _audit(
        db, request, "user.batch_delete", "user", user=actor, resource_id=None,
        outcome="success", status_code=200,
        detail={"deleted": len(deleted_ids), "deleted_ids": deleted_ids[:100], "missing_ids": missing_ids[:100], "skipped": len(skipped)},
    )
    db.commit()
    return {
        "deleted": len(deleted_ids), "deleted_ids": deleted_ids, "missing_ids": missing_ids,
        "skipped": skipped,
    }


# ---------------------------------------------------------------------------
# API tokens
# ---------------------------------------------------------------------------
def _validate_scopes(scopes: Any) -> list[str]:
    if scopes is None:
        return ["*"]
    if not isinstance(scopes, list) or not scopes:
        raise ValidationAppError(
            "scopes 非法", details=[{"field": "scopes", "message": '必须为非空字符串数组，或 ["*"]'}]
        )
    out: list[str] = []
    for scope in scopes:
        if not isinstance(scope, str):
            raise ValidationAppError(
                "scopes 非法", details=[{"field": "scopes", "message": "每项必须为字符串"}]
            )
        if scope == "*":
            out.append(scope)
            continue
        if ":" not in scope:
            raise ValidationAppError(
                "scopes 非法",
                details=[{"field": "scopes", "message": f"scope 格式应为 <resource>:read|write：{scope}"}],
            )
        resource, action = scope.split(":", 1)
        if resource not in SCOPE_RESOURCES or action not in ("read", "write"):
            raise ValidationAppError(
                "scopes 非法",
                details=[{"field": "scopes", "message": f"不支持的 scope：{scope}"}],
            )
        out.append(scope)
    # de-duplicate preserving order
    seen: set[str] = set()
    result: list[str] = []
    for s in out:
        if s not in seen:
            seen.add(s)
            result.append(s)
    return result


def _token_out(row: ApiToken, username: str | None = None) -> dict[str, Any]:
    return {
        "id": row.id,
        "name": row.name,
        "token_prefix": row.token_prefix,
        "user_id": row.user_id,
        "username": username,
        "role": row.role,
        "scopes": list(row.scopes or []),
        "is_active": row.is_active,
        "expires_at": to_iso(row.expires_at),
        "last_used_at": to_iso(row.last_used_at),
        "last_used_ip": row.last_used_ip,
        "revoked_at": to_iso(row.revoked_at),
        "created_by": row.created_by,
        "created_at": to_iso(row.created_at),
    }


def list_api_tokens(
    db: Session,
    params: PageParams,
    actor: User,
    actor_role: str,
    user_id: int | None = None,
) -> dict[str, Any]:
    stmt = (
        select(ApiToken, User.username)
        .outerjoin(User, User.id == ApiToken.user_id)
    )
    if actor_role != Role.ADMIN:
        stmt = stmt.where(ApiToken.user_id == actor.id)
    elif user_id is not None:
        stmt = stmt.where(ApiToken.user_id == user_id)
    stmt = stmt.order_by(ApiToken.created_at.desc(), ApiToken.id.desc())
    total = int(db.scalar(select(func.count()).select_from(stmt.order_by(None).subquery())) or 0)
    rows = db.execute(stmt.offset(params.offset).limit(params.limit)).all()
    items = [ApiTokenOut.model_validate(_token_out(row, username)) for row, username in rows]
    return page_response(items, total, params.page, params.page_size)


def create_api_token(
    db: Session, actor: User, actor_role: str, body: ApiTokenCreate, request: Any = None
) -> dict[str, Any]:
    target_user = actor
    if body.user_id is not None and body.user_id != actor.id:
        if actor_role != Role.ADMIN:
            raise ForbiddenError("无权为其他用户创建令牌")
        target_user = db.get(User, body.user_id)
        if target_user is None:
            raise NotFoundError("用户不存在")
    if body.role is not None:
        _validate_role(body.role)
        role = body.role
    else:
        role = actor_role if target_user.id == actor.id else target_user.role
    if ROLE_RANK.get(role, -1) > ROLE_RANK.get(actor_role, -1):
        raise ForbiddenError(
            "不能创建高于自身角色的令牌",
            details={"reason": "role_exceeds_creator", "role": role, "creator_role": actor_role},
        )
    if actor_role != Role.ADMIN and role != actor_role:
        raise ForbiddenError(
            "非管理员只能创建与自身角色相同的令牌",
            details={"reason": "role_mismatch"},
        )
    scopes = _validate_scopes(body.scopes)
    now = utcnow()
    expires_at: datetime | None = None
    if body.expires_in_days is not None and body.expires_at is not None:
        raise ValidationAppError(
            "expires_in_days 与 expires_at 只能二选一",
            details=[{"field": "expires_at", "message": "与 expires_in_days 不能同时提供"}],
        )
    if body.expires_in_days is not None:
        expires_at = now + timedelta(days=int(body.expires_in_days))
    elif body.expires_at is not None:
        if body.expires_at.tzinfo is None:
            raise ValidationAppError(
                "expires_at 必须包含时区",
                details=[{"field": "expires_at", "message": "必须包含时区（Z 或 ±hh:mm）"}],
            )
        expires_at = body.expires_at.astimezone(timezone.utc)
        if expires_at <= now:
            raise ValidationAppError(
                "expires_at 必须晚于当前时间",
                details=[{"field": "expires_at", "message": "必须晚于当前时间"}],
            )
    plain, token_prefix, token_hash = generate_api_token()
    name = (body.name or "").strip() or f"api-token-{token_prefix}"
    row = ApiToken(
        name=name[:128],
        token_prefix=token_prefix,
        token_hash=token_hash,
        user_id=target_user.id,
        role=role,
        scopes=scopes,
        is_active=True,
        expires_at=expires_at,
        created_by=actor.id,
    )
    db.add(row)
    db.flush()
    _audit(
        db, request, "api_token.create", "api_token", user=actor, resource_id=row.id,
        outcome="success", status_code=201,
        detail={
            "name": row.name, "token_prefix": token_prefix, "user_id": target_user.id,
            "role": role, "scopes": scopes, "expires_at": to_iso(expires_at),
        },
    )
    db.commit()
    db.refresh(row)
    out = _token_out(row, target_user.username)
    out["token"] = plain
    return out


def revoke_api_token(db: Session, token_id: int, actor: User, actor_role: str, request: Any = None) -> None:
    row = db.get(ApiToken, token_id)
    if row is None:
        raise NotFoundError("API 令牌不存在")
    if actor_role != Role.ADMIN and row.user_id != actor.id:
        raise NotFoundError("API 令牌不存在")
    now = utcnow()
    if row.is_active or row.revoked_at is None:
        row.revoked_at = row.revoked_at or now
        row.is_active = False
        db.flush()
    _audit(
        db, request, "api_token.revoke", "api_token", user=actor, resource_id=row.id,
        outcome="success", status_code=204,
        detail={"token_prefix": row.token_prefix, "user_id": row.user_id},
    )
    db.commit()


# ---------------------------------------------------------------------------
# Audit logs
# ---------------------------------------------------------------------------
def _audit_query(
    user_id: int | None = None,
    action: str | None = None,
    resource_type: str | None = None,
    resource_id: str | None = None,
    outcome: str | None = None,
    method: str | None = None,
    start: Any = None,
    end: Any = None,
    q: str | None = None,
):
    stmt = select(AuditLog)
    if user_id is not None:
        stmt = stmt.where(AuditLog.user_id == user_id)
    if action:
        stmt = stmt.where(AuditLog.action == action)
    if resource_type:
        stmt = stmt.where(AuditLog.resource_type == resource_type)
    if resource_id:
        stmt = stmt.where(AuditLog.resource_id == str(resource_id))
    if outcome:
        stmt = stmt.where(AuditLog.outcome == outcome)
    if method:
        stmt = stmt.where(func.upper(AuditLog.method) == method.upper())
    if start not in (None, ""):
        stmt = stmt.where(AuditLog.created_at >= parse_datetime(start, "start"))
    if end not in (None, ""):
        stmt = stmt.where(AuditLog.created_at < parse_datetime(end, "end"))
    if q:
        like = f"%{q.strip().lower()}%"
        stmt = stmt.where(
            or_(
                func.lower(func.coalesce(AuditLog.action, "")).like(like),
                func.lower(func.coalesce(AuditLog.path, "")).like(like),
                func.lower(func.coalesce(AuditLog.username, "")).like(like),
            )
        )
    return stmt


def list_audit_logs(db: Session, params: PageParams, **filters: Any) -> dict[str, Any]:
    stmt = _audit_query(**filters).order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
    total = int(db.scalar(select(func.count()).select_from(stmt.order_by(None).subquery())) or 0)
    rows = db.scalars(stmt.offset(params.offset).limit(params.limit)).all()
    items = [AuditLogOut.model_validate(r) for r in rows]
    return page_response(items, total, params.page, params.page_size)


AUDIT_EXPORT_LIMIT = 50000
AUDIT_EXPORT_COLUMNS = (
    "id", "request_id", "created_at", "user_id", "username", "actor_type", "action",
    "resource_type", "resource_id", "method", "path", "status_code", "ip",
    "user_agent", "outcome", "detail",
)


def export_audit_logs(db: Session, fmt: str, actor: User, request: Any = None, **filters: Any) -> tuple[str, str, str, int]:
    """Return (content, media_type, filename, row_count)."""
    fmt = (fmt or "csv").lower()
    if fmt not in ("csv", "json"):
        raise ValidationAppError(
            "不支持的导出格式", details=[{"field": "format", "message": "必须为 csv 或 json"}]
        )
    stmt = _audit_query(**filters).order_by(AuditLog.created_at.desc(), AuditLog.id.desc()).limit(AUDIT_EXPORT_LIMIT + 1)
    rows = db.scalars(stmt).all()
    if len(rows) > AUDIT_EXPORT_LIMIT:
        raise ValidationAppError(
            f"导出结果超过 {AUDIT_EXPORT_LIMIT} 行上限，请缩小过滤范围",
            details=[{"field": "filter", "message": "结果超过 50000 行，请缩小时间范围或增加过滤条件"}],
        )
    stamp = utcnow().strftime("%Y%m%d%H%M%S")
    if fmt == "json":
        payload = [
            {
                **{col: getattr(r, col) for col in AUDIT_EXPORT_COLUMNS if col not in ("created_at", "detail")},
                "created_at": to_iso(r.created_at),
                "detail": r.detail,
            }
            for r in rows
        ]
        content = json.dumps(payload, ensure_ascii=False, default=str)
        media, filename = "application/json; charset=utf-8", f"audit_logs_{stamp}.json"
    else:
        buf = io.StringIO()
        writer = csv.writer(buf, lineterminator="\n")
        writer.writerow(list(AUDIT_EXPORT_COLUMNS))
        for r in rows:
            writer.writerow([
                safe_csv_cell(v) for v in (
                    r.id, r.request_id, to_iso(r.created_at), r.user_id, r.username, r.actor_type,
                    r.action, r.resource_type, r.resource_id, r.method, r.path, r.status_code, r.ip,
                    r.user_agent, r.outcome,
                    json.dumps(r.detail, ensure_ascii=False, default=str) if r.detail is not None else "",
                )
            ])
        content = buf.getvalue()
        media, filename = "text/csv; charset=utf-8", f"audit_logs_{stamp}.csv"
    _audit(
        db, request, "audit.export", "audit_log", user=actor, outcome="success", status_code=200,
        detail={"format": fmt, "rows": len(rows)},
    )
    db.commit()
    return content, media, filename, len(rows)

# ---------------------------------------------------------------------------
# WebSocket one-time tickets (T30 F-08)
# ---------------------------------------------------------------------------
WS_TICKET_TTL_SECONDS = 30
_WS_TICKET_AUDIT_BUSY_TIMEOUT_MS = 50


def _audit_ws_ticket_best_effort(
    db: Session,
    request: Any,
    *,
    user: User,
    auth_kind: str,
    role: str,
    expires_at: datetime,
) -> None:
    """Persist the ticket audit row without letting a lock wait stall ws-ticket.

    Ticket issuance is a hot reconnect path.  A long writer transaction used to
    hold the lock past the busy timeout; waiting that long caused HTTP 500 and a
    browser reconnect loop.  PostgreSQL
    replaces that with a transaction-local lock_timeout: the audit INSERT waits
    at most _WS_TICKET_AUDIT_BUSY_TIMEOUT_MS for a conflicting row/table lock
    and then gives up.  SET LOCAL scopes the timeout to this transaction, so
    the pooled connection is unaffected after commit/rollback.  Normal
    operation still persists the row; under contention write_audit logs the
    failure and the ticket is returned.
    """
    audit_failed = False
    try:
        db.connection().exec_driver_sql(
            f"SET LOCAL lock_timeout = '{int(_WS_TICKET_AUDIT_BUSY_TIMEOUT_MS)}ms'"
        )
        _audit(
            db, request, "auth.ws_ticket", "auth", user=user, outcome="success", status_code=201,
            detail={"auth_kind": auth_kind, "role": role, "expires_at": to_iso(expires_at)},
        )
    except Exception as exc:
        audit_failed = True
        if is_locked_error(exc):
            logger.warning("ws ticket issued but audit skipped: database is busy")
        else:
            logger.exception("ws ticket issued but audit failed")
    if audit_failed:
        try:
            db.rollback()
        except Exception:  # pragma: no cover
            pass
        return
    try:
        db.commit()
    except Exception as exc:
        try:
            db.rollback()
        except Exception:  # pragma: no cover
            pass
        if is_locked_error(exc):
            logger.warning("ws ticket issued but audit commit skipped: database is busy")
        else:
            logger.exception("ws ticket issued but audit commit failed")


def create_ws_ticket(
    db: Session,
    *,
    user: User,
    auth_kind: str,
    role: str,
    scopes: list[str],
    api_token_id: int | None,
    token_version: int,
    access_exp: datetime | None,
    request: Any = None,
) -> tuple[str, datetime]:
    """Issue a one-time ticket from bounded process memory (t19).

    The database is no longer written on the ticket issue path: lock
    contention must not block browser reconnects.
    The audit row is still attempted with a short bounded wait.
    """
    plain, expires_at = _ws_ticket_store.issue_ticket(
        user_id=user.id,
        auth_kind=auth_kind,
        role=role,
        scopes=list(scopes or []),
        api_token_id=api_token_id,
        token_version=int(token_version or 0),
        access_exp=access_exp,
        ttl_seconds=WS_TICKET_TTL_SECONDS,
    )
    _audit_ws_ticket_best_effort(
        db, request, user=user, auth_kind=auth_kind, role=role, expires_at=expires_at
    )
    return plain, expires_at


def consume_ws_ticket(db: Session, ticket: str) -> dict[str, Any] | None:
    """Atomically pop a live in-memory ticket (single use, TTL enforced).

    ``db`` is kept in the signature for callers on older versions; the
    handshake path still uses its session to verify the User/ApiToken rows.
    """
    del db  # retained for signature compatibility; consumes no DB lock/write
    return _ws_ticket_store.consume_ticket(ticket)
