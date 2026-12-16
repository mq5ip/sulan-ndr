"""Password hashing, JWT tokens and opaque API/confirm tokens.

Offline-only primitives: PBKDF2-HMAC-SHA256 (stdlib) and HS256 JWT (PyJWT).
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

import jwt

from .config import settings
from .errors import UnauthorizedError, ValidationAppError

PBKDF2_ALGORITHM = "pbkdf2_sha256"
PBKDF2_ITERATIONS = 210_000
JWT_ALGORITHM = "HS256"

ACCESS_TOKEN_DEFAULT_MINUTES = 15
REFRESH_TOKEN_DEFAULT_DAYS = 7
TWO_FACTOR_TOKEN_DEFAULT_SECONDS = 300


# ---------------------------------------------------------------------------
# Passwords
# ---------------------------------------------------------------------------
def hash_password(password: str) -> str:
    if not isinstance(password, str) or not password:
        raise ValueError("password must be a non-empty string")
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS
    )
    return f"{PBKDF2_ALGORITHM}${PBKDF2_ITERATIONS}${salt.hex()}${dk.hex()}"


def verify_password(password: str, password_hash: str | None) -> bool:
    if not password or not password_hash:
        return False
    try:
        algorithm, iterations, salt_hex, hash_hex = password_hash.split("$")
        if algorithm != PBKDF2_ALGORITHM:
            return False
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(hash_hex)
        dk = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), salt, int(iterations)
        )
        return hmac.compare_digest(dk, expected)
    except Exception:
        return False


def password_policy_error(
    password: str, min_length: int = 8, require_complexity: bool = True
) -> str | None:
    if not isinstance(password, str) or len(password) < int(min_length):
        return f"密码长度至少为 {int(min_length)} 位"
    if len(password) > 256:
        return "密码长度不能超过 256 位"
    if require_complexity:
        classes = 0
        classes += any(c.islower() for c in password)
        classes += any(c.isupper() for c in password)
        classes += any(c.isdigit() for c in password)
        classes += any(not c.isalnum() for c in password)
        if classes < 3:
            return "密码需包含大写字母、小写字母、数字、符号中的至少三类"
    return None


def validate_password_or_422(
    password: str,
    min_length: int = 8,
    require_complexity: bool = True,
    field: str = "password",
) -> None:
    msg = password_policy_error(password, min_length, require_complexity)
    if msg:
        raise ValidationAppError(
            "密码不符合安全策略",
            details=[{"field": field, "message": msg}],
        )


# ---------------------------------------------------------------------------
# JWT
# ---------------------------------------------------------------------------
def _secret() -> str:
    key = settings.secret_key
    if not key:
        raise RuntimeError("NDR_SECRET_KEY is not configured")
    return key


def _uid(user: Any) -> int:
    uid = getattr(user, "id", None)
    if uid is None:
        raise ValueError("user object without id")
    return int(uid)


def create_access_token(
    user: Any, expires_minutes: int | None = None, extra: dict[str, Any] | None = None
) -> str:
    minutes = int(expires_minutes or ACCESS_TOKEN_DEFAULT_MINUTES)
    now = datetime.now(timezone.utc)
    payload: dict[str, Any] = {
        "sub": str(_uid(user)),
        "username": getattr(user, "username", None),
        "role": getattr(user, "role", None),
        "jti": uuid.uuid4().hex,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=minutes)).timestamp()),
        "type": "access",
        "tv": int(getattr(user, "token_version", 0) or 0),
    }
    if extra:
        payload.update(extra)
    return jwt.encode(payload, _secret(), algorithm=JWT_ALGORITHM)


def create_refresh_token(
    user: Any, expires_days: int | None = None, extra: dict[str, Any] | None = None
) -> str:
    days = int(expires_days or REFRESH_TOKEN_DEFAULT_DAYS)
    now = datetime.now(timezone.utc)
    payload: dict[str, Any] = {
        "sub": str(_uid(user)),
        "username": getattr(user, "username", None),
        "role": getattr(user, "role", None),
        "jti": uuid.uuid4().hex,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(days=days)).timestamp()),
        "type": "refresh",
        "tv": int(getattr(user, "token_version", 0) or 0),
    }
    if extra:
        payload.update(extra)
    return jwt.encode(payload, _secret(), algorithm=JWT_ALGORITHM)


def create_two_factor_token(
    user: Any, expires_seconds: int | None = None, extra: dict[str, Any] | None = None
) -> str:
    """Short-lived challenge token accepted only by POST /auth/login/2fa.

    The ``type`` claim is ``two_factor`` so the normal access-token verifier
    rejects it; it also carries ``tv`` so logout/password changes revoke it.
    """
    seconds = int(expires_seconds or TWO_FACTOR_TOKEN_DEFAULT_SECONDS)
    now = datetime.now(timezone.utc)
    payload: dict[str, Any] = {
        "sub": str(_uid(user)),
        "username": getattr(user, "username", None),
        "role": getattr(user, "role", None),
        "jti": uuid.uuid4().hex,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(seconds=seconds)).timestamp()),
        "type": "two_factor",
        "tv": int(getattr(user, "token_version", 0) or 0),
    }
    if extra:
        payload.update(extra)
    return jwt.encode(payload, _secret(), algorithm=JWT_ALGORITHM)


def decode_token(
    token: str, expected_type: str | None = None, verify_exp: bool = True
) -> dict[str, Any]:
    options = {"verify_exp": bool(verify_exp), "verify_aud": False}
    try:
        payload = jwt.decode(
            token,
            _secret(),
            algorithms=[JWT_ALGORITHM],
            options=options,
        )
    except jwt.ExpiredSignatureError:
        raise UnauthorizedError(
            "令牌已过期", details={"reason": "token_expired", "expired": True}
        ) from None
    except jwt.InvalidTokenError:
        raise UnauthorizedError("令牌无效", details={"reason": "invalid_token"}) from None
    if not isinstance(payload, dict):
        raise UnauthorizedError("令牌无效", details={"reason": "invalid_token"})
    if expected_type and payload.get("type") != expected_type:
        raise UnauthorizedError("令牌类型不匹配", details={"reason": "invalid_token"})
    return payload


# ---------------------------------------------------------------------------
# Opaque tokens (API tokens, probe enrollment tokens, confirmation tokens)
# ---------------------------------------------------------------------------
def hash_token(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def generate_api_token(prefix: str = "tj", secret_bytes: int = 24) -> tuple[str, str, str]:
    """Return (plain, token_prefix, token_hash).

    plain = `<prefix>_<token_prefix>_<secret>`; only the hash is stored.
    """
    clean_prefix = "".join(ch for ch in prefix if ch.isalnum()) or "tj"
    token_prefix = secrets.token_hex(6)
    secret = secrets.token_urlsafe(secret_bytes)
    plain = f"{clean_prefix}_{token_prefix}_{secret}"
    return plain, token_prefix, hash_token(plain)


def generate_probe_token() -> tuple[str, str, str]:
    return generate_api_token(prefix="tje")


def generate_confirm_token() -> str:
    return "cf_" + secrets.token_urlsafe(32)


def hash_confirm_token(token: str) -> str:
    return hash_token(token)
