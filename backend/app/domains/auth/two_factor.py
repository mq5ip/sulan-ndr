"""TOTP and recovery-code helpers for two-factor authentication."""
from __future__ import annotations

import hashlib
import hmac
import secrets
import time
from urllib.parse import quote, urlencode

from app.core.config import settings
from app.core.crypto import SecretDecryptError, decrypt_secret
from app.core.totp import DEFAULT_DIGITS, DEFAULT_PERIOD, verify_totp

RECOVERY_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
RECOVERY_CODE_LENGTH = 10
RECOVERY_CODE_COUNT = 10


def _now() -> float:
    """Current wall-clock timestamp; tests may monkeypatch this hook."""
    return time.time()


def _secret_bytes() -> bytes:
    secret = getattr(settings, "secret_key", "") or ""
    if not secret:
        raise RuntimeError("服务端密钥未配置，无法处理二次验证数据")
    return secret.encode("utf-8") if isinstance(secret, str) else bytes(secret)


def build_otpauth_uri(issuer: str, account: str, secret: str) -> str:
    label = quote(f"{issuer}:{account}", safe="")
    query = urlencode(
        {
            "secret": secret,
            "issuer": issuer,
            "algorithm": "SHA1",
            "digits": DEFAULT_DIGITS,
            "period": DEFAULT_PERIOD,
        }
    )
    return f"otpauth://totp/{label}?{query}"


def generate_recovery_codes(count: int = RECOVERY_CODE_COUNT) -> list[str]:
    codes: list[str] = []
    while len(codes) < count:
        raw = "".join(secrets.choice(RECOVERY_ALPHABET) for _ in range(RECOVERY_CODE_LENGTH))
        codes.append(raw[:5] + "-" + raw[5:])
    return codes


def normalize_recovery_code(code: str) -> str:
    if not isinstance(code, str):
        return ""
    return "".join(ch for ch in code.strip().upper() if ch.isalnum())


def hash_recovery_code(normalized_code: str) -> str:
    return hmac.new(
        _secret_bytes(),
        f"recovery:{normalized_code}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def recovery_codes_remaining(user) -> int:
    hashes = user.totp_recovery_hashes or []
    if not isinstance(hashes, list):
        return 0
    return len(hashes)


def verify_totp_code(user, code: str, window: int) -> tuple[bool, int | None, str]:
    """Verify a TOTP code for ``user``; returns (ok, matched_step, reason)."""
    if not user.totp_secret:
        return False, None, "not_configured"
    try:
        secret = decrypt_secret(user.totp_secret)
    except SecretDecryptError:
        return False, None, "secret_invalid"
    now = float(_now())
    last_step = user.totp_last_used_step if user.totp_last_used_step is not None else None
    matched = verify_totp(secret, code, at=now, window=window, last_used_step=last_step)
    if matched is not None:
        return True, matched, ""
    # Distinguish replay from wrong code for internal audit only.
    if verify_totp(secret, code, at=now, window=window, last_used_step=None) is not None:
        return False, None, "replay"
    return False, None, "invalid_code"


def verify_recovery_code(user, code: str) -> bool:
    """Verify and atomically consume a single-use recovery code."""
    normalized = normalize_recovery_code(code)
    if not normalized:
        return False
    hashes = list(user.totp_recovery_hashes or [])
    if not hashes:
        return False
    candidate = hash_recovery_code(normalized)
    matched_index: int | None = None
    for index, stored in enumerate(hashes):
        if isinstance(stored, str) and hmac.compare_digest(stored, candidate):
            matched_index = index
    if matched_index is None:
        return False
    user.totp_recovery_hashes = [h for i, h in enumerate(hashes) if i != matched_index]
    return True


def verify_user_second_factor(user, code: str, window: int) -> tuple[bool, str, int | None, str]:
    """Verify either a 6-digit TOTP code or a recovery code.

    Returns (ok, method, matched_step, reason). Recovery codes are consumed on
    success; TOTP replay protection is enforced via ``user.totp_last_used_step``.
    """
    candidate = (code or "").strip()
    if candidate.isdigit() and len(candidate) == DEFAULT_DIGITS:
        ok, matched_step, reason = verify_totp_code(user, candidate, window)
        return ok, "totp", matched_step, reason
    if verify_recovery_code(user, candidate):
        return True, "recovery_code", None, ""
    return False, "recovery_code", None, "invalid_recovery_code"
