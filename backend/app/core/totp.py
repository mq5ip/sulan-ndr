"""RFC 6238 TOTP / RFC 4226 HOTP primitives implemented with the stdlib."""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import struct
import time

DEFAULT_PERIOD = 30
DEFAULT_DIGITS = 6


def generate_totp_secret(num_bytes: int = 20) -> str:
    """Return a fresh base32 TOTP secret (no padding), 160 bits by default."""
    if num_bytes < 10 or num_bytes > 64:
        raise ValueError("num_bytes out of range")
    return base64.b32encode(os.urandom(num_bytes)).decode("ascii").rstrip("=")


def _decode_secret(secret_b32: str) -> bytes:
    if not isinstance(secret_b32, str):
        raise ValueError("无效的 TOTP 密钥")
    cleaned = "".join(secret_b32.split()).upper()
    if not cleaned:
        raise ValueError("无效的 TOTP 密钥")
    padded = cleaned + "=" * (-len(cleaned) % 8)
    try:
        key = base64.b32decode(padded, casefold=True)
    except Exception as exc:
        raise ValueError("无效的 TOTP 密钥") from exc
    if not key:
        raise ValueError("无效的 TOTP 密钥")
    return key


def hotp(secret_b32: str, counter: int, digits: int = DEFAULT_DIGITS, algorithm: str = "sha1") -> str:
    if counter < 0:
        raise ValueError("counter must be non-negative")
    if digits < 6 or digits > 10:
        raise ValueError("digits out of range")
    hash_name = algorithm.lower()
    if hash_name not in ("sha1", "sha256", "sha512"):
        raise ValueError("unsupported algorithm")
    key = _decode_secret(secret_b32)
    digest = hmac.new(key, struct.pack(">Q", counter), getattr(hashlib, hash_name)).digest()
    offset = digest[-1] & 0x0F
    code_int = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return f"{code_int:0{digits}d}"


def totp_code(
    secret_b32: str,
    at: float | None = None,
    period: int = DEFAULT_PERIOD,
    digits: int = DEFAULT_DIGITS,
    algorithm: str = "sha1",
) -> str:
    if period <= 0:
        raise ValueError("period must be positive")
    ts = time.time() if at is None else float(at)
    if ts < 0:
        ts = 0.0
    return hotp(secret_b32, int(ts // period), digits=digits, algorithm=algorithm)


def verify_totp(
    secret_b32: str,
    code: str,
    *,
    at: float,
    window: int = 1,
    period: int = DEFAULT_PERIOD,
    digits: int = DEFAULT_DIGITS,
    algorithm: str = "sha1",
    last_used_step: int | None = None,
) -> int | None:
    """Return the matched time-step, or ``None`` when the code is invalid.

    Steps at or before ``last_used_step`` are rejected to prevent replay.
    """
    if not isinstance(code, str):
        return None
    candidate = code.strip()
    if len(candidate) != digits or not candidate.isdigit():
        return None
    if period <= 0:
        return None
    try:
        _decode_secret(secret_b32)
    except ValueError:
        return None
    current = int(float(at) // period)
    span = max(0, int(window))
    # Check newest steps first so a rare collision records the highest step.
    for step in range(current + span, current - span - 1, -1):
        if step < 0:
            continue
        if last_used_step is not None and step <= last_used_step:
            continue
        try:
            expected = hotp(secret_b32, step, digits=digits, algorithm=algorithm)
        except ValueError:
            return None
        if hmac.compare_digest(expected, candidate):
            return step
    return None
