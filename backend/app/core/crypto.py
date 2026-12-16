"""Symmetric encryption for secrets stored at rest (e.g. TOTP secrets).

Keys are derived from ``NDR_SECRET_KEY`` with HMAC-SHA256. The wire format is
``tjenc:v1:<base64url(nonce || ciphertext || tag)>`` where the ciphertext is a
HMAC-SHA256 keystream XOR and the tag is HMAC-SHA256 over version+nonce+cipher.
Decryption failures are always explicit and never silently ignored.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets

from app.core.config import settings

_PREFIX = "tjenc:v1:"
_VERSION = b"v1"
_NONCE_LEN = 16
_TAG_LEN = 32


class SecretDecryptError(ValueError):
    """Raised when an encrypted blob is malformed, tampered with or undecryptable."""


def _secret_key_bytes() -> bytes:
    secret = getattr(settings, "secret_key", "") or ""
    if not secret:
        raise SecretDecryptError("服务端密钥未配置，无法解密敏感数据")
    return secret.encode("utf-8") if isinstance(secret, str) else bytes(secret)


def _derive(purpose: bytes) -> bytes:
    return hmac.new(_secret_key_bytes(), b"sulan-ndr:" + purpose, hashlib.sha256).digest()


def _keystream(key: bytes, nonce: bytes, length: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < length:
        out.extend(hmac.new(key, nonce + counter.to_bytes(4, "big"), hashlib.sha256).digest())
        counter += 1
    return bytes(out[:length])


def _xor(data: bytes, stream: bytes) -> bytes:
    return bytes(a ^ b for a, b in zip(data, stream))


def encrypt_secret(plaintext: str) -> str:
    """Encrypt a UTF-8 secret string with an authenticated versioned envelope."""
    if not isinstance(plaintext, str):
        raise TypeError("plaintext must be str")
    data = plaintext.encode("utf-8")
    nonce = secrets.token_bytes(_NONCE_LEN)
    cipher = _xor(data, _keystream(_derive(b"enc"), nonce, len(data)))
    tag = hmac.new(_derive(b"mac"), _VERSION + nonce + cipher, hashlib.sha256).digest()
    token = base64.urlsafe_b64encode(nonce + cipher + tag).decode("ascii").rstrip("=")
    return _PREFIX + token


def decrypt_secret(token: str) -> str:
    """Decrypt and verify an envelope produced by :func:`encrypt_secret`."""
    if not isinstance(token, str) or not token.startswith(_PREFIX):
        raise SecretDecryptError("密文格式无效")
    encoded = token[len(_PREFIX):]
    if not encoded or any(ch not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_" for ch in encoded):
        raise SecretDecryptError("密文格式无效")
    try:
        raw = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
    except Exception as exc:  # pragma: no cover - defensive
        raise SecretDecryptError("密文格式无效") from exc
    if len(raw) < _NONCE_LEN + _TAG_LEN:
        raise SecretDecryptError("密文格式无效")
    nonce = raw[:_NONCE_LEN]
    cipher = raw[_NONCE_LEN:-_TAG_LEN]
    tag = raw[-_TAG_LEN:]
    expected = hmac.new(_derive(b"mac"), _VERSION + nonce + cipher, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected):
        raise SecretDecryptError("密文完整性校验失败")
    stream = _keystream(_derive(b"enc"), nonce, len(cipher))
    try:
        return _xor(cipher, stream).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SecretDecryptError("密文解码失败") from exc
