"""Passive TLS decryption from imported NSS key-log (SSLKEYLOGFILE) secrets.

Supported key-log labels:
  * CLIENT_RANDOM                         (TLS <= 1.2 master secret, 48 bytes)
  * CLIENT_HANDSHAKE_TRAFFIC_SECRET       (TLS 1.3 handshake epoch)
  * SERVER_HANDSHAKE_TRAFFIC_SECRET       (TLS 1.3 handshake epoch)
  * CLIENT_TRAFFIC_SECRET_0               (TLS 1.3 application epoch)
  * SERVER_TRAFFIC_SECRET_0               (TLS 1.3 application epoch)
  * EXPORTER_SECRET                       (parsed/accepted, not needed for records)

Supported AEAD suites: AES_128_GCM_SHA256, AES_256_GCM_SHA384 and
CHACHA20_POLY1305_SHA256 (TLS 1.2 and TLS 1.3). CBC/CCM suites and TLS
versions outside SSL3.0..TLS1.3 are reported as unsupported, never guessed.
Plaintext is returned to the caller in memory only; this module never writes
keys or plaintext to disk and never logs secrets.
"""
from __future__ import annotations

import hmac
import struct
from dataclasses import dataclass, field
from typing import Any, Mapping

from . import tls_fingerprint

try:  # optional dependency: keep importing this module safe without cryptography
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM as _AESGCM
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305 as _ChaCha20Poly1305
    _CRYPTO_IMPORT_ERROR: str | None = None
except Exception as _exc:  # pragma: no cover - exercised via monkeypatch in tests
    _AESGCM = None
    _ChaCha20Poly1305 = None
    _CRYPTO_IMPORT_ERROR = type(_exc).__name__


def crypto_available() -> bool:
    """True when the AEAD primitives needed for decryption can be imported."""
    return _AESGCM is not None and _ChaCha20Poly1305 is not None


MAX_KEYLOG_BYTES = 2 * 1024 * 1024
MAX_KEYLOG_LINES = 5000

#: accepted key-log labels -> accepted secret byte lengths
KEYLOG_LABEL_SECRET_BYTES: dict[str, frozenset[int]] = {
    "CLIENT_RANDOM": frozenset({48}),
    "CLIENT_HANDSHAKE_TRAFFIC_SECRET": frozenset({32, 48}),
    "SERVER_HANDSHAKE_TRAFFIC_SECRET": frozenset({32, 48}),
    "CLIENT_TRAFFIC_SECRET_0": frozenset({32, 48}),
    "SERVER_TRAFFIC_SECRET_0": frozenset({32, 48}),
    "EXPORTER_SECRET": frozenset({32, 48}),
}
KNOWN_KEYLOG_LABELS = frozenset(KEYLOG_LABEL_SECRET_BYTES)
TLS13_KEYLOG_LABELS = frozenset({
    "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
    "SERVER_HANDSHAKE_TRAFFIC_SECRET",
    "CLIENT_TRAFFIC_SECRET_0",
    "SERVER_TRAFFIC_SECRET_0",
})

#: decrypt_status values exposed on TlsSession / API
DECRYPT_STATUSES = (
    "not_attempted",
    "no_key",
    "decrypted",
    "no_app_data",
    "unsupported_cipher",
    "unsupported_version",
    "failed",
)


class KeylogFormatError(ValueError):
    """Raised when a whole key-log document violates structural limits."""

    def __init__(self, reason: str, message: str | None = None):
        super().__init__(message or reason)
        self.reason = reason


@dataclass(slots=True)
class KeylogEntry:
    label: str
    client_random: str  # 64 lowercase hex chars
    secret_hex: str  # lowercase hex; never logs or returns this value
    line_no: int = 0


@dataclass(slots=True)
class KeylogParseResult:
    entries: list[KeylogEntry] = field(default_factory=list)
    rejected: list[dict[str, Any]] = field(default_factory=list)  # {line, reason} — never contains secrets
    total_lines: int = 0
    blank_lines: int = 0
    comment_lines: int = 0

    @property
    def valid_count(self) -> int:
        return len(self.entries)


def _is_hex(value: str) -> bool:
    if not value or len(value) % 2:
        return False
    try:
        bytes.fromhex(value)
    except ValueError:
        return False
    return True


def parse_keylog_text(text: str | bytes, *, max_lines: int = MAX_KEYLOG_LINES) -> KeylogParseResult:
    """Parse NSS key-log text. Malformed/unknown lines are rejected individually.

    Rejection reasons are stable codes (malformed_line, unknown_label,
    invalid_client_random, invalid_secret) and never echo key material.
    """
    if isinstance(text, (bytes, bytearray)):
        text = bytes(text).decode("utf-8", errors="replace")
    if text.startswith("\ufeff"):
        text = text[1:]
    lines = text.splitlines()
    if len(lines) > max_lines:
        raise KeylogFormatError("too_many_lines", f"keylog exceeds {max_lines} lines")
    result = KeylogParseResult(total_lines=len(lines))
    for idx, raw in enumerate(lines, start=1):
        stripped = raw.strip()
        if not stripped:
            result.blank_lines += 1
            continue
        if stripped.startswith("#"):
            result.comment_lines += 1
            continue
        parts = stripped.split()
        if len(parts) != 3:
            result.rejected.append({"line": idx, "reason": "malformed_line"})
            continue
        label, client_random, secret_hex = parts
        if label not in KNOWN_KEYLOG_LABELS:
            result.rejected.append({"line": idx, "reason": "unknown_label"})
            continue
        cr = client_random.lower()
        sec = secret_hex.lower()
        if len(cr) != 64 or not _is_hex(cr):
            result.rejected.append({"line": idx, "reason": "invalid_client_random"})
            continue
        expected = KEYLOG_LABEL_SECRET_BYTES[label]
        if not _is_hex(sec) or (len(sec) // 2) not in expected:
            result.rejected.append({"line": idx, "reason": "invalid_secret"})
            continue
        result.entries.append(KeylogEntry(label=label, client_random=cr, secret_hex=sec, line_no=idx))
    return result


@dataclass(slots=True)
class DecryptResult:
    status: str = "not_attempted"
    error: str | None = None
    client_plaintext: bytes = b""
    server_plaintext: bytes = b""
    client_random: str | None = None
    version_code: int | None = None
    cipher_suite: int | None = None
    cipher_name: str | None = None
    records_decrypted: int = 0
    app_records_decrypted: int = 0
    handshake_decrypted: int = 0
    key_update: int = 0

    @property
    def decrypted(self) -> bool:
        return self.status == "decrypted"


@dataclass(frozen=True, slots=True)
class _SuiteInfo:
    name: str
    aead: str  # aes | chacha
    key_len: int
    iv_len: int  # TLS 1.2 fixed IV length (GCM=4, ChaCha20=12); TLS 1.3 always uses 12
    hash_name: str


def _suite_info(cipher_suite: int | None) -> _SuiteInfo | None:
    if cipher_suite is None:
        return None
    name = tls_fingerprint.cipher_suite_name(int(cipher_suite))
    if name.endswith("AES_128_GCM_SHA256"):
        return _SuiteInfo(name=name, aead="aes", key_len=16, iv_len=4, hash_name="sha256")
    if name.endswith("AES_256_GCM_SHA384"):
        return _SuiteInfo(name=name, aead="aes", key_len=32, iv_len=4, hash_name="sha384")
    if name.endswith("CHACHA20_POLY1305_SHA256"):
        return _SuiteInfo(name=name, aead="chacha", key_len=32, iv_len=12, hash_name="sha256")
    return None


def _p_hash(secret: bytes, seed: bytes, length: int, hash_name: str) -> bytes:
    out = bytearray()
    a = hmac.new(secret, seed, hash_name).digest()
    while len(out) < length:
        out += hmac.new(secret, a + seed, hash_name).digest()
        a = hmac.new(secret, a, hash_name).digest()
    return bytes(out[:length])


def _tls12_prf(secret: bytes, label: str, seed: bytes, length: int, hash_name: str) -> bytes:
    return _p_hash(secret, label.encode("ascii") + seed, length, hash_name)


def _hkdf_expand(secret: bytes, info: bytes, length: int, hash_name: str) -> bytes:
    out = bytearray()
    block = b""
    counter = 1
    while len(out) < length:
        block = hmac.new(secret, block + info + bytes([counter]), hash_name).digest()
        out += block
        counter += 1
    return bytes(out[:length])


def _tls13_expand_label(secret: bytes, label: str, context: bytes, length: int, hash_name: str) -> bytes:
    full = b"tls13 " + label.encode("ascii")
    info = struct.pack("!H", length) + bytes([len(full)]) + full + bytes([len(context)]) + context
    return _hkdf_expand(secret, info, length, hash_name)


def _xor_nonce(iv: bytes, seq: int) -> bytes:
    pad = seq.to_bytes(len(iv), "big")
    return bytes(a ^ b for a, b in zip(iv, pad))


def _extract_handshake_messages(buf: bytearray) -> list[tuple[int, bytes]]:
    """Pull complete TLS handshake messages (type, body) out of *buf*."""
    messages: list[tuple[int, bytes]] = []
    offset = 0
    while len(buf) - offset >= 4:
        mtype = buf[offset]
        mlen = int.from_bytes(buf[offset + 1 : offset + 4], "big")
        if len(buf) - offset < 4 + mlen:
            break
        messages.append((mtype, bytes(buf[offset + 4 : offset + 4 + mlen])))
        offset += 4 + mlen
    if offset:
        del buf[:offset]
    return messages


def _open_aead(suite: _SuiteInfo, key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes:
    if suite.aead == "aes":
        return _AESGCM(key).decrypt(nonce, ciphertext, aad)
    return _ChaCha20Poly1305(key).decrypt(nonce, ciphertext, aad)


@dataclass(slots=True)
class _DirResult:
    plaintext: bytes = b""
    records_decrypted: int = 0
    app_records: int = 0
    handshake_records: int = 0
    key_updates: int = 0
    attempted: int = 0
    failures: int = 0
    error: str | None = None


def _decrypt_tls12_direction(stream: bytes, *, key: bytes, fixed_iv: bytes, suite: _SuiteInfo) -> _DirResult:
    res = _DirResult()
    plaintext = bytearray()
    encrypted = False
    seq = 0
    try:
        records = list(tls_fingerprint.iter_tls_records(stream))
    except Exception:
        res.error = "malformed_tls_stream"
        return res
    for ctype, ver, payload in records:
        if not encrypted:
            if ctype == 20:  # ChangeCipherSpec: next encrypted record uses seq 0
                encrypted = True
                seq = 0
            continue
        if ctype == 20:  # stray CCS inside encrypted epoch is not encrypted
            continue
        res.attempted += 1
        tag_len = 16
        if len(payload) < tag_len:
            res.failures += 1
            res.error = "malformed_record"
            break
        if suite.aead == "aes":
            if len(payload) < 8 + tag_len:
                res.failures += 1
                res.error = "malformed_record"
                break
            explicit = payload[:8]
            ciphertext = payload[8:]
            nonce = fixed_iv + explicit
        else:
            ciphertext = payload
            nonce = _xor_nonce(fixed_iv, seq)
        plain_len = len(ciphertext) - tag_len
        aad = struct.pack("!Q", seq) + bytes([ctype]) + struct.pack("!H", ver) + struct.pack("!H", plain_len)
        try:
            plain = _open_aead(suite, key, nonce, ciphertext, aad)
        except Exception:
            res.failures += 1
            if res.records_decrypted == 0:
                res.error = "decrypt_failed"
            else:
                res.error = "partial_decrypt"
            break
        seq += 1
        res.records_decrypted += 1
        if ctype == 22:
            res.handshake_records += 1
        elif ctype == 23:
            res.app_records += 1
            plaintext += plain
    res.plaintext = bytes(plaintext)
    return res


def _decrypt_tls13_direction(
    stream: bytes,
    *,
    handshake_secret_hex: str | None,
    app_secret_hex: str | None,
    suite: _SuiteInfo,
) -> _DirResult:
    res = _DirResult()
    plaintext = bytearray()
    try:
        records = list(tls_fingerprint.iter_tls_records(stream))
    except Exception:
        res.error = "malformed_tls_stream"
        return res
    hash_len = 32 if suite.hash_name == "sha256" else 48
    # epoch: handshake | app | await_app | done
    if handshake_secret_hex is not None:
        epoch = "handshake"
        secret = bytes.fromhex(handshake_secret_hex)
    elif app_secret_hex is not None:
        epoch = "await_app"
        secret = bytes.fromhex(app_secret_hex)
    else:
        res.error = "missing_traffic_secret"
        return res
    app_secret = bytes.fromhex(app_secret_hex) if app_secret_hex is not None else None
    seq = 0
    key = _tls13_expand_label(secret, "key", b"", suite.key_len, suite.hash_name)
    iv = _tls13_expand_label(secret, "iv", b"", 12, suite.hash_name)
    hs_buf = bytearray()
    app_hs_buf = bytearray()

    def _derive(s: bytes) -> tuple[bytes, bytes]:
        return (
            _tls13_expand_label(s, "key", b"", suite.key_len, suite.hash_name),
            _tls13_expand_label(s, "iv", b"", 12, suite.hash_name),
        )

    def _apply_key_updates(content: bytes) -> None:
        nonlocal secret, key, iv, seq
        app_hs_buf.extend(content)
        for mtype, _body in _extract_handshake_messages(app_hs_buf):
            if mtype == 24:  # KeyUpdate
                secret = _tls13_expand_label(secret, "traffic upd", b"", hash_len, suite.hash_name)
                key, iv = _derive(secret)
                seq = 0
                res.key_updates += 1

    for outer_type, ver, payload in records:
        if outer_type != 23:
            # plaintext handshake records (ClientHello/ServerHello) and CCS
            continue
        if epoch == "done":
            res.error = "missing_app_secret"
            break
        if epoch == "await_app":
            # handshake records are opaque without the handshake secret; retry
            # the app secret with seq unchanged until the first success.
            nonce = _xor_nonce(iv, seq)
            aad = bytes([0x17]) + struct.pack("!H", ver) + struct.pack("!H", len(payload))
            res.attempted += 1
            try:
                plain = _open_aead(suite, key, nonce, payload, aad)
            except Exception:
                res.failures += 1
                continue
            res.failures = 0  # failures were skipped handshake-epoch records
            inner_type = plain[-1]
            content = plain[:-1]
            seq += 1
            res.records_decrypted += 1
            if inner_type == 22:
                _apply_key_updates(content)
                res.handshake_records += 1
            elif inner_type == 23:
                res.app_records += 1
                plaintext += content
            continue
        # handshake or app epoch with known key
        res.attempted += 1
        nonce = _xor_nonce(iv, seq)
        aad = bytes([0x17]) + struct.pack("!H", ver) + struct.pack("!H", len(payload))
        try:
            plain = _open_aead(suite, key, nonce, payload, aad)
        except Exception:
            res.failures += 1
            res.error = "decrypt_failed" if res.records_decrypted == 0 else "partial_decrypt"
            break
        inner_type = plain[-1]
        content = plain[:-1]
        seq += 1
        res.records_decrypted += 1
        if epoch == "handshake":
            res.handshake_records += 1
            if inner_type == 22:
                hs_buf.extend(content)
                finished = any(mtype == 20 for mtype, _body in _extract_handshake_messages(hs_buf))
                if finished:
                    if app_secret is not None:
                        epoch = "app"
                        secret = app_secret
                        key, iv = _derive(secret)
                        seq = 0
                    else:
                        epoch = "done"
            continue
        # app epoch
        if inner_type == 22:
            res.handshake_records += 1
            _apply_key_updates(content)
        elif inner_type == 23:
            res.app_records += 1
            plaintext += content
        # inner type 21 (alert) carries no application bytes
    res.plaintext = bytes(plaintext)
    if res.records_decrypted == 0 and res.failures > 0 and res.error is None:
        res.error = "decrypt_failed"
    return res


def _decrypt_tls12(
    client_stream: bytes,
    server_stream: bytes,
    *,
    client_random: str,
    keys: Mapping[str, str],
    cipher_suite: int,
    version_code: int,
    suite: _SuiteInfo,
    server_random: bytes | None,
) -> DecryptResult:
    result = DecryptResult(
        client_random=client_random,
        version_code=version_code,
        cipher_suite=cipher_suite,
        cipher_name=suite.name,
    )
    master_hex = keys.get("CLIENT_RANDOM")
    if not master_hex:
        result.status = "failed"
        result.error = "missing_client_random_secret"
        return result
    try:
        master = bytes.fromhex(master_hex)
        client_random_bytes = bytes.fromhex(client_random)
    except ValueError:
        result.status = "failed"
        result.error = "invalid_key_material"
        return result
    if len(master) != 48 or len(client_random_bytes) != 32:
        result.status = "failed"
        result.error = "invalid_key_material"
        return result
    if not server_random:
        result.status = "failed"
        result.error = "missing_server_hello"
        return result
    needed = 2 * suite.key_len + 2 * suite.iv_len
    key_block = _tls12_prf(master, "key expansion", server_random + client_random_bytes, needed, suite.hash_name)
    off = 0
    client_key = key_block[off : off + suite.key_len]; off += suite.key_len
    server_key = key_block[off : off + suite.key_len]; off += suite.key_len
    client_iv = key_block[off : off + suite.iv_len]; off += suite.iv_len
    server_iv = key_block[off : off + suite.iv_len]
    c_res = _decrypt_tls12_direction(client_stream, key=client_key, fixed_iv=client_iv, suite=suite)
    s_res = _decrypt_tls12_direction(server_stream, key=server_key, fixed_iv=server_iv, suite=suite)
    return _finalize(result, c_res, s_res)


def _decrypt_tls13(
    client_stream: bytes,
    server_stream: bytes,
    *,
    client_random: str,
    keys: Mapping[str, str],
    cipher_suite: int,
    version_code: int,
    suite: _SuiteInfo,
) -> DecryptResult:
    result = DecryptResult(
        client_random=client_random,
        version_code=version_code,
        cipher_suite=cipher_suite,
        cipher_name=suite.name,
    )
    chs = keys.get("CLIENT_HANDSHAKE_TRAFFIC_SECRET")
    shs = keys.get("SERVER_HANDSHAKE_TRAFFIC_SECRET")
    cas = keys.get("CLIENT_TRAFFIC_SECRET_0")
    sas = keys.get("SERVER_TRAFFIC_SECRET_0")
    if not any((chs, shs, cas, sas)):
        result.status = "failed"
        result.error = "missing_traffic_secret"
        return result
    c_res = _decrypt_tls13_direction(client_stream, handshake_secret_hex=chs, app_secret_hex=cas, suite=suite)
    s_res = _decrypt_tls13_direction(server_stream, handshake_secret_hex=shs, app_secret_hex=sas, suite=suite)
    return _finalize(result, c_res, s_res)


def _finalize(result: DecryptResult, c_res: _DirResult, s_res: _DirResult) -> DecryptResult:
    result.client_plaintext = c_res.plaintext
    result.server_plaintext = s_res.plaintext
    result.records_decrypted = c_res.records_decrypted + s_res.records_decrypted
    result.app_records_decrypted = c_res.app_records + s_res.app_records
    result.handshake_decrypted = c_res.handshake_records + s_res.handshake_records
    result.key_update = c_res.key_updates + s_res.key_updates
    attempted = c_res.attempted + s_res.attempted
    failures = c_res.failures + s_res.failures
    errors = [e for e in (c_res.error, s_res.error) if e]
    error: str | None = None
    if errors:
        if "partial_decrypt" in errors or result.records_decrypted > 0 and failures > 0:
            error = "partial_decrypt"
        else:
            error = errors[0]
    if result.app_records_decrypted > 0:
        result.status = "decrypted"
        result.error = error
    elif error == "missing_app_secret":
        result.status = "failed"
        result.error = error
    elif result.handshake_decrypted > 0 or (attempted > 0 and failures == 0):
        result.status = "no_app_data"
        result.error = error
    elif attempted > 0 and failures > 0:
        result.status = "failed"
        result.error = error or "decrypt_failed"
    elif error in ("missing_traffic_secret", "missing_app_secret"):
        result.status = "failed"
        result.error = error
    else:
        result.status = "no_app_data"
        result.error = None
    return result


def decrypt_tls_streams(
    client_stream: bytes,
    server_stream: bytes,
    *,
    client_random: str | None = None,
    keys: Mapping[str, str] | None = None,
    cipher_suite: int | None = None,
    version: int | None = None,
    server_random: bytes | None = None,
) -> DecryptResult:
    """Attempt passive decryption of a reassembled TLS conversation.

    keys maps key-log labels to hex-encoded secrets for ONE client_random.
    Returns a structured DecryptResult; never raises for malformed input.
    """
    result = DecryptResult(client_random=client_random, version_code=version, cipher_suite=cipher_suite)
    try:
        return _decrypt_tls_streams_impl(
            bytes(client_stream or b""),
            bytes(server_stream or b""),
            client_random=client_random,
            keys=dict(keys or {}),
            cipher_suite=cipher_suite,
            version=version,
            server_random=server_random,
            result=result,
        )
    except Exception:
        fallback = DecryptResult(
            status="failed",
            error="decrypt_internal_error",
            client_random=client_random,
            version_code=version,
            cipher_suite=cipher_suite,
        )
        return fallback


def _decrypt_tls_streams_impl(
    client_stream: bytes,
    server_stream: bytes,
    *,
    client_random: str | None,
    keys: dict[str, str],
    cipher_suite: int | None,
    version: int | None,
    server_random: bytes | None,
    result: DecryptResult,
) -> DecryptResult:
    # Fill in handshake parameters from the streams when not supplied.
    need_parse = client_random is None or cipher_suite is None or version is None or server_random is None
    ch = None
    flight = None
    if need_parse:
        ch = tls_fingerprint.parse_client_hello(client_stream)
        flight = tls_fingerprint.parse_server_flight(server_stream)
        if client_random is None and ch is not None and ch.random:
            client_random = ch.random.hex()
        if flight is not None and flight.server_hello is not None:
            if cipher_suite is None:
                cipher_suite = flight.server_hello.cipher_suite
            if version is None:
                version = flight.server_hello.effective_version
            if server_random is None:
                server_random = flight.server_hello.random
        if version is None and ch is not None:
            version = max(ch.supported_versions) if ch.supported_versions else ch.version
    if client_random is None:
        result.status = "failed"
        result.error = "missing_client_random"
        return result
    result.client_random = client_random.lower()
    if not keys:
        result.status = "no_key"
        result.error = "no_key_material"
        result.version_code = version
        result.cipher_suite = cipher_suite
        return result
    if not crypto_available():
        result.status = "failed"
        result.error = "crypto_unavailable"
        result.version_code = version
        result.cipher_suite = cipher_suite
        return result
    if version is None:
        version = 0x0304 if any(k in keys for k in TLS13_KEYLOG_LABELS) else 0x0303
    result.version_code = version
    if version == 0x0304:
        if cipher_suite is None:
            result.status = "failed"
            result.error = "missing_cipher_suite"
            return result
        suite = _suite_info(cipher_suite)
        result.cipher_suite = cipher_suite
        if suite is None:
            result.cipher_name = tls_fingerprint.cipher_suite_name(cipher_suite)
            result.status = "unsupported_cipher"
            result.error = "unsupported_cipher_suite"
            return result
        return _decrypt_tls13(
            client_stream,
            server_stream,
            client_random=result.client_random or client_random,
            keys=keys,
            cipher_suite=cipher_suite,
            version_code=version,
            suite=suite,
        )
    if 0x0300 <= version <= 0x0303:
        if cipher_suite is None:
            result.status = "failed"
            result.error = "missing_cipher_suite"
            return result
        suite = _suite_info(cipher_suite)
        result.cipher_suite = cipher_suite
        if suite is None:
            result.cipher_name = tls_fingerprint.cipher_suite_name(cipher_suite)
            result.status = "unsupported_cipher"
            result.error = "unsupported_cipher_suite"
            return result
        return _decrypt_tls12(
            client_stream,
            server_stream,
            client_random=result.client_random or client_random,
            keys=keys,
            cipher_suite=cipher_suite,
            version_code=version,
            suite=suite,
            server_random=server_random,
        )
    result.status = "unsupported_version"
    result.error = "unsupported_tls_version"
    return result


__all__ = [
    "DECRYPT_STATUSES",
    "DecryptResult",
    "KEYLOG_LABEL_SECRET_BYTES",
    "KNOWN_KEYLOG_LABELS",
    "KeylogEntry",
    "KeylogFormatError",
    "KeylogParseResult",
    "MAX_KEYLOG_BYTES",
    "MAX_KEYLOG_LINES",
    "TLS13_KEYLOG_LABELS",
    "crypto_available",
    "decrypt_tls_streams",
    "parse_keylog_text",
]
