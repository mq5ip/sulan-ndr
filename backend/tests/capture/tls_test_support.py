"""Synthetic TLS 1.2 / TLS 1.3 stream builders for passive-decryption tests.

Pure test support: deterministic encryption helpers independent of the production
decryptor (so the tests exercise an independently implemented key schedule).
"""
from __future__ import annotations

import hashlib
import hmac
import struct
from datetime import datetime, timedelta, timezone

from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

from app.domains.capture import demo_pcap, tls_fingerprint

SUITE_PARAMS = {
    # TLS 1.2 AEAD suites: (aead, key_len, explicit iv len / tls13 always 12, hash)
    0xC02F: ("aes", 16, 4, "sha256"),
    0xC030: ("aes", 32, 4, "sha384"),
    0xCCA8: ("chacha", 32, 12, "sha256"),
    0x1301: ("aes", 16, 12, "sha256"),
    0x1302: ("aes", 32, 12, "sha384"),
    0x1303: ("chacha", 32, 12, "sha256"),
}


def xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def prf12(secret: bytes, label: str, seed: bytes, length: int, hash_name: str) -> bytes:
    """TLS 1.2 PRF (P_hash with HMAC-SHA256/384)."""
    seed_full = label.encode("ascii") + seed
    digestmod = hashlib.sha256 if hash_name == "sha256" else hashlib.sha384
    out = b""
    a = hmac.new(secret, seed_full, digestmod).digest()
    while len(out) < length:
        out += hmac.new(secret, a + seed_full, digestmod).digest()
        a = hmac.new(secret, a, digestmod).digest()
    return out[:length]


def hkdf_expand(secret: bytes, info: bytes, length: int, hash_name: str) -> bytes:
    digestmod = hashlib.sha256 if hash_name == "sha256" else hashlib.sha384
    out = b""
    t = b""
    counter = 1
    while len(out) < length:
        t = hmac.new(secret, t + info + bytes([counter]), digestmod).digest()
        out += t
        counter += 1
    return out[:length]


def tls13_expand_label(secret: bytes, label: str, context: bytes, length: int, hash_name: str) -> bytes:
    full_label = b"tls13 " + label.encode("ascii")
    info = (
        struct.pack("!H", length)
        + bytes([len(full_label)])
        + full_label
        + bytes([len(context)])
        + context
    )
    return hkdf_expand(secret, info, length, hash_name)


def _chunks(data: bytes, count: int) -> list[bytes]:
    if not data:
        return []
    count = max(1, min(count, len(data)))
    size = len(data) // count or 1
    parts = [data[i * size:(i + 1) * size] for i in range(count - 1)]
    rest = data[(count - 1) * size:]
    if rest:
        parts.append(rest)
    return [p for p in parts if p]


def _tls12_encrypt_record(ct: str, plaintext: bytes, seq: int, key: bytes, iv: bytes, suite: int) -> bytes:
    aead, _key_len, _iv_len, _hash = SUITE_PARAMS[suite]
    version = 0x0303
    aad = seq.to_bytes(8, "big") + bytes([ct]) + struct.pack("!HH", version, len(plaintext))
    if aead == "aes":
        explicit = struct.pack("!Q", seq)
        nonce = iv + explicit
        ct_bytes = AESGCM(key).encrypt(nonce, plaintext, aad)
        payload = explicit + ct_bytes
    else:
        nonce = xor_bytes(iv, seq.to_bytes(12, "big"))
        payload = ChaCha20Poly1305(key).encrypt(nonce, plaintext, aad)
    return tls_fingerprint.encode_tls_record(ct, payload, version=version)


def tls12_streams(
    suite: int,
    *,
    sni: str = "secure.example.com",
    client_random: bytes | None = None,
    server_random: bytes | None = None,
    master_secret: bytes | None = None,
    http_request: bytes = b"",
    http_response: bytes = b"",
    split_app: int = 2,
) -> dict:
    """Build an encrypted TLS 1.2 conversation with AEAD application records."""
    aead, key_len, iv_len, hash_name = SUITE_PARAMS[suite]
    client_random = client_random or bytes(range(32))
    server_random = server_random or bytes(range(32, 64))
    master_secret = master_secret or bytes((i * 7 + 3) % 256 for i in range(48))
    key_block = prf12(master_secret, "key expansion", server_random + client_random,
                      2 * key_len + 2 * iv_len, hash_name)
    client_key = key_block[:key_len]
    server_key = key_block[key_len:2 * key_len]
    client_iv = key_block[2 * key_len:2 * key_len + iv_len]
    server_iv = key_block[2 * key_len + iv_len:2 * key_len + 2 * iv_len]

    ch = tls_fingerprint.build_client_hello_handshake(
        version=0x0303, ciphers=[suite], sni=sni, alpn=["http/1.1"],
        supported_versions=(0x0303,), random=client_random,
    )
    sh = tls_fingerprint.build_server_hello_handshake(
        version=0x0303, cipher=suite, alpn="http/1.1", random=server_random,
    )
    shd = tls_fingerprint.build_server_hello_done_handshake()
    finished = b"\x14\x00\x00\x0c" + b"\x5a" * 12

    client_stream = tls_fingerprint.encode_tls_record(22, ch) + tls_fingerprint.encode_tls_record(20, b"\x01")
    server_stream = tls_fingerprint.encode_tls_record(22, sh) + tls_fingerprint.encode_tls_record(22, shd)
    server_stream += tls_fingerprint.encode_tls_record(20, b"\x01")
    cseq = 0
    sseq = 0
    client_stream += _tls12_encrypt_record(22, finished, cseq, client_key, client_iv, suite)
    cseq += 1
    server_stream += _tls12_encrypt_record(22, finished, sseq, server_key, server_iv, suite)
    sseq += 1
    for part in _chunks(http_request, split_app):
        client_stream += _tls12_encrypt_record(23, part, cseq, client_key, client_iv, suite)
        cseq += 1
    for part in _chunks(http_response, split_app):
        server_stream += _tls12_encrypt_record(23, part, sseq, server_key, server_iv, suite)
        sseq += 1
    return {
        "suite": suite,
        "client_stream": client_stream,
        "server_stream": server_stream,
        "client_random": client_random,
        "server_random": server_random,
        "master_secret": master_secret,
        "http_request": http_request,
        "http_response": http_response,
        "keys": {"CLIENT_RANDOM": master_secret.hex()},
        "split_app": split_app,
    }


def _tls13_encrypt_record(secret: bytes, seq: int, inner_type: int, plaintext: bytes, suite: int) -> bytes:
    aead, key_len, _iv_len, hash_name = SUITE_PARAMS[suite]
    key = tls13_expand_label(secret, "key", b"", key_len, hash_name)
    iv = tls13_expand_label(secret, "iv", b"", 12, hash_name)
    nonce = xor_bytes(iv, seq.to_bytes(12, "big"))
    version = 0x0303
    inner = plaintext + bytes([inner_type])
    aad = bytes([0x17]) + struct.pack("!HH", version, len(inner) + 16)
    if aead == "aes":
        ct = AESGCM(key).encrypt(nonce, inner, aad)
    else:
        ct = ChaCha20Poly1305(key).encrypt(nonce, inner, aad)
    return tls_fingerprint.encode_tls_record(23, ct, version=version)


def tls13_streams(
    suite: int,
    *,
    sni: str = "tls13.example.com",
    client_random: bytes | None = None,
    server_random: bytes | None = None,
    http_request: bytes = b"",
    http_response: bytes = b"",
    split_app: int = 2,
    key_update_server: bool = False,
) -> dict:
    """Build an encrypted TLS 1.3 conversation (handshake + application epochs)."""
    aead, key_len, _iv_len, hash_name = SUITE_PARAMS[suite]
    hash_len = 32 if hash_name == "sha256" else 48
    client_random = client_random or bytes(range(32))
    server_random = server_random or bytes(range(32, 64))
    chs = bytes([0x11]) * hash_len
    shs = bytes([0x22]) * hash_len
    cas = bytes([0x33]) * hash_len
    orig_sas = sas = bytes([0x44]) * hash_len

    ch = tls_fingerprint.build_client_hello_handshake(
        version=0x0303, ciphers=[suite], sni=sni, alpn=["http/1.1"],
        supported_versions=(0x0304, 0x0303), random=client_random,
    )
    sh = tls_fingerprint.build_server_hello_handshake(
        version=0x0303, cipher=suite, selected_version=0x0304, alpn="http/1.1", random=server_random,
    )
    finished = b"\x14\x00\x00\x0c" + b"\x6b" * 12
    encrypted_extensions = b"\x08\x00\x00\x02\x00\x00"

    client_stream = tls_fingerprint.encode_tls_record(22, ch) + tls_fingerprint.encode_tls_record(20, b"\x01")
    client_stream += _tls13_encrypt_record(chs, 0, 22, finished, suite)
    cseq = 0
    for part in _chunks(http_request, split_app):
        client_stream += _tls13_encrypt_record(cas, cseq, 23, part, suite)
        cseq += 1

    server_stream = tls_fingerprint.encode_tls_record(22, sh) + tls_fingerprint.encode_tls_record(20, b"\x01")
    server_stream += _tls13_encrypt_record(shs, 0, 22, encrypted_extensions, suite)
    server_stream += _tls13_encrypt_record(shs, 1, 22, finished, suite)
    server_chunks = _chunks(http_response, split_app)
    sseq = 0
    for idx, part in enumerate(server_chunks):
        if key_update_server and idx == 1:
            key_update_msg = b"\x18\x00\x00\x01\x00"
            server_stream += _tls13_encrypt_record(sas, sseq, 22, key_update_msg, suite)
            sseq = 0
            sas = tls13_expand_label(sas, "traffic upd", b"", hash_len, hash_name)
        server_stream += _tls13_encrypt_record(sas, sseq, 23, part, suite)
        sseq += 1

    keys = {
        "CLIENT_HANDSHAKE_TRAFFIC_SECRET": chs.hex(),
        "SERVER_HANDSHAKE_TRAFFIC_SECRET": shs.hex(),
        "CLIENT_TRAFFIC_SECRET_0": cas.hex(),
        # the keylog label holds the original app secret even if the peer rotated it later
        "SERVER_TRAFFIC_SECRET_0": orig_sas.hex(),
    }
    return {
        "suite": suite,
        "client_stream": client_stream,
        "server_stream": server_stream,
        "client_random": client_random,
        "server_random": server_random,
        "http_request": http_request,
        "http_response": http_response,
        "keys": keys,
        "client_secret_0": bytes([0x33]) * hash_len,
        "server_secret_0": bytes([0x44]) * hash_len,
        "split_app": split_app,
        "key_update_server": key_update_server,
    }


def keylog_text(client_random: bytes, keys: dict[str, str], *, extra_lines: list[str] | None = None) -> str:
    lines = []
    if extra_lines:
        lines.extend(extra_lines)
    cr = client_random.hex()
    for label, secret in keys.items():
        lines.append(f"{label} {cr} {secret}")
    return "\n".join(lines) + "\n"


def raw_packets(
    client_stream: bytes,
    server_stream: bytes,
    *,
    base_time: datetime | None = None,
    client_ip: str = "10.10.1.21",
    server_ip: str = "10.10.2.10",
    client_port: int = 44444,
    server_port: int = 8443,
) -> list:
    """Wrap the TLS byte streams into raw Ethernet packets with a TCP handshake."""
    base = base_time or (datetime.now(timezone.utc) - timedelta(seconds=20))
    builder = demo_pcap._TrafficBuilder(base)
    convo = demo_pcap.TcpConversation(builder, client_ip, client_port, server_ip, server_port)
    convo.handshake()
    convo.client_send(client_stream)
    convo.server_send(server_stream)
    convo.close()
    return list(builder.packets)
