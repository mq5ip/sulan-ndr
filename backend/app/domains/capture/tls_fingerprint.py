"""TLS handshake metadata extraction: ClientHello/ServerHello/certificate, JA3/JA3S/JA4/JA4S."""
from __future__ import annotations

import datetime as _dt
import hashlib
import ipaddress
import struct
from dataclasses import dataclass, field
from typing import Any, Iterator

UTC = _dt.timezone.utc

TLS_VERSION_NAMES = {
    0x0300: "SSL3.0",
    0x0301: "TLS1.0",
    0x0302: "TLS1.1",
    0x0303: "TLS1.2",
    0x0304: "TLS1.3",
}

CIPHER_SUITE_NAMES: dict[int, str] = {
    0x0000: "TLS_NULL_WITH_NULL_NULL",
    0x0001: "TLS_RSA_WITH_NULL_MD5",
    0x0002: "TLS_RSA_WITH_NULL_SHA",
    0x0004: "TLS_RSA_WITH_RC4_128_MD5",
    0x0005: "TLS_RSA_WITH_RC4_128_SHA",
    0x000A: "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
    0x0016: "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA",
    0x0018: "TLS_DH_anon_WITH_RC4_128_MD5",
    0x001A: "TLS_DH_anon_WITH_DES_CBC_SHA",
    0x002F: "TLS_RSA_WITH_AES_128_CBC_SHA",
    0x0033: "TLS_DHE_RSA_WITH_AES_128_CBC_SHA",
    0x0035: "TLS_RSA_WITH_AES_256_CBC_SHA",
    0x0039: "TLS_DHE_RSA_WITH_AES_256_CBC_SHA",
    0x003C: "TLS_RSA_WITH_AES_128_CBC_SHA256",
    0x003D: "TLS_RSA_WITH_AES_256_CBC_SHA256",
    0x0067: "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256",
    0x006B: "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256",
    0x009C: "TLS_RSA_WITH_AES_128_GCM_SHA256",
    0x009D: "TLS_RSA_WITH_AES_256_GCM_SHA384",
    0x009E: "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
    0x009F: "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
    0xC007: "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA",
    0xC009: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
    0xC00A: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
    0xC011: "TLS_ECDHE_RSA_WITH_RC4_128_SHA",
    0xC012: "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
    0xC013: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
    0xC014: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
    0xC023: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
    0xC024: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
    0xC027: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
    0xC028: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
    0xC02B: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    0xC02C: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    0xC02F: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    0xC030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    0xCCA8: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    0xCCA9: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    0x1301: "TLS_AES_128_GCM_SHA256",
    0x1302: "TLS_AES_256_GCM_SHA384",
    0x1303: "TLS_CHACHA20_POLY1305_SHA256",
    0x1304: "TLS_AES_128_CCM_SHA256",
    0x1305: "TLS_AES_128_CCM_8_SHA256",
}

_EXT_SERVER_NAME = 0x0000
_EXT_SUPPORTED_GROUPS = 0x000A
_EXT_EC_POINT_FORMATS = 0x000B
_EXT_SIGNATURE_ALGORITHMS = 0x000D
_EXT_ALPN = 0x0010
_EXT_SUPPORTED_VERSIONS = 0x002B


def is_grease(value: int) -> bool:
    return (value & 0x0F0F) == 0x0A0A


def describe_tls_version(version: int | None) -> str | None:
    if version is None:
        return None
    return TLS_VERSION_NAMES.get(version, f"0x{version:04x}")


def cipher_suite_name(cid: int) -> str:
    return CIPHER_SUITE_NAMES.get(cid, f"0x{cid:04x}")


def is_weak_cipher(cid: int) -> bool:
    name = cipher_suite_name(cid).upper()
    return any(tok in name for tok in ("RC4", "3DES", "DES_CBC", "_NULL_", "NULL_WITH", "EXPORT", "ANON", "MD5"))


def _version_code(version: int | None) -> str:
    return {0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10", 0x0300: "s3"}.get(version or 0, "00")


# ---------------------------------------------------------------------------
# data holders
# ---------------------------------------------------------------------------
@dataclass(slots=True)
class ClientHello:
    version: int
    random: bytes = b""
    session_id: bytes = b""
    cipher_suites: list[int] = field(default_factory=list)
    compression_methods: list[int] = field(default_factory=list)
    extensions: list[tuple[int, bytes]] = field(default_factory=list)
    server_names: list[str] = field(default_factory=list)
    alpn: list[str] = field(default_factory=list)
    supported_versions: list[int] = field(default_factory=list)
    supported_groups: list[int] = field(default_factory=list)
    ec_point_formats: list[int] = field(default_factory=list)
    signature_algorithms: list[int] = field(default_factory=list)
    ja3_string: str = ""
    ja3: str = ""
    ja4: str = ""

    @property
    def sni(self) -> str | None:
        return self.server_names[0] if self.server_names else None


@dataclass(slots=True)
class ServerHello:
    version: int
    random: bytes = b""
    session_id: bytes = b""
    cipher_suite: int = 0
    compression_method: int = 0
    extensions: list[tuple[int, bytes]] = field(default_factory=list)
    selected_version: int | None = None
    alpn: str | None = None
    ja3s_string: str = ""
    ja3s: str = ""
    ja4s: str = ""

    @property
    def effective_version(self) -> int:
        return self.selected_version or self.version


@dataclass(slots=True)
class CertInfo:
    subject: str | None = None
    issuer: str | None = None
    serial: str | None = None
    not_before: _dt.datetime | None = None
    not_after: _dt.datetime | None = None
    sha256: str = ""
    is_self_signed: bool = False
    is_expired: bool = False
    san: list[str] = field(default_factory=list)
    public_key_type: str | None = None
    public_key_bits: int | None = None
    der_length: int = 0


@dataclass(slots=True)
class ServerFlight:
    server_hello: ServerHello | None = None
    certificates: list[bytes] = field(default_factory=list)
    cert: CertInfo | None = None
    selected_alpn: str | None = None


# ---------------------------------------------------------------------------
# low-level record / handshake helpers
# ---------------------------------------------------------------------------
_VALID_CONTENT_TYPES = (20, 21, 22, 23, 24)


def iter_tls_records(stream: bytes) -> Iterator[tuple[int, int, bytes]]:
    """Yield (content_type, record_version, payload); stops at non-TLS data."""
    pos = 0
    n = len(stream)
    while pos + 5 <= n:
        ctype = stream[pos]
        ver = struct.unpack_from("!H", stream, pos + 1)[0]
        ln = struct.unpack_from("!H", stream, pos + 3)[0]
        if ctype not in _VALID_CONTENT_TYPES or (ver >> 8) != 3 or ln > 18432:
            break
        if pos + 5 + ln > n:
            yield ctype, ver, stream[pos + 5 :]
            break
        yield ctype, ver, stream[pos + 5 : pos + 5 + ln]
        pos += 5 + ln


def looks_like_tls(data: bytes) -> bool:
    if len(data) < 5:
        return False
    ctype = data[0]
    ver = struct.unpack_from("!H", data, 1)[0]
    ln = struct.unpack_from("!H", data, 3)[0]
    if ctype not in (20, 21, 22, 23) or (ver >> 8) != 3 or ver < 0x0300 or ver > 0x0304:
        return False
    return 0 < ln <= 18432 or (ln == 0 and len(data) == 5)


def _handshake_messages(records: Iterator[tuple[int, int, bytes]] | list[tuple[int, int, bytes]]) -> Iterator[tuple[int, bytes]]:
    buf = b""
    for ctype, _ver, payload in records:
        if ctype != 22:
            break
        buf += payload
        while len(buf) >= 4:
            mtype = buf[0]
            mlen = int.from_bytes(buf[1:4], "big")
            if mlen > 1024 * 1024:
                return
            if len(buf) < 4 + mlen:
                break
            yield mtype, buf[4 : 4 + mlen]
            buf = buf[4 + mlen :]


def _parse_extensions(data: bytes, offset: int) -> list[tuple[int, bytes]]:
    if offset + 2 > len(data):
        return []
    total = struct.unpack_from("!H", data, offset)[0]
    end = min(len(data), offset + 2 + total)
    pos = offset + 2
    out: list[tuple[int, bytes]] = []
    while pos + 4 <= end:
        etype, elen = struct.unpack_from("!HH", data, pos)
        pos += 4
        if pos + elen > end:
            break
        out.append((etype, bytes(data[pos : pos + elen])))
        pos += elen
    return out


def _ext_sni(data: bytes) -> list[str]:
    names: list[str] = []
    if len(data) < 2:
        return names
    total = struct.unpack_from("!H", data, 0)[0]
    end = min(len(data), 2 + total)
    pos = 2
    while pos + 3 <= end:
        ntype = data[pos]
        nlen = struct.unpack_from("!H", data, pos + 1)[0]
        pos += 3
        if pos + nlen > end:
            break
        if ntype == 0:
            try:
                names.append(data[pos : pos + nlen].decode("ascii", errors="replace").rstrip(".").lower())
            except Exception:  # pragma: no cover
                pass
        pos += nlen
    return names


def _ext_alpn_list(data: bytes) -> list[str]:
    out: list[str] = []
    if len(data) < 2:
        return out
    total = struct.unpack_from("!H", data, 0)[0]
    end = min(len(data), 2 + total)
    pos = 2
    while pos < end:
        ln = data[pos]
        pos += 1
        if pos + ln > end:
            break
        out.append(data[pos : pos + ln].decode("ascii", errors="replace"))
        pos += ln
    return out


def _ext_u16_list(data: bytes) -> list[int]:
    return [struct.unpack_from("!H", data, i)[0] for i in range(0, len(data) - 1, 2)]


def _ext_u8_list(data: bytes) -> list[int]:
    return list(data)


def _ja4_alpn_code(alpn: list[str] | str | None) -> str:
    if isinstance(alpn, str):
        alpn = [alpn] if alpn else []
    if not alpn:
        return "00"
    value = alpn[0]
    if not value:
        return "00"
    if len(value) == 1:
        return "00"
    first, last = value[0], value[-1]
    if first.isascii() and first.isalnum() and last.isascii() and last.isalnum():
        return (first + last).lower()
    return "00"


def _trunc12(text: str) -> str:
    return hashlib.sha256(text.encode("ascii")).hexdigest()[:12]


# ---------------------------------------------------------------------------
# ClientHello / ServerHello parsing
# ---------------------------------------------------------------------------
def parse_client_hello(data: bytes) -> ClientHello | None:
    """Parse a ClientHello from a reassembled client TLS stream."""
    try:
        records = list(iter_tls_records(data[:65536]))
        for mtype, body in _handshake_messages(records):
            if mtype != 1:
                continue
            return _parse_client_hello_body(body)
    except Exception:  # noqa: BLE001
        return None
    return None


def _parse_client_hello_body(body: bytes) -> ClientHello | None:
    if len(body) < 38:
        return None
    pos = 0
    version = struct.unpack_from("!H", body, pos)[0]
    pos += 2
    if (version >> 8) != 3:
        return None
    rnd = bytes(body[pos : pos + 32])
    pos += 32
    sid_len = body[pos]
    pos += 1
    sid = bytes(body[pos : pos + sid_len])
    pos += sid_len
    if pos + 2 > len(body):
        return None
    cs_len = struct.unpack_from("!H", body, pos)[0]
    pos += 2
    if pos + cs_len > len(body) or cs_len % 2:
        return None
    suites = [struct.unpack_from("!H", body, pos + i)[0] for i in range(0, cs_len, 2)]
    pos += cs_len
    if pos + 1 > len(body):
        return None
    comp_len = body[pos]
    pos += 1
    comp = list(body[pos : pos + comp_len])
    pos += comp_len
    exts = _parse_extensions(body, pos)

    ch = ClientHello(
        version=version,
        random=rnd,
        session_id=sid,
        cipher_suites=suites,
        compression_methods=comp,
        extensions=exts,
    )
    for etype, edata in exts:
        if etype == _EXT_SERVER_NAME:
            ch.server_names = _ext_sni(edata)
        elif etype == _EXT_ALPN:
            ch.alpn = _ext_alpn_list(edata)
        elif etype == _EXT_SUPPORTED_VERSIONS:
            if edata and len(edata) >= 1 + edata[0]:
                ch.supported_versions = _ext_u16_list(edata[1 : 1 + edata[0]])
        elif etype == _EXT_SUPPORTED_GROUPS:
            if len(edata) >= 2:
                glen = struct.unpack_from("!H", edata, 0)[0]
                ch.supported_groups = _ext_u16_list(edata[2 : 2 + glen])
        elif etype == _EXT_EC_POINT_FORMATS:
            if edata:
                plen = edata[0]
                ch.ec_point_formats = _ext_u8_list(edata[1 : 1 + plen])
        elif etype == _EXT_SIGNATURE_ALGORITHMS:
            if len(edata) >= 2:
                slen = struct.unpack_from("!H", edata, 0)[0]
                ch.signature_algorithms = _ext_u16_list(edata[2 : 2 + slen])

    # ---- JA3 ----
    grease = is_grease
    c_ja3 = [s for s in suites if not grease(s)]
    e_ja3 = [t for t, _ in exts if not grease(t)]
    g_ja3 = [g for g in ch.supported_groups if not grease(g)]
    pf_ja3 = list(ch.ec_point_formats)
    ja3_str = ",".join(
        [
            str(version),
            "-".join(str(x) for x in c_ja3),
            "-".join(str(x) for x in e_ja3),
            "-".join(str(x) for x in g_ja3),
            "-".join(str(x) for x in pf_ja3),
        ]
    )
    ch.ja3_string = ja3_str
    ch.ja3 = hashlib.md5(ja3_str.encode("ascii")).hexdigest()

    # ---- JA4 ----
    eff_version = 0x0304 if 0x0304 in ch.supported_versions else version
    if ch.supported_versions:
        # highest non-grease supported version
        cand = [v for v in ch.supported_versions if not grease(v) and v in TLS_VERSION_NAMES]
        if cand:
            eff_version = max(cand)
    sni_flag = "d" if ch.sni and not _is_ip(ch.sni) else "i"
    c_codes = sorted(f"{s:04x}" for s in c_ja3)
    ext_for_count = [t for t, _ in exts if not grease(t) and t not in (_EXT_SERVER_NAME, _EXT_ALPN)]
    e_codes = sorted(f"{t:04x}" for t, _ in exts if not grease(t) and t not in (_EXT_SERVER_NAME, _EXT_ALPN))
    a = f"t{_version_code(eff_version)}{sni_flag}{len(c_codes):02d}{len(ext_for_count):02d}{_ja4_alpn_code(ch.alpn)}"
    b = _trunc12(",".join(c_codes))
    c = _trunc12(",".join(e_codes)) if e_codes else "000000000000"
    ch.ja4 = f"{a}_{b}_{c}"
    return ch


def parse_server_flight(data: bytes) -> ServerFlight:
    """Parse ServerHello + plaintext Certificate chain from a reassembled server stream."""
    flight = ServerFlight()
    try:
        records = list(iter_tls_records(data[:262144]))
        for mtype, body in _handshake_messages(records):
            if mtype == 2 and flight.server_hello is None:
                flight.server_hello = _parse_server_hello_body(body)
            elif mtype == 11:
                try:
                    total = int.from_bytes(body[0:3], "big")
                    pos = 3
                    end = min(len(body), 3 + total)
                    while pos + 3 <= end and len(flight.certificates) < 16:
                        clen = int.from_bytes(body[pos : pos + 3], "big")
                        pos += 3
                        if pos + clen > end:
                            break
                        flight.certificates.append(bytes(body[pos : pos + clen]))
                        pos += clen
                except Exception:  # noqa: BLE001
                    pass
            elif mtype == 14:  # ServerHelloDone
                break
    except Exception:  # noqa: BLE001
        pass
    if flight.server_hello is not None:
        flight.selected_alpn = flight.server_hello.alpn
    if flight.certificates:
        flight.cert = parse_certificate(flight.certificates[0])
    return flight


def _parse_server_hello_body(body: bytes) -> ServerHello | None:
    if len(body) < 38:
        return None
    pos = 0
    version = struct.unpack_from("!H", body, pos)[0]
    pos += 2
    if (version >> 8) != 3:
        return None
    rnd = bytes(body[pos : pos + 32])
    pos += 32
    sid_len = body[pos]
    pos += 1
    sid = bytes(body[pos : pos + sid_len])
    pos += sid_len
    if pos + 3 > len(body):
        return None
    cipher = struct.unpack_from("!H", body, pos)[0]
    comp = body[pos + 2]
    pos += 3
    exts = _parse_extensions(body, pos)
    sh = ServerHello(version=version, random=rnd, session_id=sid, cipher_suite=cipher, compression_method=comp, extensions=exts)
    for etype, edata in exts:
        if etype == _EXT_SUPPORTED_VERSIONS and len(edata) >= 2:
            sh.selected_version = struct.unpack_from("!H", edata, 0)[0]
        elif etype == _EXT_ALPN:
            cands = _ext_alpn_list(edata)
            if cands:
                sh.alpn = cands[0]
    # JA3S
    e_ja3s = [t for t, _ in exts if not is_grease(t)]
    ja3s_str = f"{version},{cipher},{'-'.join(str(x) for x in e_ja3s)}"
    sh.ja3s_string = ja3s_str
    sh.ja3s = hashlib.md5(ja3s_str.encode("ascii")).hexdigest()
    # JA4S
    eff_version = sh.effective_version
    e_codes = sorted(f"{t:04x}" for t, _ in exts if not is_grease(t))
    a = f"t{_version_code(eff_version)}{len(e_codes):02d}{_ja4_alpn_code(sh.alpn)}"
    c = _trunc12(",".join(e_codes)) if e_codes else "000000000000"
    sh.ja4s = f"{a}_{cipher:04x}_{c}"
    return sh


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip("[]"))
        return True
    except ValueError:
        return False


# ---------------------------------------------------------------------------
# certificate parsing
# ---------------------------------------------------------------------------
def parse_certificate(der: bytes, now: _dt.datetime | None = None) -> CertInfo | None:
    """Parse an X.509 DER certificate via cryptography (returns None on failure)."""
    if not der:
        return None
    sha256 = hashlib.sha256(der).hexdigest()
    now = now or _dt.datetime.now(UTC)
    if now.tzinfo is None:
        now = now.replace(tzinfo=UTC)
    try:
        from cryptography import x509

        cert = x509.load_der_x509_certificate(der)
    except Exception:  # noqa: BLE001
        return CertInfo(sha256=sha256, der_length=len(der))
    try:
        subject = cert.subject.rfc4514_string()
        issuer = cert.issuer.rfc4514_string()
    except Exception:  # noqa: BLE001
        subject = issuer = None
    try:
        not_before = cert.not_valid_before_utc
        not_after = cert.not_valid_after_utc
    except Exception:  # noqa: BLE001 - older cryptography
        not_before = cert.not_valid_before.replace(tzinfo=UTC)
        not_after = cert.not_valid_after.replace(tzinfo=UTC)
    san: list[str] = []
    try:
        ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        san = list(ext.value.get_values_for_type(x509.DNSName))
    except Exception:  # noqa: BLE001
        san = []
    pk_type = None
    pk_bits = None
    try:
        pk = cert.public_key()
        pk_type = type(pk).__name__.replace("_", "").upper()
        pk_bits = getattr(pk, "key_size", None)
    except Exception:  # noqa: BLE001
        pass
    try:
        serial = format(int(cert.serial_number), "x")
    except Exception:  # noqa: BLE001
        serial = None
    return CertInfo(
        subject=subject,
        issuer=issuer,
        serial=serial,
        not_before=not_before.astimezone(UTC),
        not_after=not_after.astimezone(UTC),
        sha256=sha256,
        is_self_signed=bool(subject is not None and subject == issuer),
        is_expired=bool(not_after < now),
        san=san,
        public_key_type=pk_type,
        public_key_bits=pk_bits,
        der_length=len(der),
    )


def _host_matches(pattern: str, host: str) -> bool:
    pattern = pattern.lower().rstrip(".")
    host = host.lower().rstrip(".")
    if pattern == host:
        return True
    if pattern.startswith("*."):
        suffix = pattern[1:]  # ".example.com"
        return host.endswith(suffix) and host.count(".") >= pattern.count(".")
    return False


def cert_matches_hostname(cert: CertInfo, hostname: str) -> bool:
    if not hostname:
        return True
    for name in cert.san:
        if _host_matches(name, hostname):
            return True
    if cert.subject:
        for part in cert.subject.split(","):
            key, _, val = part.strip().partition("=")
            if key == "CN" and _host_matches(val, hostname):
                return True
    return False


def tls_risk_flags(
    *,
    client_hello: ClientHello | None = None,
    server_hello: ServerHello | None = None,
    cert: CertInfo | None = None,
    now: _dt.datetime | None = None,
) -> list[str]:
    """Compute analyst-friendly risk flags from the collected TLS metadata."""
    flags: list[str] = []
    version = server_hello.effective_version if server_hello else (client_hello.version if client_hello else None)
    if version is not None and version <= 0x0302:
        flags.append("weak_protocol")
    if server_hello is not None and is_weak_cipher(server_hello.cipher_suite):
        flags.append("weak_cipher")
    elif client_hello is not None and client_hello.cipher_suites:
        if all(is_weak_cipher(c) for c in client_hello.cipher_suites if not is_grease(c)):
            flags.append("weak_cipher")
    sni = client_hello.sni if client_hello else None
    if server_hello is not None and cert is not None and cert.subject is not None:
        if cert.is_self_signed:
            flags.append("self_signed_cert")
        if cert.is_expired:
            flags.append("expired_cert")
        if cert.public_key_bits and cert.public_key_type and "RSA" in cert.public_key_type and cert.public_key_bits < 2048:
            flags.append("weak_key")
        if sni and not _is_ip(sni) and not cert_matches_hostname(cert, sni):
            flags.append("cert_hostname_mismatch")
    elif cert is not None:
        if cert.is_self_signed:
            flags.append("self_signed_cert")
        if cert.is_expired:
            flags.append("expired_cert")
    if client_hello is not None:
        if sni and _is_ip(sni):
            flags.append("sni_is_ip")
        elif not sni:
            flags.append("missing_sni")
    return flags


# ---------------------------------------------------------------------------
# builders (used by demo traffic and tests)
# ---------------------------------------------------------------------------
def encode_tls_record(content_type: int, payload: bytes, *, version: int = 0x0303) -> bytes:
    return struct.pack("!BHH", content_type & 0xFF, version, len(payload)) + payload


def encode_handshake(*messages: bytes, version: int = 0x0303) -> bytes:
    """Wrap one or more handshake messages (type+len+body) into TLS record(s)."""
    blob = b"".join(messages)
    out = bytearray()
    for i in range(0, len(blob), 16384):
        chunk = blob[i : i + 16384]
        out += encode_tls_record(22, chunk, version=version)
    return bytes(out)


def encode_application_data(data: bytes, *, version: int = 0x0303) -> bytes:
    return encode_tls_record(23, data, version=version)


def encode_alert(level: int, description: int, *, version: int = 0x0303) -> bytes:
    return encode_tls_record(21, bytes([level, description]), version=version)


def _hs(mtype: int, body: bytes) -> bytes:
    return bytes([mtype]) + len(body).to_bytes(3, "big") + body


def _ext(etype: int, data: bytes) -> bytes:
    return struct.pack("!HH", etype, len(data)) + data


def build_client_hello_handshake(
    *,
    version: int = 0x0303,
    ciphers: list[int] | None = None,
    sni: str | None = "example.com",
    alpn: list[str] | None = None,
    supported_versions: list[int] | None = (0x0304, 0x0303),
    groups: list[int] | None = (0x001D, 0x0017, 0x0018),
    point_formats: list[int] | None = (0,),
    sig_algs: list[int] | None = (0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0505),
    include_sni_ext: bool | None = None,
    random: bytes | None = None,
    extra_extensions: list[tuple[int, bytes]] | None = None,
) -> bytes:
    """Return a ClientHello handshake message (not yet wrapped in a record)."""
    ciphers = ciphers if ciphers is not None else [0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC02C, 0xC030, 0x009C, 0x009D, 0x002F, 0x0035]
    exts = bytearray()
    if sni and (include_sni_ext is None or include_sni_ext):
        host = sni.encode("ascii")
        sni_list = struct.pack("!H", 3 + len(host)) + b"\x00" + struct.pack("!H", len(host)) + host
        exts += _ext(_EXT_SERVER_NAME, sni_list)
    if groups:
        gdata = struct.pack("!H", 2 * len(groups)) + b"".join(struct.pack("!H", g) for g in groups)
        exts += _ext(_EXT_SUPPORTED_GROUPS, gdata)
    if point_formats is not None:
        exts += _ext(_EXT_EC_POINT_FORMATS, bytes([len(point_formats)]) + bytes(point_formats))
    if sig_algs:
        sdata = struct.pack("!H", 2 * len(sig_algs)) + b"".join(struct.pack("!H", s) for s in sig_algs)
        exts += _ext(_EXT_SIGNATURE_ALGORITHMS, sdata)
    if alpn:
        entries = b"".join(bytes([len(p)]) + p.encode("ascii") for p in alpn)
        exts += _ext(_EXT_ALPN, struct.pack("!H", len(entries)) + entries)
    if supported_versions:
        vdata = bytes([2 * len(supported_versions)]) + b"".join(struct.pack("!H", v) for v in supported_versions)
        exts += _ext(_EXT_SUPPORTED_VERSIONS, vdata)
    for etype, edata in extra_extensions or []:
        exts += _ext(etype, edata)
    body = bytearray()
    body += struct.pack("!H", version)
    body += random if random is not None and len(random) == 32 else bytes(range(32))
    sid = b"\x11" * 32
    body += bytes([len(sid)]) + sid
    cs = b"".join(struct.pack("!H", c) for c in ciphers)
    body += struct.pack("!H", len(cs)) + cs
    body += b"\x01\x00"  # compression methods
    if exts:
        body += struct.pack("!H", len(exts)) + exts
    return _hs(1, bytes(body))


def build_server_hello_handshake(
    *,
    version: int = 0x0303,
    cipher: int = 0xC02F,
    selected_version: int | None = None,
    alpn: str | None = "h2",
    extensions_extra: list[tuple[int, bytes]] | None = None,
    random: bytes | None = None,
) -> bytes:
    """Return a ServerHello handshake message."""
    exts = bytearray()
    if selected_version is not None:
        exts += _ext(_EXT_SUPPORTED_VERSIONS, struct.pack("!H", selected_version))
    if alpn:
        proto = alpn.encode("ascii")
        entry = bytes([len(proto)]) + proto
        exts += _ext(_EXT_ALPN, struct.pack("!H", len(entry)) + entry)
    for etype, edata in extensions_extra or []:
        exts += _ext(etype, edata)
    body = bytearray()
    body += struct.pack("!H", version)
    body += random if random is not None and len(random) == 32 else bytes(range(32, 64))
    sid = b"\x22" * 32
    body += bytes([len(sid)]) + sid
    body += struct.pack("!H", cipher) + b"\x00"
    if exts:
        body += struct.pack("!H", len(exts)) + exts
    return _hs(2, bytes(body))


def build_certificate_handshake(certs_der: list[bytes]) -> bytes:
    entries = b"".join(len(c).to_bytes(3, "big") + c for c in certs_der)
    body = len(entries).to_bytes(3, "big") + entries
    return _hs(11, body)


def build_server_hello_done_handshake() -> bytes:
    return _hs(14, b"")


def build_self_signed_certificate(
    cn: str = "demo.local",
    *,
    issuer_cn: str | None = None,
    days_valid: int = 365,
    not_before_days_ago: int = 0,
    expired: bool = False,
    key_size: int = 2048,
    san: list[str] | None = None,
    serial_number: int | None = None,
) -> tuple[bytes, Any]:
    """Create an X.509 certificate (DER) + private key for demo traffic/tests.

    Requires the 'cryptography' package (already a backend dependency).
    Pass ``serial_number`` to pin the certificate serial (and therefore its DER
    length); when omitted a random 159-bit serial is generated, whose DER
    INTEGER encoding can be 19 or 20 bytes and thus changes the certificate
    length from run to run.
    """
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    if issuer_cn:
        issuer_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer_cn)])
        signing_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    else:
        issuer_name = subject
        signing_key = key
    now = _dt.datetime.now(UTC)
    if expired:
        not_before = now - _dt.timedelta(days=365 + not_before_days_ago)
        not_after = now - _dt.timedelta(days=1)
    else:
        not_before = now - _dt.timedelta(days=not_before_days_ago)
        not_after = not_before + _dt.timedelta(days=days_valid)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer_name)
        .public_key(key.public_key())
        .serial_number(serial_number if serial_number is not None else x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
    )
    dns_names = list(san) if san is not None else [cn]
    try:
        builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in dns_names]), critical=False)
    except Exception:  # noqa: BLE001
        pass
    cert = builder.sign(signing_key, hashes.SHA256())
    der = cert.public_bytes(serialization.Encoding.DER)
    return der, key


def build_certificate_chain_for(
    cn: str,
    *,
    issuer_cn: str | None = None,
    expired: bool = False,
    san: list[str] | None = None,
    leaf_serial: int | None = None,
    ca_serial: int | None = None,
) -> list[bytes]:
    """Return [leaf_der, ca_der?] where a CA cert is included iff issuer_cn given."""
    if not issuer_cn:
        der, _key = build_self_signed_certificate(cn, expired=expired, san=san, serial_number=leaf_serial)
        return [der]
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    leaf_der, _leaf_key = build_self_signed_certificate(cn, issuer_cn=issuer_cn, expired=expired, san=san, serial_number=leaf_serial)
    # Build a CA cert with the same issuer CN (self-signed CA)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer_cn)])
    now = _dt.datetime.now(UTC)
    ca = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(ca_key.public_key())
        .serial_number(ca_serial if ca_serial is not None else x509.random_serial_number())
        .not_valid_before(now - _dt.timedelta(days=30))
        .not_valid_after(now + _dt.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    return [leaf_der, ca.public_bytes(serialization.Encoding.DER)]
