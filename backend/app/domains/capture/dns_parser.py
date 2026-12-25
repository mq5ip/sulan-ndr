"""DNS wire-format parser and builder (RFC 1035 subset, no external deps)."""
from __future__ import annotations

import socket
import struct
from dataclasses import dataclass, field
from typing import Any

QTYPE_BY_NAME: dict[str, int] = {
    "A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "MX": 15, "TXT": 16, "AAAA": 28,
    "SRV": 33, "NAPTR": 35, "OPT": 41, "DS": 43, "RRSIG": 46, "NSEC": 47, "DNSKEY": 48,
    "NSEC3": 50, "TLSA": 52, "SVCB": 64, "HTTPS": 65, "SPF": 99, "ANY": 255, "CAA": 257,
}
QCLASS_BY_NAME = {"IN": 1, "CS": 2, "CH": 3, "HS": 4, "ANY": 255}
RCODE_NAMES = {
    0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED",
    6: "YXDOMAIN", 7: "YXRRSET", 8: "NXRRSET", 9: "NOTAUTH", 10: "NOTZONE",
}
OPCODE_NAMES = {0: "QUERY", 1: "IQUERY", 2: "STATUS", 4: "NOTIFY", 5: "UPDATE"}


class DnsParseError(ValueError):
    pass


@dataclass(slots=True)
class DnsQuestion:
    name: str
    qtype: str
    qclass: str
    qtype_code: int = 1
    qclass_code: int = 1


@dataclass(slots=True)
class DnsAnswer:
    name: str
    rtype: str
    ttl: int
    value: Any
    rtype_code: int = 1

    def as_dict(self) -> dict:
        return {"name": self.name, "type": self.rtype, "ttl": self.ttl, "data": self.value}


@dataclass(slots=True)
class DnsMessage:
    transaction_id: int
    flags: int
    is_response: bool
    opcode: str
    rcode: str
    questions: list[DnsQuestion] = field(default_factory=list)
    answers: list[DnsAnswer] = field(default_factory=list)
    authority_count: int = 0
    additional_count: int = 0
    size: int = 0

    @property
    def qname(self) -> str | None:
        return self.questions[0].name if self.questions else None

    @property
    def qtype(self) -> str | None:
        return self.questions[0].qtype if self.questions else None


def _qtype_name(code: int) -> str:
    for name, num in QTYPE_BY_NAME.items():
        if num == code:
            return name
    return f"TYPE{code}"


def _qclass_name(code: int) -> str:
    for name, num in QCLASS_BY_NAME.items():
        if num == code:
            return name
    return f"CLASS{code}"


def sanitize_dns_name(name: str | None) -> str:
    """Return a PostgreSQL-text-safe DNS name (no NUL / control bytes)."""
    if not name:
        return ""
    cleaned = str(name).replace("\x00", "\\x00")
    return "".join(ch if (ch == "\t" or ord(ch) >= 0x20) else f"\\x{ord(ch):02x}" for ch in cleaned)


def encode_name(name: str) -> bytes:
    """Encode a domain name (no compression).  Root '.' -> single zero byte."""
    name = (name or "").strip()
    if name in ("", "."):
        return b"\x00"
    out = bytearray()
    for label in name.rstrip(".").split("."):
        raw = label.encode("utf-8", errors="replace")
        if not raw or len(raw) > 63:
            raise DnsParseError(f"invalid DNS label: {label!r}")
        out.append(len(raw))
        out += raw
    out.append(0)
    if len(out) > 255:
        raise DnsParseError("DNS name too long")
    return bytes(out)


def _read_name(data: bytes, offset: int) -> tuple[str, int]:
    labels: list[str] = []
    jumped = False
    end_offset: int | None = None
    total_len = 0
    seen: set[int] = set()
    while True:
        if offset >= len(data):
            raise DnsParseError("truncated DNS name")
        if offset in seen:
            raise DnsParseError("DNS name pointer loop")
        seen.add(offset)
        length = data[offset]
        if length == 0:
            if not jumped:
                end_offset = offset + 1
            break
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(data):
                raise DnsParseError("truncated DNS pointer")
            pointer = ((length & 0x3F) << 8) | data[offset + 1]
            if pointer >= len(data):
                raise DnsParseError("DNS pointer out of range")
            if not jumped:
                end_offset = offset + 2
            jumped = True
            offset = pointer
            continue
        if length & 0xC0:
            raise DnsParseError("invalid DNS label type")
        offset += 1
        if offset + length > len(data):
            raise DnsParseError("truncated DNS label")
        # DNS labels are arbitrary octets on the wire; a malformed/malicious
        # packet can carry NUL or control bytes.  PostgreSQL text columns
        # reject NUL (0x00), which used to fail the whole flow batch and drop
        # every DNS/TLS row of the chunk.  Keep printable ASCII/Latin-1 text
        # and escape NUL/control bytes so the record still persists.
        raw_label = data[offset : offset + length].replace(b"\x00", b"\\x00")
        labels.append("".join(ch if (ch == "\t" or ord(ch) >= 0x20) else f"\\x{ord(ch):02x}" for ch in raw_label.decode("latin-1")))
        total_len += length + 1
        if total_len > 255 or len(labels) > 128:
            raise DnsParseError("DNS name too long")
        offset += length
    return (".".join(labels) if labels else "."), int(end_offset)


def _parse_rdata(data: bytes, offset: int, rdlen: int, rtype: int) -> Any:
    end = offset + rdlen
    if end > len(data):
        raise DnsParseError("truncated DNS rdata")
    rd = data[offset:end]
    if rtype == 1:  # A
        if rdlen != 4:
            raise DnsParseError("invalid A record length")
        return socket.inet_ntop(socket.AF_INET, rd)
    if rtype == 28:  # AAAA
        if rdlen != 16:
            raise DnsParseError("invalid AAAA record length")
        return socket.inet_ntop(socket.AF_INET6, rd)
    if rtype in (2, 5, 12):  # NS / CNAME / PTR
        name, _ = _read_name(data, offset)
        return name
    if rtype == 15:  # MX
        if rdlen < 3:
            raise DnsParseError("invalid MX record")
        pref = struct.unpack_from("!H", data, offset)[0]
        name, _ = _read_name(data, offset + 2)
        return f"{pref} {name}"
    if rtype == 16:  # TXT
        parts: list[str] = []
        pos = offset
        while pos < end:
            ln = data[pos]
            if pos + 1 + ln > end:
                raise DnsParseError("invalid TXT record")
            parts.append(data[pos + 1 : pos + 1 + ln].decode("utf-8", errors="replace"))
            pos += 1 + ln
        return "".join(parts)
    if rtype == 6:  # SOA
        mname, pos = _read_name(data, offset)
        rname, pos = _read_name(data, pos)
        if pos + 20 > end:
            raise DnsParseError("invalid SOA record")
        serial, refresh, retry, expire, minimum = struct.unpack_from("!IIIII", data, pos)
        return f"{mname} {rname} {serial} {refresh} {retry} {expire} {minimum}"
    if rtype == 33:  # SRV
        if rdlen < 7:
            raise DnsParseError("invalid SRV record")
        prio, weight, port = struct.unpack_from("!HHH", data, offset)
        target, _ = _read_name(data, offset + 6)
        return f"{prio} {weight} {port} {target}"
    if rtype == 257:  # CAA
        if rdlen < 2:
            raise DnsParseError("invalid CAA record")
        flags = rd[0]
        tag_len = rd[1]
        tag = rd[2 : 2 + tag_len].decode("ascii", errors="replace")
        val = rd[2 + tag_len :].decode("utf-8", errors="replace")
        return f'{flags} {tag} "{val}"'
    if rdlen > 512:
        return rd[:512].hex()
    return rd.hex()


def parse_dns_message(data: bytes, offset: int = 0) -> DnsMessage:
    """Parse a complete DNS message starting at *offset*; raises DnsParseError."""
    if len(data) - offset < 12:
        raise DnsParseError("DNS message too short")
    txid, flags, qdcount, ancount, nscount, arcount = struct.unpack_from("!HHHHHH", data, offset)
    if qdcount > 16 or ancount > 256 or nscount > 256 or arcount > 256:
        raise DnsParseError("DNS record counts out of range")
    pos = offset + 12
    questions: list[DnsQuestion] = []
    for _ in range(qdcount):
        name, pos = _read_name(data, pos)
        if pos + 4 > len(data):
            raise DnsParseError("truncated DNS question")
        qtype_code, qclass_code = struct.unpack_from("!HH", data, pos)
        pos += 4
        questions.append(
            DnsQuestion(
                name=name,
                qtype=_qtype_name(qtype_code),
                qclass=_qclass_name(qclass_code),
                qtype_code=qtype_code,
                qclass_code=qclass_code,
            )
        )
    answers: list[DnsAnswer] = []
    for _ in range(ancount):
        name, pos = _read_name(data, pos)
        if pos + 10 > len(data):
            raise DnsParseError("truncated DNS resource record")
        rtype, rclass, ttl, rdlen = struct.unpack_from("!HHIH", data, pos)
        pos += 10
        if pos + rdlen > len(data):
            raise DnsParseError("truncated DNS rdata")
        if rtype != 41:  # skip OPT pseudo RRs
            value = _parse_rdata(data, pos, rdlen, rtype)
            answers.append(DnsAnswer(name=name, rtype=_qtype_name(rtype), ttl=ttl, value=value, rtype_code=rtype))
        pos += rdlen
    for _ in range(nscount):
        _name, pos = _read_name(data, pos)
        if pos + 10 > len(data):
            raise DnsParseError("truncated DNS authority record")
        rdlen = struct.unpack_from("!H", data, pos + 8)[0]
        pos += 10 + rdlen
        if pos > len(data):
            raise DnsParseError("truncated DNS authority rdata")
    for _ in range(arcount):
        _name, pos = _read_name(data, pos)
        if pos + 10 > len(data):
            raise DnsParseError("truncated DNS additional record")
        rtype, _rclass, _ttl, rdlen = struct.unpack_from("!HHIH", data, pos)
        pos += 10 + rdlen
        if pos > len(data):
            raise DnsParseError("truncated DNS additional rdata")
    is_response = bool(flags & 0x8000)
    opcode_code = (flags >> 11) & 0x0F
    rcode_code = flags & 0x0F
    return DnsMessage(
        transaction_id=txid,
        flags=flags,
        is_response=is_response,
        opcode=OPCODE_NAMES.get(opcode_code, f"OPCODE{opcode_code}"),
        rcode=RCODE_NAMES.get(rcode_code, f"RCODE{rcode_code}"),
        questions=questions,
        answers=answers,
        authority_count=nscount,
        additional_count=arcount,
        size=len(data) - offset,
    )


def _looks_like_hostname(name: str) -> bool:
    if name == ".":
        return True
    if len(name) > 253:
        return False
    labels = name.split(".")
    for label in labels:
        if not label or len(label) > 63:
            return False
    tld = labels[-1].lower()
    if len(labels) >= 2:
        if not any(ch.isalpha() for ch in tld) and not tld.startswith("_") and not tld.startswith("xn--"):
            return False
    return True


def looks_like_dns(data: bytes) -> bool:
    """Structural heuristic used for payload based (port-less) protocol ID."""
    if len(data) < 12 or len(data) > 4096:
        return False
    try:
        msg = parse_dns_message(data)
    except DnsParseError:
        return False
    if not msg.questions:
        return False
    q = msg.questions[0]
    if q.qtype not in QTYPE_BY_NAME:  # unknown RR type -> not DNS for our purposes
        return False
    if q.qclass not in ("IN", "CH", "HS", "ANY"):
        return False
    if msg.opcode not in ("QUERY", "NOTIFY", "UPDATE", "STATUS"):
        return False
    if not _looks_like_hostname(q.name):
        return False
    if msg.rcode not in RCODE_NAMES.values():
        return False
    return True


def build_dns_query(
    qname: str,
    qtype: str | int = "A",
    *,
    txid: int = 0x1234,
    rd: bool = True,
) -> bytes:
    """Build a DNS query message."""
    qt = QTYPE_BY_NAME.get(qtype.upper(), qtype) if isinstance(qtype, str) else qtype
    flags = 0x0100 if rd else 0x0000
    header = struct.pack("!HHHHHH", txid & 0xFFFF, flags, 1, 0, 0, 0)
    return header + encode_name(qname) + struct.pack("!HH", int(qt), 1)


def _encode_rdata(rtype: str | int, value: Any) -> bytes:
    code = QTYPE_BY_NAME.get(rtype.upper(), rtype) if isinstance(rtype, str) else rtype
    code = int(code)
    if code == 1:
        return socket.inet_pton(socket.AF_INET, str(value))
    if code == 28:
        return socket.inet_pton(socket.AF_INET6, str(value))
    if code in (2, 5, 12):
        return encode_name(str(value))
    if code == 15:
        pref, _, target = str(value).partition(" ")
        return struct.pack("!H", int(pref or 10)) + encode_name(target)
    if code == 16:
        raw = value if isinstance(value, bytes) else str(value).encode("utf-8")
        out = bytearray()
        if not raw:
            out.append(0)
        while raw:
            chunk, raw = raw[:255], raw[255:]
            out.append(len(chunk))
            out += chunk
        return bytes(out)
    if code == 257:
        flags_, tag, val = str(value).split(" ", 2)
        tag_b = tag.encode("ascii")
        return bytes([int(flags_)]) + bytes([len(tag_b)]) + tag_b + val.strip('"').encode("utf-8")
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    if isinstance(value, str):
        return bytes.fromhex(value)
    raise DnsParseError(f"cannot encode rdata for type {rtype}")


def build_dns_response(
    qname: str,
    qtype: str | int = "A",
    *,
    txid: int = 0x1234,
    answers: list[tuple[str, str | int, int, Any]] | None = None,
    rcode: int = 0,
    rd: bool = True,
    ra: bool = True,
    response_flags_override: int | None = None,
) -> bytes:
    """Build a DNS response.  answers = [(name, type, ttl, value), ...]."""
    qt = QTYPE_BY_NAME.get(qtype.upper(), qtype) if isinstance(qtype, str) else qtype
    answers = answers or []
    if response_flags_override is not None:
        flags = response_flags_override
    else:
        flags = 0x8000 | (0x0080 if ra else 0) | (0x0100 if rd else 0) | (rcode & 0x0F)
    header = struct.pack("!HHHHHH", txid & 0xFFFF, flags, 1, len(answers), 0, 0)
    body = encode_name(qname) + struct.pack("!HH", int(qt), 1)
    for name, rtype, ttl, value in answers:
        rdata = _encode_rdata(rtype, value)
        code = QTYPE_BY_NAME.get(rtype.upper(), rtype) if isinstance(rtype, str) else rtype
        body += encode_name(qname if name in ("", "@", ".") else name)
        body += struct.pack("!HHIH", int(code), 1, int(ttl), len(rdata)) + rdata
    return header + body
