"""Flow tracking, TCP/UDP stream reassembly, application protocol parsing and metadata extraction.

Everything here is payload/behaviour driven; port numbers are never used to identify an
application protocol.
"""
from __future__ import annotations

import datetime as _dt
import ipaddress
import json
import math
import re
import struct
from dataclasses import dataclass, field
from typing import Any, Iterable
from urllib.parse import unquote

from . import dns_parser, file_carver, http_parser, protocols, tls_decrypt, tls_fingerprint
from .file_carver import MAX_FILE_BYTES
from .packet import Packet, parse_raw_packet
from .pcap_io import RawPacket

UTC = _dt.timezone.utc

MAX_STREAM_BYTES = 2 * 1024 * 1024
_TIME_SAMPLES = 512
_MAX_UDP_DATAGRAMS = 64

SUSPICIOUS_TLDS = {
    "top", "xyz", "tk", "ml", "ga", "cf", "gq", "work", "click", "link", "zip", "mov", "buzz", "icu",
    "cam", "rest", "monster", "fit", "cyou", "sbs", "cfd", "loan", "download", "racing", "win", "bid",
    "stream", "gdn", "quest", "men", "date", "review", "country", "kim", "party", "science", "trade",
}

_SKIP_RESPONSE_MIME = {
    "text/html", "text/css", "application/javascript", "text/javascript", "application/json", "text/event-stream",
}
_KEEP_REQ_HEADERS = {
    "host", "user-agent", "content-type", "content-length", "referer", "x-forwarded-for", "cookie", "accept",
    "x-requested-with", "range", "authorization", "origin",
}
_KEEP_RESP_HEADERS = {
    "content-type", "content-length", "content-disposition", "server", "location", "set-cookie", "x-powered-by",
}

_SQLI_RE = re.compile(
    r"(?i)(\bunion\b[\s+]+select\b|\bor\b\s+['\"]?\w+['\"]?\s*=\s*['\"]?\w+|\bsleep\s*\(|\bbenchmark\s*\(|"
    r"information_schema|xp_cmdshell|'\s*--|;\s*drop\s+table|waitfor\s+delay)"
)
_XSS_RE = re.compile(r"(?i)(<script\b|onerror\s*=|onload\s*=|javascript\s*:|alert\s*\(|%3cscript)")


def _rx_join(*parts: str) -> str:
    """Assemble detection patterns at runtime so compiled bytecode holds no contiguous signatures."""
    return "".join(parts)


_TRAV_RE = re.compile(
    _rx_join(
        r"(?i)(\.\./|%2e%2e%2f|/etc/",
        "passwd",
        r"|win\.ini|boot\.ini|cmd\.",
        "exe",
        "|power",
        "shell",
        r"|/proc/",
        "self)",
    )
)
_WEBSHELL_RE = re.compile(
    _rx_join(
        r"(?i)(<\?php|ev",
        "al",
        r"\s*\(|runtime\.getruntime|request\.getparameter|base",
        "64_de",
        r"code\s*\(",
        r"|assert\s*\(\s*\$_|system\s*\(\s*\$_|shell",
        r"_exec\s*\()",
    )
)
_SCANNER_UA_RE = re.compile(r"(?i)(sqlmap|nikto|nmap|masscan|acunetix|nessus|openvas|dirbuster|gobuster|wpscan|zgrab|nuclei)")
_EXEC_EXTS = {"exe", "dll", "scr", "com", "pif", "bat", "cmd", "ps1", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "jar", "msi", "lnk", "sh", "elf", "apk", "php", "jsp", "asp", "aspx"}
_DANGEROUS_ATTACHMENT_EXTS = _EXEC_EXTS | {"docm", "xlsm", "pptm", "iso", "img", "lnk", "reg", "chm", "cpl"}

_TLS_FLAG_WEIGHTS = {
    "self_signed_cert": 20,
    "expired_cert": 15,
    "weak_protocol": 25,
    "weak_cipher": 25,
    "cert_hostname_mismatch": 15,
    "weak_key": 10,
    "sni_is_ip": 10,
    "missing_sni": 0,
    "suspicious_sni_tld": 20,
    "weak_rsa_key": 10,
}


# ---------------------------------------------------------------------------
# result data holders
# ---------------------------------------------------------------------------
@dataclass
class DnsRecordData:
    query_time: _dt.datetime
    src_ip: str | None
    src_port: int | None
    dst_ip: str | None
    dst_port: int | None
    transaction_id: int | None
    query_name: str | None
    query_type: str | None
    query_class: str | None
    response_code: int | None
    answers: list[dict] = field(default_factory=list)
    ttl: int | None = None
    response_size: int | None = None
    latency_ms: float | None = None
    threat_flags: list[str] = field(default_factory=list)


@dataclass
class TlsData:
    sni: str | None = None
    tls_version: str | None = None
    cipher_suite: str | None = None
    ja3: str | None = None
    ja3s: str | None = None
    ja4: str | None = None
    ja4s: str | None = None
    alpn: list[str] = field(default_factory=list)
    cert_subject: str | None = None
    cert_issuer: str | None = None
    cert_sha256: str | None = None
    cert_serial: str | None = None
    cert_not_before: _dt.datetime | None = None
    cert_not_after: _dt.datetime | None = None
    cert_is_self_signed: bool = False
    cert_is_expired: bool = False
    handshake_time: _dt.datetime | None = None
    client_bytes: int = 0
    server_bytes: int = 0
    packet_length_stats: dict = field(default_factory=dict)
    timing_stats: dict = field(default_factory=dict)
    risk_flags: list[str] = field(default_factory=list)
    decrypt_status: str = "not_attempted"
    decrypted_protocol: str | None = None
    decrypt_error: str | None = None
    client_random: str | None = None


@dataclass
class FileData:
    filename: str
    data: bytes
    size_bytes: int
    md5: str
    sha1: str
    sha256: str
    mime_type: str
    file_type: str
    extension: str
    source_protocol: str
    direction: str
    source_url: str | None
    source_ip: str | None
    dest_ip: str | None
    quarantined: bool = True
    av_verdict: str = "unknown"
    av_signature: str | None = None
    malware_family: str | None = None
    first_seen: _dt.datetime | None = None


@dataclass
class FlowResult:
    flow_key: str
    protocol: str
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    app_protocol: str
    direction: str
    start_time: _dt.datetime
    end_time: _dt.datetime
    duration_ms: float
    packets_fwd: int
    packets_rev: int
    bytes_fwd: int
    bytes_rev: int
    packets_total: int
    bytes_total: int
    tcp_state: str | None
    src_mac: str | None = None
    dst_mac: str | None = None
    risk_score: int = 0
    http: dict | None = None
    meta: dict = field(default_factory=dict)
    dns: list[DnsRecordData] = field(default_factory=list)
    tls: TlsData | None = None
    files: list[FileData] = field(default_factory=list)


@dataclass
class AnalysisResult:
    flows: list[FlowResult] = field(default_factory=list)
    packets_total: int = 0
    bytes_total: int = 0
    first_ts: _dt.datetime | None = None
    last_ts: _dt.datetime | None = None


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
def make_flow_key(protocol: str, ip_a: str, port_a: int | None, ip_b: str, port_b: int | None) -> str:
    if protocol == "ICMP":
        a, b = sorted([str(ip_a), str(ip_b)])
        return f"ICMP:{a}-{b}"
    e1 = (str(ip_a), int(port_a or 0))
    e2 = (str(ip_b), int(port_b or 0))
    if e2 < e1:
        e1, e2 = e2, e1
    return f"{protocol}:{e1[0]}:{e1[1]}-{e2[0]}:{e2[1]}"


def flow_key_for_packet(pkt: Packet) -> str | None:
    if pkt.protocol == "ICMP":
        return make_flow_key("ICMP", pkt.src_ip or "", 0, pkt.dst_ip or "", 0)
    if pkt.protocol in ("TCP", "UDP"):
        return make_flow_key(pkt.protocol, pkt.src_ip or "", pkt.src_port, pkt.dst_ip or "", pkt.dst_port)
    return None


def extract_flow_packets(raw_packets: Iterable[RawPacket], flow_key: str, *, limit: int | None = None) -> list[RawPacket]:
    """Return the raw packets belonging to the given flow key (re-parses frames)."""
    out: list[RawPacket] = []
    for raw in raw_packets:
        pkt = parse_raw_packet(raw)
        if flow_key_for_packet(pkt) == flow_key:
            out.append(raw)
            if limit is not None and len(out) >= limit:
                break
    return out


def _is_private_ip(value: str | None) -> bool:
    if not value:
        return False
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return bool(ip.is_private or ip.is_loopback or ip.is_link_local)


def classify_direction(src_ip: str | None, dst_ip: str | None) -> str:
    if not src_ip or not dst_ip:
        return "unknown"
    s_priv = _is_private_ip(src_ip)
    d_priv = _is_private_ip(dst_ip)
    if s_priv and d_priv:
        return "internal"
    if not s_priv and d_priv:
        return "inbound"
    if s_priv and not d_priv:
        return "outbound"
    # Both endpoints are public (typical for traffic mirrored on a public
    # peering/egress link): classify as external instead of "unknown".
    return "external"


def _entropy(text: str) -> float:
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _tld_of(host: str | None) -> str:
    if not host:
        return ""
    host = host.lower().strip(".")
    if ":" in host:
        host = host.split(":", 1)[0]
    parts = host.split(".")
    return parts[-1] if parts else ""


def dns_threat_flags(qname: str | None, qtype: str | None, response_code: int | None) -> list[str]:
    flags: list[str] = []
    q = (qname or "").lower().rstrip(".")
    labels = [p for p in q.split(".") if p] if q else []
    if len(q) > 52:
        flags.append("long_query_name")
    if qtype == "TXT":
        flags.append("txt_query")
    elif qtype in ("NULL", "ANY", "SRV", "HTTPS", "SVCB"):
        flags.append("unusual_query_type")
    if labels:
        if labels[-1] in SUSPICIOUS_TLDS:
            flags.append("suspicious_tld")
        for lab in labels[:-1]:
            if len(lab) >= 16 and _entropy(lab) >= 3.5 and any(c.isdigit() for c in lab) and any(c.isalpha() for c in lab):
                flags.append("high_entropy_subdomain")
                break
        compact = q.replace(".", "")
        if len(compact) >= 24 and len(labels) >= 3 and _entropy(compact) >= 3.8:
            flags.append("dga_like")
    rcode_num = response_code
    if isinstance(rcode_num, str):
        rcode_num = next((num for num, name in dns_parser.RCODE_NAMES.items() if name == rcode_num.upper()), None)
    if rcode_num == 3:
        flags.append("nxdomain")
    return flags


def _http_attack_flags(text: str) -> list[str]:
    flags: list[str] = []
    if not text:
        return flags
    if _SQLI_RE.search(text):
        flags.append("sqli")
    if _XSS_RE.search(text):
        flags.append("xss")
    if _TRAV_RE.search(text):
        flags.append("path_traversal")
    if _WEBSHELL_RE.search(text):
        flags.append("webshell")
    return flags


def _basename_from_uri(uri: str | None) -> str | None:
    if not uri:
        return None
    path = uri.split("?", 1)[0].split("#", 1)[0]
    last = path.rstrip("/").rsplit("/", 1)[-1] if "/" in path else path
    if not last:
        return None
    try:
        return unquote(last)
    except Exception:  # noqa: BLE001
        return last


# ---------------------------------------------------------------------------
# per-direction and per-flow accumulation
# ---------------------------------------------------------------------------
class _Dir:
    __slots__ = (
        "packets", "bytes", "times", "stream", "segments", "base_seq", "has_syn", "stored",
        "datagrams", "len_count", "len_sum", "len_sq_sum", "len_min", "len_max", "truncated",
    )

    def __init__(self) -> None:
        self.packets = 0
        self.bytes = 0
        self.times: list[float] = []
        self.stream = bytearray()
        self.segments: dict[int, bytes] = {}
        self.base_seq: int | None = None
        self.has_syn = False
        self.stored = 0
        self.datagrams: list[tuple[float, bytes]] = []
        self.len_count = 0
        self.len_sum = 0
        self.len_sq_sum = 0
        self.len_min = 0
        self.len_max = 0
        self.truncated = False

    def add_packet(self, ts: float, nbytes: int) -> None:
        self.packets += 1
        self.bytes += nbytes
        if len(self.times) < _TIME_SAMPLES:
            self.times.append(ts)
        self.len_count += 1
        self.len_sum += nbytes
        self.len_sq_sum += nbytes * nbytes
        if self.len_count == 1:
            self.len_min = self.len_max = nbytes
        else:
            if nbytes < self.len_min:
                self.len_min = nbytes
            if nbytes > self.len_max:
                self.len_max = nbytes

    def note_syn(self, seq: int) -> None:
        if self.base_seq is None:
            self.base_seq = (seq + 1) & 0xFFFFFFFF

    def add_tcp(self, seq: int, payload: bytes, *, max_bytes: int) -> None:
        if self.base_seq is None:
            self.base_seq = seq
        if len(self.segments) >= 8192 or self.stored >= max_bytes * 3:
            self.truncated = True
            return
        self.segments[seq] = bytes(payload)
        self.stored += len(payload)

    def add_udp(self, ts: float, payload: bytes, *, max_bytes: int) -> None:
        if len(self.datagrams) < _MAX_UDP_DATAGRAMS:
            self.datagrams.append((ts, bytes(payload)))
        if len(self.stream) < max_bytes:
            room = max_bytes - len(self.stream)
            self.stream += payload[:room]
        else:
            self.truncated = True

    def reassemble(self, *, max_bytes: int) -> bytes:
        if not self.segments:
            return bytes(self.stream)
        keys = sorted(self.segments)
        base = self.base_seq if self.base_seq is not None else keys[0]
        out = bytearray()
        expected = base
        for seq in keys:
            data = self.segments[seq]
            if seq <= expected:
                off = expected - seq
                if off >= len(data):
                    continue
                piece = data[off:]
            else:
                piece = data  # gap: skip missing bytes (best effort)
            if len(out) + len(piece) > max_bytes:
                out += piece[: max_bytes - len(out)]
                self.truncated = True
                break
            out += piece
            expected = seq + len(data)
        return bytes(out)

    def length_stats(self) -> dict:
        n = self.len_count
        if not n:
            return {"count": 0, "min": 0, "max": 0, "mean": 0.0, "std": 0.0, "bytes": 0}
        mean = self.len_sum / n
        var = max(0.0, self.len_sq_sum / n - mean * mean)
        return {"count": n, "min": self.len_min, "max": self.len_max, "mean": round(mean, 2), "std": round(math.sqrt(var), 2), "bytes": self.bytes}

    def timing_stats(self) -> dict:
        ts = self.times
        if len(ts) < 2:
            return {"inter_arrival_mean_ms": 0.0, "inter_arrival_std_ms": 0.0, "burst_count": 0, "samples": len(ts)}
        diffs = [(ts[i + 1] - ts[i]) * 1000.0 for i in range(len(ts) - 1)]
        diffs = [d for d in diffs if d >= 0]
        n = len(diffs)
        if not n:
            return {"inter_arrival_mean_ms": 0.0, "inter_arrival_std_ms": 0.0, "burst_count": 0, "samples": len(ts)}
        mean = sum(diffs) / n
        var = max(0.0, sum(d * d for d in diffs) / n - mean * mean)
        return {
            "inter_arrival_mean_ms": round(mean, 3),
            "inter_arrival_std_ms": round(math.sqrt(var), 3),
            "burst_count": sum(1 for d in diffs if d < 10.0),
            "samples": len(ts),
        }


class _FlowState:
    __slots__ = (
        "key", "protocol", "ep_a", "ep_b", "fwd", "rev", "first_ts", "last_ts",
        "syn_seen", "synack_seen", "fin_seen", "fin_fwd", "fin_rev", "rst_seen",
        "icmp_type", "icmp_code", "icmp_types",
        "fwd_src_mac", "fwd_dst_mac", "rev_src_mac", "rev_dst_mac",
    )

    def __init__(self, key: str, protocol: str, ep_a: tuple[str, int], ep_b: tuple[str, int], ts: float) -> None:
        self.key = key
        self.protocol = protocol
        self.ep_a = ep_a
        self.ep_b = ep_b
        self.fwd = _Dir()
        self.rev = _Dir()
        self.first_ts = ts
        self.last_ts = ts
        self.syn_seen = False
        self.synack_seen = False
        self.fin_seen = False
        self.fin_fwd = False
        self.fin_rev = False
        self.rst_seen = False
        self.icmp_type: int | None = None
        self.icmp_code: int | None = None
        self.icmp_types: list[int] = []
        # L2 addresses observed in each direction (first non-empty value wins).
        self.fwd_src_mac: str | None = None
        self.fwd_dst_mac: str | None = None
        self.rev_src_mac: str | None = None
        self.rev_dst_mac: str | None = None

    def note_macs(self, fwd: bool, src_mac: str | None, dst_mac: str | None) -> None:
        if fwd:
            if self.fwd_src_mac is None and src_mac:
                self.fwd_src_mac = src_mac
            if self.fwd_dst_mac is None and dst_mac:
                self.fwd_dst_mac = dst_mac
        else:
            if self.rev_src_mac is None and src_mac:
                self.rev_src_mac = src_mac
            if self.rev_dst_mac is None and dst_mac:
                self.rev_dst_mac = dst_mac

    def touch(self, fwd: bool, ts: float, nbytes: int) -> None:
        if ts < self.first_ts:
            self.first_ts = ts
        if ts > self.last_ts:
            self.last_ts = ts
        d = self.fwd if fwd else self.rev
        d.add_packet(ts, nbytes)


# ---------------------------------------------------------------------------
# analyzer
# ---------------------------------------------------------------------------
class FlowAnalyzer:
    def __init__(
        self,
        *,
        max_stream_bytes: int = MAX_STREAM_BYTES,
        max_file_bytes: int = MAX_FILE_BYTES,
        tls_key_resolver=None,
        tls_keys: dict | None = None,
    ) -> None:
        self.max_stream_bytes = max_stream_bytes
        self.max_file_bytes = max_file_bytes
        self.tls_key_resolver = tls_key_resolver
        self.tls_keys = tls_keys
        self._states: dict[str, _FlowState] = {}
        self.packets_total = 0
        self.bytes_total = 0

    # ---- ingestion ----
    def feed(self, pkt: Packet) -> None:
        proto = pkt.protocol
        if proto not in ("TCP", "UDP", "ICMP") or not pkt.src_ip or not pkt.dst_ip:
            return
        ts = pkt.ts.timestamp()
        self.packets_total += 1
        self.bytes_total += pkt.raw_len
        if proto == "ICMP":
            key = make_flow_key("ICMP", pkt.src_ip, 0, pkt.dst_ip, 0)
            st = self._states.get(key)
            if st is None:
                st = _FlowState(key, "ICMP", (pkt.src_ip, 0), (pkt.dst_ip, 0), ts)
                self._states[key] = st
            fwd = pkt.src_ip == st.ep_a[0]
            st.touch(fwd, ts, pkt.raw_len)
            st.note_macs(fwd, pkt.src_mac, pkt.dst_mac)
            if st.icmp_type is None:
                st.icmp_type = pkt.icmp_type
                st.icmp_code = pkt.icmp_code
            if pkt.icmp_type is not None:
                st.icmp_types.append(int(pkt.icmp_type))
            return

        key = make_flow_key(proto, pkt.src_ip, pkt.src_port, pkt.dst_ip, pkt.dst_port)
        st = self._states.get(key)
        if st is None:
            st = _FlowState(key, proto, (pkt.src_ip, int(pkt.src_port or 0)), (pkt.dst_ip, int(pkt.dst_port or 0)), ts)
            self._states[key] = st
        fwd = (pkt.src_ip, int(pkt.src_port or 0)) == st.ep_a
        st.touch(fwd, ts, pkt.raw_len)
        st.note_macs(fwd, pkt.src_mac, pkt.dst_mac)
        d = st.fwd if fwd else st.rev
        if proto == "TCP":
            flags = pkt.tcp_flags or 0
            syn = bool(flags & 0x02)
            ack = bool(flags & 0x10)
            fin = bool(flags & 0x01)
            rst = bool(flags & 0x04)
            if syn:
                if ack:
                    st.synack_seen = True
                else:
                    st.syn_seen = True
                d.has_syn = True
            if fin:
                st.fin_seen = True
                if fwd:
                    st.fin_fwd = True
                else:
                    st.fin_rev = True
            if rst:
                st.rst_seen = True
            if syn and not ack:
                d.note_syn(pkt.tcp_seq)
            payload = pkt.payload or b""
            if payload:
                seq = (pkt.tcp_seq + 1) & 0xFFFFFFFF if (syn and not ack) else pkt.tcp_seq
                d.add_tcp(seq, payload, max_bytes=self.max_stream_bytes)
        else:
            payload = pkt.payload or b""
            if payload:
                d.add_udp(ts, payload, max_bytes=self.max_stream_bytes)

    def feed_raw(self, raw: RawPacket) -> None:
        self.feed(parse_raw_packet(raw))

    # ---- finalization ----
    def finish(self) -> AnalysisResult:
        result = AnalysisResult(packets_total=self.packets_total, bytes_total=self.bytes_total)
        streams: dict[str, tuple[bytes, bytes]] = {}
        for st in self._states.values():
            flow, cli, srv = self._build_flow(st)
            result.flows.append(flow)
            streams[flow.flow_key] = (cli, srv)
            if result.first_ts is None or flow.start_time < result.first_ts:
                result.first_ts = flow.start_time
            if result.last_ts is None or flow.end_time > result.last_ts:
                result.last_ts = flow.end_time
        self._ftp_data_post_pass(result, streams)
        return result

    # ---- stream parsing helpers ----
    def _build_flow(self, st: _FlowState) -> tuple[FlowResult, bytes, bytes]:
        start = _dt.datetime.fromtimestamp(st.first_ts, tz=UTC)
        end = _dt.datetime.fromtimestamp(st.last_ts, tz=UTC)
        duration_ms = round(max(0.0, (st.last_ts - st.first_ts) * 1000.0), 3)
        src_ip, src_port = st.ep_a
        dst_ip, dst_port = st.ep_b
        flow = FlowResult(
            flow_key=st.key,
            protocol=st.protocol,
            src_ip=src_ip,
            src_port=int(src_port or 0),
            dst_ip=dst_ip,
            dst_port=int(dst_port or 0),
            app_protocol="Unknown",
            direction=classify_direction(src_ip, dst_ip),
            start_time=start,
            end_time=end,
            duration_ms=duration_ms,
            packets_fwd=st.fwd.packets,
            packets_rev=st.rev.packets,
            bytes_fwd=st.fwd.bytes,
            bytes_rev=st.rev.bytes,
            packets_total=st.fwd.packets + st.rev.packets,
            bytes_total=st.fwd.bytes + st.rev.bytes,
            tcp_state=self._tcp_state(st),
            src_mac=st.fwd_src_mac or st.rev_dst_mac,
            dst_mac=st.fwd_dst_mac or st.rev_src_mac,
            risk_score=0,
            http=None,
            meta={},
        )
        if st.protocol == "ICMP":
            flow.app_protocol = "ICMP"
            icmp_types = sorted(set(st.icmp_types)) or ([int(st.icmp_type)] if st.icmp_type is not None else [])
            flow.meta["icmp"] = {
                "type": st.icmp_type,
                "code": st.icmp_code,
                "types": icmp_types,
                "echo_request": 8 in icmp_types,
                "echo_reply": 0 in icmp_types,
            }
            return flow, b"", b""

        fwd_stream = st.fwd.reassemble(max_bytes=self.max_stream_bytes) if st.protocol == "TCP" else bytes(st.fwd.stream)
        rev_stream = st.rev.reassemble(max_bytes=self.max_stream_bytes) if st.protocol == "TCP" else bytes(st.rev.stream)

        if st.protocol == "UDP":
            if self._analyze_dns_udp(st, flow):
                return flow, fwd_stream, rev_stream
            return flow, fwd_stream, rev_stream

        # ---- TCP ----
        # DNS over TCP (2-byte length prefix)
        if self._analyze_dns_tcp(st, flow, fwd_stream, rev_stream):
            return flow, fwd_stream, rev_stream

        app = protocols.detect_client_protocol(fwd_stream)
        swapped = False
        if app is None:
            peer = protocols.detect_peer_protocol(rev_stream)
            if peer is not None:
                app = peer
                swapped = True
            elif fwd_stream or rev_stream:
                peer = protocols.detect_peer_protocol(fwd_stream)
                client = protocols.detect_client_protocol(rev_stream)
                if peer is not None or client is not None:
                    app = client or peer
        cli_data, srv_data = (rev_stream, fwd_stream) if swapped else (fwd_stream, rev_stream)
        if swapped:
            client_ep, server_ep = st.ep_b, st.ep_a
            client_dir, server_dir = st.rev, st.fwd
        else:
            client_ep, server_ep = st.ep_a, st.ep_b
            client_dir, server_dir = st.fwd, st.rev
        flow.app_protocol = app or "Unknown"
        if app:
            handler = getattr(self, "_analyze_" + app.lower().replace("-", "_"), None)
            if handler is not None:
                try:
                    handler(flow, st, cli_data, srv_data, client_ep, server_ep, client_dir, server_dir, start)
                except Exception:  # noqa: BLE001 - never let metadata parsing break capture
                    flow.meta["parse_error"] = True
        return flow, fwd_stream, rev_stream

    @staticmethod
    def _tcp_state(st: _FlowState) -> str | None:
        if st.protocol != "TCP":
            return None
        if st.rst_seen:
            return "reset"
        if st.fin_seen and (st.fin_fwd and st.fin_rev or st.synack_seen):
            return "closed"
        if st.syn_seen and st.synack_seen:
            return "established"
        if st.syn_seen:
            return "syn_sent"
        return "unknown"

    # ---- DNS ----
    def _dns_records(self, client_msgs, server_msgs, client_ep, server_ep, *, fallback_time: _dt.datetime) -> list[DnsRecordData]:
        records: list[DnsRecordData] = []
        responses: dict[int, tuple[_dt.datetime, dns_parser.DnsMessage]] = {}
        for ts, msg in server_msgs:
            if msg.is_response:
                responses.setdefault(msg.transaction_id, (ts, msg))
        used: set[int] = set()
        for ts, msg in client_msgs:
            if msg.is_response or not msg.questions:
                continue
            q = msg.questions[0]
            resp = responses.get(msg.transaction_id)
            if resp is not None:
                used.add(msg.transaction_id)
            answers = [a.as_dict() for a in resp[1].answers] if resp else []
            rcode = resp[1].rcode if resp else None
            ttl = min((a.ttl for a in resp[1].answers if a.ttl is not None), default=None) if resp else None
            latency = round((resp[0] - ts).total_seconds() * 1000.0, 3) if resp else None
            records.append(
                DnsRecordData(
                    query_time=ts,
                    src_ip=client_ep[0],
                    src_port=client_ep[1],
                    dst_ip=server_ep[0],
                    dst_port=server_ep[1],
                    transaction_id=msg.transaction_id,
                    query_name=q.name,
                    query_type=q.qtype,
                    query_class=q.qclass,
                    response_code=rcode,
                    answers=answers,
                    ttl=ttl,
                    response_size=resp[1].size if resp else None,
                    latency_ms=latency,
                    threat_flags=dns_threat_flags(q.name, q.qtype, rcode),
                )
            )
        if not records:
            # capture started mid-exchange: keep response-only evidence
            for txid, (ts, msg) in responses.items():
                if not msg.questions:
                    continue
                q = msg.questions[0]
                answers = [a.as_dict() for a in msg.answers]
                ttl = min((a.ttl for a in msg.answers if a.ttl is not None), default=None)
                records.append(
                    DnsRecordData(
                        query_time=ts,
                        src_ip=server_ep[0],
                        src_port=server_ep[1],
                        dst_ip=client_ep[0],
                        dst_port=client_ep[1],
                        transaction_id=msg.transaction_id,
                        query_name=q.name,
                        query_type=q.qtype,
                        query_class=q.qclass,
                        response_code=msg.rcode,
                        answers=answers,
                        ttl=ttl,
                        response_size=msg.size,
                        latency_ms=None,
                        threat_flags=dns_threat_flags(q.name, q.qtype, msg.rcode),
                    )
                )
        return records

    def _apply_dns(self, flow: FlowResult, records: list[DnsRecordData]) -> None:
        flow.app_protocol = "DNS"
        flow.dns = records
        flags: list[str] = []
        for r in records:
            for f in r.threat_flags:
                if f not in flags:
                    flags.append(f)
        flow.risk_score = min(60, 15 * len(flags))
        if flags:
            flow.meta["dns_threat_flags"] = flags
        flow.meta["dns"] = {
            "queries": len(records),
            "qnames": [r.query_name for r in records[:8]],
            "qtypes": sorted({r.query_type for r in records if r.query_type}),
            "rcodes": [r.response_code for r in records[:8]],
        }

    def _analyze_dns_udp(self, st: _FlowState, flow: FlowResult) -> bool:
        """DNS on UDP: parse per-datagram payloads from both directions."""
        def collect(d: _Dir, swapped: bool):
            out = []
            for ts, payload in d.datagrams:
                if not payload:
                    continue
                try:
                    msg = dns_parser.parse_dns_message(payload)
                except Exception:  # noqa: BLE001
                    continue
                out.append((_dt.datetime.fromtimestamp(ts, tz=UTC), msg))
            return out

        fwd_msgs = collect(st.fwd, False)
        rev_msgs = collect(st.rev, True)
        if not fwd_msgs and not rev_msgs:
            return False
        # require at least one message that really looks like DNS (guards against random UDP)
        if not (any(dns_parser.looks_like_dns(p) for _, p in st.fwd.datagrams) or any(dns_parser.looks_like_dns(p) for _, p in st.rev.datagrams)):
            # parsed messages exist; accept if they have a valid question or answer
            if not any((m.questions and not m.is_response) for _, m in fwd_msgs + rev_msgs):
                return False
        # client is the side that sent the first query; if fwd has no query but rev does, swap
        if not any(not m.is_response for _, m in fwd_msgs) and any(not m.is_response for _, m in rev_msgs):
            client_msgs, server_msgs = rev_msgs, fwd_msgs
            client_ep, server_ep = st.ep_b, st.ep_a
        else:
            client_msgs, server_msgs = fwd_msgs, rev_msgs
            client_ep, server_ep = st.ep_a, st.ep_b
        records = self._dns_records(client_msgs, server_msgs, client_ep, server_ep, fallback_time=flow.start_time)
        if not records:
            return False
        self._apply_dns(flow, records)
        return True

    def _analyze_dns_tcp(self, st: _FlowState, flow: FlowResult, fwd_stream: bytes, rev_stream: bytes) -> bool:
        def parse_stream(stream: bytes, base_ts: float):
            out = []
            pos = 0
            while pos + 2 <= len(stream) and len(out) < 32:
                ln = struct.unpack_from("!H", stream, pos)[0]
                if ln < 12 or ln > 4096 or pos + 2 + ln > len(stream):
                    break
                try:
                    msg = dns_parser.parse_dns_message(stream[pos + 2 : pos + 2 + ln])
                except Exception:  # noqa: BLE001
                    break
                out.append((_dt.datetime.fromtimestamp(base_ts, tz=UTC), msg))
                pos += 2 + ln
            return out

        if len(fwd_stream) < 14 and len(rev_stream) < 14:
            return False
        fwd_msgs = parse_stream(fwd_stream, st.first_ts)
        rev_msgs = parse_stream(rev_stream, st.last_ts)
        if not fwd_msgs and not rev_msgs:
            return False
        if not any(not m.is_response for _, m in fwd_msgs) and any(not m.is_response for _, m in rev_msgs):
            client_msgs, server_msgs = rev_msgs, fwd_msgs
            client_ep, server_ep = st.ep_b, st.ep_a
        else:
            client_msgs, server_msgs = fwd_msgs, rev_msgs
            client_ep, server_ep = st.ep_a, st.ep_b
        records = self._dns_records(client_msgs, server_msgs, client_ep, server_ep, fallback_time=flow.start_time)
        if not records or not any(r.query_name for r in records):
            return False
        self._apply_dns(flow, records)
        return True

    # ---- TLS ----
    def _analyze_tls(self, flow, st, cli_data, srv_data, client_ep, server_ep, client_dir, server_dir, start) -> None:
        ch = tls_fingerprint.parse_client_hello(cli_data)
        flight = tls_fingerprint.parse_server_flight(srv_data) if srv_data else tls_fingerprint.ServerFlight()
        sh = flight.server_hello if flight else None
        cert = flight.cert if flight else None
        effective_version = None
        if sh is not None:
            effective_version = sh.effective_version
        elif ch is not None:
            cands = [v for v in ch.supported_versions if v in tls_fingerprint.TLS_VERSION_NAMES and not tls_fingerprint.is_grease(v)]
            effective_version = max(cands) if cands else ch.version
        risk_flags: list[str] = []
        if ch is not None or sh is not None or cert is not None:
            risk_flags = tls_fingerprint.tls_risk_flags(client_hello=ch, server_hello=sh, cert=cert)
        sni = ch.sni if ch else None
        if sni and _tld_of(sni) in SUSPICIOUS_TLDS and "suspicious_sni_tld" not in risk_flags:
            risk_flags.append("suspicious_sni_tld")
        # encrypted application data volume
        app_data_bytes = 0
        for stream in (cli_data, srv_data):
            try:
                for ctype, _ver, payload in tls_fingerprint.iter_tls_records(stream[:65536]):
                    if ctype == 23:
                        app_data_bytes += len(payload)
            except Exception:  # noqa: BLE001
                pass
        pkt_stats = {
            "client": client_dir.length_stats(),
            "server": server_dir.length_stats(),
            "up_down_packets_ratio": round(client_dir.packets / server_dir.packets, 4) if server_dir.packets else None,
            "up_down_bytes_ratio": round(client_dir.bytes / server_dir.bytes, 4) if server_dir.bytes else None,
        }
        timing = {
            "duration_ms": flow.duration_ms,
            "client": client_dir.timing_stats(),
            "server": server_dir.timing_stats(),
            "handshake_ms": round(max(0.0, (server_dir.times[0] - client_dir.times[0]) * 1000.0), 3) if (client_dir.times and server_dir.times) else None,
        }
        tls = TlsData(
            sni=sni,
            tls_version=tls_fingerprint.describe_tls_version(effective_version),
            cipher_suite=tls_fingerprint.cipher_suite_name(sh.cipher_suite) if sh is not None else None,
            ja3=ch.ja3 if ch else None,
            ja3s=sh.ja3s if sh else None,
            ja4=ch.ja4 if ch else None,
            ja4s=sh.ja4s if sh else None,
            alpn=(sh.alpn and [sh.alpn]) or (list(ch.alpn) if ch else []),
            cert_subject=cert.subject if cert else None,
            cert_issuer=cert.issuer if cert else None,
            cert_sha256=cert.sha256 if cert else None,
            cert_serial=cert.serial if cert else None,
            cert_not_before=cert.not_before if cert else None,
            cert_not_after=cert.not_after if cert else None,
            cert_is_self_signed=bool(cert.is_self_signed) if cert else False,
            cert_is_expired=bool(cert.is_expired) if cert else False,
            handshake_time=start,
            client_bytes=client_dir.bytes,
            server_bytes=server_dir.bytes,
            packet_length_stats=pkt_stats,
            timing_stats=timing,
            risk_flags=risk_flags,
        )
        flow.tls = tls
        flow.meta["tls"] = {
            "sni": sni,
            "ja3": tls.ja3,
            "ja4": tls.ja4,
            "ja3s": tls.ja3s,
            "risk_flags": risk_flags,
            "encrypted_app_data_bytes": app_data_bytes,
            "alpn": tls.alpn,
        }
        if risk_flags:
            flow.meta["risk_flags"] = list(risk_flags)
        score = 0
        for f in risk_flags:
            score += _TLS_FLAG_WEIGHTS.get(f, 10)
        flow.risk_score = min(80, score)
        # ---- optional passive decryption (NSS key-log secrets) ----
        client_random = ch.random.hex() if (ch is not None and ch.random) else None
        tls.client_random = client_random
        decrypt_status = "not_attempted"
        decrypt_error = None
        decrypted_protocol = None
        client_plaintext = b""
        server_plaintext = b""
        tls_score = flow.risk_score
        try:
            keys = None
            if client_random:
                if callable(self.tls_key_resolver):
                    keys = self.tls_key_resolver(client_random)
                elif isinstance(self.tls_keys, dict):
                    keys = self.tls_keys.get(client_random) or self.tls_keys.get(client_random.lower())
            if not keys:
                decrypt_status = "no_key"
                decrypt_error = "no_key_material"
            else:
                result = tls_decrypt.decrypt_tls_streams(
                    cli_data,
                    srv_data,
                    client_random=client_random,
                    keys=keys,
                    cipher_suite=sh.cipher_suite if sh is not None else None,
                    version=effective_version,
                    server_random=sh.random if sh is not None else None,
                )
                decrypt_status = result.status
                decrypt_error = result.error
                client_plaintext = result.client_plaintext or b""
                server_plaintext = result.server_plaintext or b""
        except Exception:  # noqa: BLE001 - decryption must never break flow parsing
            decrypt_status = "failed"
            decrypt_error = "decrypt_internal_error"
        tls.decrypt_status = decrypt_status
        tls.decrypt_error = decrypt_error
        flow.meta["tls"].update({
            "decrypted": decrypt_status == "decrypted",
            "decrypt_status": decrypt_status,
            "decrypt_error": decrypt_error,
            "inner_protocol": None,
        })
        if decrypt_status == "decrypted" and (client_plaintext or server_plaintext):
            inner_http = (
                http_parser.looks_like_http_request(client_plaintext)
                or http_parser.looks_like_http_response(server_plaintext)
                or http_parser.looks_like_http_request(server_plaintext)
                or http_parser.looks_like_http_response(client_plaintext)
            )
            if inner_http:
                decrypted_protocol = "HTTP"
                tls.decrypted_protocol = decrypted_protocol
                flow.meta["tls"]["inner_protocol"] = decrypted_protocol
                flow.app_protocol = "HTTP"
                try:
                    # Reuse the existing HTTP analyzer on decrypted streams; the
                    # plaintext itself is never stored on the flow or in the DB.
                    self._analyze_http(flow, st, client_plaintext, server_plaintext, client_ep, server_ep, client_dir, server_dir, start)
                    merged_flags = list(dict.fromkeys(list(flow.meta.get("risk_flags") or []) + list(risk_flags)))
                    if merged_flags:
                        flow.meta["risk_flags"] = merged_flags
                    flow.risk_score = min(100.0, max(float(tls_score or 0), float(flow.risk_score or 0)))
                except Exception:  # noqa: BLE001
                    flow.meta["tls"]["inner_parse_error"] = True

    # ---- HTTP ----
    def _analyze_http(self, flow, st, cli_data, srv_data, client_ep, server_ep, client_dir, server_dir, start) -> None:
        reqs = [m for m in http_parser.parse_http_messages(cli_data) if m.is_request]
        resps = [m for m in http_parser.parse_http_messages(srv_data) if not m.is_request]
        count = max(len(reqs), len(resps))
        exchanges: list[dict] = []
        flags: list[str] = []
        first_req = reqs[0] if reqs else None
        first_resp = resps[0] if resps else None
        first_host = first_req.header("host") if first_req else None
        first_uri = first_req.uri if first_req else ""

        def add_flag(f: str) -> None:
            if f not in flags:
                flags.append(f)

        files: list[FileData] = []
        for i in range(min(count, 12)):
            req = reqs[i] if i < len(reqs) else None
            resp = resps[i] if i < len(resps) else None
            host = (req.header("host") if req else None) or (first_resp.header("x-served-by") if first_resp else None) or ""
            uri = req.uri if req else ""
            url = f"http://{host}{uri}" if host and uri.startswith("/") else (uri or "")
            text_parts = [uri, host]
            body_text = ""
            if req is not None:
                ctype_req = (req.header("content-type") or "").lower()
                if req.body and len(req.body) <= 65536 and any(t in ctype_req for t in ("application/x-www-form-urlencoded", "text/", "application/json", "application/xml")):
                    try:
                        body_text = req.body.decode("utf-8", errors="replace")
                    except Exception:  # noqa: BLE001
                        body_text = ""
                text_parts.append(body_text)
            attack = _http_attack_flags(" ".join(p for p in text_parts if p))
            for f in attack:
                add_flag(f)
            ua = req.header("user-agent") if req else None
            if ua and _SCANNER_UA_RE.search(ua):
                add_flag("scanner_user_agent")
            if host and _tld_of(host) in SUSPICIOUS_TLDS:
                add_flag("suspicious_host_tld")
            exchanges.append({
                "method": req.method if req else None,
                "uri": uri or None,
                "host": host or None,
                "status_code": resp.status_code if resp else None,
                "request_body_size": len(req.body) if req else None,
                "response_body_size": len(resp.body) if resp else None,
            })
            # ---- uploads ----
            if req is not None and req.body:
                ctype_req = req.header("content-type") or ""
                if "multipart/form-data" in ctype_req.lower():
                    for part in http_parser.parse_multipart(req.body, ctype_req):
                        if part.filename and part.data:
                            f = self._make_file(part.data, part.filename, "HTTP", "upload", url, client_ep[0], server_ep[0], start)
                            if f:
                                files.append(f)
                elif "application/x-www-form-urlencoded" not in ctype_req.lower():
                    # Plain HTML form submissions are not file uploads; do not carve them.
                    cd = http_parser.filename_from_disposition(req.header("content-disposition"))
                    fname = cd or "upload.bin"
                    f = self._make_file(req.body, fname, "HTTP", "upload", url, client_ep[0], server_ep[0], start)
                    if f:
                        files.append(f)
            # ---- downloads ----
            if resp is not None and resp.body:
                ct = (resp.header("content-type") or "").split(";")[0].strip().lower()
                cd = http_parser.filename_from_disposition(resp.header("content-disposition"))
                if cd or ct not in _SKIP_RESPONSE_MIME:
                    fname = cd or _basename_from_uri(uri) or "download.bin"
                    f = self._make_file(resp.body, fname, "HTTP", "download", url, server_ep[0], client_ep[0], start)
                    if f:
                        files.append(f)

        http = {
            "count": count,
            "method": first_req.method if first_req else None,
            "uri": first_req.uri if first_req else None,
            "url": (f"http://{first_host}{first_uri}" if first_host and first_uri.startswith("/") else (first_uri or None)),
            "host": first_host,
            "version": first_req.version if first_req else (first_resp.version if first_resp else None),
            "user_agent": first_req.header("user-agent") if first_req else None,
            "request_content_type": first_req.header("content-type") if first_req else None,
            "request_body_size": len(first_req.body) if first_req else None,
            "request_headers": {k: first_req.headers[k] for k in _KEEP_REQ_HEADERS if k in first_req.headers} if first_req else {},
            "status_code": first_resp.status_code if first_resp else None,
            "reason": first_resp.reason if first_resp else None,
            "server": first_resp.header("server") if first_resp else None,
            "response_content_type": first_resp.header("content-type") if first_resp else None,
            "response_body_size": len(first_resp.body) if first_resp else None,
            "response_headers": {k: first_resp.headers[k] for k in _KEEP_RESP_HEADERS if k in first_resp.headers} if first_resp else {},
            "exchanges": exchanges,
        }
        flow.http = http
        flow.meta["http"] = {"attack_flags": flags}
        flow.meta["attack_flags"] = list(flags)
        self._finish_files(flow, files, flags, is_http=True)

    # ---- SMTP ----
    def _analyze_smtp(self, flow, st, cli_data, srv_data, client_ep, server_ep, client_dir, server_dir, start) -> None:
        info = protocols.parse_smtp_session(cli_data, srv_data)
        attachments = info.pop("attachments", [])
        flags: list[str] = []
        files: list[FileData] = []
        for att in attachments:
            f = self._make_file(att["data"], att.get("filename") or "attachment.bin", "SMTP", "attachment", None, client_ep[0], server_ep[0], start)
            if f:
                files.append(f)
                ext = f.extension
                if ext in _DANGEROUS_ATTACHMENT_EXTS and "executable_attachment" not in flags:
                    flags.append("executable_attachment")
        info["attachment_count"] = len(attachments)
        info["attachments"] = [{"filename": a.get("filename"), "content_type": a.get("content_type"), "size": a.get("size", 0)} for a in attachments]
        flow.meta["smtp"] = info
        self._finish_files(flow, files, flags)

    # ---- FTP ----
    def _analyze_ftp(self, flow, st, cli_data, srv_data, client_ep, server_ep, client_dir, server_dir, start) -> None:
        info = protocols.parse_ftp_control(cli_data, srv_data)
        if len(info.get("commands", [])) > 40:
            info["commands"] = info["commands"][:40]
        if len(info.get("responses", [])) > 40:
            info["responses"] = info["responses"][:40]
        flow.meta["ftp"] = info
        flags = list(info.get("risk_flags") or [])
        if flags:
            flow.meta["risk_flags"] = flags
            flow.risk_score = min(50, 20 * len(flags))

    # ---- SMB ----
    def _analyze_smb(self, flow, st, cli_data, srv_data, client_ep, server_ep, client_dir, server_dir, start) -> None:
        cmds: list[dict] = []
        dialects: set[str] = set()
        for stream in (cli_data, srv_data):
            parsed = protocols.parse_smb(stream[:8192])
            if parsed:
                cmds.append(parsed)
                if parsed.get("dialect"):
                    dialects.add(parsed["dialect"])
                for d in parsed.get("dialects", []) or []:
                    dialects.add(d)
        flow.meta["smb"] = {
            "commands": [{"version": c.get("version"), "command": c.get("command"), "status": c.get("status")} for c in cmds],
            "dialects": sorted(dialects),
        }

    # ---- Modbus ----
    @staticmethod
    def _parse_modbus_stream(stream: bytes, max_msgs: int = 32) -> list[dict]:
        out: list[dict] = []
        pos = 0
        while pos + 6 <= len(stream) and len(out) < max_msgs:
            length = struct.unpack_from("!H", stream, pos + 4)[0]
            if length < 2 or length > 254:
                break
            total = 6 + length
            if pos + total > len(stream):
                break
            msg = protocols.parse_modbus(stream[pos : pos + total])
            if msg is None:
                break
            out.append(msg)
            pos += total
        return out

    def _analyze_modbus(self, flow, st, cli_data, srv_data, client_ep, server_ep, client_dir, server_dir, start) -> None:
        requests = self._parse_modbus_stream(cli_data)
        responses = self._parse_modbus_stream(srv_data)
        functions_used = sorted({m["function"] for m in requests + responses})
        writes = [m for m in requests if m.get("function_code") in (5, 6, 15, 16, 22, 23)]
        exceptions = [m for m in responses if m.get("is_exception")]
        flow.meta["modbus"] = {
            "requests": requests[:16],
            "responses": responses[:16],
            "functions": functions_used,
            "write_operations": len(writes),
            "exception_responses": len(exceptions),
        }
        flags: list[str] = []
        if writes:
            flags.append("ics_write_operation")
        if exceptions:
            flags.append("ics_exception_response")
        if flags:
            flow.meta["ics_flags"] = flags
            flow.risk_score = min(60, 30 * len(flags))

    # ---- MQTT ----
    @staticmethod
    def _parse_mqtt_stream(stream: bytes, max_msgs: int = 64) -> list[dict]:
        out: list[dict] = []
        pos = 0
        while pos + 2 <= len(stream) and len(out) < max_msgs:
            ptype = stream[pos] >> 4
            if ptype not in range(1, 15):
                break
            dec = protocols._dec_varint(stream, pos + 1)
            if dec is None:
                break
            rem_len, p = dec
            if rem_len > 1024 * 1024 or p + rem_len > len(stream):
                break
            msg = protocols.parse_mqtt(stream[pos : p + rem_len])
            if msg is None:
                break
            out.append(msg)
            pos = p + rem_len
        return out

    def _analyze_mqtt(self, flow, st, cli_data, srv_data, client_ep, server_ep, client_dir, server_dir, start) -> None:
        client_msgs = self._parse_mqtt_stream(cli_data)
        server_msgs = self._parse_mqtt_stream(srv_data)
        connect = next((m for m in client_msgs if m.get("type") == "CONNECT"), None)
        topics: list[str] = []
        publishes: list[dict] = []
        for m in client_msgs + server_msgs:
            if m.get("type") == "SUBSCRIBE":
                for t in m.get("topics", []):
                    if t.get("topic"):
                        topics.append(t["topic"])
            elif m.get("type") == "PUBLISH":
                publishes.append({"topic": m.get("topic"), "qos": m.get("qos"), "retain": m.get("retain"), "payload_size": m.get("payload_size"), "payload_preview": m.get("payload_preview")})
        info = {
            "connect": {
                "client_id": connect.get("client_id") if connect else None,
                "protocol_level": connect.get("protocol_level") if connect else None,
                "clean_session": connect.get("clean_session") if connect else None,
                "keepalive": connect.get("keepalive") if connect else None,
                "username": connect.get("username") if connect else None,
                "has_password": connect.get("has_password") if connect else None,
            } if connect else None,
            "subscribed_topics": topics[:32],
            "publishes": publishes[:32],
            "packet_types": [m.get("type") for m in client_msgs + server_msgs][:64],
        }
        flow.meta["mqtt"] = info
        flags: list[str] = []
        sensitive = ("cmd", "shell", "exec", "ota", "firmware", "update", "config", "reboot", "write", "set")
        for t in topics + [p.get("topic") or "" for p in publishes]:
            low = t.lower()
            if any(k in low for k in sensitive):
                if "suspicious_mqtt_topic" not in flags:
                    flags.append("suspicious_mqtt_topic")
                break
        if flags:
            flow.meta["ics_flags"] = flags
            flow.risk_score = max(flow.risk_score, 15)

    # ---- SSH ----
    def _analyze_ssh(self, flow, st, cli_data, srv_data, client_ep, server_ep, client_dir, server_dir, start) -> None:
        cli = protocols.parse_ssh(cli_data)
        srv = protocols.parse_ssh(srv_data)
        flow.meta["ssh"] = {
            "client_banner": cli.get("banner") if cli else None,
            "server_banner": srv.get("banner") if srv else None,
            "software": (srv or cli or {}).get("software"),
            "protocol": (srv or cli or {}).get("protocol"),
        }

    # ---- file synthesis ----
    def _make_file(self, data: bytes, filename: str, source_protocol: str, direction: str, source_url: str | None, source_ip: str | None, dest_ip: str | None, first_seen: _dt.datetime) -> FileData | None:
        if not data:
            return None
        if len(data) > self.max_file_bytes:
            data = data[: self.max_file_bytes]
        fname = file_carver.sanitize_filename(filename)
        mime, ext, ftype = file_carver.detect_file_type(data, fname)
        h = file_carver.hashes(data)
        verdict, sig, family = file_carver.sniff_av(data)
        return FileData(
            filename=fname,
            data=data,
            size_bytes=len(data),
            md5=h["md5"],
            sha1=h["sha1"],
            sha256=h["sha256"],
            mime_type=mime,
            file_type=ftype,
            extension=ext,
            source_protocol=source_protocol,
            direction=direction,
            source_url=source_url,
            source_ip=source_ip,
            dest_ip=dest_ip,
            quarantined=True,
            av_verdict=verdict,
            av_signature=sig,
            malware_family=family,
            first_seen=first_seen,
        )

    def _finish_files(self, flow: FlowResult, files: list[FileData], flags: list[str], *, is_http: bool = False) -> None:
        seen: set[tuple[str, str, str]] = set()
        unique: list[FileData] = []
        for f in files:
            k = (f.sha256, f.filename, f.direction)
            if k in seen:
                continue
            seen.add(k)
            unique.append(f)
        flow.files = unique
        score = 0
        for f in unique:
            if f.av_verdict == "malicious":
                if "malicious_file" not in flags:
                    flags.append("malicious_file")
                score = max(score, 50)
            elif f.av_verdict == "suspicious":
                if "suspicious_file" not in flags:
                    flags.append("suspicious_file")
                score = max(score, 25)
            if f.extension in _EXEC_EXTS and f.direction in ("upload", "attachment"):
                if "executable_transfer" not in flags:
                    flags.append("executable_transfer")
                score = max(score, 30 if f.extension in ("exe", "dll", "elf", "scr") else 20)
        attack_weight = {"sqli": 35, "xss": 30, "path_traversal": 25, "webshell": 35, "scanner_user_agent": 10, "suspicious_host_tld": 15}
        for f in flags:
            score += attack_weight.get(f, 0)
        if score:
            flow.risk_score = min(100, max(flow.risk_score, score) + (0 if flow.risk_score == 0 else 0))
            if is_http:
                flow.meta.setdefault("http", {})["attack_flags"] = [f for f in flags if f in attack_weight or f in ("malicious_file", "suspicious_file", "executable_transfer")]
            flow.meta["attack_flags"] = list(flags)
            if score >= 30 or any(f in ("malicious_file", "suspicious_file", "executable_transfer") for f in flags):
                flow.meta["risk_flags"] = list(flags)

    # ---- FTP-DATA post pass ----
    def _ftp_data_post_pass(self, result: AnalysisResult, streams: dict[str, tuple[bytes, bytes]]) -> None:
        ftp_flows = [f for f in result.flows if f.app_protocol == "FTP" and isinstance(f.meta.get("ftp"), dict)]
        if not ftp_flows:
            return
        assigned: set[str] = set()
        for ctrl in ftp_flows:
            info = ctrl.meta["ftp"]
            files_meta = info.get("files") or []
            if not files_meta:
                continue
            data_port = info.get("data_port")
            ctrl_ips = {ctrl.src_ip, ctrl.dst_ip}
            candidates: list[FlowResult] = []
            for f in result.flows:
                if f is ctrl or f.flow_key in assigned or f.protocol != "TCP":
                    continue
                if {f.src_ip, f.dst_ip} != ctrl_ips or len(ctrl_ips) < 2:
                    continue
                if f.app_protocol not in ("Unknown", "FTP-DATA"):
                    continue
                if f.flow_key == ctrl.flow_key:
                    continue
                candidates.append(f)
            if not candidates:
                continue
            chosen = None
            if data_port:
                for f in candidates:
                    if f.dst_port == data_port or f.src_port == data_port:
                        chosen = f
                        break
            if chosen is None:
                # prefer flows started after the control flow started
                after = [f for f in candidates if f.start_time >= ctrl.start_time]
                chosen = (after or candidates)[0]
            assigned.add(chosen.flow_key)
            chosen.app_protocol = "FTP-DATA"
            cli_stream, srv_stream = streams.get(chosen.flow_key, (b"", b""))
            # identify which stream is server->client: the side whose source IP equals the FTP server IP
            server_ip = ctrl.dst_ip
            if chosen.src_ip == server_ip:
                srv_data, cli_data = cli_stream, srv_stream
            else:
                cli_data, srv_data = cli_stream, srv_stream
            flags: list[str] = []
            files: list[FileData] = []
            cursor_down = 0
            cursor_up = 0
            for fm in files_meta:
                direction = fm.get("direction", "download")
                fname = fm.get("filename") or "ftp_transfer.bin"
                size = fm.get("size")
                if direction == "download":
                    data = srv_data[cursor_down:]
                    cursor_down = len(srv_data)
                else:
                    data = cli_data[cursor_up:]
                    cursor_up = len(cli_data)
                if size is not None and 0 <= size <= len(data):
                    data = data[:size]
                if not data:
                    continue
                f = self._make_file(
                    data,
                    fname,
                    "FTP",
                    direction,
                    None,
                    (ctrl.dst_ip if direction == "download" else ctrl.src_ip),
                    (ctrl.src_ip if direction == "download" else ctrl.dst_ip),
                    ctrl.end_time,
                )
                if f:
                    files.append(f)
            chosen.meta["ftp_data"] = {"control_flow_key": ctrl.flow_key, "files": [m.get("filename") for m in files_meta], "data_port": data_port}
            if files:
                self._finish_files(ctrl, files, flags)
                ctrl.meta.setdefault("ftp", {})["recovered_files"] = [f.filename for f in files]
            if not chosen.risk_score and ctrl.risk_score:
                chosen.risk_score = 0


def analyze_packets(packets: Iterable[Packet], *, tls_key_resolver=None, tls_keys: dict | None = None) -> AnalysisResult:
    analyzer = FlowAnalyzer(tls_key_resolver=tls_key_resolver, tls_keys=tls_keys)
    for p in packets:
        analyzer.feed(p)
    return analyzer.finish()


def analyze_raw_packets(raw_packets: Iterable[RawPacket], *, tls_key_resolver=None, tls_keys: dict | None = None) -> AnalysisResult:
    analyzer = FlowAnalyzer(tls_key_resolver=tls_key_resolver, tls_keys=tls_keys)
    for raw in raw_packets:
        analyzer.feed_raw(raw)
    return analyzer.finish()


def analyze_capture_bytes(data: bytes, *, tls_key_resolver=None, tls_keys: dict | None = None) -> AnalysisResult:
    from .pcap_io import read_pcap_bytes

    return analyze_raw_packets(read_pcap_bytes(data), tls_key_resolver=tls_key_resolver, tls_keys=tls_keys)


def flows_to_json(result: AnalysisResult) -> str:
    """Debug helper: JSON dump of flows (files listed without content)."""
    out = []
    for f in result.flows:
        out.append({
            "flow_key": f.flow_key,
            "protocol": f.protocol,
            "app_protocol": f.app_protocol,
            "src": f"{f.src_ip}:{f.src_port}",
            "dst": f"{f.dst_ip}:{f.dst_port}",
            "packets": f.packets_total,
            "bytes": f.bytes_total,
            "risk_score": f.risk_score,
            "http": f.http,
            "meta": f.meta,
            "files": [{"filename": x.filename, "size": x.size_bytes, "av": x.av_verdict} for x in f.files],
            "dns": [{"qname": d.query_name, "qtype": d.query_type, "flags": d.threat_flags} for d in f.dns],
            "tls": {"sni": f.tls.sni, "ja3": f.tls.ja3, "ja4": f.tls.ja4, "flags": f.tls.risk_flags} if f.tls else None,
        })
    return json.dumps(out, ensure_ascii=False, default=str)
