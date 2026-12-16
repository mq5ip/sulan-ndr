"""Lightweight L2–L4 packet parser (Ethernet/VLAN/ARP/IPv4/IPv6/TCP/UDP/ICMP)."""
from __future__ import annotations

import ipaddress
import socket
import struct
from dataclasses import dataclass, field
from datetime import datetime, timezone

from .pcap_io import RawPacket

UTC = timezone.utc

PROTO_TCP = 6
PROTO_UDP = 17
PROTO_ICMP = 1
PROTO_ICMPV6 = 58

LINKTYPE_NULL = 0
LINKTYPE_ETHERNET = 1
LINKTYPE_RAW = 101
LINKTYPE_LINUX_SLL = 113
LINKTYPE_IPV4 = 228
LINKTYPE_IPV6 = 229
LINKTYPE_LINUX_SLL2 = 276

ETHERTYPE_IPV4 = 0x0800
ETHERTYPE_IPV6 = 0x86DD
ETHERTYPE_ARP = 0x0806
VLAN_ETHERTYPES = (0x8100, 0x88A8, 0x9100)


def _mac(b: bytes) -> str:
    return ":".join(f"{x:02x}" for x in b)


@dataclass(slots=True)
class Packet:
    """Parsed packet.  IP-less frames (ARP/unknown) carry src_ip=None."""

    ts: datetime
    raw_len: int = 0
    link_type: int = 1
    src_mac: str | None = None
    dst_mac: str | None = None
    ethertype: int | None = None
    vlan: int | None = None
    ip_version: int | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    protocol: str = "OTHER"  # TCP | UDP | ICMP | OTHER | ARP
    src_port: int = 0
    dst_port: int = 0
    ttl: int | None = None
    ip_len: int = 0
    tcp_flags: int = 0
    tcp_seq: int = 0
    tcp_ack: int = 0
    tcp_window: int = 0
    payload: bytes = b""
    icmp_type: int | None = None
    icmp_code: int | None = None
    fragmented: bool = False

    @property
    def is_tcp(self) -> bool:
        return self.protocol == "TCP"

    @property
    def is_udp(self) -> bool:
        return self.protocol == "UDP"

    @property
    def is_icmp(self) -> bool:
        return self.protocol == "ICMP"

    @property
    def tcp_payload(self) -> bytes:
        return self.payload

    @property
    def tcp_syn(self) -> bool:
        return bool(self.tcp_flags & 0x02)

    @property
    def tcp_ack_flag(self) -> bool:
        return bool(self.tcp_flags & 0x10)

    @property
    def tcp_fin(self) -> bool:
        return bool(self.tcp_flags & 0x01)

    @property
    def tcp_rst(self) -> bool:
        return bool(self.tcp_flags & 0x04)

    def endpoints(self) -> tuple[str, int, str, int]:
        return self.src_ip or "", self.src_port, self.dst_ip or "", self.dst_port


def _parse_tcp(p: Packet, l4: bytes) -> None:
    p.protocol = "TCP"
    if len(l4) < 4:
        return
    p.src_port, p.dst_port = struct.unpack_from("!HH", l4, 0)
    if len(l4) < 20:
        return
    p.tcp_seq, p.tcp_ack = struct.unpack_from("!II", l4, 4)
    off_flags = struct.unpack_from("!H", l4, 12)[0]
    p.tcp_flags = off_flags & 0x01FF
    p.tcp_window = struct.unpack_from("!H", l4, 14)[0]
    data_offset = ((off_flags >> 12) & 0x0F) * 4
    if data_offset < 20 or data_offset > len(l4):
        return
    p.payload = bytes(l4[data_offset:])


def _parse_udp(p: Packet, l4: bytes) -> None:
    p.protocol = "UDP"
    if len(l4) < 8:
        return
    p.src_port, p.dst_port, ulen, _csum = struct.unpack_from("!HHHH", l4, 0)
    end = len(l4)
    if ulen and 8 <= ulen < end:
        end = ulen
    p.payload = bytes(l4[8:end])


def _parse_icmp(p: Packet, l4: bytes, *, v6: bool) -> None:
    p.protocol = "ICMP"
    if len(l4) < 2:
        return
    p.icmp_type = l4[0]
    p.icmp_code = l4[1]
    p.payload = bytes(l4[8:]) if len(l4) > 8 else b""


def _parse_l4(p: Packet, l4: bytes, proto_num: int) -> None:
    if proto_num == PROTO_TCP:
        _parse_tcp(p, l4)
    elif proto_num == PROTO_UDP:
        _parse_udp(p, l4)
    elif proto_num == PROTO_ICMP:
        _parse_icmp(p, l4, v6=False)
    elif proto_num == PROTO_ICMPV6:
        _parse_icmp(p, l4, v6=True)
    else:
        p.protocol = "OTHER"
        p.payload = bytes(l4)


def _parse_ipv4(p: Packet, data: bytes) -> bytes:
    """Parse IPv4 header; returns the L4 payload slice (possibly empty)."""
    p.ip_version = 4
    if len(data) < 20:
        return b""
    ver_ihl = data[0]
    ihl = (ver_ihl & 0x0F) * 4
    total_len = struct.unpack_from("!H", data, 2)[0]
    frag = struct.unpack_from("!H", data, 6)[0]
    p.ttl = data[8]
    proto_num = data[9]
    p.src_ip = socket.inet_ntop(socket.AF_INET, data[12:16])
    p.dst_ip = socket.inet_ntop(socket.AF_INET, data[16:20])
    p.ip_len = total_len or len(data)
    if ihl < 20 or ihl > len(data):
        p.protocol = "OTHER"
        return b""
    end = min(len(data), total_len) if total_len >= ihl else len(data)
    l4 = data[ihl:end]
    frag_off = frag & 0x1FFF
    more_fragments = bool(frag & 0x2000)
    if more_fragments or frag_off:
        p.fragmented = True
    if frag_off:
        # non-first fragment: no L4 header available
        p.protocol = {PROTO_TCP: "TCP", PROTO_UDP: "UDP", PROTO_ICMP: "ICMP"}.get(proto_num, "OTHER")
        return b""
    _parse_l4(p, l4, proto_num)
    return b""


def _parse_ipv6(p: Packet, data: bytes) -> None:
    p.ip_version = 6
    if len(data) < 40:
        return
    payload_len = struct.unpack_from("!H", data, 4)[0]
    nh = data[6]
    p.ttl = data[7]
    p.src_ip = socket.inet_ntop(socket.AF_INET6, data[8:24])
    p.dst_ip = socket.inet_ntop(socket.AF_INET6, data[24:40])
    end = min(len(data), 40 + payload_len) if payload_len else len(data)
    p.ip_len = (end - 40) + 40
    off = 40
    for _ in range(8):
        if nh in (0, 43, 60):  # hop-by-hop / routing / destination options
            if off + 2 > end:
                p.protocol = "OTHER"
                return
            hdr_len = (data[off + 1] + 1) * 8
            nh = data[off]
            off += hdr_len
        elif nh == 51:  # authentication header
            if off + 2 > end:
                p.protocol = "OTHER"
                return
            hdr_len = (data[off + 1] + 2) * 4
            nh = data[off]
            off += hdr_len
        elif nh == 44:  # fragment header
            if off + 8 > end:
                p.protocol = "OTHER"
                return
            next_nh = data[off]
            frag_field = struct.unpack_from("!H", data, off + 2)[0]
            p.fragmented = True
            nh = next_nh
            if frag_field >> 3:  # non-zero offset -> not a first fragment
                p.protocol = {PROTO_TCP: "TCP", PROTO_UDP: "UDP", PROTO_ICMPV6: "ICMP"}.get(nh, "OTHER")
                return
            off += 8
        else:
            break
    if off > end:
        p.protocol = "OTHER"
        return
    _parse_l4(p, data[off:end], nh)


def parse_frame(data: bytes, ts: datetime, *, link_type: int = LINKTYPE_ETHERNET, raw_len: int | None = None) -> Packet:
    """Parse a raw frame into a Packet (never raises on malformed data)."""
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=UTC)
    p = Packet(ts=ts.astimezone(UTC), raw_len=raw_len if raw_len is not None else len(data), link_type=link_type)
    if not data:
        return p
    try:
        _parse_frame_inner(p, data)
    except Exception:  # noqa: BLE001 - malformed capture must never crash analysis
        p.payload = b""
    return p


def _parse_frame_inner(p: Packet, data: bytes) -> None:
    lt = p.link_type
    if lt == LINKTYPE_ETHERNET:
        if len(data) < 14:
            return
        p.dst_mac = _mac(data[0:6])
        p.src_mac = _mac(data[6:12])
        ethertype = struct.unpack_from("!H", data, 12)[0]
        off = 14
        if ethertype in VLAN_ETHERTYPES and len(data) >= 18:
            tci = struct.unpack_from("!H", data, 14)[0]
            p.vlan = tci & 0x0FFF
            ethertype = struct.unpack_from("!H", data, 16)[0]
            off = 18
            while ethertype in VLAN_ETHERTYPES and len(data) >= off + 4:
                ethertype = struct.unpack_from("!H", data, off + 2)[0]
                off += 4
        p.ethertype = ethertype
        if ethertype == ETHERTYPE_IPV4:
            _parse_ipv4(p, data[off:])
        elif ethertype == ETHERTYPE_IPV6:
            _parse_ipv6(p, data[off:])
        elif ethertype == ETHERTYPE_ARP:
            p.protocol = "ARP"
            p.payload = data[off:]
        else:
            p.protocol = "OTHER"
            p.payload = data[off:]
    elif lt == LINKTYPE_RAW:
        if not data:
            return
        version = data[0] >> 4
        if version == 4:
            _parse_ipv4(p, data)
        elif version == 6:
            _parse_ipv6(p, data)
    elif lt in (LINKTYPE_IPV4, 12):
        _parse_ipv4(p, data)
    elif lt == LINKTYPE_IPV6:
        _parse_ipv6(p, data)
    elif lt == LINKTYPE_NULL:
        if len(data) < 4:
            return
        fam = struct.unpack_from("<I", data, 0)[0]
        if fam in (2,):
            _parse_ipv4(p, data[4:])
        elif fam in (10, 24, 28, 30):
            _parse_ipv6(p, data[4:])
    elif lt == LINKTYPE_LINUX_SLL:
        if len(data) < 16:
            return
        proto = struct.unpack_from("!H", data, 14)[0]
        if proto == ETHERTYPE_IPV4:
            _parse_ipv4(p, data[16:])
        elif proto == ETHERTYPE_IPV6:
            _parse_ipv6(p, data[16:])
    elif lt == LINKTYPE_LINUX_SLL2:
        if len(data) < 20:
            return
        proto = struct.unpack_from("!H", data, 0)[0]
        if proto == ETHERTYPE_IPV4:
            _parse_ipv4(p, data[20:])
        elif proto == ETHERTYPE_IPV6:
            _parse_ipv6(p, data[20:])
    else:
        # unknown link type: best effort, try raw IP
        version = data[0] >> 4
        if version == 4:
            _parse_ipv4(p, data)
        elif version == 6:
            _parse_ipv6(p, data)


def parse_raw_packet(raw: RawPacket) -> Packet:
    return parse_frame(raw.data, raw.ts, link_type=raw.link_type, raw_len=raw.orig_len or len(raw.data))


def is_ip_literal(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False
