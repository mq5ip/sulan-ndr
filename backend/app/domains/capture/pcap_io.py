"""Pure-Python PCAP / PCAPNG reader & writer for the capture domain.

No external dependency (no scapy, no libpcap) is required so that parsing,
replay, slicing and tests work on every platform.  Supported input:

* classic libpcap — microsecond / nanosecond, little / big endian
* pcapng — SHB / IDB / EPB / SPB blocks, multiple interfaces, if_tsresol,
  if_tsoffset, multiple sections

Output is always classic libpcap (little endian, microsecond or nanosecond).
"""
from __future__ import annotations

import calendar
import io
import struct
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import BinaryIO, Iterable, Iterator

UTC = timezone.utc

_MAGIC_LE_USEC = 0xA1B2C3D4
_MAGIC_BE_USEC = 0xD4C3B2A1
_MAGIC_LE_NSEC = 0xA1B23C4D
_MAGIC_BE_NSEC = 0x4D3CB2A1
_MAGIC_PCAPNG = 0x0A0D0D0A

_BT_SHB = 0x0A0D0D0A
_BT_IDB = 0x00000001
_BT_SPB = 0x00000003
_BT_EPB = 0x00000006

MAX_PACKET_BYTES = 16 * 1024 * 1024  # sanity limit for a single packet


class PcapError(ValueError):
    """Raised when a file is not a readable pcap / pcapng capture."""


@dataclass(slots=True)
class RawPacket:
    """One captured frame with its timestamp (always timezone-aware UTC)."""

    ts: datetime
    data: bytes
    link_type: int = 1
    orig_len: int = 0
    interface_id: int = 0

    def __post_init__(self) -> None:
        if self.ts.tzinfo is None:
            self.ts = self.ts.replace(tzinfo=UTC)
        else:
            self.ts = self.ts.astimezone(UTC)
        if self.orig_len < len(self.data):
            self.orig_len = len(self.data)


@dataclass(slots=True)
class PcapSummary:
    format: str
    link_type: int
    packet_count: int
    start_time: datetime | None
    end_time: datetime | None
    size_bytes: int

    def as_dict(self) -> dict:
        return {
            "format": self.format,
            "link_type": self.link_type,
            "packet_count": self.packet_count,
            "start_time": self.start_time,
            "end_time": self.end_time,
            "size_bytes": self.size_bytes,
        }


# ---------------------------------------------------------------------------
# time helpers
# ---------------------------------------------------------------------------
def _epoch_parts(ts: datetime) -> tuple[int, int]:
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=UTC)
    ts = ts.astimezone(UTC)
    sec = calendar.timegm(ts.utctimetuple())
    return max(0, int(sec)), int(ts.microsecond)


def _from_parts(sec: int, frac: int, *, nano: bool = False) -> datetime:
    usec = frac // 1000 if nano else frac
    return datetime(1970, 1, 1, tzinfo=UTC) + timedelta(seconds=int(sec), microseconds=int(usec))


# ---------------------------------------------------------------------------
# reading
# ---------------------------------------------------------------------------
def _read_exact(stream: BinaryIO, n: int) -> bytes:
    data = stream.read(n)
    if len(data) != n:
        raise PcapError("capture file is truncated")
    return data


def _iter_classic(stream: BinaryIO, magic_bytes: bytes) -> Iterator[RawPacket]:
    if magic_bytes == struct.pack("<I", _MAGIC_LE_USEC):
        endian, nano = "<", False
    elif magic_bytes == struct.pack("<I", _MAGIC_BE_USEC):
        endian, nano = ">", False
    elif magic_bytes == struct.pack("<I", _MAGIC_LE_NSEC):
        endian, nano = "<", True
    elif magic_bytes == struct.pack("<I", _MAGIC_BE_NSEC):
        endian, nano = ">", True
    else:  # pragma: no cover - guarded by caller
        raise PcapError("not a pcap capture")
    hdr = _read_exact(stream, 20)
    _ver_major, _ver_minor, _thiszone, _sigfigs, _snaplen, link_type = struct.unpack(endian + "HHIIII", hdr)
    rec_hdr = struct.Struct(endian + "IIII")
    while True:
        raw = stream.read(16)
        if not raw:
            break
        if len(raw) < 16:
            raise PcapError("capture file is truncated (record header)")
        ts_sec, ts_frac, incl_len, orig_len = rec_hdr.unpack(raw)
        if incl_len > MAX_PACKET_BYTES:
            raise PcapError(f"invalid packet length {incl_len}")
        data = _read_exact(stream, incl_len)
        yield RawPacket(
            ts=_from_parts(ts_sec, ts_frac, nano=nano),
            data=data,
            link_type=link_type,
            orig_len=max(orig_len, incl_len),
        )


def _parse_idb_options(body: bytes, endian: str) -> tuple[bool, int]:
    """Return (timestamps_are_nanoseconds, tsoffset_seconds)."""
    nano = False
    offset = 0
    pos = 8
    while pos + 4 <= len(body):
        code, length = struct.unpack_from(endian + "HH", body, pos)
        pos += 4
        if code == 0:
            break
        value = body[pos : pos + length]
        pos += (length + 3) & ~3
        if code == 9 and length >= 1:  # if_tsresol
            val = value[0]
            nano = val == 9
        elif code == 14 and length == 8:  # if_tsoffset (seconds)
            offset = struct.unpack(endian + "q", value)[0]
    return nano, offset


def _iter_pcapng(stream: BinaryIO) -> Iterator[RawPacket]:
    endian = "<"
    interfaces: list[tuple[int, bool, int]] = []  # (link_type, nano, tsoffset)
    last_ts: datetime | None = None
    while True:
        head = stream.read(8)
        if not head:
            break
        if len(head) < 8:
            raise PcapError("capture file is truncated (block header)")
        raw_type = head[:4]
        if raw_type == struct.pack("<I", _BT_SHB) or raw_type == struct.pack(">I", _BT_SHB):
            blk_len_le = struct.unpack("<I", head[4:8])[0]
            blk_len_be = struct.unpack(">I", head[4:8])[0]
            probe = stream.read(4)
            if len(probe) < 4:
                raise PcapError("capture file is truncated (section header)")
            if probe == struct.pack("<I", 0x1A2B3C4D):
                endian, blk_len = "<", blk_len_le
            elif probe == struct.pack(">I", 0x1A2B3C4D):
                endian, blk_len = ">", blk_len_be
            else:
                raise PcapError("invalid pcapng section header")
            if blk_len < 28 or blk_len > MAX_PACKET_BYTES or blk_len % 4 != 0:
                raise PcapError("invalid pcapng section header length")
            rest = _read_exact(stream, blk_len - 12)
            tail = struct.unpack(endian + "I", rest[-4:])[0]
            if tail != blk_len:
                raise PcapError("pcapng section header length mismatch")
            interfaces = []
            continue

        blk_type, blk_len = struct.unpack(endian + "II", head[:8])
        if blk_len < 12 or blk_len % 4 != 0 or blk_len > MAX_PACKET_BYTES * 4:
            raise PcapError(f"invalid pcapng block length {blk_len}")
        body = _read_exact(stream, blk_len - 8)
        tail = struct.unpack_from(endian + "I", body, len(body) - 4)[0]
        if tail != blk_len:
            raise PcapError("pcapng block length mismatch")
        body = body[:-4]

        if blk_type == _BT_IDB:
            if len(body) < 8:
                raise PcapError("invalid pcapng interface block")
            link_type, _reserved, _snaplen = struct.unpack_from(endian + "HHI", body, 0)
            nano, tsoffset = _parse_idb_options(body, endian)
            interfaces.append((link_type, nano, tsoffset))
        elif blk_type == _BT_EPB:
            if len(body) < 20:
                raise PcapError("invalid pcapng packet block")
            iface_id, ts_high, ts_low, cap_len, orig_len = struct.unpack_from(endian + "IIIII", body, 0)
            if cap_len > MAX_PACKET_BYTES or 20 + cap_len > len(body):
                raise PcapError("invalid pcapng packet length")
            data = bytes(body[20 : 20 + cap_len])
            link_type, nano, tsoffset = (
                interfaces[iface_id] if iface_id < len(interfaces) else (1, False, 0)
            )
            ts_units = (int(ts_high) << 32) | int(ts_low)
            if nano:
                ts = (
                    datetime(1970, 1, 1, tzinfo=UTC)
                    + timedelta(seconds=tsoffset + ts_units // 1_000_000_000)
                    + timedelta(microseconds=(ts_units % 1_000_000_000) // 1000)
                )
            else:
                ts = (
                    datetime(1970, 1, 1, tzinfo=UTC)
                    + timedelta(seconds=tsoffset + ts_units // 1_000_000)
                    + timedelta(microseconds=ts_units % 1_000_000)
                )
            last_ts = ts
            yield RawPacket(
                ts=ts, data=data, link_type=link_type, orig_len=max(orig_len, cap_len), interface_id=iface_id
            )
        elif blk_type == _BT_SPB:
            if len(body) < 4:
                raise PcapError("invalid pcapng simple packet block")
            orig_len = struct.unpack_from(endian + "I", body, 0)[0]
            if orig_len > MAX_PACKET_BYTES:
                raise PcapError("invalid pcapng simple packet length")
            data = bytes(body[4 : 4 + min(orig_len, len(body) - 4)])
            link_type = interfaces[0][0] if interfaces else 1
            ts = last_ts or datetime(1970, 1, 1, tzinfo=UTC)
            yield RawPacket(ts=ts, data=data, link_type=link_type, orig_len=max(orig_len, len(data)))
        # other block types are ignored


class _PrependStream:
    """Re-attach already consumed header bytes in front of a stream reader."""

    __slots__ = ("_head", "_stream")

    def __init__(self, head: bytes, stream: BinaryIO) -> None:
        self._head = bytearray(head)
        self._stream = stream

    def read(self, n: int = -1) -> bytes:
        if not self._head:
            return self._stream.read(n)
        if n is None or n < 0:
            data = bytes(self._head) + self._stream.read()
            self._head.clear()
            return data
        chunk = bytes(self._head[:n])
        del self._head[:n]
        if len(chunk) < n:
            chunk += self._stream.read(n - len(chunk))
        return chunk


def iter_capture(source: bytes | bytearray | memoryview | BinaryIO) -> Iterator[RawPacket]:
    """Iterate packets from raw bytes or a binary stream (auto-detects format)."""
    if isinstance(source, (bytes, bytearray, memoryview)):
        stream: BinaryIO = io.BytesIO(bytes(source))
    else:
        stream = source
    head = stream.read(4)
    if len(head) < 4:
        raise PcapError("capture file is too short")
    if head == struct.pack("<I", _MAGIC_PCAPNG) or head == struct.pack(">I", _MAGIC_PCAPNG):
        yield from _iter_pcapng(_PrependStream(head, stream))
        return
    yield from _iter_classic(stream, head)


def read_pcap_bytes(data: bytes) -> list[RawPacket]:
    try:
        return list(iter_capture(data))
    except PcapError:
        raise
    except struct.error as exc:  # pragma: no cover - defensive
        raise PcapError(f"malformed capture: {exc}") from exc


def read_pcap_file(path: str | Path) -> list[RawPacket]:
    with open(path, "rb") as fh:
        try:
            return list(iter_capture(fh))
        except PcapError:
            raise
        except struct.error as exc:  # pragma: no cover
            raise PcapError(f"malformed capture: {exc}") from exc


def iter_pcap_file(path: str | Path) -> Iterator[RawPacket]:
    with open(path, "rb") as fh:
        yield from iter_capture(fh)


def pcap_format(data: bytes | bytearray | memoryview | BinaryIO) -> str:
    try:
        if isinstance(data, (bytes, bytearray, memoryview)):
            head = bytes(data[:4])
        else:
            pos = data.tell()
            head = data.read(4)
            data.seek(pos)
    except Exception:  # pragma: no cover
        return "unknown"
    if len(head) < 4:
        return "unknown"
    if head in (struct.pack("<I", _MAGIC_PCAPNG), struct.pack(">I", _MAGIC_PCAPNG)):
        return "pcapng"
    if struct.unpack("<I", head)[0] in (_MAGIC_LE_USEC, _MAGIC_BE_USEC, _MAGIC_LE_NSEC, _MAGIC_BE_NSEC):
        return "pcap"
    return "unknown"


def validate_pcap(data: bytes) -> PcapSummary:
    """Parse a capture fully and return summary info; raises PcapError if invalid."""
    fmt = pcap_format(data)
    if fmt == "unknown":
        raise PcapError("not a pcap/pcapng capture")
    packets = read_pcap_bytes(data)
    start = min((p.ts for p in packets), default=None)
    end = max((p.ts for p in packets), default=None)
    link_type = packets[0].link_type if packets else 1
    return PcapSummary(
        format=fmt,
        link_type=link_type,
        packet_count=len(packets),
        start_time=start,
        end_time=end,
        size_bytes=len(data),
    )


# ---------------------------------------------------------------------------
# writing
# ---------------------------------------------------------------------------
def build_pcap_bytes(packets: Iterable[RawPacket], *, link_type: int | None = None, nano: bool = False) -> bytes:
    """Serialize packets into a classic little-endian pcap."""
    packets = list(packets)
    lt = link_type if link_type is not None else (packets[0].link_type if packets else 1)
    magic = _MAGIC_LE_NSEC if nano else _MAGIC_LE_USEC
    out = io.BytesIO()
    out.write(struct.pack("<IHHiIII", magic, 2, 4, 0, 0, 262144, lt))
    for p in packets:
        sec, usec = _epoch_parts(p.ts)
        frac = usec * 1000 if nano else usec
        data = p.data
        orig = p.orig_len if p.orig_len >= len(data) else len(data)
        if len(data) > MAX_PACKET_BYTES:
            raise PcapError("packet too large to write")
        out.write(struct.pack("<IIII", sec, frac, len(data), orig))
        out.write(data)
    return out.getvalue()


def write_pcap_file(
    path: str | Path,
    packets: Iterable[RawPacket],
    *,
    link_type: int | None = None,
    nano: bool = False,
) -> int:
    """Write packets to *path*; returns the number of packets written."""
    packets = list(packets)
    blob = build_pcap_bytes(packets, link_type=link_type, nano=nano)
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_name(p.name + ".tmp")
    tmp.write_bytes(blob)
    tmp.replace(p)
    return len(packets)
