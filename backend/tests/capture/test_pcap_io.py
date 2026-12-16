"""PCAP / PCAPNG reader-writer tests."""
from __future__ import annotations

import io
import struct
from datetime import datetime, timedelta, timezone

import pytest

from app.domains.capture import pcap_io
from app.domains.capture.pcap_io import (
    PcapError,
    RawPacket,
    build_pcap_bytes,
    iter_capture,
    iter_pcap_file,
    pcap_format,
    read_pcap_bytes,
    read_pcap_file,
    validate_pcap,
    write_pcap_file,
)

BASE = datetime(2024, 5, 1, 12, 0, 0, tzinfo=timezone.utc)


def _packets(n: int = 8) -> list[RawPacket]:
    out = []
    for i in range(n):
        payload = bytes([(i * 17 + j) % 256 for j in range(40 + i)])
        out.append(
            RawPacket(
                ts=BASE + timedelta(milliseconds=125 * i),
                data=b"\xff" * 12 + b"\x08\x00" + payload,
                link_type=1,
                orig_len=54 + 40 + i,
            )
        )
    return out


def test_build_and_parse_pcap_bytes():
    packets = _packets()
    data = build_pcap_bytes(packets)
    assert pcap_format(data) == "pcap"
    parsed = read_pcap_bytes(data)
    assert len(parsed) == len(packets)
    for original, got in zip(packets, parsed):
        assert got.data == original.data
        assert got.orig_len == original.orig_len
        assert got.link_type == 1
        assert abs((got.ts - original.ts).total_seconds()) < 1e-6
        assert got.ts.tzinfo is not None


def test_validate_summary_fields():
    packets = _packets(5)
    data = build_pcap_bytes(packets)
    summary = validate_pcap(data)
    assert summary.format == "pcap"
    assert summary.link_type == 1
    assert summary.packet_count == 5
    assert summary.size_bytes == len(data)
    assert summary.start_time is not None and summary.end_time is not None
    assert summary.start_time == packets[0].ts
    assert summary.end_time == packets[-1].ts
    d = summary.as_dict()
    assert d["packet_count"] == 5 and d["format"] == "pcap"


def test_empty_pcap_is_valid():
    data = build_pcap_bytes([])
    summary = validate_pcap(data)
    assert summary.packet_count == 0
    assert summary.start_time is None and summary.end_time is None
    assert read_pcap_bytes(data) == []


def test_nanosecond_pcap_roundtrip():
    packets = [
        RawPacket(ts=BASE + timedelta(microseconds=123456), data=b"\x00" * 20),
        RawPacket(ts=BASE + timedelta(seconds=3, microseconds=999999), data=b"\x11" * 20),
    ]
    data = build_pcap_bytes(packets, nano=True)
    parsed = read_pcap_bytes(data)
    assert len(parsed) == 2
    assert abs((parsed[0].ts - packets[0].ts).total_seconds()) < 1e-6
    assert abs((parsed[1].ts - packets[1].ts).total_seconds()) < 1e-6


def test_write_and_iter_file(tmp_path):
    packets = _packets(4)
    path = tmp_path / "capture.pcap"
    written = write_pcap_file(path, packets)
    assert written == len(packets)
    assert path.exists()
    parsed = read_pcap_file(path)
    assert [p.data for p in parsed] == [p.data for p in packets]
    streamed = list(iter_pcap_file(path))
    assert len(streamed) == 4
    # raw file object also accepted
    with open(path, "rb") as fh:
        assert len(list(iter_capture(fh))) == 4


def test_iter_capture_accepts_bytes_and_buffer():
    data = build_pcap_bytes(_packets(3))
    assert len(list(iter_capture(data))) == 3
    assert len(list(iter_capture(io.BytesIO(data)))) == 3


# ---------------------------------------------------------------------------
# PCAPNG
# ---------------------------------------------------------------------------
def _ng_block(btype: int, body: bytes) -> bytes:
    pad = (4 - (len(body) % 4)) % 4
    total = 12 + len(body) + pad
    return struct.pack("<II", btype, total) + body + b"\x00" * pad + struct.pack("<I", total)


def _build_pcapng(packets: list[tuple[float, bytes]], *, tsresol: int = 6) -> bytes:
    shb = _ng_block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    idb_body = struct.pack("<HHI", 1, 0, 262144)
    if tsresol is not None:
        # option: code 9 (if_tsresol), length 1, value tsresol, padded to 4
        idb_body += struct.pack("<HHB3x", 9, 1, tsresol) + struct.pack("<HH", 0, 0)
    idb = _ng_block(1, idb_body)
    blocks = [shb, idb]
    for ts, data in packets:
        scale = 10 ** tsresol
        ticks = int(round(ts * scale))
        high = (ticks >> 32) & 0xFFFFFFFF
        low = ticks & 0xFFFFFFFF
        body = struct.pack("<IIIII", 0, high, low, len(data), len(data)) + data
        blocks.append(_ng_block(6, body))
    return b"".join(blocks)


def test_pcapng_microsecond_roundtrip():
    ts = 1714564890.125
    data = _build_pcapng([(ts, b"\xaa" * 60), (ts + 1.5, b"\xbb" * 30)])
    assert pcap_format(data) == "pcapng"
    packets = read_pcap_bytes(data)
    assert len(packets) == 2
    assert packets[0].data == b"\xaa" * 60
    assert packets[1].orig_len == 30
    assert abs(packets[0].ts.timestamp() - ts) < 1e-5
    assert packets[1].ts.timestamp() - packets[0].ts.timestamp() == pytest.approx(1.5, abs=1e-4)
    summary = validate_pcap(data)
    assert summary.format == "pcapng"
    assert summary.packet_count == 2


def test_pcapng_nanosecond_resolution():
    ts = 1714564890.000123
    data = _build_pcapng([(ts, b"\x01" * 16)], tsresol=9)
    packets = read_pcap_bytes(data)
    assert len(packets) == 1
    assert abs(packets[0].ts.timestamp() - ts) < 1e-6


def test_pcapng_truncated_raises():
    data = _build_pcapng([(1714564890.0, b"\x02" * 40)])
    with pytest.raises(PcapError):
        read_pcap_bytes(data[:-10])


def test_invalid_and_truncated_pcap_raise():
    with pytest.raises(PcapError):
        validate_pcap(b"not a capture file at all")
    data = build_pcap_bytes(_packets(3))
    with pytest.raises(PcapError):
        read_pcap_bytes(data[:-5])
    with pytest.raises(PcapError):
        read_pcap_bytes(b"")


def test_pcap_format_detection():
    assert pcap_format(build_pcap_bytes(_packets(1))) == "pcap"
    assert pcap_format(_build_pcapng([(1714564890.0, b"\x00" * 14)])) == "pcapng"
    assert pcap_format(b"garbage") == "unknown"


def test_rawpacket_coerces_orig_len_and_ts():
    p = RawPacket(ts=BASE, data=b"abc", orig_len=0)
    assert p.orig_len == 3
    p2 = RawPacket(ts=BASE, data=b"abc", orig_len=10)
    assert p2.orig_len == 10
