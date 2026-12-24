"""Linux AF_PACKET live capture on the mirror/business interface.

Only Linux is supported for raw capture. Opening the socket requires
root / CAP_NET_RAW; when unavailable the caller degrades to replay/demo mode.
"""
from __future__ import annotations

import logging
import os
import socket
import struct
import threading
import time
from datetime import datetime, timezone
from typing import Any, Callable, Iterator

from .interfaces import raw_capture_available, raw_capture_note
from .pcap_io import RawPacket

logger = logging.getLogger("ndr.capture.live")

ETH_P_ALL = 0x0003
SOL_PACKET = 263
PACKET_ADD_MEMBERSHIP = 1
PACKET_DROP_MEMBERSHIP = 2
PACKET_MR_PROMISC = 1
PACKET_OUTGOING = 4
PACKET_IGNORE_OUTGOING = 23
LINKTYPE_ETHERNET = 1
DEFAULT_SO_RCVBUF_MB = 16


class LiveCaptureError(RuntimeError):
    """Raised when a live AF_PACKET socket cannot be opened or read."""


def probe_streaming_support() -> bool:
    """Compatibility probe used by the API layer (alias of raw_capture_available)."""
    return raw_capture_available()


def _so_rcvbuf_bytes() -> int:
    """Kernel receive buffer size for AF_PACKET (libpcap-style drop reduction)."""
    raw = os.environ.get("NDR_CAPTURE_SO_RCVBUF_MB", "")
    try:
        mb = int(raw) if str(raw).strip() else DEFAULT_SO_RCVBUF_MB
    except (TypeError, ValueError):
        mb = DEFAULT_SO_RCVBUF_MB
    return max(1, min(mb, 256)) * 1024 * 1024


def open_af_packet_socket(
    interface: str,
    *,
    promiscuous: bool = True,
    timeout: float = 0.5,
    ignore_outgoing: bool = False,
) -> socket.socket:
    """Open a bound AF_PACKET/SOCK_RAW socket in promiscuous mode.

    Like libpcap, enlarge SO_RCVBUF so bursts are absorbed by the kernel
    instead of being dropped; optionally ask the kernel to discard locally
    generated outgoing frames (Linux 4.20+, PACKET_IGNORE_OUTGOING) so the
    reader can use recv_into without parsing the sockaddr packet type.
    """
    if not hasattr(socket, "AF_PACKET"):
        raise LiveCaptureError("AF_PACKET 仅支持 Linux 平台")
    if not interface:
        raise LiveCaptureError("未指定采集网卡")
    try:
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
    except PermissionError as exc:
        raise LiveCaptureError("缺少 CAP_NET_RAW/root 权限，无法打开 AF_PACKET 原始套接字") from exc
    except OSError as exc:
        raise LiveCaptureError(f"无法创建 AF_PACKET 套接字: {exc}") from exc
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, _so_rcvbuf_bytes())
    except OSError:
        pass
    if ignore_outgoing:
        try:
            sock.setsockopt(SOL_PACKET, PACKET_IGNORE_OUTGOING, 1)
        except OSError:
            pass  # older kernel: caller keeps the recvfrom + addr filter path
    try:
        sock.bind((interface, 0))
    except OSError as exc:
        sock.close()
        raise LiveCaptureError(f"无法绑定网卡 {interface!r}: {exc}") from exc
    if promiscuous:
        try:
            ifindex = socket.if_nametoindex(interface)
            mreq = struct.pack("IHH8s", ifindex, PACKET_MR_PROMISC, 0, b"")
            sock.setsockopt(SOL_PACKET, PACKET_ADD_MEMBERSHIP, mreq)
        except (OSError, AttributeError) as exc:  # best-effort promiscuous mode
            logger.warning("failed to enable promiscuous mode on %s: %s", interface, exc)
    try:
        sock.settimeout(timeout)
    except OSError:  # pragma: no cover
        pass
    return sock


def iter_live_packets(
    interface: str,
    *,
    stop_event: threading.Event | None = None,
    pause_event: threading.Event | None = None,
    bpf: Callable[[Any], bool] | None = None,
    deadline_monotonic: float | None = None,
    packet_limit: int | None = None,
    snaplen: int | None = None,
    promiscuous: bool = True,
    capture_outgoing: bool = False,
) -> Iterator[RawPacket]:
    """Yield RawPacket objects captured from a live AF_PACKET socket.

    Runs until stop_event is set, the deadline passes or packet_limit is hit.
    BPF filtering is applied in userspace (the same filter language as replay).
    """
    from .packet import parse_frame

    snap = int(snaplen or 0) or 65535
    sock = open_af_packet_socket(interface, promiscuous=promiscuous, ignore_outgoing=not capture_outgoing)
    # Detect whether the kernel accepted PACKET_IGNORE_OUTGOING: when it did,
    # recv_into avoids allocating a bytes + sockaddr tuple per frame.
    try:
        recv_into_ok = bool(
            not capture_outgoing and sock.getsockopt(SOL_PACKET, PACKET_IGNORE_OUTGOING)
        )
    except OSError:
        recv_into_ok = False
    buf = bytearray(max(65536, snap + 256)) if recv_into_ok else None
    count = 0
    try:
        while True:
            if stop_event is not None and stop_event.is_set():
                break
            if pause_event is not None and pause_event.is_set():
                time.sleep(0.05)
                continue
            if deadline_monotonic is not None and time.monotonic() >= deadline_monotonic:
                break
            if recv_into_ok and buf is not None:
                try:
                    n = sock.recv_into(buf, snap)
                except socket.timeout:
                    continue
                except OSError as exc:
                    if stop_event is not None and stop_event.is_set():
                        break
                    raise LiveCaptureError(f"AF_PACKET 读取失败: {exc}") from exc
                if not n:
                    continue
                frame = bytes(memoryview(buf)[:n])
            else:
                try:
                    frame, addr = sock.recvfrom(snap)
                except socket.timeout:
                    continue
                except OSError as exc:
                    if stop_event is not None and stop_event.is_set():
                        break
                    raise LiveCaptureError(f"AF_PACKET 读取失败: {exc}") from exc
                if not frame:
                    continue
                if not capture_outgoing and len(addr) >= 3 and addr[2] == PACKET_OUTGOING:
                    # Outgoing frames from the local stack duplicate mirrored traffic.
                    continue
            ts = datetime.now(timezone.utc)
            if bpf is not None:
                try:
                    if not bpf(parse_frame(frame, ts, LINKTYPE_ETHERNET)):
                        continue
                except Exception:  # pragma: no cover - never let a filter error break capture
                    continue
            yield RawPacket(ts=ts, data=frame, link_type=LINKTYPE_ETHERNET, orig_len=len(frame), interface_id=0)
            count += 1
            if packet_limit is not None and count >= packet_limit:
                break
    finally:
        try:
            sock.close()
        except OSError:  # pragma: no cover
            pass


__all__ = [
    "LiveCaptureError",
    "open_af_packet_socket",
    "iter_live_packets",
    "probe_streaming_support",
    "raw_capture_available",
    "raw_capture_note",
]
