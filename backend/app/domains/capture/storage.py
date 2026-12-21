"""Safe data-directory storage helpers for PCAP files, slices and recovered files."""
from __future__ import annotations

import hashlib
import os
import re
import tempfile
import threading
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Sequence

from app.core.config import settings

from . import pcap_io
from .analyzer import extract_flow_packets
from .pcap_io import PcapError, RawPacket

PCAP_SUFFIXES = (".pcap", ".pcapng", ".cap")
MAX_PATH_LEN = 512
# Python 3.14/Windows Path.resolve can transiently disagree while another
# thread creates the same directory.  Serialize path resolution and parent
# creation only; file data writes/fsyncs stay concurrent in t59 workers.
_path_resolve_lock = threading.RLock()


class StorageError(ValueError):
    """Raised for unsafe or invalid data-directory paths."""


def data_dir() -> Path:
    return Path(settings.data_dir).expanduser().resolve()


def _validate_relative(rel_path: str | Path) -> str:
    raw = str(rel_path or "").strip().replace("\\", "/")
    if not raw:
        raise StorageError("路径不能为空")
    if len(raw) > MAX_PATH_LEN:
        raise StorageError("路径过长")
    if raw.startswith("/") or raw.startswith("~") or re.match(r"^[A-Za-z]:", raw):
        raise StorageError("仅允许 data/ 目录内的相对路径")
    parts = raw.split("/")
    if any(part in ("..", "") for part in parts):
        raise StorageError("路径非法：包含越界片段")
    return raw


def resolve_data_path(rel_path: str | Path, *, must_exist: bool = False) -> Path:
    """Resolve a data/-relative path and guarantee it stays inside the data dir."""
    raw = _validate_relative(rel_path)
    with _path_resolve_lock:
        base = data_dir()
        target = (base / raw).resolve()
        if target != base and base not in target.parents:
            raise StorageError("路径越界：仅允许 data/ 目录内的相对路径")
        if must_exist and not target.is_file():
            raise StorageError(f"文件不存在: {raw}")
        return target


def relative_to_data(path: Path) -> str:
    base = data_dir()
    resolved = path.resolve()
    if resolved != base and base not in resolved.parents:
        raise StorageError("路径不在 data/ 目录内")
    return resolved.relative_to(base).as_posix()


def is_safe_relative(rel_path: str | Path) -> bool:
    try:
        _validate_relative(rel_path)
    except StorageError:
        return False
    return True


def _atomic_write(target: Path, data: bytes, mode: int = 0o640) -> None:
    with _path_resolve_lock:
        target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(target.parent), prefix=".tmp-")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        try:
            os.chmod(tmp, mode)
        except OSError:  # pragma: no cover - Windows
            pass
        os.replace(tmp, target)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def pcap_suffix(data: bytes) -> str:
    fmt = pcap_io.pcap_format(data)
    if fmt == "pcapng":
        return ".pcapng"
    return ".pcap"


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def store_pcap_upload(data: bytes, filename: str = "upload.pcap") -> tuple[str, str]:
    """Store an uploaded PCAP content-addressed under pcap/upload/.

    Returns (storage_path relative to data dir, sha256).
    """
    suffix = Path(str(filename or "")).suffix.lower()
    if suffix not in PCAP_SUFFIXES:
        suffix = pcap_suffix(data)
    digest = sha256_hex(data)
    rel = f"pcap/upload/{digest[:2]}/{digest}{suffix}"
    target = resolve_data_path(rel)
    if not (target.is_file() and target.stat().st_size == len(data)):
        _atomic_write(target, data)
    return rel, digest


def store_pcap_run(
    data: bytes,
    *,
    task_id: int | None = None,
    name: str | None = None,
    kind: str = "captures",
) -> tuple[str, str, int]:
    """Store a PCAP produced by a capture/replay/demo run with a unique path."""
    suffix = pcap_suffix(data)
    digest = sha256_hex(data)
    token = uuid.uuid4().hex[:12]
    stem = f"task{task_id}-{token}" if task_id is not None else f"run-{token}"
    if name:
        safe = re.sub(r"[^A-Za-z0-9._-]+", "_", Path(str(name)).stem)[:40] or "capture"
        stem = f"{stem}-{safe}"
    rel = f"pcap/{kind}/{datetime.now(timezone.utc).strftime('%Y%m%d')}/{stem}{suffix}"
    target = resolve_data_path(rel)
    _atomic_write(target, data)
    return rel, digest, len(data)


def store_pcap_slice(
    data: bytes,
    *,
    label: str = "slice",
) -> tuple[str, str, int]:
    digest = sha256_hex(data)
    token = uuid.uuid4().hex[:12]
    safe = re.sub(r"[^A-Za-z0-9._-]+", "_", str(label))[:32] or "slice"
    rel = f"pcap/slices/{datetime.now(timezone.utc).strftime('%Y%m%d')}/{safe}-{token}{pcap_suffix(data)}"
    target = resolve_data_path(rel)
    _atomic_write(target, data)
    return rel, digest, len(data)


def read_stored_bytes(rel_path: str | Path) -> bytes:
    target = resolve_data_path(rel_path, must_exist=True)
    return target.read_bytes()


def stored_file_exists(rel_path: str | Path) -> bool:
    try:
        return resolve_data_path(rel_path).is_file()
    except StorageError:
        return False


def delete_stored_file(rel_path: str | Path) -> bool:
    """Delete a file under data/pcap or data/files; prune empty parent folders."""
    try:
        target = resolve_data_path(rel_path)
    except StorageError:
        return False
    base = data_dir()
    allowed_roots = (base / "pcap", base / "files")
    if not any(target == root or root in target.parents for root in allowed_roots):
        raise StorageError("仅允许删除 data/pcap 或 data/files 下的文件")
    existed = target.is_file()
    if existed:
        try:
            target.unlink()
        except OSError:
            return False
        parent = target.parent
        for root in allowed_roots:
            if parent == root or root not in parent.parents:
                continue
            while parent != root and parent.is_dir():
                try:
                    parent.rmdir()
                except OSError:
                    break
                parent = parent.parent
    return existed


def build_slice_bytes(
    packets: Sequence[RawPacket],
    *,
    link_type: int | None = None,
    nano: bool = False,
) -> bytes:
    return pcap_io.build_pcap_bytes(list(packets), link_type=link_type, nano=nano)


def slice_by_flow(
    raw_packets: Sequence[RawPacket],
    flow_key: str,
    *,
    limit: int | None = None,
) -> list[RawPacket]:
    """Extract packets belonging to a flow identified by flow_key."""
    return extract_flow_packets(raw_packets, flow_key, limit=limit or None)


def slice_by_filter(
    raw_packets: Sequence[RawPacket],
    predicate: Callable[[Any], bool],
) -> list[RawPacket]:
    """Extract packets matching a predicate on parsed packets (parse failures skipped)."""
    from .packet import parse_raw_packet

    out: list[RawPacket] = []
    for raw in raw_packets:
        try:
            parsed = parse_raw_packet(raw)
        except Exception:
            continue
        if predicate(parsed):
            out.append(raw)
    return out


def slice_by_alert(
    raw_packets: Sequence[RawPacket],
    *,
    flow_key: str | None = None,
    src_ip: str | None = None,
    dst_ip: str | None = None,
    src_port: int | None = None,
    dst_port: int | None = None,
    start_time: datetime | None = None,
    end_time: datetime | None = None,
    window_seconds: float = 120.0,
    limit: int | None = None,
) -> list[RawPacket]:
    """Extract PCAP packets relevant to an alert for evidence export.

    Prefers flow_key based extraction when provided; otherwise falls back to a
    symmetric endpoint + time-window match. Reusable by search/incident domains.
    """
    if flow_key:
        picked = slice_by_flow(raw_packets, flow_key, limit=limit)
        if picked:
            return picked
        if not any((src_ip, dst_ip, src_port, dst_port)) and start_time is None and end_time is None:
            return []
    if not any((src_ip, dst_ip, src_port, dst_port)):
        if start_time is None and end_time is None:
            return list(raw_packets[:limit] if limit else raw_packets)

    def _ts(dt: datetime) -> datetime:
        if dt.tzinfo is None:
            return dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)

    lo = _ts(start_time) - timedelta(seconds=window_seconds) if start_time else None
    hi = _ts(end_time or start_time) + timedelta(seconds=window_seconds) if (end_time or start_time) else None

    def _match(pkt: Any) -> bool:
        if lo is not None and pkt.ts < lo:
            return False
        if hi is not None and pkt.ts > hi:
            return False
        a = (pkt.src_ip, pkt.src_port)
        b = (pkt.dst_ip, pkt.dst_port)
        fwd = (not src_ip or pkt.src_ip == src_ip) and (not dst_ip or pkt.dst_ip == dst_ip)
        rev = (not src_ip or pkt.dst_ip == src_ip) and (not dst_ip or pkt.src_ip == dst_ip)
        if (src_ip or dst_ip) and not (fwd or rev):
            return False
        if src_port is not None and pkt.src_port != src_port and pkt.dst_port != src_port:
            return False
        if dst_port is not None and pkt.dst_port != dst_port and pkt.src_port != dst_port:
            return False
        return True

    picked = slice_by_filter(raw_packets, _match)
    return picked[:limit] if limit else picked
