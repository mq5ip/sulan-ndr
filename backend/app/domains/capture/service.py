"""Capture/replay/demo task lifecycle, PCAP processing, persistence and retention."""
from __future__ import annotations

import logging
import os
import queue
import shutil
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable, Sequence

from sqlalchemy import String, any_, bindparam, delete, func, select, text, update
from sqlalchemy.orm import Session
from sqlalchemy.orm.attributes import set_committed_value

from app.core import (
    AppError,
    ConflictError,
    NotFoundError,
    SessionLocal,
    ValidationAppError,
    ensure_utc,
    get_setting,
    publish_after_commit,
    scheduler,
    session_scope,
    settings,
    utcnow,
    write_audit,
)
from app.core.events import PENDING_EVENTS_KEY
from app.core.settings_service import demo_setting_disabled
from app.core.db import is_locked_error
from app.models.alert import Alert
from app.models.incident import AttackChainNode
from app.models.traffic import CaptureTask, DnsRecord, Flow, PcapFile, RecoveredFile, TlsSession

from . import analyzer, bpf, file_carver, interfaces, live_capture, pcap_io, storage, tls_keys
from .batch_persist import persist_analysis_bulk
from .analyzer import DnsRecordData, FileData, FlowResult, TlsData
from .packet import parse_raw_packet
from .pcap_io import RawPacket

logger = logging.getLogger("ndr.capture")

ACTIVE_STATUSES = ("running", "paused")
BUSY_DELETE_STATUSES = ("pending", "running", "paused")
STARTABLE_STATUSES = ("pending", "stopped")
# r19: 1000 packets per chunk (was 200) reduces live PCAP file count, PcapFile
# rows and fsync/atomic-write calls by 5x while keeping flush latency low
# (the 3s time flush still bounds low-rate traffic).
_LIVE_CHUNK_PACKETS = 1000
_LIVE_FLUSH_SECONDS = 3.0
# t18: the live reader never waits for the database.  Chunks are handed to a
# dedicated writer thread through a bounded queue; the writer retries transient
# database errors (PostgreSQL serialization/deadlock/lock timeouts) until they
# commit.  Only when the backlog budget is exhausted do we shed the oldest
# queued chunk (logged + counted) instead of freezing the packet loop (and
# therefore the health telemetry).
_LIVE_WRITE_QUEUE_CHUNKS = 512
_LIVE_WRITE_DRAIN_SECONDS = 30.0
_LIVE_WRITE_BACKOFF_BASE = 0.25
_LIVE_WRITE_BACKOFF_MAX = 2.0
# t27: group several queued chunks into one write transaction.  At 20 flows per
# chunk the dominant cost is one WAL fsync per commit; a group amortises it while
# keeping the same per-chunk accounting and event order.  t57/r15: on the large
# real-host database the per-group fsync/B-tree wait dominated, so a 64-chunk
# group (operator-overridable via NDR_CAPTURE_GROUP_CHUNKS) amortises fixed
# commit overhead while staying below the 512-chunk queue capacity.
_LIVE_GROUP_CHUNKS = 64
_PCAP_DISK_HYSTERESIS_PERCENT = 5
_PCAP_QUOTA_WARN_INTERVAL = 600.0
_pcap_quota_lock = threading.Lock()
_live_pcap_disk_state: dict[str, Any] = {"at": 0.0, "ok": True, "warn": 0.0}
_pcap_quota_warn_state: dict[str, float] = {"warn": 0.0}
_live_analysis_scope = threading.local()


# ---------------------------------------------------------------------------
# background runner registry
# ---------------------------------------------------------------------------
class _Runner:
    def __init__(self, task_id: int) -> None:
        self.task_id = task_id
        self.stop_event = threading.Event()
        self.pause_event = threading.Event()  # set == paused
        self.thread: threading.Thread | None = None


_runners: dict[int, _Runner] = {}
_runners_lock = threading.RLock()


def _get_runner(task_id: int) -> _Runner | None:
    with _runners_lock:
        return _runners.get(task_id)


def _drop_runner(task_id: int, handle: _Runner | None = None) -> None:
    with _runners_lock:
        cur = _runners.get(task_id)
        if cur is not None and (handle is None or cur is handle):
            _runners.pop(task_id, None)
            _live_unregister(task_id)


def _start_background(task_id: int, target) -> _Runner:
    with _runners_lock:
        old = _runners.get(task_id)
        if old is not None and old.thread is not None and old.thread.is_alive():
            return old
        handle = _Runner(task_id)
        _runners[task_id] = handle

    def _wrapped() -> None:
        try:
            target(task_id, handle)
        except Exception:  # pragma: no cover - defensive
            logger.exception("capture background runner crashed (task=%s)", task_id)
        finally:
            _drop_runner(task_id, handle)

    thread = threading.Thread(target=_wrapped, name=f"ndr-capture-{task_id}", daemon=True)
    handle.thread = thread
    thread.start()
    return handle


def active_runner_count() -> int:
    with _runners_lock:
        return sum(1 for h in _runners.values() if h.thread is not None and h.thread.is_alive())


# ---------------------------------------------------------------------------
# live capture telemetry (E-02 health truth)
# ---------------------------------------------------------------------------
LIVE_RECENT_WINDOW_SECONDS = 60.0
_AUTO_CREATE_MARKER = ".capture_auto_created"


class _LiveTelemetry:
    __slots__ = ("task_id", "interface", "started_at", "last_packet_at", "last_packet_mono", "packets", "bytes", "buckets")

    def __init__(self, task_id: int, interface: str | None) -> None:
        self.task_id = task_id
        self.interface = interface
        self.started_at = utcnow()
        self.last_packet_at: datetime | None = None
        self.last_packet_mono: float | None = None
        self.packets = 0
        self.bytes = 0
        # list of [second_float, packets, bytes] for the recent window
        self.buckets: list[list[float]] = []

    def record(self, raw: RawPacket) -> None:
        now = time.monotonic()
        size = len(raw.data or b"")
        self.packets += 1
        self.bytes += size
        self.last_packet_mono = now
        self.last_packet_at = utcnow()
        if self.buckets and now - self.buckets[-1][0] < 1.0:
            self.buckets[-1][1] += 1
            self.buckets[-1][2] += size
        else:
            self.buckets.append([now, 1, size])
        cutoff = now - LIVE_RECENT_WINDOW_SECONDS
        while self.buckets and self.buckets[0][0] < cutoff:
            self.buckets.pop(0)

    def snapshot(self, window: float = LIVE_RECENT_WINDOW_SECONDS) -> dict[str, Any]:
        now = time.monotonic()
        cutoff = now - window
        recent_packets = int(sum(b[1] for b in self.buckets if b[0] >= cutoff))
        recent_bytes = int(sum(b[2] for b in self.buckets if b[0] >= cutoff))
        return {
            "interface": self.interface,
            "started_at": self.started_at,
            "last_packet_at": self.last_packet_at,
            "recent_packets": recent_packets,
            "recent_bytes": recent_bytes,
            "receiving": recent_packets > 0,
            "packets": self.packets,
            "bytes": self.bytes,
            "seconds_since_last_packet": (round(now - self.last_packet_mono, 3) if self.last_packet_mono is not None else None),
        }


_live_stats: dict[int, _LiveTelemetry] = {}
_live_stats_lock = threading.Lock()
# t21: active live writers expose analyzed-but-not-yet-committed counters to
# readers.  The writer may wait on a row lock or a slow group commit, but
# packet/byte progress remains observable instead of freezing at the last
# committed chunk.
_live_writers: dict[int, "_LiveChunkWriter"] = {}
_live_writers_lock = threading.Lock()


def _live_register(task_id: int, interface: str | None) -> None:
    with _live_stats_lock:
        _live_stats[task_id] = _LiveTelemetry(task_id, interface)


def _live_unregister(task_id: int) -> None:
    with _live_stats_lock:
        _live_stats.pop(task_id, None)


def _live_record(task_id: int, raw: RawPacket) -> None:
    with _live_stats_lock:
        entry = _live_stats.get(task_id)
        if entry is None:
            entry = _LiveTelemetry(task_id, None)
            _live_stats[task_id] = entry
        entry.record(raw)


def _live_snapshot(task_id: int, *, window: float = LIVE_RECENT_WINDOW_SECONDS) -> dict[str, Any] | None:
    with _live_stats_lock:
        entry = _live_stats.get(task_id)
        if entry is None:
            return None
        return entry.snapshot(window)


def _runner_alive(task_id: int) -> bool:
    handle = _get_runner(task_id)
    return bool(handle is not None and handle.thread is not None and handle.thread.is_alive())


def live_counter_overlay(task_id: int, packets_captured: int, bytes_captured: int) -> dict[str, Any]:
    """Overlay in-flight analyzed counters for a running live capture (t21).

    The database value stays the durable, committed count.  The overlay is
    monotonic for the live writer lifetime: analyzed totals include committed
    chunks and exclude chunks that were dropped, so max(db, overlay) never
    moves backwards when the writer later commits.
    """
    with _live_writers_lock:
        writer = _live_writers.get(int(task_id))
    if writer is None:
        return {"packets_captured": int(packets_captured or 0), "bytes_captured": int(bytes_captured or 0)}
    return {
        "packets_captured": max(int(packets_captured or 0), writer.effective_packets()),
        "bytes_captured": max(int(bytes_captured or 0), writer.effective_bytes()),
    }


def live_writer_snapshot(task_id: int) -> dict[str, Any] | None:
    """Additive per-task writer counters for /capture and /health (t27)."""
    with _live_writers_lock:
        writer = _live_writers.get(int(task_id))
    return writer.snapshot() if writer is not None else None


# ---------------------------------------------------------------------------
# status helpers
# ---------------------------------------------------------------------------
def _status_payload(task: CaptureTask) -> dict[str, Any]:
    return {
        "task_id": task.id,
        "status": task.status,
        "mode": task.mode,
        "is_simulated": bool(task.is_simulated),
        "interface": task.interface,
        "packets_captured": task.packets_captured,
        "bytes_captured": task.bytes_captured,
        "flows_parsed": task.flows_parsed,
        "alerts_generated": task.alerts_generated,
        "last_error": task.last_error,
    }


def _emit_status(db: Session, task: CaptureTask) -> None:
    publish_after_commit(db, "capture.status", _status_payload(task), "capture")


# ---------------------------------------------------------------------------
# packet loading / filtering / timestamp handling
# ---------------------------------------------------------------------------
def _rebase_packets(packets: Sequence[RawPacket], *, end: datetime) -> list[RawPacket]:
    if not packets:
        return []
    stamps = [ensure_utc(p.ts) for p in packets]
    hi = max(stamps)
    shift = ensure_utc(end) - hi
    return [
        RawPacket(
            ts=ensure_utc(p.ts) + shift,
            data=p.data,
            link_type=p.link_type,
            orig_len=p.orig_len,
            interface_id=p.interface_id,
        )
        for p in packets
    ]


def _apply_filters(
    packets: Sequence[RawPacket],
    bpf_filter: str | None = None,
    packet_limit: int | None = None,
    snaplen: int | None = None,
) -> list[RawPacket]:
    predicate = bpf.compile_bpf(bpf_filter) if bpf_filter else None
    out: list[RawPacket] = []
    for raw in packets:
        if snaplen and snaplen > 0 and len(raw.data) > snaplen:
            raw = RawPacket(
                ts=raw.ts, data=raw.data[:snaplen], link_type=raw.link_type,
                orig_len=raw.orig_len or len(raw.data), interface_id=raw.interface_id,
            )
        if predicate is not None:
            try:
                parsed = parse_raw_packet(raw)
            except Exception:
                continue
            if not predicate(parsed):
                continue
        out.append(raw)
        if packet_limit and len(out) >= packet_limit:
            break
    return out


def _read_task_pcap_bytes(db: Session, task: CaptureTask) -> tuple[str, bytes]:
    rel = task.pcap_path
    if not rel:
        fid = (task.config or {}).get("pcap_file_id")
        if fid:
            pf = db.get(PcapFile, int(fid))
            if pf is not None:
                rel = pf.storage_path
    if not rel:
        raise AppError(409, "PCAP_UNAVAILABLE", "回放任务缺少 PCAP 文件", details={"reason": "missing pcap_path"})
    try:
        data = storage.read_stored_bytes(rel)
    except Exception as exc:
        raise AppError(409, "PCAP_UNAVAILABLE", f"PCAP 文件不存在或不可读: {exc}", details={"reason": str(exc)})
    return rel, data


def _load_replay_packets(db: Session, task: CaptureTask) -> list[RawPacket]:
    rel, data = _read_task_pcap_bytes(db, task)
    try:
        return pcap_io.read_pcap_bytes(data)
    except pcap_io.PcapError as exc:
        raise ValidationAppError(
            f"PCAP 文件格式无效: {exc}", details=[{"field": "pcap_path", "message": str(exc)}]
        )


def _source_packets(db: Session, task: CaptureTask) -> list[RawPacket]:
    preserve = bool((task.config or {}).get("preserve_timestamps"))
    if task.mode == "demo":
        if getattr(settings, "is_release", False):
            raise demo_setting_disabled("capture_demo_task", "正式版已禁用演示采集任务")
        base = utcnow() - timedelta(seconds=60) if preserve else None
        try:
            from . import demo_pcap as demo_pcap_module
        except ImportError as exc:
            raise AppError(
                409,
                "DEMO_UNAVAILABLE",
                "演示流量模块未安装，无法运行演示任务",
                details={"reason": "demo_pcap_missing"},
            ) from exc
        return demo_pcap_module.generate_demo_packets(base_time=base)
    if task.mode == "replay":
        return _load_replay_packets(db, task)
    return []


def _task_snaplen() -> int:
    try:
        return int(settings.snaplen or 0)
    except Exception:
        return 0


def _ensure_replay_pcap(db: Session, task: CaptureTask) -> int | None:
    """Return the PcapFile id representing the replay source (creating a record if needed)."""
    cfg = task.config if isinstance(task.config, dict) else {}
    existing_id = cfg.get("pcap_file_id")
    if existing_id:
        pf = db.get(PcapFile, int(existing_id))
        if pf is not None:
            return pf.id
    rel = task.pcap_path or cfg.get("source_pcap_path")
    if not rel:
        return None
    pf = db.scalars(select(PcapFile).where(PcapFile.storage_path == rel).order_by(PcapFile.id)).first()
    if pf is None:
        summary = None
        data = b""
        try:
            data = storage.read_stored_bytes(rel)
            summary = pcap_io.validate_pcap(data)
        except Exception:
            pass
        pf = PcapFile(
            filename=Path(rel).name[:255],
            storage_path=rel,
            size_bytes=len(data) if summary else 0,
            sha256=storage.sha256_hex(data) if summary else None,
            packet_count=summary.packet_count if summary else 0,
            start_time=ensure_utc(summary.start_time) if summary and summary.start_time else None,
            end_time=ensure_utc(summary.end_time) if summary and summary.end_time else None,
            capture_task_id=task.id,
            source="replay",
            interface=None,
            link_type=summary.link_type if summary else 1,
            description=f"回放源文件: {task.name}",
            created_by=task.created_by,
        )
        db.add(pf)
        db.flush()
    if isinstance(task.config, dict):
        task.config = {**task.config, "pcap_file_id": pf.id}
    return pf.id


def _build_generated_pcap_artifact(
    task_id: int, task_name: str, interface: str | None, created_by: int | None,
    packets: Sequence[RawPacket], *, kind: str, source: str,
) -> dict[str, Any] | None:
    """Build, hash and durably store one pcap outside any DB transaction.

    The returned metadata is everything needed to INSERT PcapFile later.  The
    file is already written/fsynced/replaced before a caller can reference it,
    so parallel preparation never weakens the durable-before-reference rule.
    """
    if not packets:
        return None
    data = pcap_io.build_pcap_bytes(list(packets), link_type=packets[0].link_type or 1)
    rel, digest, size = storage.store_pcap_run(data, task_id=task_id, name=task_name, kind=kind)
    stamps = [ensure_utc(p.ts) for p in packets]
    return {
        "filename": f"{kind}-task{task_id}-{digest[:8]}.pcap",
        "storage_path": rel,
        "size_bytes": size,
        "sha256": digest,
        "packet_count": len(packets),
        "start_time": min(stamps),
        "end_time": max(stamps),
        "capture_task_id": task_id,
        "source": source,
        "interface": interface,
        "link_type": packets[0].link_type or 1,
        "description": f"{'演示流量' if source == 'generated' else '采集流量'}: {task_name}",
        "created_by": created_by,
    }


def _record_generated_pcap(db: Session, artifact: dict[str, Any]) -> int:
    """Reference an already durable pcap artifact from the current transaction."""
    pf = PcapFile(**artifact)
    db.add(pf)
    db.flush()
    return pf.id


def _live_pcap_disk_ok() -> bool:
    """Whether live capture may write new PCAP files right now.

    The live PCAP files are the dominant disk consumer (hundreds of MB per
    minute on a busy mirror).  When the data filesystem approaches full
    (default: usage >= 94% or free < 1024 MB, override with
    NDR_CAPTURE_MAX_DISK_PERCENT / NDR_CAPTURE_MIN_FREE_MB) the writer skips
    creating PCAP artifacts while continuing to persist flow/DNS/TLS metadata
    and alerts; this leaves headroom for PostgreSQL and for
    storage.disk_guard to reclaim space.  Checked at most every 2 seconds.
    """
    now = time.monotonic()
    cached_at = float(_live_pcap_disk_state.get("at", 0.0))
    if cached_at > 0 and now - cached_at < 2.0:
        return bool(_live_pcap_disk_state.get("ok", True))
    ok = True
    try:
        usage = shutil.disk_usage(str(storage.data_dir()))
        percent = (usage.used / usage.total * 100.0) if usage.total > 0 else 0.0
        try:
            max_percent = float(os.environ.get("NDR_CAPTURE_MAX_DISK_PERCENT", "94") or 94)
        except ValueError:
            max_percent = 94.0
        try:
            min_free = int(float(os.environ.get("NDR_CAPTURE_MIN_FREE_MB", "1024") or 1024)) * 1024 * 1024
        except ValueError:
            min_free = 1024 * 1024 * 1024
        ok = usage.free > min_free and percent < max_percent
    except OSError:
        ok = True
    _live_pcap_disk_state["at"] = now
    _live_pcap_disk_state["ok"] = ok
    if not ok and now - float(_live_pcap_disk_state.get("warn", 0.0)) >= 60.0:
        _live_pcap_disk_state["warn"] = now
        logger.warning(
            "live capture pcap writes paused: disk usage too high (max_percent=%s min_free_mb=%s); "
            "flows/alerts are still persisted until storage.disk_guard reclaims space",
            os.environ.get("NDR_CAPTURE_MAX_DISK_PERCENT", "94"),
            os.environ.get("NDR_CAPTURE_MIN_FREE_MB", "1024"),
        )
    return ok


def _live_pcap_task_metadata(task_id: int) -> dict[str, Any] | None:
    """Short read-only snapshot for preparing pcaps before taking the write lock."""
    with SessionLocal() as db:
        task = db.get(CaptureTask, task_id)
        if task is None:
            return None
        return {"id": task.id, "name": task.name, "interface": task.interface, "created_by": task.created_by}


def _store_generated_pcap(db: Session, task: CaptureTask, packets: Sequence[RawPacket], *, kind: str, source: str) -> int | None:
    artifact = _build_generated_pcap_artifact(
        task.id, task.name, task.interface, task.created_by, packets, kind=kind, source=source,
    )
    if artifact is None:
        return None
    return _record_generated_pcap(db, artifact)


# ---------------------------------------------------------------------------
# persistence
# ---------------------------------------------------------------------------
def _iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    return ensure_utc(value).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _json_ready(value: Any) -> Any:
    if isinstance(value, datetime):
        return _iso(value)
    if isinstance(value, dict):
        return {k: _json_ready(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_ready(v) for v in value]
    return value


def _persist_flow(
    db: Session,
    task: CaptureTask,
    fr: FlowResult,
    *,
    pcap_file_id: int | None,
    probe_id: str | None,
) -> int:
    flow = Flow(
        flow_key=fr.flow_key,
        capture_task_id=task.id if task.id is not None else None,
        probe_id=probe_id,
        src_ip=fr.src_ip,
        src_port=int(fr.src_port or 0),
        dst_ip=fr.dst_ip,
        dst_port=int(fr.dst_port or 0),
        src_mac=getattr(fr, "src_mac", None),
        dst_mac=getattr(fr, "dst_mac", None),
        protocol=fr.protocol,
        app_protocol=fr.app_protocol,
        direction=fr.direction,
        start_time=ensure_utc(fr.start_time),
        end_time=ensure_utc(fr.end_time) if fr.end_time else None,
        duration_ms=float(fr.duration_ms or 0),
        packets_fwd=int(fr.packets_fwd or 0),
        packets_rev=int(fr.packets_rev or 0),
        bytes_fwd=int(fr.bytes_fwd or 0),
        bytes_rev=int(fr.bytes_rev or 0),
        packets_total=int(fr.packets_total or 0),
        bytes_total=int(fr.bytes_total or 0),
        tcp_state=fr.tcp_state,
        pcap_file_id=pcap_file_id,
        alert_count=0,
        risk_score=float(fr.risk_score or 0),
        http=_json_ready(fr.http) if fr.http else None,
        meta=_json_ready(fr.meta or {}),
    )
    db.add(flow)
    db.flush()
    publish_after_commit(
        db,
        "flow.created",
        {
            "flow_id": flow.id,
            "flow_key": flow.flow_key,
            "capture_task_id": flow.capture_task_id,
            "probe_id": flow.probe_id,
            "src_ip": flow.src_ip,
            "src_port": flow.src_port,
            "dst_ip": flow.dst_ip,
            "dst_port": flow.dst_port,
            "src_mac": flow.src_mac,
            "dst_mac": flow.dst_mac,
            "protocol": flow.protocol,
            "app_protocol": flow.app_protocol,
            "direction": flow.direction,
            "start_time": _iso(flow.start_time),
            "end_time": _iso(flow.end_time),
            "duration_ms": flow.duration_ms,
            "packets_fwd": flow.packets_fwd,
            "packets_rev": flow.packets_rev,
            "bytes_fwd": flow.bytes_fwd,
            "bytes_rev": flow.bytes_rev,
            "packets_total": flow.packets_total,
            "bytes_total": flow.bytes_total,
            "tcp_state": flow.tcp_state,
            "risk_score": flow.risk_score,
            "attack_flags": list((fr.meta or {}).get("attack_flags") or []),
        },
    )

    for dr in fr.dns:
        rec = DnsRecord(
            flow_id=flow.id,
            probe_id=probe_id,
            query_time=ensure_utc(dr.query_time) if dr.query_time else flow.start_time,
            src_ip=dr.src_ip or fr.src_ip,
            src_port=int(dr.src_port or 0),
            dst_ip=dr.dst_ip or fr.dst_ip,
            dst_port=int(dr.dst_port or 53),
            transaction_id=dr.transaction_id,
            query_name=(dr.query_name or "")[:255],
            query_type=(dr.query_type or "A")[:16],
            query_class=(dr.query_class or "IN")[:16],
            response_code=str(dr.response_code)[:16] if dr.response_code is not None else None,
            answers=_json_ready(dr.answers or []),
            ttl=dr.ttl,
            response_size=int(dr.response_size or 0),
            latency_ms=dr.latency_ms,
            asset_id=None,
            threat_flags=list(dr.threat_flags or []),
        )
        db.add(rec)
        db.flush()
        publish_after_commit(
            db,
            "dns.created",
            {
                "dns_record_id": rec.id,
                "flow_id": flow.id,
                "capture_task_id": flow.capture_task_id,
                "query_time": _iso(rec.query_time),
                "src_ip": rec.src_ip,
                "src_port": rec.src_port,
                "dst_ip": rec.dst_ip,
                "dst_port": rec.dst_port,
                "transaction_id": rec.transaction_id,
                "query_name": rec.query_name,
                "query_type": rec.query_type,
                "query_class": rec.query_class,
                "response_code": rec.response_code,
                "answers": rec.answers,
                "ttl": rec.ttl,
                "response_size": rec.response_size,
                "latency_ms": rec.latency_ms,
                "threat_flags": rec.threat_flags,
            },
        )

    if fr.tls is not None:
        t: TlsData = fr.tls
        sess = TlsSession(
            flow_id=flow.id,
            probe_id=probe_id,
            src_ip=fr.src_ip,
            src_port=int(fr.src_port or 0),
            dst_ip=fr.dst_ip,
            dst_port=int(fr.dst_port or 443),
            sni=(t.sni or "")[:255] or None,
            tls_version=(t.tls_version or "")[:32] or None,
            cipher_suite=(t.cipher_suite or "")[:128] or None,
            ja3=t.ja3,
            ja3s=t.ja3s,
            ja4=t.ja4,
            ja4s=t.ja4s,
            alpn=list(t.alpn or []),
            cert_subject=t.cert_subject,
            cert_issuer=t.cert_issuer,
            cert_sha256=t.cert_sha256,
            cert_serial=t.cert_serial,
            cert_not_before=ensure_utc(t.cert_not_before) if t.cert_not_before else None,
            cert_not_after=ensure_utc(t.cert_not_after) if t.cert_not_after else None,
            cert_is_self_signed=bool(t.cert_is_self_signed),
            cert_is_expired=bool(t.cert_is_expired),
            handshake_time=ensure_utc(t.handshake_time) if t.handshake_time else flow.start_time,
            client_bytes=int(t.client_bytes or 0),
            server_bytes=int(t.server_bytes or 0),
            packet_length_stats=_json_ready(t.packet_length_stats or {}),
            timing_stats=_json_ready(t.timing_stats or {}),
            asset_id=None,
            risk_flags=list(t.risk_flags or []),
            decrypt_status=(t.decrypt_status or "not_attempted")[:32],
            decrypted_protocol=(t.decrypted_protocol or None),
            decrypt_error=(t.decrypt_error or None),
        )
        db.add(sess)
        db.flush()
        publish_after_commit(
            db,
            "tls.created",
            {
                "tls_session_id": sess.id,
                "flow_id": flow.id,
                "capture_task_id": flow.capture_task_id,
                "handshake_time": _iso(sess.handshake_time),
                "src_ip": sess.src_ip,
                "src_port": sess.src_port,
                "dst_ip": sess.dst_ip,
                "dst_port": sess.dst_port,
                "sni": sess.sni,
                "tls_version": sess.tls_version,
                "cipher_suite": sess.cipher_suite,
                "ja3": sess.ja3,
                "ja3s": sess.ja3s,
                "ja4": sess.ja4,
                "ja4s": sess.ja4s,
                "alpn": sess.alpn,
                "cert_subject": sess.cert_subject,
                "cert_issuer": sess.cert_issuer,
                "cert_sha256": sess.cert_sha256,
                "cert_is_self_signed": sess.cert_is_self_signed,
                "cert_is_expired": sess.cert_is_expired,
                "risk_flags": sess.risk_flags,
                "packet_length_stats": sess.packet_length_stats,
                "timing_stats": sess.timing_stats,
                "decrypt_status": sess.decrypt_status,
                "decrypted_protocol": sess.decrypted_protocol,
                "decrypt_error": sess.decrypt_error,
            },
        )

    for fd in fr.files:
        if not fd.data:
            continue
        safe_name = file_carver.sanitize_filename(fd.filename or "unnamed.bin")[:255]
        try:
            rel_path, stored_sha = file_carver.store_recovered_file(settings.data_dir, fd.data, safe_name)
        except Exception:
            logger.exception("failed to store recovered file %r for flow %s", safe_name, flow.id)
            continue
        rf = RecoveredFile(
            flow_id=flow.id,
            probe_id=probe_id,
            filename=safe_name,
            storage_path=rel_path,
            size_bytes=len(fd.data),
            md5=fd.md5,
            sha1=fd.sha1,
            sha256=(fd.sha256 or stored_sha),
            mime_type=(fd.mime_type or "")[:128] or None,
            file_type=(fd.file_type or "")[:64] or None,
            extension=(fd.extension or "")[:32] or None,
            source_protocol=(fd.source_protocol or "HTTP")[:16],
            direction=(fd.direction or "download")[:16],
            source_url=(fd.source_url or "")[:1024] or None,
            source_ip=fd.source_ip or fr.src_ip,
            dest_ip=fd.dest_ip or fr.dst_ip,
            quarantined=True,
            av_verdict=(fd.av_verdict or "unknown")[:16],
            av_signature=(fd.av_signature or "")[:255] or None,
            malware_family=(fd.malware_family or "")[:128] or None,
            first_seen=ensure_utc(fd.first_seen) if fd.first_seen else flow.start_time,
        )
        db.add(rf)
        db.flush()
        publish_after_commit(
            db,
            "file.recovered",
            {
                "file_id": rf.id,
                "flow_id": flow.id,
                "capture_task_id": flow.capture_task_id,
                "filename": rf.filename,
                "size_bytes": rf.size_bytes,
                "md5": rf.md5,
                "sha1": rf.sha1,
                "sha256": rf.sha256,
                "mime_type": rf.mime_type,
                "file_type": rf.file_type,
                "extension": rf.extension,
                "source_protocol": rf.source_protocol,
                "direction": rf.direction,
                "source_url": rf.source_url,
                "source_ip": rf.source_ip,
                "dest_ip": rf.dest_ip,
                "quarantined": rf.quarantined,
                "av_verdict": rf.av_verdict,
                "av_signature": rf.av_signature,
                "first_seen": _iso(rf.first_seen),
            },
        )
    return flow.id


def _load_tls_decryption_keys(db: Session, packets: Sequence[RawPacket]) -> dict[str, dict[str, str]]:
    """Read imported NSS keys; failures degrade to plaintext capture (t24)."""
    if not packets:
        return {}
    try:
        return tls_keys.get_tls_key_map(db)
    except Exception:  # noqa: BLE001
        logger.warning("failed to load TLS key store; continuing without decryption", exc_info=True)
        return {}


def _analyze_packets_with_tls(packets: Sequence[RawPacket], tls_key_map: dict[str, dict[str, str]]):
    """Pure CPU analysis, without a database session or transaction (t24)."""
    resolver = (lambda cr: tls_key_map.get(str(cr).lower())) if tls_key_map else None
    return analyzer.analyze_raw_packets(packets, tls_key_resolver=resolver)


def _pre_analyze_live_chunk(task_id: int, chunk: Sequence[RawPacket]):
    """Analyze one live chunk before the writer takes its task-row lock.

    The short read transaction loads keys and is closed before CPU analysis, so
    the connection is not held while the writer waits for its row lock.  Returning None
    when the task row is already gone preserves the writer's dropped_chunks
    accounting without inventing analysis progress for a deleted task.
    """
    scope = getattr(_live_analysis_scope, "current", None)
    if scope is not None and scope["task_id"] == task_id:
        if not scope["exists"]:
            return None
        return _analyze_packets_with_tls(chunk, scope["tls_key_map"])
    with SessionLocal() as db:
        if db.get(CaptureTask, task_id) is None:
            return None
        tls_key_map = _load_tls_decryption_keys(db, chunk)
    return _analyze_packets_with_tls(chunk, tls_key_map)


def _load_live_analysis_scope(task_id: int) -> dict[str, Any] | None:
    """Read task liveness and TLS keys once for a writer group (t65).

    This is only an optimization of the read-only pre-analysis: the task row
    is still locked and checked again in the write transaction.  Returning a
    scope with exists=False preserves the old per-chunk drop accounting when
    the task was deleted before analysis.  Any database error makes the caller
    fall back to the original per-chunk path, preserving partial-drop behavior.
    """
    try:
        with SessionLocal() as db:
            scope: dict[str, Any] = {"task_id": task_id, "exists": False, "tls_key_map": {}}
            if db.get(CaptureTask, task_id) is None:
                return scope
            scope["exists"] = True
            try:
                scope["tls_key_map"] = tls_keys.get_tls_key_map(db)
            except Exception:  # noqa: BLE001
                logger.warning("failed to load TLS key store; continuing without decryption", exc_info=True)
            return scope
    except Exception:  # noqa: BLE001
        logger.warning("live analysis scope read failed; falling back to per-chunk pre-analysis", exc_info=True)
        return None


def _process_task(
    db: Session,
    task: CaptureTask,
    *,
    packets: Sequence[RawPacket] | None = None,
    finalize: bool = True,
    rebase: bool = True,
    pcap_source: str | None = None,
    pcap_kind: str | None = None,
    on_analyzed: Any = None,
    analysis: Any = None,
    commit: bool = True,
    first_flow_id: int | None = None,
    counters: bool = True,
    pcap_prepared: bool = False,
    pcap_artifact: dict[str, Any] | None = None,
    pcap_file_id: int | None = None,
) -> dict[str, Any]:
    """Analyze (unless precomputed) one batch and persist it atomically.

    t24 live writers pass analysis computed before acquiring the write lock,
    so the batch is never analyzed twice when a lock retry replays the chunk.
    on_analyzed still serves callers that let this function analyze; a caller
    supplying a precomputed result reports its own progress once.

    t27 grouped live writers pass counters=False and add the returned deltas to
    the task row once per group, so a group of chunks costs one counter UPDATE
    and one status event instead of one per chunk.
    """
    cfg = task.config if isinstance(task.config, dict) else {}
    preserve = bool(cfg.get("preserve_timestamps"))
    if packets is None:
        raw = _source_packets(db, task)
        raw = _apply_filters(raw, task.bpf_filter, task.packet_limit, _task_snaplen())
        if rebase and not preserve and raw:
            raw = _rebase_packets(raw, end=utcnow() - timedelta(seconds=1))
        packets = raw
    packets = list(packets)
    if analysis is None:
        # Imported NSS key-log secrets (decrypted, in memory only) - failures
        # here must never break capture; flows stay encrypted/not decrypted.
        tls_key_map = _load_tls_decryption_keys(db, packets)
        analysis = _analyze_packets_with_tls(packets, tls_key_map)
        if on_analyzed is not None:
            on_analyzed({"packets": int(analysis.packets_total or 0), "bytes": int(analysis.bytes_total or 0)})

    # --- PCAP artifact handling ---
    if pcap_file_id is not None:
        # r19: grouped live capture shares one aggregated PCAP row across chunks.
        pass
    elif task.mode == "replay":
        pcap_file_id = _ensure_replay_pcap(db, task)
    elif packets and pcap_source:
        if pcap_prepared:
            # t59: the live writer already wrote/fsynced the file before this
            # transaction.  Only its PcapFile reference is transactional now.
            if pcap_artifact is not None:
                # The file was prepared from an unlocked metadata snapshot.
                # Keep the established row semantics by taking the mutable
                # descriptive fields from the task row inside the write lock.
                artifact = dict(pcap_artifact)
                artifact.update(
                    interface=task.interface,
                    created_by=task.created_by,
                    description=f"{'演示流量' if artifact['source'] == 'generated' else '采集流量'}: {task.name}",
                )
                try:
                    with db.begin_nested():
                        pcap_file_id = _record_generated_pcap(db, artifact)
                except Exception as exc:
                    if is_locked_error(exc):
                        raise
                    logger.exception("failed to record prepared pcap for task %s", task.id)
                    pcap_file_id = None
        else:
            try:
                with db.begin_nested():
                    pcap_file_id = _store_generated_pcap(db, task, packets, kind=pcap_kind or "demo", source=pcap_source)
            except Exception as exc:
                # Lock contention must abort the whole batch so flush() can retry;
                # any other failure only loses this artifact, never the session.
                if is_locked_error(exc):
                    raise
                logger.exception("failed to store pcap for task %s", task.id)
                pcap_file_id = None

    # --- persist flows / dns / tls / files ---
    probe_id = cfg.get("probe_id")
    # t27: one savepoint and two bulk flushes per chunk instead of per-flow
    # savepoint/FK flushes.  A non-lock error rolls back only this savepoint and
    # falls back to the legacy per-flow path; lock errors abort for a whole-chunk
    # retry.  Event order and post-commit publishing are shared with _persist_flow.
    flow_ids: list[int] | None = persist_analysis_bulk(
        db, task, analysis, pcap_file_id=pcap_file_id, probe_id=probe_id,
        first_flow_id=first_flow_id,
    )
    if flow_ids is None:
        flow_ids = []
        for fr in analysis.flows:
            try:
                with db.begin_nested():
                    fid = _persist_flow(db, task, fr, pcap_file_id=pcap_file_id, probe_id=probe_id)
                flow_ids.append(fid)
            except Exception as exc:
                if is_locked_error(exc):
                    raise
                logger.exception("failed to persist flow %s (task %s)", fr.flow_key, task.id)

    # t27: add the chunk deltas with one Core UPDATE and keep the identity map in
    # sync via set_committed_value.  Assigning the ORM attributes made the task
    # row dirty, so every savepoint release inside a grouped live write ran an
    # UPDATE flush (about 1.5 ms per chunk); the explicit statement keeps one
    # UPDATE per chunk and no ORM flush.
    packets_delta = int(analysis.packets_total or 0)
    bytes_delta = int(analysis.bytes_total or 0)
    flow_delta = len(flow_ids)
    if counters and (packets_delta or bytes_delta or flow_delta):
        db.execute(
            update(CaptureTask)
            .where(CaptureTask.id == task.id)
            .values(
                packets_captured=func.coalesce(CaptureTask.packets_captured, 0) + packets_delta,
                bytes_captured=func.coalesce(CaptureTask.bytes_captured, 0) + bytes_delta,
                flows_parsed=func.coalesce(CaptureTask.flows_parsed, 0) + flow_delta,
            )
            .execution_options(synchronize_session=False)
        )
        set_committed_value(task, "packets_captured", int(task.packets_captured or 0) + packets_delta)
        set_committed_value(task, "bytes_captured", int(task.bytes_captured or 0) + bytes_delta)
        set_committed_value(task, "flows_parsed", int(task.flows_parsed or 0) + flow_delta)
    used_client_randoms = [
        fr.tls.client_random
        for fr in analysis.flows
        if fr.tls is not None and fr.tls.decrypt_status == "decrypted" and fr.tls.client_random
    ]
    if used_client_randoms:
        try:
            tls_keys.mark_keys_used(db, used_client_randoms)
        except Exception:  # noqa: BLE001
            logger.warning("failed to update TLS key last_used_at", exc_info=True)
    if finalize:
        task.status = "completed"
        task.stopped_at = utcnow()
    if counters or finalize:
        _emit_status(db, task)
    # t27: a live writer commits a whole group of chunks in one transaction and
    # passes commit=False here; every other caller keeps the historical commit.
    if commit:
        db.commit()

    span = 0.0
    if analysis.first_ts and analysis.last_ts:
        span = max(0.0, (ensure_utc(analysis.last_ts) - ensure_utc(analysis.first_ts)).total_seconds())
    return {
        "flows": len(flow_ids),
        "flow_ids": flow_ids,
        "packets": int(analysis.packets_total or 0),
        "bytes": int(analysis.bytes_total or 0),
        "span_seconds": span,
        "pcap_file_id": pcap_file_id,
    }


# ---------------------------------------------------------------------------
# task CRUD / lifecycle
# ---------------------------------------------------------------------------
def get_task(db: Session, task_id: int) -> CaptureTask:
    task = db.get(CaptureTask, task_id)
    if task is None:
        raise NotFoundError("抓包任务不存在")
    return task


def _degrade_live(config: dict[str, Any], task_interface: str | None) -> tuple[str, bool, str, dict[str, Any], str | None]:
    """Live capture is unavailable: either degrade to demo or raise 409."""
    note = interfaces.raw_capture_note() or "当前环境不支持实时旁路抓包"
    if settings.demo_mode and not getattr(settings, "is_release", False):
        config = {**config, "degraded_from": "live", "degrade_reason": note}
        return "demo", True, note, config, task_interface or "demo"
    raise AppError(
        409,
        "UNSUPPORTED_PLATFORM",
        note,
        details={"reason": note, "platform": interfaces.current_platform()},
    )


def create_task(db: Session, data: Any, *, user: Any = None) -> CaptureTask:
    """Create a capture task (and start it when auto_start)."""
    name = (getattr(data, "name", None) or "").strip()
    if not name:
        raise ValidationAppError("任务名称不能为空", details=[{"field": "name", "message": "名称不能为空"}])
    name = name[:128]
    mode = getattr(data, "mode", "live") or "live"
    if mode not in ("live", "replay", "demo"):
        raise ValidationAppError("无效的任务模式", details=[{"field": "mode", "message": "mode 必须为 live/replay/demo"}])
    if mode == "demo" and getattr(settings, "is_release", False):
        raise demo_setting_disabled(
            "capture_demo_task",
            "正式版已禁用演示采集任务（NDR_EDITION=release）",
            mode=mode,
        )
    requested_restart_policy = getattr(data, "restart_policy", None)
    if requested_restart_policy is not None and requested_restart_policy not in ("none", "on_boot"):
        raise ValidationAppError(
            "restart_policy 必须是 none 或 on_boot",
            details=[{"field": "restart_policy", "message": "restart_policy 必须是 none 或 on_boot"}],
        )
    config: dict[str, Any] = dict(getattr(data, "config", None) or {})
    bpf_filter = getattr(data, "bpf_filter", None) or None
    if bpf_filter:
        try:
            bpf.compile_bpf(bpf_filter)
        except bpf.BPFError as exc:
            raise ValidationAppError(
                f"BPF 过滤表达式无效: {exc}", details=[{"field": "bpf_filter", "message": str(exc)}]
            )
    interface = getattr(data, "interface", None) or None
    pcap_path: str | None = None
    pcap_file_id: int | None = None
    is_simulated = mode == "demo"
    last_error: str | None = None

    if mode == "replay":
        requested_fid = getattr(data, "pcap_file_id", None)
        requested_path = getattr(data, "pcap_path", None)
        if not requested_fid and not requested_path:
            raise ValidationAppError(
                "回放任务需要提供 pcap_file_id 或 pcap_path",
                details=[{"field": "pcap_path", "message": "必须提供 pcap_file_id 或 pcap_path"}],
            )
        if requested_fid:
            pf = db.get(PcapFile, int(requested_fid))
            if pf is None:
                raise NotFoundError("PCAP 文件不存在")
            if not storage.stored_file_exists(pf.storage_path):
                raise AppError(
                    409, "PCAP_UNAVAILABLE", "PCAP 文件内容不存在或已被清理",
                    details={"reason": "stored file missing", "pcap_file_id": pf.id},
                )
            pcap_path = pf.storage_path
            pcap_file_id = pf.id
        else:
            raw_path = str(requested_path).strip()
            if not storage.is_safe_relative(raw_path):
                raise ValidationAppError(
                    "pcap_path 必须是 data 目录下的相对路径",
                    details=[{"field": "pcap_path", "message": "只允许 data/ 下的相对路径"}],
                )
            try:
                resolved = storage.resolve_data_path(raw_path, must_exist=True)
            except Exception:
                raise NotFoundError(f"PCAP 文件不存在: {raw_path}")
            if not resolved.is_file():
                raise NotFoundError(f"PCAP 文件不存在: {raw_path}")
            pcap_path = raw_path.replace("\\", "/")
        try:
            content = storage.read_stored_bytes(pcap_path)
            pcap_io.validate_pcap(content)
        except pcap_io.PcapError as exc:
            raise ValidationAppError(
                f"PCAP 文件格式无效: {exc}", details=[{"field": "pcap_path", "message": str(exc)}]
            )
        except AppError:
            raise
        except Exception as exc:
            raise AppError(409, "PCAP_UNAVAILABLE", f"PCAP 文件不可读: {exc}", details={"reason": str(exc)})
        if pcap_file_id:
            config["pcap_file_id"] = pcap_file_id

    elif mode == "live":
        available = interfaces.raw_capture_available()
        if not available:
            mode, is_simulated, last_error, config, interface = _degrade_live(config, interface)
        else:
            resolved_iface, _listing = interfaces.resolve_capture_interface(db, interface)
            if not resolved_iface:
                mode, is_simulated, last_error, config, interface = _degrade_live(config, interface)
            else:
                interface = resolved_iface

    elif mode == "demo":
        is_simulated = True
        if not interface:
            interface = "demo"

    auto_start = bool(getattr(data, "auto_start", True))
    if requested_restart_policy is None:
        # Default boot policy: real live tasks created to start immediately are
        # restored after a service restart; everything else stays down.
        restart_policy = "on_boot" if (mode == "live" and not is_simulated and auto_start) else "none"
    else:
        restart_policy = requested_restart_policy

    task = CaptureTask(
        name=name,
        interface=interface,
        mode=mode,
        status="pending",
        restart_policy=restart_policy,
        bpf_filter=bpf_filter,
        pcap_path=pcap_path,
        replay_speed=float(getattr(data, "replay_speed", 1.0) or 1.0),
        packet_limit=getattr(data, "packet_limit", None),
        duration_seconds=getattr(data, "duration_seconds", None),
        packets_captured=0,
        bytes_captured=0,
        flows_parsed=0,
        alerts_generated=0,
        is_simulated=is_simulated,
        last_error=last_error,
        config=config,
        created_by=getattr(user, "id", None) if user is not None else None,
    )
    db.add(task)
    db.flush()
    if auto_start:
        start_task(db, task, user=user)
    else:
        db.commit()
    db.refresh(task)
    return task


def start_task(db: Session, task: CaptureTask, *, user: Any = None) -> CaptureTask:
    if task.mode == "demo" and getattr(settings, "is_release", False):
        raise demo_setting_disabled(
            "capture_demo_task",
            "正式版已禁用演示采集任务（NDR_EDITION=release）",
            task_id=task.id,
            mode=task.mode,
        )
    if task.status not in STARTABLE_STATUSES:
        raise ConflictError(f"任务当前状态为 {task.status}，只有 pending/stopped 状态可以启动")
    cfg = task.config if isinstance(task.config, dict) else {}
    if task.mode == "replay":
        _read_task_pcap_bytes(db, task)
    if task.mode == "live":
        if not interfaces.raw_capture_available():
            note = interfaces.raw_capture_note() or "当前环境不支持实时旁路抓包"
            raise AppError(409, "UNSUPPORTED_PLATFORM", note, details={"reason": note, "platform": interfaces.current_platform()})
        if not task.interface:
            iface, _ = interfaces.resolve_capture_interface(db, None)
            if not iface:
                raise ConflictError("未找到可用的采集网卡")
            task.interface = iface

    task.status = "running"
    # Running live tasks are desired to be up; the boot recovery policy is
    # reset to 'on_boot' on every explicit start/resume (E-02).
    task.restart_policy = "on_boot"
    task.started_at = utcnow()
    task.stopped_at = None
    task.packets_captured = 0
    task.bytes_captured = 0
    task.flows_parsed = 0
    task.alerts_generated = 0
    keep_error = bool(task.is_simulated and cfg.get("degraded_from") == "live")
    if not keep_error:
        task.last_error = None
    elif cfg.get("degrade_reason"):
        task.last_error = cfg["degrade_reason"]
    db.add(task)
    _emit_status(db, task)
    db.commit()
    db.refresh(task)

    if task.mode == "live":
        _start_background(task.id, _run_live)
        db.refresh(task)
        return task

    loop = task.mode == "replay" and bool(cfg.get("loop"))
    if loop:
        _start_background(task.id, _run_loop)
        db.refresh(task)
        return task

    try:
        _run_sync(task.id)
    except Exception as exc:
        logger.exception("capture task %s failed", task.id)
        db.refresh(task)
        if isinstance(exc, AppError):
            raise
        raise AppError(500, "CAPTURE_FAILED", f"采集/回放执行失败: {exc}", details={"reason": str(exc)}) from exc
    db.refresh(task)
    return task


def _run_sync(task_id: int) -> None:
    with session_scope() as db:
        task = db.get(CaptureTask, task_id)
        if task is None:
            return
        if task.status != "running":
            return
        try:
            _process_task(db, task, finalize=True, pcap_source="generated", pcap_kind="demo")
        except Exception as exc:
            db.rollback()
            task = db.get(CaptureTask, task_id)
            if task is not None:
                task.status = "failed"
                task.last_error = str(exc)[:2000]
                task.stopped_at = utcnow()
                _emit_status(db, task)
                db.commit()
            raise


def _run_loop(task_id: int, handle: _Runner) -> None:
    """Background loop replay: repeat the PCAP cycles until stopped/failed."""
    try:
        with session_scope() as db:
            task = db.get(CaptureTask, task_id)
            if task is None:
                return
            raw = _load_replay_packets(db, task)
            raw = _apply_filters(raw, task.bpf_filter, task.packet_limit, _task_snaplen())
            preserve = bool((task.config or {}).get("preserve_timestamps"))
            speed = float(task.replay_speed or 1.0) or 1.0
        if raw:
            stamps = [ensure_utc(p.ts) for p in raw]
            span = max(0.0, (max(stamps) - min(stamps)).total_seconds())
        else:
            span = 0.0
        base_end = utcnow() - timedelta(seconds=1)
        cycle = 0
        cycle_gap = timedelta(seconds=0.05)
        while not handle.stop_event.is_set():
            # Wait while paused.
            while not handle.stop_event.is_set():
                with session_scope() as db:
                    st = db.scalar(select(CaptureTask.status).where(CaptureTask.id == task_id))
                if st is None or st in ("stopped", "failed", "completed"):
                    return
                if st == "running" and not handle.pause_event.is_set():
                    break
                handle.stop_event.wait(0.1)
            if handle.stop_event.is_set():
                return
            if raw:
                end = base_end + timedelta(seconds=span * cycle) + cycle_gap * cycle
                packets = raw if preserve else _rebase_packets(raw, end=end)
            else:
                packets = []
            with session_scope() as db:
                task = db.get(CaptureTask, task_id)
                if task is None or task.status != "running":
                    continue
                try:
                    _process_task(
                        db, task, packets=packets, finalize=False, rebase=False,
                        pcap_source=None, pcap_kind=None,
                    )
                except Exception as exc:
                    logger.exception("loop replay task %s failed", task_id)
                    db.rollback()
                    task = db.get(CaptureTask, task_id)
                    if task is not None:
                        task.status = "failed"
                        task.last_error = str(exc)[:2000]
                        task.stopped_at = utcnow()
                        _emit_status(db, task)
                        db.commit()
                    return
            cycle += 1
            wait_total = min(max(span / speed, 0.05), 5.0)
            deadline = time.monotonic() + wait_total
            while not handle.stop_event.is_set() and time.monotonic() < deadline:
                if handle.pause_event.is_set():
                    break
                handle.stop_event.wait(0.05)
    except AppError as exc:
        _fail_task(task_id, exc.message)
    except Exception as exc:  # pragma: no cover - defensive
        logger.exception("loop replay runner crashed (task=%s)", task_id)
        _fail_task(task_id, str(exc))


def _fail_task(task_id: int, message: str) -> None:
    def _mark() -> None:
        with session_scope() as db:
            task = db.get(CaptureTask, task_id)
            if task is None:
                return
            task.status = "failed"
            task.last_error = (message or "采集任务失败")[:2000]
            task.stopped_at = utcnow()
            _emit_status(db, task)
            db.commit()

    try:
        # t18: marking a task failed must not itself lose to lock contention.
        _retry_on_lock(_mark, attempts=4, label="capture fail status")
    except Exception:  # pragma: no cover
        logger.exception("failed to mark capture task %s failed", task_id)


def _live_write_queue_chunks() -> int:
    raw = os.environ.get("NDR_CAPTURE_WRITE_QUEUE_CHUNKS", "")
    try:
        value = int(raw) if str(raw).strip() else _LIVE_WRITE_QUEUE_CHUNKS
    except (TypeError, ValueError):
        value = _LIVE_WRITE_QUEUE_CHUNKS
    return max(1, min(value, 8192))


def _live_group_chunks() -> int:
    raw = os.environ.get("NDR_CAPTURE_GROUP_CHUNKS", "")
    try:
        value = int(raw) if str(raw).strip() else _LIVE_GROUP_CHUNKS
    except (TypeError, ValueError):
        value = _LIVE_GROUP_CHUNKS
    return max(1, min(value, 512))


def _live_pcap_aggregate_enabled() -> bool:
    """r19: merge all live packets of one writer group into shared PCAP files.

    Writing one small PCAP per 200-1000 packet chunk created tens of thousands
    of files per day on a busy mirror (filesystem/inode pressure + per-file
    fsync).  Group aggregation produces a handful of multi-second PCAP files
    that stay easy to download, with the same per-flow pcap_file_id links.
    Set NDR_CAPTURE_PCAP_AGGREGATE=0 to restore one PCAP per chunk.
    """
    raw = os.environ.get("NDR_CAPTURE_PCAP_AGGREGATE", "")
    if not str(raw).strip():
        return True
    return str(raw).strip().lower() not in ("0", "false", "no", "off")


def _live_pcap_max_packets() -> int:
    raw = os.environ.get("NDR_CAPTURE_PCAP_MAX_PACKETS", "")
    try:
        value = int(raw) if str(raw).strip() else 100000
    except (TypeError, ValueError):
        value = 100000
    return max(500, min(value, 1000000))


class _PreparedPcap:
    """Owner entry for an aggregated multi-chunk PCAP artifact (r19)."""
    __slots__ = ("key", "artifact")

    def __init__(self, key: str, artifact: dict[str, Any]) -> None:
        self.key = key
        self.artifact = artifact


class _NoPcapArtifact:
    """Sentinel: live capture skipped PCAP artifact creation (disk pressure)."""
    __slots__ = ()


_NO_PCAP = _NoPcapArtifact()


class _SharedPcapRef:
    """Reference from another chunk in the same writer group to an aggregated PCAP."""
    __slots__ = ("key",)

    def __init__(self, key: str) -> None:
        self.key = key


def _live_chunk_packets() -> int:
    raw = os.environ.get("NDR_CAPTURE_CHUNK_PACKETS", "")
    try:
        value = int(raw) if str(raw).strip() else _LIVE_CHUNK_PACKETS
    except (TypeError, ValueError):
        value = _LIVE_CHUNK_PACKETS
    return max(10, min(value, 100000))


def _live_backpressure_ratio() -> float:
    """Writer queue high-water ratio at which live packet reading pauses.

    0 disables admission pacing (legacy behavior).  Default 0.5 keeps the
    bounded queue far from capacity so steady-state operation never reaches
    the counted shed path; the reader resumes when the writer drains a group.
    """
    raw = os.environ.get("NDR_CAPTURE_BACKPRESSURE_RATIO", "")
    try:
        value = float(raw) if str(raw).strip() else 0.5
    except (TypeError, ValueError):
        value = 0.5
    if value != value:  # NaN
        value = 0.5
    return max(0.0, min(value, 0.95))


def _live_write_drain_seconds() -> float:
    raw = os.environ.get("NDR_CAPTURE_WRITE_DRAIN_SECONDS", "")
    try:
        value = float(raw) if str(raw).strip() else _LIVE_WRITE_DRAIN_SECONDS
    except (TypeError, ValueError):
        value = _LIVE_WRITE_DRAIN_SECONDS
    if value != value:  # NaN
        value = _LIVE_WRITE_DRAIN_SECONDS
    return max(0.0, min(value, 600.0))


def _retry_on_lock(fn, *, attempts: int = 6, base_delay: float = 0.2, label: str = "capture"):
    """Run *fn* retrying only transient database lock/serialization errors (t18).

    Each attempt must use its own session; ``session_scope`` rolls back on
    failure.  Raises the last exception when attempts are exhausted or when the
    error is not lock contention.
    """
    last_exc: Exception | None = None
    for attempt in range(max(1, attempts)):
        try:
            return fn()
        except Exception as exc:  # noqa: BLE001 - re-raised below when not transient
            last_exc = exc
            if not is_locked_error(exc) or attempt >= attempts - 1:
                raise
            delay = base_delay * (attempt + 1)
            logger.warning("%s hit database lock, retrying (%s/%s)", label, attempt + 1, attempts)
            time.sleep(delay)
    if last_exc is not None:  # pragma: no cover - loop always returns/raises
        raise last_exc


def _lock_capture_task_row(db: Session, task_id: int) -> None:
    """Serialize the live writer on its capture task row (t31, replaces BEGIN IMMEDIATE).

    PostgreSQL has MVCC writers instead of SQLite's single database-wide write
    lock, so a group no longer needs to reserve the whole database.  Locking
    just the task row keeps the previous per-task ordering guarantee (counter
    updates, status events and the group commit stay serialized per task) and
    leaves flow inserts and other tasks free to proceed concurrently.  The
    helper also reloads the task under the lock, so the caller sees fresh
    counters instead of a snapshot from before the wait.
    """
    db.execute(
        select(CaptureTask.id).where(CaptureTask.id == int(task_id)).with_for_update()
    ).scalar()


class _LiveChunkWriter:
    """Persist live-capture chunks off the packet-reading thread (t18).

    Before t18 the reader called the DB flush inline; while the database kept
    reporting lock contention the loop stopped calling ``_live_record`` and
    capture_health reported packets_stale.
    Now the reader only enqueues a chunk; this thread owns the session,
    retries lock contention without dropping the chunk and commits in order.
    """

    def __init__(self, task_id: int, *, maxsize: int | None = None) -> None:
        self.task_id = int(task_id)
        capacity = maxsize if maxsize is not None else _live_write_queue_chunks()
        self._queue: "queue.Queue[list[RawPacket]]" = queue.Queue(maxsize=max(1, int(capacity)))
        self._closed = False
        self._thread = threading.Thread(
            target=self._run, name=f"ndr-capture-writer-{self.task_id}", daemon=True,
        )
        self.submitted_chunks = 0
        self.committed_chunks = 0
        self.dropped_chunks = 0
        self.shed_chunks = 0
        # t72: preparation (owner) and persistence (worker) both adjust
        # analyzed/drop counters. A lock prevents lost read-modify-write
        # updates; it is never held across analysis, I/O or a DB call.
        self._stats_lock = threading.RLock()
        self.lock_retries = 0
        # Populated after pre-lock decoding/analysis (before this writer can
        # commit). Health/task responses use these for the t21/t24 overlay.
        self.analyzed_packets = 0
        self.analyzed_bytes = 0
        self.committed_packets = 0
        self.committed_bytes = 0
        self.dropped_packets = 0
        self.dropped_bytes = 0
        # t27 observability: persistence time includes any lock wait/backoff.
        self.commit_ms_total = 0.0
        self.commit_ms_max = 0.0
        self.prepare_ms_total = 0.0
        self.prepare_ms_max = 0.0
        self.prepare_groups = 0
        self.lock_ms_total = 0.0
        self.process_ms_total = 0.0
        self.commit_only_ms_total = 0.0
        self.persist_attempts = 0
        self.groups_committed = 0
        self.group_chunks_total = 0
        self.committed_flows_total = 0
        self.started_mono = time.monotonic()

    def start(self) -> None:
        with _live_writers_lock:
            _live_writers[self.task_id] = self
        self._thread.start()

    @property
    def closed(self) -> bool:
        return self._closed

    def effective_packets(self) -> int:
        with self._stats_lock:
            return max(0, self.analyzed_packets - self.dropped_packets)

    def effective_bytes(self) -> int:
        with self._stats_lock:
            return max(0, self.analyzed_bytes - self.dropped_bytes)

    def queue_depth(self) -> int:
        return int(self._queue.qsize())

    def queue_capacity(self) -> int:
        return int(self._queue.maxsize)

    def snapshot(self) -> dict[str, Any]:
        """Additive writer observability for task/health payloads (t27)."""
        attempts = int(self.persist_attempts)
        return {
            "queue_depth": int(self._queue.qsize()),
            "queue_capacity": int(self._queue.maxsize),
            "submitted_chunks": int(self.submitted_chunks),
            "committed_chunks": int(self.committed_chunks),
            "dropped_chunks": int(self.dropped_chunks),
            "shed_chunks": int(self.shed_chunks),
            "lock_retries": int(self.lock_retries),
            "persist_attempts": attempts,
            "groups_committed": int(self.groups_committed),
            "group_chunks_avg": round(self.group_chunks_total / self.groups_committed, 2) if self.groups_committed else 0.0,
            "group_chunks_limit": _live_group_chunks(),
            "commit_ms_avg": round(self.commit_ms_total / attempts, 3) if attempts else 0.0,
            "commit_ms_max": round(self.commit_ms_max, 3),
            "prepare_ms_avg": round(self.prepare_ms_total / self.prepare_groups, 3) if self.prepare_groups else 0.0,
            "prepare_ms_max": round(self.prepare_ms_max, 3),
            "lock_ms_avg": round(self.lock_ms_total / attempts, 3) if attempts else 0.0,
            "process_ms_avg": round(self.process_ms_total / attempts, 3) if attempts else 0.0,
            "commit_only_ms_avg": round(self.commit_only_ms_total / attempts, 3) if attempts else 0.0,
            "committed_flows": int(self.committed_flows_total),
            "analyzed_packets": int(self.analyzed_packets),
            "analyzed_bytes": int(self.analyzed_bytes),
            "committed_packets": int(self.committed_packets),
            "committed_bytes": int(self.committed_bytes),
            "dropped_packets": int(self.dropped_packets),
            "dropped_bytes": int(self.dropped_bytes),
            "alive": bool(self._thread.is_alive()),
        }

    def _record_persist_ms(self, started: float) -> None:
        elapsed = max(0.0, (time.monotonic() - started) * 1000.0)
        self.persist_attempts += 1
        self.commit_ms_total += elapsed
        if elapsed > self.commit_ms_max:
            self.commit_ms_max = elapsed

    def _record_prepare_ms(self, started: float) -> None:
        elapsed = max(0.0, (time.monotonic() - started) * 1000.0)
        self.prepare_groups += 1
        self.prepare_ms_total += elapsed
        if elapsed > self.prepare_ms_max:
            self.prepare_ms_max = elapsed

    def submit(self, chunk: list[RawPacket]) -> None:
        """Hand a chunk to the writer without ever blocking the reader."""
        if not chunk or self._closed:
            return
        self.submitted_chunks += 1
        try:
            self._queue.put_nowait(chunk)
            return
        except queue.Full:
            pass
        # Backlog budget exhausted: shed the oldest queued chunk and keep the
        # packet reader + telemetry alive instead of freezing the runner.
        try:
            self._queue.get_nowait()
            self._queue.task_done()
            self.shed_chunks += 1
        except queue.Empty:  # pragma: no cover - race with the writer
            pass
        try:
            self._queue.put_nowait(chunk)
        except queue.Full:  # pragma: no cover - extremely unlikely
            self.shed_chunks += 1
        if self.shed_chunks == 1 or self.shed_chunks % 25 == 0:
            logger.warning(
                "live capture write backlog full (task=%s, chunks=%s); shedding oldest chunks while the database is unavailable (total_shed=%s)",
                self.task_id, self._queue.qsize(), self.shed_chunks,
            )

    def finish(self, *, drain_timeout: float | None = None) -> bool:
        """Stop accepting chunks and wait (bounded) for the backlog to commit.

        When the timeout expires the daemon writer keeps draining in the
        background; the caller must not assume the chunks were lost.
        """
        self._closed = True
        timeout = _live_write_drain_seconds() if drain_timeout is None else max(0.0, float(drain_timeout))
        self._thread.join(timeout)
        if self._thread.is_alive():
            logger.warning(
                "live capture writer still draining (task=%s, queued_chunks=%s); it will keep committing in the background",
                self.task_id, self._queue.qsize(),
            )
            return False
        return True

    def _account_unsubmitted_prepared(self, prepared: Any) -> None:
        """Account a prepared group whose submission failed before persistence.

        Its pcap files may already exist and its analysis counters were already
        published, so it cannot vanish from the effective/drop accounting. This
        runs only after the previous future has finished (on failure, no worker
        is alive), and mirrors a non-retryable whole-group rollback.
        """
        items = prepared[0]
        with self._stats_lock:
            self.dropped_chunks += len(items)
            self.dropped_packets += sum(item[2] for item in items)
            self.dropped_bytes += sum(item[3] for item in items)

    def _run(self) -> None:
        try:
            # t72: overlap pure preparation with the durable DB transaction.
            # One persistence worker preserves group commit order. The owner
            # thread never starts preparing a later group before the previous
            # database group has finished, so at most two groups are in flight
            # (one committing, one being prepared). Queue size and shedding are
            # untouched: the existing reader-side admission policy still sees
            # the same bounded queue and sheds its oldest queued chunk on Full.
            persistence = ThreadPoolExecutor(max_workers=1, thread_name_prefix=f"ndr-capture-persist-{self.task_id}")
            pending: Any = None
            try:
                while True:
                    try:
                        chunk = self._queue.get(timeout=0.25)
                    except queue.Empty:
                        if self._closed:
                            break
                        continue
                    group = [chunk]
                    limit = _live_group_chunks()
                    while len(group) < limit:
                        try:
                            group.append(self._queue.get_nowait())
                        except queue.Empty:
                            break
                    prepare_started = time.monotonic()
                    try:
                        prepared = self._prepare_chunks(group)
                    except BaseException:
                        for _ in group:
                            self._queue.task_done()
                        raise
                    self._record_prepare_ms(prepare_started)
                    if prepared is None:
                        for _ in group:
                            self._queue.task_done()
                    else:
                        try:
                            # A failed previous commit is raised here before the
                            # next group is submitted. Its task_done callback has
                            # already released only that group's queue entries.
                            if pending is not None:
                                pending.result()
                            pending = persistence.submit(self._persist_chunks, *prepared)
                            pending.add_done_callback(lambda _future, count=len(group): [self._queue.task_done() for _ in range(count)])
                        except BaseException:
                            # The current group was never submitted to the DB.
                            # Account it here: unlike an ordinary non-lock DB
                            # error (handled inside _persist_chunks), a failed
                            # prior future or submit itself returns control here.
                            self._account_unsubmitted_prepared(prepared)
                            for _ in group:
                                self._queue.task_done()
                            raise
                if pending is not None:
                    pending.result()
            finally:
                persistence.shutdown(wait=True)
        finally:
            with _live_writers_lock:
                if _live_writers.get(self.task_id) is self:
                    _live_writers.pop(self.task_id, None)

    def _prepare_chunks(self, chunks: list[list[RawPacket]]):
        # t24: pure analysis (TLS key lookup + packet parsing) runs before the
        # writer takes its per-task row lock, so progress becomes visible
        # immediately rather than only after the wait.
        # t27: up to _LIVE_GROUP_CHUNKS queued chunks share one transaction and
        # one commit, so one commit (and one fsync) covers the whole group.
        # Per-chunk accounting, event order and drop semantics are unchanged.
        # t72: preparation is side-effect free with respect to the durable DB
        # (the read-only liveness/TLS scope and pcap file writes are unchanged),
        # so the queue owner can run it while the persistence worker commits
        # the preceding group. _write_chunks remains the synchronous entry.
        items: list[tuple[list[RawPacket], Any, int, int]] = []
        _live_analysis_scope.current = _load_live_analysis_scope(self.task_id)
        try:
            for chunk in chunks:
                try:
                    analysis = _pre_analyze_live_chunk(self.task_id, chunk)
                except Exception:  # noqa: BLE001 - mirrors persistence drop semantics
                    with self._stats_lock:
                        self.dropped_chunks += 1
                    logger.exception(
                        "live capture chunk analysis failed (task=%s); dropping %s packets",
                        self.task_id, len(chunk),
                    )
                    continue
                if analysis is None:
                    with self._stats_lock:
                        self.dropped_chunks += 1
                    continue
                chunk_packets = int(analysis.packets_total or 0)
                chunk_bytes = int(analysis.bytes_total or 0)
                # Counted once before any lock wait; retries reuse this result.
                with self._stats_lock:
                    self.analyzed_packets += chunk_packets
                    self.analyzed_bytes += chunk_bytes
                items.append((chunk, analysis, chunk_packets, chunk_bytes))
        finally:
            _live_analysis_scope.current = None
        if not items:
            return None

        # t59: pcap writes used to happen one by one inside the group lock.
        # Prepare all real RawPacket artifacts first: each store_pcap_run still
        # does write+fsync+atomic replace, but independent fsync waits overlap
        # (bounded 8 workers).  Only the DB references happen in the transaction.
        # r19: aggregate all packets of a writer group into one (or a few,
        # when > NDR_CAPTURE_PCAP_MAX_PACKETS) shared PCAP artifacts so a busy
        # mirror does not create tens of thousands of tiny files per day.
        prepared_pcaps: list[Any] = [None] * len(items)
        prepared_flags = [False] * len(items)
        pcap_meta = _live_pcap_task_metadata(self.task_id)
        if pcap_meta is not None:
            real_pcap_indices = [
                i for i, (chunk, _analysis, _packets, _bytes) in enumerate(items)
                if chunk and isinstance(chunk[0], RawPacket)
            ]
            for i in real_pcap_indices:
                prepared_flags[i] = True

            pcap_write_ok = _live_pcap_disk_ok()
            if real_pcap_indices and not pcap_write_ok:
                # Critical disk pressure: skip PCAP artifacts entirely (no file
                # write, no PcapFile row) while flows/alerts still persist.
                for i in real_pcap_indices:
                    prepared_flags[i] = False
                    prepared_pcaps[i] = _NO_PCAP
            elif real_pcap_indices and _live_pcap_aggregate_enabled():
                max_packets = _live_pcap_max_packets()
                segments: list[list[int]] = []
                current: list[int] = []
                current_packets = 0
                for i in real_pcap_indices:
                    chunk_len = len(items[i][0])
                    if current and current_packets + chunk_len > max_packets:
                        segments.append(current)
                        current = []
                        current_packets = 0
                    current.append(i)
                    current_packets += chunk_len
                if current:
                    segments.append(current)

                def build_segment(segment: list[int]) -> dict[str, Any] | None:
                    packets: list[RawPacket] = []
                    for idx in segment:
                        packets.extend(items[idx][0])
                    try:
                        return _build_generated_pcap_artifact(
                            pcap_meta["id"], pcap_meta["name"], pcap_meta["interface"], pcap_meta["created_by"],
                            packets, kind="live", source="live",
                        )
                    except Exception:  # noqa: BLE001 - mirrors old per-chunk pcap failure semantics
                        logger.exception("failed to prepare aggregated pcap for task %s", self.task_id)
                        return None

                if len(segments) == 1:
                    built_segments = [build_segment(segments[0])]
                else:
                    workers = min(4, len(segments))
                    with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="ndr-pcap-prep") as pool:
                        built_segments = list(pool.map(build_segment, segments))
                for seg_no, (segment, artifact) in enumerate(zip(segments, built_segments)):
                    key = f"agg-{seg_no}"
                    if artifact is not None:
                        prepared_pcaps[segment[0]] = _PreparedPcap(key, artifact)
                    for idx in segment[1:]:
                        prepared_pcaps[idx] = _SharedPcapRef(key)
            elif real_pcap_indices:
                def build_pcap_artifact(item_index: int) -> dict[str, Any] | None:
                    try:
                        return _build_generated_pcap_artifact(
                            pcap_meta["id"], pcap_meta["name"], pcap_meta["interface"], pcap_meta["created_by"],
                            items[item_index][0], kind="live", source="live",
                        )
                    except Exception:  # noqa: BLE001 - mirrors old per-chunk pcap failure semantics
                        logger.exception("failed to prepare pcap for task %s", self.task_id)
                        return None

                workers = min(8, len(real_pcap_indices))
                if workers == 1:
                    prepared_pcaps[real_pcap_indices[0]] = build_pcap_artifact(real_pcap_indices[0])
                else:
                    with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="ndr-pcap-prep") as pool:
                        built = list(pool.map(build_pcap_artifact, real_pcap_indices))
                    for i, artifact in zip(real_pcap_indices, built):
                        prepared_pcaps[i] = artifact

        return items, prepared_flags, prepared_pcaps

    def _write_chunks(self, chunks: list[list[RawPacket]]) -> None:
        """Synchronously prepare and durably persist one group (t27 API)."""
        prepared = self._prepare_chunks(chunks)
        if prepared is not None:
            self._persist_chunks(*prepared)

    def _persist_chunks(self, items: list[tuple[list[RawPacket], Any, int, int]],
                        prepared_flags: list[bool], prepared_pcaps: list[dict[str, Any] | None]) -> None:
        """Durably persist a prepared group. The DB transaction ends before return."""
        persist_started = time.monotonic()
        attempt = 0
        while True:
            committed = 0
            committed_packets = 0
            committed_bytes = 0
            committed_flows = 0
            dropped_now = 0
            dropped_packets_now = 0
            dropped_bytes_now = 0
            try:
                with session_scope() as db:
                    # t31: lock this task row before persisting the group.
                    # PostgreSQL writers are MVCC (no database-wide write lock),
                    # so only per-task ordering needs the row lock; a lock wait
                    # or deadlock surfaces as a retryable SQLSTATE and the group
                    # is retried with its analysis reused.
                    lock_started = time.monotonic()
                    _lock_capture_task_row(db, self.task_id)
                    self.lock_ms_total += max(0.0, (time.monotonic() - lock_started) * 1000.0)
                    task = db.get(CaptureTask, self.task_id)
                    if task is None:
                        # The row existed for the read-only pre-analysis but was
                        # deleted before we acquired the writer slot.  Do not
                        # expose analyzed progress for a task that no longer
                        # exists; this matches the old missing-row accounting
                        # (dropped_chunks only, no dropped_packets).
                        total_packets = sum(item[2] for item in items)
                        total_bytes = sum(item[3] for item in items)
                        with self._stats_lock:
                            self.analyzed_packets = max(0, self.analyzed_packets - total_packets)
                            self.analyzed_bytes = max(0, self.analyzed_bytes - total_bytes)
                            self.dropped_chunks += len(items)
                        self._record_persist_ms(persist_started)
                        return
                    # t31: reserve one contiguous id range for the whole group
                    # from the flows sequence (one round trip).  Explicit ids
                    # keep the per-chunk max(id) read away; nextval already
                    # advanced the sequence, so a chunk that falls back to the
                    # legacy per-flow path cannot collide with the reservation.
                    total_reserved = sum(
                        len(getattr(analysis, "flows", ()) or ())
                        for _chunk, analysis, _packets, _bytes in items
                    )
                    if total_reserved:
                        flow_cursor = int(
                            db.execute(
                                text(
                                    "SELECT nextval(pg_get_serial_sequence('flows', 'id')) "
                                    "FROM generate_series(1, :n)"
                                ),
                                {"n": int(total_reserved)},
                            ).scalars().first()
                            or 1
                        )
                    else:
                        flow_cursor = 1
                    process_started = time.monotonic()
                    resolved_pcaps: dict[str, int | None] = {}
                    for item_index, (chunk, analysis, chunk_packets, chunk_bytes) in enumerate(items):
                        chunk_first_flow_id = flow_cursor
                        flow_cursor += len(getattr(analysis, "flows", ()) or ())
                        pcap_entry = prepared_pcaps[item_index]
                        if isinstance(pcap_entry, _NoPcapArtifact):
                            pcap_prepared_arg = False
                            pcap_artifact_arg = None
                            pcap_source_arg = None
                        elif isinstance(pcap_entry, _SharedPcapRef):
                            pcap_prepared_arg = True
                            pcap_artifact_arg = None
                            pcap_file_id_arg = resolved_pcaps.get(pcap_entry.key)
                            pcap_source_arg = "live"
                        elif isinstance(pcap_entry, _PreparedPcap):
                            pcap_prepared_arg = True
                            pcap_artifact_arg = pcap_entry.artifact
                            pcap_file_id_arg = None
                            pcap_source_arg = "live"
                        else:
                            pcap_prepared_arg = prepared_flags[item_index]
                            pcap_artifact_arg = pcap_entry
                            pcap_file_id_arg = None
                            pcap_source_arg = "live"
                        # t27: events are deferred on the session until its commit.
                        # A savepoint rollback fires after_rollback, which drops the
                        # whole pending list - including events queued by earlier
                        # chunks in this group that will still commit.  Snapshot the
                        # list and restore it if this chunk fails, so only the failed
                        # chunk's events are discarded.
                        pending_before = list(db.info.get(PENDING_EVENTS_KEY, ()))
                        try:
                            # No chunk savepoint here: persist_analysis_bulk opens
                            # its own (and the legacy per-flow fallback opens one per
                            # row), so a chunk still rolls back atomically.  The
                            # second SAVEPOINT/RELEASE pair cost about 1.2 ms per
                            # chunk in compiled-statement overhead.
                            if pcap_file_id_arg is not None:
                                # Reuse the aggregated PCAP row recorded by the segment owner.
                                chunk_result = _process_task(
                                    db, task, packets=chunk, finalize=False, rebase=False,
                                    pcap_source=pcap_source_arg, pcap_kind="live",
                                    analysis=analysis, commit=False,
                                    first_flow_id=chunk_first_flow_id,
                                    counters=False,
                                    pcap_prepared=True,
                                    pcap_artifact=None,
                                    pcap_file_id=pcap_file_id_arg,
                                )
                            else:
                                chunk_result = _process_task(
                                    db, task, packets=chunk, finalize=False, rebase=False,
                                    pcap_source=pcap_source_arg, pcap_kind="live",
                                    analysis=analysis, commit=False,
                                    first_flow_id=chunk_first_flow_id,
                                    counters=False,
                                    pcap_prepared=pcap_prepared_arg,
                                    pcap_artifact=pcap_artifact_arg,
                                )
                            if isinstance(pcap_entry, _PreparedPcap) and isinstance(chunk_result, dict):
                                pcap_id = chunk_result.get("pcap_file_id")
                                resolved_pcaps[pcap_entry.key] = int(pcap_id) if pcap_id is not None else None
                            committed += 1
                            committed_packets += chunk_packets
                            committed_bytes += chunk_bytes
                            if isinstance(chunk_result, dict):
                                committed_flows += int(chunk_result.get("flows") or 0)
                        except Exception as exc:  # noqa: BLE001
                            if is_locked_error(exc):
                                raise
                            db.info[PENDING_EVENTS_KEY] = pending_before
                            # One bad chunk must not lose the rest of the group;
                            # its savepoint is rolled back and it is counted as a
                            # drop once the group commits.
                            dropped_now += 1
                            dropped_packets_now += chunk_packets
                            dropped_bytes_now += chunk_bytes
                            logger.exception(
                                "live capture flush failed (task=%s); dropping %s packets",
                                self.task_id, len(chunk),
                            )
                    self.process_ms_total += max(0.0, (time.monotonic() - process_started) * 1000.0)
                    # t27: one counter UPDATE and one status event per group
                    # instead of per chunk; the in-memory task row is kept in
                    # sync so the payload carries the post-group numbers.
                    if committed_packets or committed_bytes or committed_flows:
                        db.execute(
                            update(CaptureTask)
                            .where(CaptureTask.id == task.id)
                            .values(
                                packets_captured=func.coalesce(CaptureTask.packets_captured, 0) + committed_packets,
                                bytes_captured=func.coalesce(CaptureTask.bytes_captured, 0) + committed_bytes,
                                flows_parsed=func.coalesce(CaptureTask.flows_parsed, 0) + committed_flows,
                            )
                            .execution_options(synchronize_session=False)
                        )
                        set_committed_value(task, "packets_captured", int(task.packets_captured or 0) + committed_packets)
                        set_committed_value(task, "bytes_captured", int(task.bytes_captured or 0) + committed_bytes)
                        set_committed_value(task, "flows_parsed", int(task.flows_parsed or 0) + committed_flows)
                        _emit_status(db, task)
                    commit_started = time.monotonic()
                    db.commit()
                    self.commit_only_ms_total += max(0.0, (time.monotonic() - commit_started) * 1000.0)
                # Applied only after the group commit succeeded; a lock retry
                # discards these local counters because the transaction rolled
                # back and nothing in it persisted.
                self.committed_chunks += committed
                self.committed_packets += committed_packets
                self.committed_bytes += committed_bytes
                self.committed_flows_total += committed_flows
                if committed:
                    self.groups_committed += 1
                    self.group_chunks_total += committed
                with self._stats_lock:
                    self.dropped_chunks += dropped_now
                self.dropped_packets += dropped_packets_now
                self.dropped_bytes += dropped_bytes_now
                self._record_persist_ms(persist_started)
                return
            except Exception as exc:  # noqa: BLE001
                if not is_locked_error(exc):
                    # The whole group transaction rolled back: no chunk in it
                    # persisted, so every analysed chunk is a drop.
                    total_packets = sum(item[2] for item in items)
                    total_bytes = sum(item[3] for item in items)
                    with self._stats_lock:
                        self.dropped_chunks += len(items)
                    self.dropped_packets += total_packets
                    self.dropped_bytes += total_bytes
                    self._record_persist_ms(persist_started)
                    logger.exception(
                        "live capture flush failed (task=%s); dropping %s chunks / %s packets",
                        self.task_id, len(items), total_packets,
                    )
                    return
                # Transient lock/serialization error: never drop the chunk; back off and retry
                # until the commit succeeds (or the task row disappears).
                attempt += 1
                self.lock_retries += 1
                delay = min(_LIVE_WRITE_BACKOFF_MAX, _LIVE_WRITE_BACKOFF_BASE * (2 ** min(attempt - 1, 4)))
                if attempt == 1 or attempt % 10 == 0:
                    logger.warning(
                        "live capture writer hit database lock; retrying in background (task=%s, attempt=%s, queued_chunks=%s)",
                        self.task_id, attempt, self._queue.qsize(),
                    )
                time.sleep(delay)


def _run_live(task_id: int, handle: _Runner) -> None:
    """Linux AF_PACKET live capture runner. Only reachable when raw capture is available."""
    def _load_task_config():
        with session_scope() as db:
            task = db.get(CaptureTask, task_id)
            if task is None or task.mode != "live":
                return None
            return {
                "interface": task.interface,
                "bpf_filter": task.bpf_filter,
                "packet_limit": task.packet_limit,
                "duration": task.duration_seconds or 0,
                "snaplen": _task_snaplen(),
            }

    try:
        task_cfg = _retry_on_lock(_load_task_config, label="live capture start")
        if task_cfg is None:
            return
        interface = task_cfg["interface"]
        bpf_filter = task_cfg["bpf_filter"]
        packet_limit = task_cfg["packet_limit"]
        duration = task_cfg["duration"]
        snaplen = task_cfg["snaplen"]
        if not interface:
            raise AppError(409, "CAPTURE_INTERFACE_UNAVAILABLE", "实时任务缺少采集网卡")
        _live_register(task_id, interface)
        predicate = bpf.compile_bpf(bpf_filter) if bpf_filter else None
        budget = float(duration) if duration and duration > 0 else None
        deadline_mono = (time.monotonic() + budget) if budget else None
        buffer: list[RawPacket] = []
        last_flush = time.monotonic()
        # t18: DB persistence runs on its own thread; the packet loop below
        # only records telemetry and enqueues chunks, so lock contention can
        # no longer stall packet intake / make capture_health report stale.
        writer = _LiveChunkWriter(task_id)
        writer.start()

        def flush() -> None:
            nonlocal buffer, last_flush
            last_flush = time.monotonic()
            chunk = buffer
            buffer = []
            if not chunk:
                return
            if predicate is not None:
                chunk = _apply_filters(chunk, bpf_filter)
            if not chunk:
                return
            # r15 admission pacing: when persistence is slower than raw packet
            # arrival (as on the real host mirror), pause reading instead of
            # filling the bounded writer queue into the counted shed path.
            # Kernel socket drops absorb excess frames; accepted chunks are
            # still persisted in full and writer shed/dropped stay zero.
            ratio = _live_backpressure_ratio()
            if ratio > 0.0:
                capacity = writer.queue_capacity()
                high_water = max(1, int(capacity * ratio))
                low_water = max(0, high_water - max(1, capacity // 8))
                if writer.queue_depth() >= high_water:
                    wait_started = time.monotonic()
                    while (
                        not handle.stop_event.is_set()
                        and writer.queue_depth() > low_water
                        and (time.monotonic() - wait_started) < 15.0
                    ):
                        time.sleep(0.05)
            writer.submit(chunk)

        def finalize_status() -> None:
            with session_scope() as db:
                task = db.get(CaptureTask, task_id)
                if task is None:
                    return
                if task.status == "stopped" or handle.stop_event.is_set():
                    if task.status != "stopped":
                        task.status = "stopped"
                    task.stopped_at = task.stopped_at or utcnow()
                elif task.status == "running":
                    task.status = "completed"
                    task.stopped_at = utcnow()
                _emit_status(db, task)
                db.commit()

        def budget_exhausted() -> bool:
            if deadline_mono is not None and time.monotonic() >= deadline_mono:
                return True
            return False

        chunk_packets = _live_chunk_packets()
        try:
            try:
                for raw in live_capture.iter_live_packets(
                    interface,
                    stop_event=handle.stop_event,
                    pause_event=handle.pause_event,
                    bpf=predicate,
                    deadline_monotonic=deadline_mono,
                    packet_limit=(int(packet_limit) if packet_limit and packet_limit > 0 else None),
                    snaplen=snaplen or 0,
                    promiscuous=True,
                ):
                    if raw is not None:
                        buffer.append(raw)
                        _live_record(task_id, raw)
                    if handle.stop_event.is_set():
                        break
                    if len(buffer) >= chunk_packets or (time.monotonic() - last_flush) >= _LIVE_FLUSH_SECONDS:
                        flush()
                    if budget_exhausted():
                        break
            except live_capture.LiveCaptureError as exc:
                flush()
                writer.finish()
                _fail_task(task_id, str(exc))
                return
            except PermissionError as exc:
                flush()
                writer.finish()
                _fail_task(task_id, f"无权限进行原始套接字抓包: {exc}")
                return
            except OSError as exc:
                flush()
                writer.finish()
                _fail_task(task_id, f"实时抓包失败: {exc}")
                return
            flush()
            writer.finish()
            _retry_on_lock(finalize_status, label="live capture final status")
        finally:
            if not writer.closed:
                try:
                    writer.finish()
                except Exception:  # pragma: no cover - defensive
                    logger.exception("failed to drain live capture writer (task=%s)", task_id)
    except AppError as exc:
        _fail_task(task_id, exc.message)
    except Exception as exc:  # pragma: no cover - defensive
        logger.exception("live capture runner crashed (task=%s)", task_id)
        _fail_task(task_id, str(exc))


def pause_task(db: Session, task: CaptureTask, *, user: Any = None) -> CaptureTask:
    if task.status != "running":
        raise ConflictError(f"只有运行中的任务可以暂停（当前状态: {task.status}）")
    task.status = "paused"
    # A manually paused task is never auto-resumed after a service restart.
    task.restart_policy = "none"
    handle = _get_runner(task.id)
    if handle is not None:
        handle.pause_event.set()
    _emit_status(db, task)
    db.commit()
    db.refresh(task)
    return task


def resume_task(db: Session, task: CaptureTask, *, user: Any = None) -> CaptureTask:
    if task.status != "paused":
        raise ConflictError(f"只有已暂停的任务可以恢复（当前状态: {task.status}）")
    task.status = "running"
    task.restart_policy = "on_boot"
    handle = _get_runner(task.id)
    if handle is not None:
        handle.pause_event.clear()
    _emit_status(db, task)
    db.commit()
    db.refresh(task)
    return task


def stop_task(db: Session, task: CaptureTask, *, user: Any = None) -> CaptureTask:
    if task.status not in BUSY_DELETE_STATUSES:
        raise ConflictError(f"任务当前状态为 {task.status}，无需停止")
    task.status = "stopped"
    task.restart_policy = "none"
    task.stopped_at = utcnow()
    handle = _get_runner(task.id)
    if handle is not None:
        handle.stop_event.set()
        handle.pause_event.clear()
    _emit_status(db, task)
    db.commit()
    db.refresh(task)
    return task


def delete_task(db: Session, task: CaptureTask, *, user: Any = None) -> None:
    if task.status in BUSY_DELETE_STATUSES:
        raise ConflictError(f"任务当前状态为 {task.status}，请先停止后再删除")
    handle = _get_runner(task.id)
    if handle is not None:
        handle.stop_event.set()
    _live_unregister(task.id)
    db.execute(update(PcapFile).where(PcapFile.capture_task_id == task.id).values(capture_task_id=None))
    db.execute(update(Flow).where(Flow.capture_task_id == task.id).values(capture_task_id=None))
    db.delete(task)
    db.commit()


def batch_delete_tasks(db: Session, task_ids: list[int], *, user: Any = None) -> dict[str, Any]:
    """Delete multiple capture tasks in one transaction; busy tasks are skipped with reasons."""
    ids: list[int] = []
    for raw in task_ids:
        try:
            value = int(raw)
        except (TypeError, ValueError):
            continue
        if value > 0 and value not in ids:
            ids.append(value)
    if not ids:
        raise ValidationAppError("ids 不能为空", details=[{"field": "ids", "message": "至少包含一项"}])
    found = {t.id: t for t in db.scalars(select(CaptureTask).where(CaptureTask.id.in_(ids))).all()}
    deleted_ids: list[int] = []
    missing_ids: list[int] = []
    skipped: list[dict[str, Any]] = []
    for task_id in ids:
        task = found.get(task_id)
        if task is None:
            missing_ids.append(task_id)
            continue
        if task.status in BUSY_DELETE_STATUSES:
            skipped.append({"id": task_id, "reason": f"任务当前状态为 {task.status}，请先停止后再删除"})
            continue
        handle = _get_runner(task.id)
        if handle is not None:
            handle.stop_event.set()
        _live_unregister(task.id)
        db.execute(update(PcapFile).where(PcapFile.capture_task_id == task.id).values(capture_task_id=None))
        db.execute(update(Flow).where(Flow.capture_task_id == task.id).values(capture_task_id=None))
        db.delete(task)
        deleted_ids.append(task_id)
    db.flush()
    write_audit(
        db,
        action="capture.task.batch_delete",
        resource_type="capture_task",
        resource_id=None,
        detail={"deleted": len(deleted_ids), "deleted_ids": deleted_ids[:100], "missing_ids": missing_ids[:100], "skipped": skipped[:50]},
    )
    db.commit()
    return {"deleted": len(deleted_ids), "deleted_ids": deleted_ids, "missing_ids": missing_ids, "skipped": skipped}


def update_task(db: Session, task: CaptureTask, data: Any, *, user: Any = None) -> CaptureTask:
    """Partial task update (E-02). While running/paused only restart_policy is editable."""
    fields = set(getattr(data, "model_fields_set", None) or set())
    if not fields:
        for key in ("name", "interface", "bpf_filter", "packet_limit", "duration_seconds", "config", "restart_policy"):
            if getattr(data, key, None) is not None:
                fields.add(key)
    active = task.status in ACTIVE_STATUSES
    if active and (fields - {"restart_policy"}):
        raise ConflictError("运行或暂停中的任务只能修改 restart_policy，请先停止任务")
    if "restart_policy" in fields:
        rp = getattr(data, "restart_policy", None)
        if rp not in ("none", "on_boot"):
            raise ValidationAppError(
                "restart_policy 必须是 none 或 on_boot",
                details=[{"field": "restart_policy", "message": "restart_policy 必须是 none 或 on_boot"}],
            )
        task.restart_policy = rp
    if "name" in fields:
        raw_name = getattr(data, "name", None)
        name = (raw_name or "").strip() if isinstance(raw_name, str) else ""
        if not name:
            raise ValidationAppError("任务名称不能为空", details=[{"field": "name", "message": "名称不能为空"}])
        task.name = name[:128]
    if "interface" in fields:
        iface = getattr(data, "interface", None)
        iface = (iface.strip() or None) if isinstance(iface, str) else iface
        if task.mode == "live" and iface:
            try:
                listing = interfaces.list_interfaces(db)
                names = {item.get("name") for item in listing.get("items", [])}
            except Exception:
                names = set()
            if names and iface not in names:
                raise ValidationAppError(
                    f"网卡接口不存在: {iface}",
                    details=[{"field": "interface", "message": f"网卡接口不存在: {iface}"}],
                )
        task.interface = iface
    if "bpf_filter" in fields:
        bpf_filter = getattr(data, "bpf_filter", None)
        bpf_filter = (bpf_filter.strip() or None) if isinstance(bpf_filter, str) else bpf_filter
        if bpf_filter:
            try:
                bpf.compile_bpf(bpf_filter)
            except bpf.BPFError as exc:
                raise ValidationAppError(
                    f"BPF 过滤表达式无效: {exc}", details=[{"field": "bpf_filter", "message": str(exc)}]
                )
        task.bpf_filter = bpf_filter
    if "packet_limit" in fields:
        task.packet_limit = getattr(data, "packet_limit", None)
    if "duration_seconds" in fields:
        task.duration_seconds = getattr(data, "duration_seconds", None)
    if "config" in fields:
        cfg = getattr(data, "config", None)
        if not isinstance(cfg, dict):
            raise ValidationAppError("config 必须是对象", details=[{"field": "config", "message": "config 必须是对象"}])
        task.config = dict(cfg)
    db.add(task)
    db.flush()
    return task


# ---------------------------------------------------------------------------
# PCAP upload / download / slicing
# ---------------------------------------------------------------------------
def _max_upload_bytes(db: Session) -> int:
    try:
        mb = int(get_setting(db, "capture.max_upload_mb", 200) or 200)
    except Exception:
        mb = 200
    return max(1, mb) * 1024 * 1024


def ingest_pcap_upload(
    db: Session,
    *,
    filename: str,
    data: bytes,
    description: str | None = None,
    interface: str | None = None,
    user: Any = None,
) -> tuple[PcapFile, bool]:
    """Validate, dedupe and store an uploaded PCAP; returns (record, duplicate)."""
    limit = _max_upload_bytes(db)
    if len(data) > limit:
        raise AppError(
            413, "PAYLOAD_TOO_LARGE",
            f"PCAP 文件大小 {len(data)} 字节超过上传限制 {limit // (1024 * 1024)} MB",
            details={"max_upload_mb": limit // (1024 * 1024), "size_bytes": len(data)},
        )
    if not data:
        raise ValidationAppError("上传的 PCAP 文件为空", details=[{"field": "file", "message": "文件为空"}])
    try:
        summary = pcap_io.validate_pcap(data)
    except pcap_io.PcapError as exc:
        raise ValidationAppError(f"PCAP 文件格式无效: {exc}", details=[{"field": "file", "message": str(exc)}])
    clean_name = Path(str(filename or "upload.pcap").replace("\\", "/")).name.strip() or "upload.pcap"
    clean_name = clean_name[:255]
    digest = storage.sha256_hex(data)
    existing = db.scalars(select(PcapFile).where(PcapFile.sha256 == digest).order_by(PcapFile.id)).first()
    if existing is not None:
        if not storage.stored_file_exists(existing.storage_path):
            try:
                rel, _ = storage.store_pcap_upload(data, clean_name)
            except Exception as exc:
                raise ValidationAppError(f"PCAP 文件保存失败: {exc}")
            existing.storage_path = rel
            db.commit()
            db.refresh(existing)
        return existing, True
    try:
        rel, sha = storage.store_pcap_upload(data, clean_name)
    except Exception as exc:
        raise ValidationAppError(f"PCAP 文件保存失败: {exc}")
    pf = PcapFile(
        filename=clean_name,
        storage_path=rel,
        size_bytes=len(data),
        sha256=sha,
        packet_count=summary.packet_count,
        start_time=ensure_utc(summary.start_time) if summary.start_time else None,
        end_time=ensure_utc(summary.end_time) if summary.end_time else None,
        capture_task_id=None,
        source="upload",
        interface=interface or None,
        link_type=summary.link_type or 1,
        description=description or None,
        created_by=getattr(user, "id", None) if user is not None else None,
    )
    db.add(pf)
    db.commit()
    db.refresh(pf)
    return pf, False


def get_pcap(db: Session, pcap_id: int) -> PcapFile:
    pf = db.get(PcapFile, pcap_id)
    if pf is None:
        raise NotFoundError("PCAP 文件记录不存在")
    return pf


def pcap_references(db: Session, pcap_id: int) -> list[dict[str, Any]]:
    refs: list[dict[str, Any]] = []
    alerts = db.scalars(select(Alert).where(Alert.pcap_file_id == pcap_id)).all()
    for a in alerts:
        refs.append({"type": "alert", "id": a.id, "label": a.title or a.alert_uid})
    nodes = db.scalars(
        select(AttackChainNode).where(AttackChainNode.ref_type == "pcap", AttackChainNode.ref_id == str(pcap_id))
    ).all()
    for n in nodes:
        refs.append({"type": "attack_chain_node", "id": n.id, "chain_id": n.chain_id, "label": n.label})
    return refs


def delete_pcap(db: Session, pcap: PcapFile, *, user: Any = None) -> None:
    refs = pcap_references(db, pcap.id)
    if refs:
        raise ConflictError(
            "PCAP 文件仍被告警/攻击链证据引用，无法删除",
            details={"references": refs},
        )
    storage_path = pcap.storage_path
    db.delete(pcap)
    db.flush()
    remaining = db.scalar(
        select(func.count()).select_from(PcapFile).where(PcapFile.storage_path == storage_path)
    )
    db.commit()
    if not remaining:
        try:
            storage.delete_stored_file(storage_path)
        except Exception:
            logger.exception("failed to delete stored pcap %s", storage_path)


def batch_delete_pcaps(db: Session, pcap_ids: list[int], *, user: Any = None) -> dict[str, Any]:
    """Delete multiple PCAP files in one transaction; referenced files are skipped with reasons."""
    ids: list[int] = []
    for raw in pcap_ids:
        try:
            value = int(raw)
        except (TypeError, ValueError):
            continue
        if value > 0 and value not in ids:
            ids.append(value)
    if not ids:
        raise ValidationAppError("ids 不能为空", details=[{"field": "ids", "message": "至少包含一项"}])
    found = {p.id: p for p in db.scalars(select(PcapFile).where(PcapFile.id.in_(ids))).all()}
    deleted_ids: list[int] = []
    missing_ids: list[int] = []
    skipped: list[dict[str, Any]] = []
    stale_paths: list[str] = []
    for pcap_id in ids:
        pf = found.get(pcap_id)
        if pf is None:
            missing_ids.append(pcap_id)
            continue
        refs = pcap_references(db, pf.id)
        if refs:
            skipped.append({"id": pcap_id, "reason": "PCAP 文件仍被告警/攻击链证据引用，无法删除"})
            continue
        stale_paths.append(pf.storage_path)
        db.delete(pf)
        deleted_ids.append(pcap_id)
    db.flush()
    remaining_paths: set[str] = set()
    if stale_paths:
        remaining_paths = set(
            db.scalars(select(PcapFile.storage_path).where(PcapFile.storage_path.in_(list(set(stale_paths))))).all()
        )
    write_audit(
        db,
        action="capture.pcap.batch_delete",
        resource_type="pcap_file",
        resource_id=None,
        detail={"deleted": len(deleted_ids), "deleted_ids": deleted_ids[:100], "missing_ids": missing_ids[:100], "skipped": skipped[:50]},
    )
    db.commit()
    for path in dict.fromkeys(p for p in stale_paths if p and p not in remaining_paths):
        try:
            storage.delete_stored_file(path)
        except Exception:
            logger.exception("failed to delete stored pcap %s", path)
    return {"deleted": len(deleted_ids), "deleted_ids": deleted_ids, "missing_ids": missing_ids, "skipped": skipped}


def _flow_raw_packets(db: Session, flow: Flow) -> tuple[PcapFile | None, list[RawPacket]]:
    pcap: PcapFile | None = None
    if flow.pcap_file_id:
        pcap = db.get(PcapFile, flow.pcap_file_id)
    if pcap is None:
        raise AppError(409, "PCAP_UNAVAILABLE", "该会话没有可用的原始 PCAP 数据", details={"reason": "no pcap_file_id"})
    try:
        data = storage.read_stored_bytes(pcap.storage_path)
    except Exception as exc:
        raise AppError(409, "PCAP_UNAVAILABLE", "原始 PCAP 文件不存在或已被清理", details={"reason": str(exc)})
    try:
        packets = pcap_io.read_pcap_bytes(data)
    except pcap_io.PcapError as exc:
        raise AppError(409, "PCAP_UNAVAILABLE", f"原始 PCAP 文件无法解析: {exc}", details={"reason": str(exc)})
    return pcap, packets


def slice_flow_pcap(db: Session, flow: Flow, *, user: Any = None, limit: int | None = None) -> PcapFile:
    """Create (and persist) a PCAP slice containing only the flow's packets."""
    source, raw = _flow_raw_packets(db, flow)
    picked: list[RawPacket] = []
    if flow.flow_key:
        picked = storage.slice_by_flow(raw, flow.flow_key, limit=limit)
    if not picked:
        picked = storage.slice_by_alert(
            raw,
            src_ip=flow.src_ip, dst_ip=flow.dst_ip, src_port=flow.src_port, dst_port=flow.dst_port,
            start_time=flow.start_time, end_time=flow.end_time, window_seconds=30.0, limit=limit,
        )
    if not picked:
        raise AppError(
            409, "PCAP_UNAVAILABLE", "在原始 PCAP 中未找到该会话的数据包",
            details={"reason": "no matching packets", "flow_id": flow.id},
        )
    link_type = picked[0].link_type or (source.link_type if source is not None else 1)
    data = pcap_io.build_pcap_bytes(picked, link_type=link_type)
    rel, digest, size = storage.store_pcap_slice(data, label=f"flow{flow.id}")
    stamps = [ensure_utc(p.ts) for p in picked]
    pf = PcapFile(
        filename=f"flow-{flow.id}-{digest[:8]}.pcap",
        storage_path=rel,
        size_bytes=size,
        sha256=digest,
        packet_count=len(picked),
        start_time=min(stamps),
        end_time=max(stamps),
        capture_task_id=flow.capture_task_id,
        source="slice",
        interface=None,
        link_type=link_type,
        related_flow_id=flow.id,
        description=f"会话切片: {flow.flow_key or flow.id}",
        created_by=getattr(user, "id", None) if user is not None else None,
    )
    db.add(pf)
    db.commit()
    db.refresh(pf)
    return pf


def slice_alert_pcap(
    db: Session,
    alert: Any,
    *,
    user: Any = None,
    window_seconds: float = 120.0,
    limit: int | None = None,
) -> PcapFile:
    """Extract a PCAP evidence slice for an alert. Reusable by search/incident domains."""
    source: PcapFile | None = None
    if getattr(alert, "pcap_file_id", None):
        source = db.get(PcapFile, alert.pcap_file_id)
    flow: Flow | None = None
    if getattr(alert, "flow_id", None):
        flow = db.get(Flow, alert.flow_id)
    if source is None and flow is not None and flow.pcap_file_id:
        source = db.get(PcapFile, flow.pcap_file_id)
    if source is None and flow is not None:
        try:
            source, _ = _flow_raw_packets(db, flow)
        except AppError:
            source = None
    if source is None:
        when = getattr(alert, "last_seen", None) or getattr(alert, "first_seen", None) or getattr(alert, "created_at", None)
        if when is not None:
            when = ensure_utc(when)
            source = db.scalars(
                select(PcapFile)
                .where(PcapFile.created_at >= when - timedelta(days=1), PcapFile.created_at <= when + timedelta(days=1))
                .order_by(PcapFile.created_at.desc())
            ).first()
    if source is None:
        raise AppError(409, "PCAP_UNAVAILABLE", "未找到与该告警关联的 PCAP 数据", details={"reason": "no pcap available", "alert_id": getattr(alert, "id", None)})
    try:
        raw = pcap_io.read_pcap_bytes(storage.read_stored_bytes(source.storage_path))
    except Exception as exc:
        raise AppError(409, "PCAP_UNAVAILABLE", "原始 PCAP 文件不存在或已损坏", details={"reason": str(exc)})
    picked = storage.slice_by_alert(
        raw,
        flow_key=flow.flow_key if flow is not None else None,
        src_ip=getattr(alert, "src_ip", None),
        dst_ip=getattr(alert, "dst_ip", None),
        src_port=getattr(alert, "src_port", None),
        dst_port=getattr(alert, "dst_port", None),
        start_time=getattr(alert, "first_seen", None) or getattr(alert, "created_at", None),
        end_time=getattr(alert, "last_seen", None) or getattr(alert, "created_at", None),
        window_seconds=window_seconds,
        limit=limit,
    )
    if not picked:
        raise AppError(409, "PCAP_UNAVAILABLE", "在 PCAP 中未匹配到告警相关的数据包", details={"reason": "no matching packets", "alert_id": getattr(alert, "id", None)})
    link_type = picked[0].link_type or source.link_type or 1
    data = pcap_io.build_pcap_bytes(picked, link_type=link_type)
    alert_id = getattr(alert, "id", None)
    rel, digest, size = storage.store_pcap_slice(data, label=f"alert{alert_id}")
    stamps = [ensure_utc(p.ts) for p in picked]
    pf = PcapFile(
        filename=f"alert-{alert_id}-{digest[:8]}.pcap",
        storage_path=rel,
        size_bytes=size,
        sha256=digest,
        packet_count=len(picked),
        start_time=min(stamps),
        end_time=max(stamps),
        capture_task_id=(flow.capture_task_id if flow is not None else None),
        source="slice",
        interface=None,
        link_type=link_type,
        related_flow_id=getattr(alert, "flow_id", None),
        related_alert_id=alert_id,
        related_incident_id=getattr(alert, "incident_id", None),
        probe_id=getattr(alert, "probe_id", None),
        description=f"告警证据切片: {getattr(alert, 'title', None) or alert_id}",
        created_by=getattr(user, "id", None) if user is not None else None,
    )
    db.add(pf)
    db.commit()
    db.refresh(pf)
    return pf


# ---------------------------------------------------------------------------
# statistics / maintenance
# ---------------------------------------------------------------------------
def _health_task_row(task: CaptureTask) -> dict[str, Any]:
    counters = live_counter_overlay(task.id, int(task.packets_captured or 0), int(task.bytes_captured or 0))
    row = {
        "id": task.id,
        "name": task.name,
        "mode": task.mode,
        "status": task.status,
        "interface": task.interface,
        "is_simulated": bool(task.is_simulated),
        "restart_policy": task.restart_policy or "none",
        "started_at": _iso(task.started_at),
        "stopped_at": _iso(task.stopped_at),
        "packets_captured": counters["packets_captured"],
        "bytes_captured": counters["bytes_captured"],
    }
    writer = live_writer_snapshot(task.id)
    if writer is not None:
        row["writer"] = writer
    return row


def capture_health(db: Session | None = None) -> dict[str, Any]:
    """Truthful capture health snapshot used by /health (E-02).

    ``raw_capture`` / ``simulated`` express CAPABILITY (AF_PACKET usable and not
    in demo mode); whether packets are actually arriving is expressed by
    ``status``/``ready``/``receiving``/``recent_packets``/``degraded_reasons``.
    Never raises: every failure degrades into a structured reason code.
    """
    now = utcnow()
    reasons: list[str] = []

    def add_reason(code: str | None) -> None:
        if code and code not in reasons:
            reasons.append(code)

    try:
        capability = interfaces.probe_capture_capability()
    except Exception as exc:  # pragma: no cover - defensive
        logger.warning("capture capability probe failed: %s", exc)
        try:
            platform_name = interfaces.current_platform()
        except Exception:
            platform_name = "other"
        capability = {
            "available": False,
            "reason": "raw_socket_unavailable",
            "platform": platform_name,
            "note": f"AF_PACKET 能力探测失败: {exc}",
        }
    cap_available = bool(capability.get("available"))
    demo_mode = bool(getattr(settings, "demo_mode", False))
    raw_capture = bool(cap_available and not demo_mode)
    if not cap_available:
        add_reason(capability.get("reason") or "raw_socket_unavailable")
    if demo_mode:
        add_reason("demo_mode")

    rows: list[dict[str, Any]] = []
    query_error: str | None = None
    try:
        if db is not None:
            orm_rows = db.scalars(select(CaptureTask).order_by(CaptureTask.id.desc())).all()
            rows = [_health_task_row(t) for t in orm_rows]
        else:
            with session_scope() as sess:
                orm_rows = sess.scalars(select(CaptureTask).order_by(CaptureTask.id.desc())).all()
                rows = [_health_task_row(t) for t in orm_rows]
    except Exception as exc:
        logger.warning("capture health task query failed: %s", exc)
        query_error = str(exc)
        rows = []

    running_total = sum(1 for r in rows if r["status"] == "running")
    running_live = [r for r in rows if r["status"] == "running" and r["mode"] == "live"]
    latest_live = next((r for r in rows if r["mode"] == "live"), None)

    live_tasks: list[dict[str, Any]] = []
    for r in running_live:
        snap = _live_snapshot(r["id"])
        runner_alive = _runner_alive(r["id"])
        recent_packets = int(snap["recent_packets"]) if snap else 0
        recent_bytes = int(snap["recent_bytes"]) if snap else 0
        last_packet_at = snap.get("last_packet_at") if snap else None
        receiving = bool(snap and snap.get("receiving") and runner_alive)
        live_tasks.append(
            {
                "id": r["id"],
                "name": r["name"],
                "mode": r["mode"],
                "status": r["status"],
                "interface": r["interface"],
                "is_simulated": r["is_simulated"],
                "restart_policy": r["restart_policy"],
                "started_at": r["started_at"],
                "runner_alive": runner_alive,
                "packets_captured": r["packets_captured"],
                "bytes_captured": r["bytes_captured"],
                "recent_packets": recent_packets,
                "recent_bytes": recent_bytes,
                "last_packet_at": _iso(last_packet_at) if isinstance(last_packet_at, datetime) else last_packet_at,
                "receiving": receiving,
            }
        )

    active_task: dict[str, Any] | None = None
    if live_tasks:
        with_packets = [t for t in live_tasks if t["recent_packets"] > 0 or t["last_packet_at"] is not None]
        active_task = with_packets[0] if with_packets else live_tasks[0]

    if active_task is None:
        add_reason("no_live_task")
        if latest_live is not None:
            add_reason("live_task_not_running")
            subtype = {
                "paused": "live_task_paused",
                "failed": "live_task_failed",
                "stopped": "live_task_stopped",
                "completed": "live_task_stopped",
                "pending": "live_task_pending",
            }.get(latest_live["status"])
            add_reason(subtype)
    else:
        if not active_task["runner_alive"]:
            add_reason("runner_not_running")
        if active_task["is_simulated"]:
            add_reason("live_task_simulated")
        if not active_task["receiving"]:
            if active_task["last_packet_at"]:
                add_reason("packets_stale")
            else:
                add_reason("awaiting_packets")

    ready = bool(
        cap_available
        and not demo_mode
        and active_task is not None
        and active_task["runner_alive"]
        and not active_task["is_simulated"]
        and active_task["recent_packets"] > 0
    )
    status = "ready" if ready else "degraded"

    if any(t["mode"] == "live" for t in rows if t["status"] == "running") or (
        latest_live is not None and latest_live["status"] == "paused"
    ):
        mode = "live"
    elif any(r["mode"] == "replay" for r in rows if r["status"] == "running"):
        mode = "replay"
    elif any(r["mode"] == "demo" for r in rows if r["status"] == "running") or demo_mode:
        mode = "demo"
    else:
        mode = "idle"

    reason = reasons[0] if reasons else None
    if ready:
        note = "实时旁路采集运行中，正在持续收包"
    else:
        note = capability.get("note") if (not cap_available and capability.get("note")) else None
        if not note:
            note = {
                "no_live_task": "未配置或未启动实时旁路采集任务",
                "live_task_not_running": "实时采集任务未在运行",
                "runner_not_running": "实时采集任务运行器未存活",
                "awaiting_packets": "实时采集任务已启动，等待首个数据包",
                "packets_stale": f"实时采集任务已启动，但最近 {int(LIVE_RECENT_WINDOW_SECONDS)} 秒未收到数据包",
                "demo_mode": "演示模式已启用，不会进行真实旁路抓包",
            }.get(reason or "", reason or "采集健康状态降级")
            if reason == "no_live_task" and latest_live is not None:
                note = f"实时采集任务未在运行（最近状态: {latest_live['status']}）"
        if query_error:
            note = f"{note}（任务状态查询失败: {query_error}）"

    return {
        "status": status,
        "ready": ready,
        "raw_capture": raw_capture,
        "simulated": not raw_capture,
        "mode": mode,
        "reason": reason,
        "degraded_reasons": reasons,
        "capability": {
            "available": cap_available,
            "reason": capability.get("reason"),
            "platform": capability.get("platform"),
            "demo_mode": demo_mode,
            "note": capability.get("note"),
        },
        "active_task": active_task,
        "live_tasks": live_tasks,
        "active_tasks": running_total,
        "running_live_tasks": len(live_tasks),
        "runner_alive": bool(active_task and active_task["runner_alive"]),
        "interface": active_task["interface"] if active_task else None,
        "last_packet_at": active_task["last_packet_at"] if active_task else None,
        "recent_packets": active_task["recent_packets"] if active_task else 0,
        "recent_window_seconds": int(LIVE_RECENT_WINDOW_SECONDS),
        "receiving": bool(active_task and active_task["receiving"]),
        "evaluated_at": _iso(now),
        "note": note,
    }


# The flows hypertable grows to tens of millions of rows on production hosts
# (49M+ / 70GB on the reference host).  Exact COUNT(*)/SUM()/MAX(end_time)
# over the whole table or over the last 24h does not finish in seconds and
# used to block /api/v1/capture/stats for 11-12 minutes, saturating the DB
# pool and starving every other request.  Small tables (tests / fresh
# installs) still return exact counts via a bounded scan; large tables use
# PostgreSQL/TimescaleDB catalog estimates and an id-boundary estimate.
_FLOW_STATS_EXACT_CAP = 20000
_CAPTURE_STATS_CACHE_TTL = 15.0
_CAPTURE_STATS_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}
_CAPTURE_STATS_LOCK = threading.Lock()
_CAPTURE_STATS_MAX = 8


def _bounded_row_count(db: Session, model: Any, cap: int | None = None) -> tuple[int, bool]:
    """Return (count, exact) without scanning an arbitrary-size table.

    Counts up to ``cap + 1`` rows with a LIMIT subquery: small tables get an
    exact count, huge hypertables stop after the cap.  Returns
    ``(cap + 1, False)`` when the table is larger than the cap.
    """
    if cap is None:
        cap = _FLOW_STATS_EXACT_CAP
    try:
        count = int(
            db.scalar(
                select(func.count()).select_from(
                    select(model.id).limit(cap + 1).subquery()
                )
            )
            or 0
        )
        return count, count <= cap
    except Exception:
        try:
            db.rollback()
        except Exception:
            pass
        return cap + 1, False


def _approximate_table_count(db: Session, model: Any) -> int | None:
    """Cheap catalog estimate for PostgreSQL/TimescaleDB hypertables."""
    bind = db.get_bind()
    if bind is None or bind.dialect.name != "postgresql":
        return None
    table = model.__tablename__
    try:
        has_tsdb_approx = bool(
            db.scalar(text("SELECT 1 FROM pg_proc WHERE proname = 'approximate_row_count' LIMIT 1"))
        )
        if has_tsdb_approx:
            approx = db.scalar(
                text("SELECT approximate_row_count(CAST(:rel AS regclass))"), {"rel": table}
            )
            if approx is not None and int(approx) >= 0:
                return int(approx)
    except Exception:
        try:
            db.rollback()
        except Exception:
            pass
    try:
        est = db.scalar(
            text("SELECT reltuples::bigint FROM pg_class WHERE oid = CAST(:rel AS regclass)"),
            {"rel": table},
        )
        if est is not None and int(est) >= 0:
            return int(est)
    except Exception:
        try:
            db.rollback()
        except Exception:
            pass
    return None


def _flow_count_since(db: Session, since: datetime) -> tuple[int, bool]:
    """Count flows started at/after ``since`` cheaply.

    Exact (bounded) for small tables.  For huge hypertables count at most
    ``cap + 1`` matching rows; when capped, estimate using the id distance
    between the newest flow and the first flow at/after ``since`` (flow ids
    are assigned in ingestion order, which tracks start_time closely for live
    capture).  The result is marked estimated so callers can label it.
    """
    bounded = _FLOW_STATS_EXACT_CAP + 1
    try:
        bounded = int(
            db.scalar(
                select(func.count()).select_from(
                    select(Flow.id)
                    .where(Flow.start_time >= since)
                    .limit(_FLOW_STATS_EXACT_CAP + 1)
                    .subquery()
                )
            )
            or 0
        )
        if bounded <= _FLOW_STATS_EXACT_CAP:
            return bounded, False
    except Exception:
        try:
            db.rollback()
        except Exception:
            pass
    try:
        max_id = db.scalar(select(func.max(Flow.id)))
        edge_id = db.scalar(
            select(Flow.id)
            .where(Flow.start_time >= since)
            .order_by(Flow.start_time.asc(), Flow.id.asc())
            .limit(1)
        )
        if max_id is not None and edge_id is not None:
            estimate = max(int(max_id) - int(edge_id) + 1, 1)
            return estimate, True
    except Exception:
        try:
            db.rollback()
        except Exception:
            pass
    return bounded, True


def _pcap_totals(db: Session) -> tuple[int, int]:
    """Return (pcap row count, total size bytes); table is small (thousands)."""
    try:
        row = db.execute(
            select(func.count(PcapFile.id), func.coalesce(func.sum(PcapFile.size_bytes), 0))
        ).one()
        return int(row[0] or 0), int(row[1] or 0)
    except Exception:
        try:
            db.rollback()
        except Exception:
            pass
        return 0, 0


def capture_stats(db: Session) -> dict[str, Any]:
    cache_now = time.monotonic()
    with _CAPTURE_STATS_LOCK:
        cached = _CAPTURE_STATS_CACHE.get("snapshot")
        if cached is not None and cached[0] > cache_now:
            return dict(cached[1])

    now = utcnow()
    since = now - timedelta(hours=24)
    flows_total, flows_total_exact = _bounded_row_count(db, Flow)
    if not flows_total_exact:
        approx = _approximate_table_count(db, Flow)
        if approx is not None and approx >= 0:
            flows_total = approx
    flows_24h, flows_24h_estimated = _flow_count_since(db, since)
    try:
        dns_24h = int(db.scalar(select(func.count()).select_from(DnsRecord).where(DnsRecord.query_time >= since)) or 0)
    except Exception:
        db.rollback()
        dns_24h = 0
    try:
        tls_24h = int(db.scalar(select(func.count()).select_from(TlsSession).where(TlsSession.handshake_time >= since)) or 0)
    except Exception:
        db.rollback()
        tls_24h = 0
    files_total = int(db.scalar(select(func.count()).select_from(RecoveredFile)) or 0)
    pcap_files_total, pcap_bytes_total = _pcap_totals(db)
    active_tasks = int(
        db.scalar(select(func.count()).select_from(CaptureTask).where(CaptureTask.status.in_(ACTIVE_STATUSES))) or 0
    )
    # max(start_time) is backed by ix_flows_start_time(_id) and stays fast;
    # max(end_time) has no index and scanned the whole 49M-row hypertable.
    try:
        last_flow_at = db.scalar(select(func.max(Flow.start_time)))
    except Exception:
        db.rollback()
        last_flow_at = None
    last_packet_at = None
    try:
        live_rows = db.scalars(
            select(CaptureTask).where(CaptureTask.status.in_(ACTIVE_STATUSES), CaptureTask.mode == "live")
        ).all()
        for task in live_rows:
            snap = _live_snapshot(int(task.id))
            ts = snap.get("last_packet_at") if isinstance(snap, dict) else None
            if isinstance(ts, datetime) and (last_packet_at is None or ensure_utc(ts) > ensure_utc(last_packet_at)):
                last_packet_at = ts
    except Exception:
        last_packet_at = None
    if last_packet_at is None:
        last_packet_at = db.scalar(select(func.max(CaptureTask.stopped_at)))
    if last_packet_at is None:
        last_packet_at = last_flow_at
    result = {
        "flows_total": flows_total,
        "flows_total_estimated": not flows_total_exact,
        "flows_24h": flows_24h,
        "flows_24h_estimated": bool(flows_24h_estimated),
        "dns_24h": dns_24h,
        "tls_24h": tls_24h,
        "files_total": files_total,
        "pcap_files_total": pcap_files_total,
        "pcap_bytes_total": pcap_bytes_total,
        "active_tasks": active_tasks,
        "last_flow_at": _iso(last_flow_at),
        "last_packet_at": _iso(last_packet_at),
    }
    try:
        ttl = float(os.environ.get("NDR_CAPTURE_STATS_CACHE_TTL", _CAPTURE_STATS_CACHE_TTL))
    except (TypeError, ValueError):
        ttl = _CAPTURE_STATS_CACHE_TTL
    if ttl > 0:
        with _CAPTURE_STATS_LOCK:
            if len(_CAPTURE_STATS_CACHE) >= _CAPTURE_STATS_MAX:
                _CAPTURE_STATS_CACHE.clear()
            _CAPTURE_STATS_CACHE["snapshot"] = (time.monotonic() + ttl, dict(result))
    return result


def _is_autostart_live(task: CaptureTask) -> bool:
    return (
        task.mode == "live"
        and not bool(task.is_simulated)
        and (task.restart_policy or "none") == "on_boot"
    )


def recover_stale_tasks() -> int:
    """Mark tasks left running/paused by a previous process as failed.

    Real live tasks flagged with restart_policy='on_boot' that were running
    when the service died are left for startup_capture_tasks() to resume (or
    mark failed with the concrete reason while keeping the boot flag).
    Manually paused tasks and replay/demo tasks are never auto-resumed.
    """
    recovered = 0
    try:
        with session_scope() as db:
            stale = db.scalars(select(CaptureTask).where(CaptureTask.status.in_(ACTIVE_STATUSES))).all()
            for task in stale:
                # A registered handle may belong to a thread that already exited
                # (or to a failed startup). It must not make a stale row look live.
                if _get_runner(task.id) is not None and _runner_alive(task.id):
                    continue
                if _is_autostart_live(task) and task.status in ("running", "paused"):
                    continue
                task.status = "failed"
                task.last_error = "服务重启，任务中断"
                task.stopped_at = task.stopped_at or utcnow()
                _emit_status(db, task)
                recovered += 1
            if recovered:
                db.commit()
    except Exception:  # pragma: no cover - startup must not fail because of this
        logger.exception("recover_stale_tasks failed")
    return recovered


def _auto_create_default_live_task(result: dict[str, Any]) -> int | None:
    """Create + start the default mirror-capture task once per data dir.

    Only when a recommended non-management physical interface exists; never
    falls back to the management NIC or demo mode. A one-shot marker file in
    data_dir guarantees a task deleted/stopped by the operator never revives.
    """
    flag = os.environ.get("NDR_CAPTURE_AUTO_CREATE", "1").strip().lower()
    if flag in ("0", "false", "no", "off"):
        result["note"] = "已通过 NDR_CAPTURE_AUTO_CREATE 禁用默认实时采集任务自动创建"
        return None
    marker = Path(settings.data_dir) / _AUTO_CREATE_MARKER
    if marker.exists():
        return None
    interface_name: str | None = None
    with session_scope() as db:
        live_count = int(
            db.scalar(select(func.count()).select_from(CaptureTask).where(CaptureTask.mode == "live")) or 0
        )
        if live_count > 0:
            return None
        listing = interfaces.list_interfaces(db)
        items = listing.get("items") or []
        recommended = listing.get("recommended_interface")
        item = next((i for i in items if i.get("name") == recommended), None)
        valid = (
            bool(recommended)
            and item is not None
            and not item.get("is_management")
            and not item.get("is_loopback")
            and not item.get("is_virtual")
            and bool(item.get("is_capture_candidate", True))
        )
        if not valid:
            result["note"] = "未找到推荐的非管理口第二物理网卡，跳过自动创建默认实时采集任务（不回退到管理口或 demo 模式）"
            return None
        interface_name = str(recommended)
        task = CaptureTask(
            name="默认旁路采集",
            interface=interface_name,
            mode="live",
            status="pending",
            restart_policy="on_boot",
            is_simulated=False,
            replay_speed=1.0,
            config={"auto_created": True},
            created_by=None,
        )
        db.add(task)
        db.flush()
        task_id = int(task.id)
    created_id: int | None = None
    try:
        with session_scope() as db:
            task = db.get(CaptureTask, task_id)
            if task is None:
                return None
            start_task(db, task)
        created_id = task_id
        result["resumed"].append(task_id)
        result["auto_created"] = task_id
    except Exception as exc:
        msg = exc.message if isinstance(exc, AppError) else str(exc)
        logger.warning("auto-created default live capture task %s failed to start: %s", task_id, msg)
        with session_scope() as db:
            task = db.get(CaptureTask, task_id)
            if task is not None and task.status != "paused":
                task.status = "failed"
                task.last_error = (msg or "启动失败")[:2000]
                task.stopped_at = utcnow()
                task.restart_policy = "on_boot"
                _emit_status(db, task)
                db.commit()
        result["failed"].append({"id": task_id, "reason": msg})
    try:
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.write_text(utcnow().isoformat() + "\n", encoding="utf-8")
    except Exception:  # pragma: no cover
        logger.warning("could not write capture auto-create marker %s", marker, exc_info=True)
    return created_id


def startup_capture_tasks() -> dict[str, Any]:
    """Startup hook (E-02): recover/restore capture tasks and auto-create default live task.

    - Real live tasks (mode=live, is_simulated=0) with restart_policy='on_boot'
      and status != 'paused' are (re)started. If capability/interface is
      unavailable the task is marked failed with a reason but keeps
      restart_policy='on_boot' so the next boot retries; it is never silently
      degraded to a demo task.
    - Manually paused tasks, replay and demo tasks are never auto-started.
    - Without any live task in a capable environment a default live task is
      created once (marker file) when a recommended second physical NIC exists.
    """
    result: dict[str, Any] = {"recovered": 0, "resumed": [], "failed": [], "auto_created": None, "note": None}
    try:
        result["recovered"] = recover_stale_tasks()
    except Exception:  # pragma: no cover
        logger.exception("startup recover_stale_tasks failed")
    try:
        raw_ok = bool(interfaces.raw_capture_available())
        demo_mode = bool(settings.demo_mode)
        capability = interfaces.probe_capture_capability() if not raw_ok else None
        available = bool(raw_ok and not demo_mode)
        reason_unavailable: str | None = None
        if not available:
            if demo_mode:
                reason_unavailable = capability.get("note") if capability and capability.get("note") else "演示模式（NDR_DEMO_MODE）已启用，不启动实时旁路采集"
            elif capability and capability.get("note"):
                reason_unavailable = capability["note"]
            else:
                reason_unavailable = interfaces.raw_capture_note() or "AF_PACKET 原始套接字不可用"
        with session_scope() as db:
            eligible_ids = [
                int(tid)
                for tid in db.scalars(
                    select(CaptureTask.id)
                    .where(
                        CaptureTask.mode == "live",
                        CaptureTask.is_simulated.is_(False),
                        CaptureTask.restart_policy == "on_boot",
                        CaptureTask.status != "paused",
                        CaptureTask.status.in_(("running", "pending", "stopped", "failed")),
                    )
                    .order_by(CaptureTask.id)
                ).all()
            ]
        for task_id in eligible_ids:
            if _get_runner(task_id) is not None and _runner_alive(task_id):
                continue
            try:
                if not available:
                    raise AppError(
                        409, "UNSUPPORTED_PLATFORM", reason_unavailable or "AF_PACKET 原始套接字不可用",
                        details={"reason": reason_unavailable},
                    )
                with session_scope() as db:
                    task = db.get(CaptureTask, task_id)
                    if task is None or task.status == "paused" or not _is_autostart_live(task):
                        continue
                    if task.status not in STARTABLE_STATUSES:
                        # stale 'running' row left by the previous process
                        task.status = "stopped"
                    start_task(db, task)
                result["resumed"].append(task_id)
            except Exception as exc:
                msg = exc.message if isinstance(exc, AppError) else str(exc)
                logger.warning("capture task %s could not be restored on startup: %s", task_id, msg)
                try:
                    with session_scope() as db:
                        task = db.get(CaptureTask, task_id)
                        if task is not None and task.status != "paused":
                            task.status = "failed"
                            task.last_error = (msg or "启动恢复失败")[:2000]
                            task.stopped_at = utcnow()
                            task.restart_policy = "on_boot"
                            _emit_status(db, task)
                            db.commit()
                except Exception:  # pragma: no cover
                    logger.exception("failed to mark capture task %s failed on startup", task_id)
                result["failed"].append({"id": task_id, "reason": msg})
        if available:
            try:
                _auto_create_default_live_task(result)
            except Exception:
                logger.exception("auto-create default live capture task failed")
        else:
            result["note"] = reason_unavailable
    except Exception:  # pragma: no cover - startup hook must not crash the app
        logger.exception("startup_capture_tasks failed")
    return result


def _setting_int(db: Session, key: str, default: int) -> int:
    try:
        value = get_setting(db, key, default)
        return int(value) if value is not None else int(default)
    except Exception:
        return int(default)


def _data_disk_usage() -> tuple[int, int, float] | None:
    """Return (total_bytes, used_bytes, used_percent) for the data disk, or None."""
    try:
        probe = storage.data_dir()
        while not probe.exists() and probe.parent != probe:
            probe = probe.parent
        usage = shutil.disk_usage(str(probe))
        total = int(usage.total)
        used = int(usage.used)
        percent = (used / total * 100.0) if total > 0 else 0.0
        return total, used, percent
    except OSError:
        return None


def _pcap_is_referenced(pf: PcapFile, ref_alerts: set[int], ref_nodes: set[str]) -> bool:
    if pf.id in ref_alerts or str(pf.id) in ref_nodes:
        return True
    return bool(pf.related_alert_id or pf.related_incident_id)


def _pcap_refs(db: Session) -> tuple[set[int], set[str]]:
    ref_alerts = set(db.scalars(select(Alert.pcap_file_id).where(Alert.pcap_file_id.is_not(None))).all())
    ref_nodes = set(
        db.scalars(
            select(AttackChainNode.ref_id).where(
                AttackChainNode.ref_type == "pcap", AttackChainNode.ref_id.is_not(None)
            )
        ).all()
    )
    return ref_alerts, ref_nodes


def _delete_pcap_rows(db: Session, pfs: Sequence[PcapFile], stale_paths: list[str]) -> int:
    """Delete many pcap rows and queue unreferenced storage paths in one pass.

    The old helper deleted and flushed one row then ran a per-row
    ``SELECT count(*) ... WHERE storage_path = ?`` (there is no index on that
    column) inside the quota loop.  At high capture rates the periodic quota
    job deleted thousands of files per run, turning each pass into millions of
    repeated table scans while holding a long transaction that contended with
    the live writer.  Bulk DELETE + one distinct-path check preserves the
    shared-upload-path semantics without the N+1 scans.
    """
    rows = [pf for pf in pfs if pf is not None]
    if not rows:
        return 0
    ids = [int(pf.id) for pf in rows if pf.id is not None]
    paths = list(dict.fromkeys(str(pf.storage_path) for pf in rows if pf.storage_path))
    if ids:
        db.execute(delete(PcapFile).where(PcapFile.id.in_(ids)))
        db.flush()
    if paths:
        remaining: set[str] = set()
        bind = db.get_bind()
        dialect = getattr(getattr(bind, "dialect", None), "name", "")
        if dialect == "postgresql":
            from sqlalchemy.dialects.postgresql import ARRAY

            remaining = set(
                db.scalars(
                    select(PcapFile.storage_path)
                    .where(PcapFile.storage_path == any_(bindparam("deleted_paths", paths, type_=ARRAY(String))))
                    .distinct()
                ).all()
            )
        else:
            for start in range(0, len(paths), 400):
                chunk = paths[start:start + 400]
                remaining.update(
                    db.scalars(
                        select(PcapFile.storage_path).where(PcapFile.storage_path.in_(chunk)).distinct()
                    ).all()
                )
        stale_paths.extend(path for path in paths if path not in remaining)
    return len(rows)


def _delete_pcap_row(db: Session, pf: PcapFile, stale_paths: list[str]) -> None:
    _delete_pcap_rows(db, [pf], stale_paths)


def _apply_pcap_quota(
    db: Session,
    ref_alerts: set[int],
    ref_nodes: set[str],
    removed: dict[str, int],
    stale_paths: list[str],
    pending_free_bytes: int = 0,
) -> None:
    """Enforce total PCAP size cap and data-disk usage threshold (oldest first)."""
    max_mb = _setting_int(db, "retention.pcap_max_mb", 20480)
    disk_max = _setting_int(db, "retention.pcap_disk_max_percent", 85)
    if max_mb <= 0 and disk_max <= 0:
        return
    total_pcap = int(db.scalar(select(func.coalesce(func.sum(PcapFile.size_bytes), 0))) or 0)
    need = 0
    if max_mb > 0:
        need = max(0, total_pcap - max_mb * 1024 * 1024)
    usage = _data_disk_usage()
    if usage is not None and disk_max > 0:
        total_disk, used_disk, percent = usage
        if percent >= disk_max:
            effective_used = max(0, used_disk - max(0, pending_free_bytes))
            target_percent = max(0.0, float(disk_max - _PCAP_DISK_HYSTERESIS_PERCENT))
            target_used = int(total_disk * target_percent / 100.0)
            need = max(need, max(0, effective_used - target_used))
    if need <= 0:
        return
    # Scan only the columns needed for selection; hydrating tens of thousands
    # of PcapFile ORM objects every 30s stole GIL time from the live writer.
    candidate_rows = db.execute(
        select(PcapFile.id, PcapFile.size_bytes)
        .where(PcapFile.related_alert_id.is_(None), PcapFile.related_incident_id.is_(None))
        .order_by(PcapFile.created_at.asc(), PcapFile.id.asc())
    ).all()
    freed = 0
    delete_ids: list[int] = []
    for pcap_id, size_bytes in candidate_rows:
        if freed >= need:
            break
        if int(pcap_id) in ref_alerts or str(pcap_id) in ref_nodes:
            continue
        delete_ids.append(int(pcap_id))
        freed += max(int(size_bytes or 0), 0)
    to_delete: list[PcapFile] = []
    if delete_ids:
        # Hydrate only the selected rows (usually a small unreferenced tail).
        to_delete = list(db.scalars(select(PcapFile).where(PcapFile.id.in_(delete_ids))).all())
    deleted = _delete_pcap_rows(db, to_delete, stale_paths)
    removed["pcaps"] += deleted
    if deleted:
        logger.info("pcap quota removed %d file(s), freed ~%d bytes (need %d)", deleted, freed, need)
    if freed < need:
        now = time.monotonic()
        if now - _pcap_quota_warn_state.get("warn", 0.0) >= _PCAP_QUOTA_WARN_INTERVAL:
            _pcap_quota_warn_state["warn"] = now
            logger.warning(
                "pcap quota could not free enough space: need=%d freed=%d (referenced or insufficient pcap files; "
                "older data is reclaimed by storage.disk_guard at retention.disk_emergency_percent)",
                need,
                freed,
            )


def _delete_stale_paths(stale_paths: Iterable[str]) -> None:
    for path in stale_paths:
        try:
            storage.delete_stored_file(path)
        except Exception:
            logger.warning("retention could not delete stored file %s", path, exc_info=True)


def run_retention() -> dict[str, int]:
    """Scheduler job: apply flow/PCAP/file retention policies and PCAP quotas."""
    removed = {"flows": 0, "pcaps": 0, "files": 0}
    now = utcnow()
    stale_paths: list[str] = []
    with _pcap_quota_lock:
        try:
            with session_scope() as db:
                flow_days = _setting_int(db, "retention.flow_days", 30)
                pcap_days = _setting_int(db, "retention.pcap_days", 7)
                file_days = _setting_int(db, "retention.file_days", 30)

                if flow_days > 0:
                    cutoff = now - timedelta(days=flow_days)
                    old_flow_ids = list(db.scalars(select(Flow.id).where(Flow.start_time < cutoff)).all())
                    if old_flow_ids:
                        db.execute(update(DnsRecord).where(DnsRecord.flow_id.in_(old_flow_ids)).values(flow_id=None))
                        db.execute(update(TlsSession).where(TlsSession.flow_id.in_(old_flow_ids)).values(flow_id=None))
                        db.execute(update(RecoveredFile).where(RecoveredFile.flow_id.in_(old_flow_ids)).values(flow_id=None))
                        db.execute(delete(Flow).where(Flow.id.in_(old_flow_ids)))
                        removed["flows"] = len(old_flow_ids)

                ref_alerts, ref_nodes = _pcap_refs(db)
                age_freed = 0
                if pcap_days > 0:
                    cutoff = now - timedelta(days=pcap_days)
                    old_pcaps = db.scalars(select(PcapFile).where(PcapFile.created_at < cutoff)).all()
                    old_to_delete = []
                    for pf in old_pcaps:
                        if _pcap_is_referenced(pf, ref_alerts, ref_nodes):
                            continue
                        age_freed += max(int(pf.size_bytes or 0), 0)
                        old_to_delete.append(pf)
                    removed["pcaps"] += _delete_pcap_rows(db, old_to_delete, stale_paths)

                _apply_pcap_quota(db, ref_alerts, ref_nodes, removed, stale_paths, pending_free_bytes=age_freed)

                if file_days > 0:
                    cutoff = now - timedelta(days=file_days)
                    ref_files = set(db.scalars(select(Alert.file_id).where(Alert.file_id.is_not(None))).all())
                    old_files = db.scalars(select(RecoveredFile).where(RecoveredFile.created_at < cutoff)).all()
                    for rf in old_files:
                        if rf.id in ref_files:
                            continue
                        path = rf.storage_path
                        db.delete(rf)
                        db.flush()
                        others = db.scalar(select(func.count()).select_from(RecoveredFile).where(RecoveredFile.storage_path == path))
                        if not others:
                            stale_paths.append(path)
                        removed["files"] += 1
                db.commit()
        except Exception:
            logger.exception("capture retention run failed")
            raise
    _delete_stale_paths(stale_paths)
    return removed


def run_pcap_quota() -> dict[str, int]:
    """Scheduler job: enforce PCAP total size cap and data-disk usage threshold."""
    removed = {"pcaps": 0}
    stale_paths: list[str] = []
    with _pcap_quota_lock:
        try:
            with session_scope() as db:
                ref_alerts, ref_nodes = _pcap_refs(db)
                _apply_pcap_quota(db, ref_alerts, ref_nodes, removed, stale_paths)
                db.commit()
        except Exception:
            logger.exception("capture pcap quota enforcement failed")
            raise
    _delete_stale_paths(stale_paths)
    return removed


def ensure_scheduler_jobs() -> None:
    try:
        if not scheduler.has_job("capture.retention"):
            scheduler.register("capture.retention", run_retention, 6 * 3600, initial_delay=600)
        if not scheduler.has_job("capture.pcap_quota"):
            scheduler.register("capture.pcap_quota", run_pcap_quota, 30, initial_delay=5)
    except Exception:  # pragma: no cover
        logger.exception("failed to register capture retention job")
