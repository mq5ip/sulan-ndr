"""PCAP forensic extraction for POST /search/pcap/extract.

Modes: flow | alert | incident | window. Uses the capture domain's built-in
PCAP reader/slicer (no external tools); output is stored through
capture.storage.store_pcap_slice and registered as a PcapFile(source="slice").
"""
from __future__ import annotations

import logging
import re
import time
from datetime import datetime, timedelta
from typing import Any, Iterable, Sequence

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.core import (
    AppError,
    NotFoundError,
    ValidationAppError,
    ensure_utc,
    parse_datetime,
    to_iso,
    utcnow,
    write_audit,
)
from app.models.alert import Alert
from app.models.incident import Incident
from app.models.traffic import Flow, PcapFile

from app.domains.capture import pcap_io, storage
from app.domains.capture.bpf import BPFError, compile_bpf
from app.domains.capture.packet import parse_raw_packet

from .schemas import PcapExtractRequest

logger = logging.getLogger("ndr.search.extract")

EXTRACT_TIMEOUT_SECONDS = 60.0
MAX_EXTRACT_BYTES = 200 * 1024 * 1024
MAX_SOURCE_PCAPS = 20
MAX_INCIDENT_FLOWS = 100

_UNSAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")


def _pcap_unavailable(reason: str, message: str, **extra: Any) -> AppError:
    details: dict[str, Any] = {"reason": reason}
    details.update(extra)
    return AppError(409, "PCAP_UNAVAILABLE", message, details=details)


class _Deadline:
    def __init__(self, seconds: float = EXTRACT_TIMEOUT_SECONDS) -> None:
        self.started = time.monotonic()
        self.seconds = seconds

    def expired(self) -> bool:
        return (time.monotonic() - self.started) > self.seconds

    def check(self) -> None:
        if self.expired():
            raise _pcap_unavailable(
                "extract_timeout",
                "PCAP 提取超时，请缩小时间窗、加大 bpf 过滤范围或降低 max_packets",
                limit_seconds=self.seconds,
            )


class _Sources:
    """Reads each source PCAP once; records read/parse failures instead of aborting."""

    def __init__(self, deadline: _Deadline) -> None:
        self.deadline = deadline
        self.cache: dict[int, list[Any] | None] = {}
        self.failures = 0
        self.used = 0

    def read(self, pf: PcapFile) -> list[Any] | None:
        if pf.id in self.cache:
            return self.cache[pf.id]
        self.deadline.check()
        try:
            path = storage.resolve_data_path(pf.storage_path, must_exist=True)
            raw = pcap_io.read_pcap_bytes(path.read_bytes())
        except Exception as exc:  # noqa: BLE001 - unreadable source is skipped
            logger.warning("cannot read source pcap %s: %s", pf.id, exc)
            self.cache[pf.id] = None
            self.failures += 1
            return None
        self.cache[pf.id] = raw
        self.used += 1
        return raw


class _Collector:
    def __init__(self, max_packets: int, deadline: _Deadline) -> None:
        self.max_packets = max(1, int(max_packets))
        self.deadline = deadline
        self.packets: list[Any] = []
        self._seen: set[tuple[Any, bytes]] = set()
        self.link_type: int | None = None
        self.truncated = False

    def full(self) -> bool:
        return len(self.packets) >= self.max_packets

    def add(self, raw: Any, link_type: int | None = None) -> bool:
        """Add one raw packet (deduplicated). Returns False once the cap is reached."""
        if len(self.packets) >= self.max_packets:
            self.truncated = True
            return False
        key = (raw.ts, raw.data)
        if key in self._seen:
            return True
        self._seen.add(key)
        self.packets.append(raw)
        if self.link_type is None:
            self.link_type = int(getattr(raw, "link_type", 0) or link_type or 1)
        return True

    def add_matched(self, matched: Iterable[Any], link_type: int | None = None) -> None:
        for raw in matched:
            if not self.add(raw, link_type):
                return


def _sanitize_name(name: str | None) -> str:
    text = (name or "").strip()
    if not text:
        return ""
    text = _UNSAFE_NAME_RE.sub("_", text)
    text = text.strip("._-") or ""
    return text[:64]


def _overlapping_pcaps(
    db: Session, start: datetime, end: datetime, *, limit: int = MAX_SOURCE_PCAPS
) -> list[PcapFile]:
    """PCAP files whose time span may intersect [start, end)."""
    stmt = (
        select(PcapFile)
        .where(
            or_(PcapFile.start_time.is_(None), PcapFile.start_time < end),
            or_(PcapFile.end_time.is_(None), PcapFile.end_time >= start),
        )
        .order_by(PcapFile.start_time.desc(), PcapFile.id.desc())
        .limit(limit)
    )
    return list(db.execute(stmt).scalars().all())


def _preferred_sources(
    db: Session,
    preferred_ids: Sequence[int | None],
    *,
    start: datetime | None = None,
    end: datetime | None = None,
    limit: int = MAX_SOURCE_PCAPS,
) -> list[PcapFile]:
    out: list[PcapFile] = []
    seen: set[int] = set()
    for pid in preferred_ids:
        if not pid or pid in seen:
            continue
        pf = db.get(PcapFile, int(pid))
        if pf is None:
            continue
        seen.add(pf.id)
        out.append(pf)
    if start is not None and end is not None and len(out) < limit:
        for pf in _overlapping_pcaps(db, start, end, limit=limit):
            if pf.id in seen:
                continue
            seen.add(pf.id)
            out.append(pf)
            if len(out) >= limit:
                break
    return out[:limit]


def _filter_bpf(raws: Iterable[Any], pred: Any) -> list[Any]:
    if pred is None:
        return list(raws)
    out: list[Any] = []
    for raw in raws:
        try:
            pkt = parse_raw_packet(raw)
        except Exception:  # noqa: BLE001 - unparsable frames never match a BPF filter
            continue
        try:
            ok = pred(pkt)
        except Exception:  # noqa: BLE001
            ok = False
        if ok:
            out.append(raw)
    return out


def _window_bpf_packets(
    raw: Sequence[Any], start: datetime, end: datetime, pred: Any, limit: int
) -> list[Any]:
    out: list[Any] = []
    for item in raw:
        if not (start <= ensure_utc(item.ts) < end):
            continue
        try:
            pkt = parse_raw_packet(item)
        except Exception:  # noqa: BLE001
            continue
        try:
            ok = pred(pkt)
        except Exception:  # noqa: BLE001
            ok = False
        if ok:
            out.append(item)
            if len(out) >= limit:
                break
    return out


def _flow_packets(raw: Sequence[Any], flow: Flow, *, limit: int) -> list[Any]:
    """Packets of a Flow: by flow_key first, else symmetric 5-tuple within +/-1s."""
    if flow.flow_key:
        picked = storage.slice_by_flow(raw, flow.flow_key, limit=limit)
        if picked:
            return picked
    return storage.slice_by_alert(
        raw,
        src_ip=flow.src_ip,
        dst_ip=flow.dst_ip,
        src_port=flow.src_port,
        dst_port=flow.dst_port,
        start_time=ensure_utc(flow.start_time),
        end_time=ensure_utc(flow.end_time or flow.start_time),
        window_seconds=1.0,
        limit=limit,
    )


def _alert_packets(
    raw: Sequence[Any], alert: Alert, flow: Flow | None, *, limit: int
) -> list[Any]:
    if flow is not None and flow.flow_key:
        picked = storage.slice_by_flow(raw, flow.flow_key, limit=limit)
        if picked:
            return picked
    src_ip = alert.src_ip or (flow.src_ip if flow is not None else None)
    dst_ip = alert.dst_ip or (flow.dst_ip if flow is not None else None)
    src_port = alert.src_port if alert.src_port is not None else (flow.src_port if flow is not None else None)
    dst_port = alert.dst_port if alert.dst_port is not None else (flow.dst_port if flow is not None else None)
    if not any([src_ip, dst_ip, src_port, dst_port]):
        return []
    anchor = ensure_utc(alert.first_seen) or (
        ensure_utc(flow.start_time) if flow is not None else None
    )
    if anchor is None:
        return []
    return storage.slice_by_alert(
        raw,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        start_time=ensure_utc(alert.first_seen) or anchor,
        end_time=ensure_utc(alert.last_seen) or anchor,
        window_seconds=120.0,
        limit=limit,
    )


def _windowed_flow_packets(
    raw: Sequence[Any], flow: Flow, start: datetime, end: datetime, *, limit: int
) -> list[Any]:
    in_window = [item for item in raw if start <= ensure_utc(item.ts) < end]
    if not in_window:
        return []
    return _flow_packets(in_window, flow, limit=limit)


def _incident_flows(db: Session, incident: Incident, win_start: datetime, win_end: datetime) -> list[Flow]:
    flows: dict[int, Flow] = {}
    alert_flow_ids = db.execute(
        select(Alert.flow_id).where(Alert.incident_id == incident.id, Alert.flow_id.isnot(None))
    ).scalars().all()
    ids = {int(fid) for fid in alert_flow_ids if fid}
    if ids:
        for flow in db.execute(select(Flow).where(Flow.id.in_(ids))).scalars().all():
            flows[flow.id] = flow
    ips = [ip for ip in (incident.src_ip, incident.dst_ip) if ip]
    if ips:
        stmt = (
            select(Flow)
            .where(
                or_(Flow.src_ip.in_(ips), Flow.dst_ip.in_(ips)),
                Flow.start_time < win_end,
                or_(Flow.end_time >= win_start, Flow.end_time.is_(None)),
            )
            .order_by(Flow.start_time.asc(), Flow.id.asc())
            .limit(MAX_INCIDENT_FLOWS)
        )
        for flow in db.execute(stmt).scalars().all():
            flows.setdefault(flow.id, flow)
    return list(flows.values())[:MAX_INCIDENT_FLOWS]


def _output_filename(mode: str, ref_part: str, name_part: str, stamp: str) -> str:
    base = ref_part or "window"
    parts = [base]
    if name_part:
        parts.append(name_part)
    if mode != "incident" or name_part:
        parts.append(stamp)
    return "_".join(parts) + ".pcap"


def extract_pcap(
    db: Session,
    payload: PcapExtractRequest,
    *,
    request: Any = None,
    user: Any = None,
) -> dict[str, Any]:
    mode = payload.mode
    if mode != "window" and not payload.ref_id:
        raise ValidationAppError("ref_id 为必填项", details={"field": "ref_id"})
    if mode == "window" and (not payload.start or not payload.end):
        raise ValidationAppError(
            "window 模式必须提供 start 与 end", details={"field": "start", "fields": ["start", "end"]}
        )

    bpf_pred: Any = None
    if payload.bpf_filter and payload.bpf_filter.strip():
        try:
            bpf_pred = compile_bpf(payload.bpf_filter)
        except BPFError as exc:
            raise ValidationAppError(
                f"BPF 过滤表达式语法错误: {exc}",
                details={"field": "bpf_filter", "reason": "invalid_bpf"},
            ) from None

    deadline = _Deadline()
    collector = _Collector(payload.max_packets, deadline)
    sources = _Sources(deadline)
    now = utcnow()
    stamp = now.strftime("%Y%m%dT%H%M%SZ")
    name_part = _sanitize_name(payload.name)

    related_flow_id: int | None = None
    related_alert_id: int | None = None
    related_incident_id: int | None = None
    ref_part = "window"
    source_total = 0

    def remaining_limit() -> int:
        return collector.max_packets - len(collector.packets) + 1

    if mode == "flow":
        flow = db.get(Flow, payload.ref_id)
        if flow is None:
            raise NotFoundError("Flow 不存在")
        related_flow_id = flow.id
        ref_part = f"flow_{flow.id}"
        flow_start = ensure_utc(flow.start_time)
        flow_end = ensure_utc(flow.end_time)
        start_hint = (flow_start or now) - timedelta(seconds=1)
        end_hint = (flow_end or flow_start or now) + timedelta(seconds=1)
        pcaps = _preferred_sources(db, [flow.pcap_file_id], start=start_hint, end=end_hint)
        source_total = len(pcaps)
        for pf in pcaps:
            raw = sources.read(pf)
            if raw is None:
                continue
            deadline.check()
            limit = remaining_limit()
            if limit <= 0:
                collector.truncated = True
                break
            matched = _flow_packets(raw, flow, limit=limit)
            if bpf_pred is not None:
                matched = _filter_bpf(matched, bpf_pred)
            collector.add_matched(matched, pf.link_type)
            if collector.full():
                break
    elif mode == "alert":
        alert = db.get(Alert, payload.ref_id)
        if alert is None:
            raise NotFoundError("告警不存在")
        related_alert_id = alert.id
        ref_part = f"alert_{alert.id}"
        flow = db.get(Flow, alert.flow_id) if alert.flow_id else None
        if flow is not None:
            related_flow_id = flow.id
        preferred: list[int | None] = [alert.pcap_file_id]
        if flow is not None:
            preferred.append(flow.pcap_file_id)
        anchor = ensure_utc(alert.first_seen) or now
        last = ensure_utc(alert.last_seen) or anchor
        pcaps = _preferred_sources(
            db, preferred, start=anchor - timedelta(seconds=120), end=last + timedelta(seconds=120)
        )
        source_total = len(pcaps)
        for pf in pcaps:
            raw = sources.read(pf)
            if raw is None:
                continue
            deadline.check()
            limit = remaining_limit()
            if limit <= 0:
                collector.truncated = True
                break
            matched = _alert_packets(raw, alert, flow, limit=limit)
            if bpf_pred is not None:
                matched = _filter_bpf(matched, bpf_pred)
            collector.add_matched(matched, pf.link_type)
            if collector.full():
                break
    elif mode == "incident":
        incident = db.get(Incident, payload.ref_id)
        if incident is None:
            raise NotFoundError("事件不存在")
        related_incident_id = incident.id
        ref_part = f"incident_{incident.incident_uid}"
        anchor = ensure_utc(incident.first_seen) or now
        last = ensure_utc(incident.last_seen) or anchor
        win_start = anchor - timedelta(seconds=5)
        win_end = last + timedelta(seconds=5)
        flows = _incident_flows(db, incident, win_start, win_end)
        if flows:
            preferred = [f.pcap_file_id for f in flows if f.pcap_file_id]
            pcaps = _preferred_sources(db, preferred, start=win_start, end=win_end)
            source_total = len(pcaps)
            for pf in pcaps:
                raw = sources.read(pf)
                if raw is None:
                    continue
                deadline.check()
                for flow in flows:
                    if collector.full():
                        break
                    deadline.check()
                    limit = remaining_limit()
                    if limit <= 0:
                        collector.truncated = True
                        break
                    matched = _windowed_flow_packets(raw, flow, win_start, win_end, limit=limit)
                    if bpf_pred is not None:
                        matched = _filter_bpf(matched, bpf_pred)
                    collector.add_matched(matched, pf.link_type)
                if collector.full():
                    break
        else:
            has_endpoint = any([incident.src_ip, incident.dst_ip])
            pcaps = _preferred_sources(db, [], start=win_start, end=win_end)
            source_total = len(pcaps)
            if has_endpoint:
                for pf in pcaps:
                    raw = sources.read(pf)
                    if raw is None:
                        continue
                    deadline.check()
                    limit = remaining_limit()
                    if limit <= 0:
                        collector.truncated = True
                        break
                    matched = storage.slice_by_alert(
                        raw,
                        src_ip=incident.src_ip,
                        dst_ip=incident.dst_ip,
                        start_time=anchor,
                        end_time=last,
                        window_seconds=5.0,
                        limit=limit,
                    )
                    if bpf_pred is not None:
                        matched = _filter_bpf(matched, bpf_pred)
                    collector.add_matched(matched, pf.link_type)
                    if collector.full():
                        break
    else:  # window
        start_dt = parse_datetime(payload.start, "start")
        end_dt = parse_datetime(payload.end, "end")
        if start_dt >= end_dt:
            raise ValidationAppError(
                "start 必须早于 end", details={"field": "start", "reason": "invalid_time_range"}
            )
        ref_part = "window"
        pcaps = _overlapping_pcaps(db, start_dt, end_dt, limit=MAX_SOURCE_PCAPS)
        source_total = len(pcaps)
        for pf in pcaps:
            raw = sources.read(pf)
            if raw is None:
                continue
            deadline.check()
            limit = remaining_limit()
            if limit <= 0:
                collector.truncated = True
                break
            if bpf_pred is None:
                matched = [r for r in raw if start_dt <= ensure_utc(r.ts) < end_dt][:limit]
            else:
                matched = _window_bpf_packets(raw, start_dt, end_dt, bpf_pred, limit)
            collector.add_matched(matched, pf.link_type)
            if collector.full():
                break

    deadline.check()

    if not collector.packets:
        if source_total == 0:
            raise _pcap_unavailable("no_pcap_source", "未找到可用的源 PCAP 文件")
        if sources.used == 0 and sources.failures > 0:
            raise _pcap_unavailable(
                "pcap_tool_unavailable",
                "源 PCAP 文件无法解析（内置解析器不可用或文件损坏）",
                failed_files=sources.failures,
            )
        raise _pcap_unavailable("no_matching_packets", "在源 PCAP 中未找到匹配的数据包")

    try:
        data = pcap_io.build_pcap_bytes(collector.packets, link_type=collector.link_type or 1)
    except Exception as exc:  # noqa: BLE001
        logger.exception("failed to build extracted pcap")
        raise _pcap_unavailable("pcap_tool_unavailable", f"构建 PCAP 失败: {exc}") from exc
    if len(data) > MAX_EXTRACT_BYTES:
        raise _pcap_unavailable(
            "extract_too_large",
            "提取结果超过 200MB 上限，请缩小时间窗、增加 bpf_filter 或降低 max_packets",
            limit_bytes=MAX_EXTRACT_BYTES,
        )
    deadline.check()

    is_incident = mode == "incident"
    filename = _output_filename(mode, ref_part, name_part, stamp)
    label = f"{ref_part}_{name_part}" if name_part else ref_part
    rel, sha256, size = storage.store_pcap_slice(data, label=label)

    times = [ensure_utc(item.ts) for item in collector.packets]
    first_ts = min(times)
    last_ts = max(times)
    pcap = PcapFile(
        filename=filename,
        storage_path=rel,
        size_bytes=size,
        sha256=sha256,
        packet_count=len(collector.packets),
        start_time=first_ts,
        end_time=last_ts,
        source="slice",
        link_type=collector.link_type or 1,
        related_flow_id=related_flow_id,
        related_alert_id=related_alert_id,
        related_incident_id=related_incident_id,
        description=f"Extracted by {getattr(user, 'username', None) or 'system'} at {to_iso(now)} mode={mode}",
        created_by=getattr(user, "id", None),
    )
    db.add(pcap)
    db.flush()

    notice: str | None = None
    if collector.truncated:
        notice = (
            f"提取结果已达到 max_packets={payload.max_packets} 上限并被截断，"
            "请缩小时间窗或增加 bpf_filter"
        )
    write_audit(
        db,
        request=request,
        user=user,
        action="search.pcap.extract",
        resource_type="pcap_file",
        resource_id=pcap.id,
        detail={
            "mode": mode,
            "ref_id": payload.ref_id,
            "filename": filename,
            "packet_count": len(collector.packets),
            "size_bytes": size,
            "sha256": sha256,
            "truncated": collector.truncated,
            "bpf_filter": payload.bpf_filter,
        },
    )
    db.commit()
    db.refresh(pcap)

    return {
        "pcap_file": {
            "id": pcap.id,
            "filename": pcap.filename,
            "size_bytes": pcap.size_bytes,
            "packet_count": pcap.packet_count,
            "sha256": pcap.sha256,
            "start_time": to_iso(pcap.start_time),
            "end_time": to_iso(pcap.end_time),
        },
        "download_url": f"/api/v1/capture/pcaps/{pcap.id}/download",
        "notice": notice,
    }
