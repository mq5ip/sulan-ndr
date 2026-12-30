"""Capture domain routes (prefix /capture)."""
from __future__ import annotations

import logging
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from fastapi import APIRouter, Depends, File, Form, Query, Request, UploadFile
from fastapi.responses import FileResponse, JSONResponse, Response
from sqlalchemy import String, Text, and_, cast, func, or_, select, text
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from app.core.schemas import BatchDeleteIn
from app.core import (
    AppError,
    ConflictError,
    NotFoundError,
    PageParams,
    ValidationAppError,
    ensure_utc,
    get_db,
    paginate,
    page_response,
    parse_datetime,
    parse_time_range,
    publish_after_commit,
    require_admin,
    require_analyst,
    require_role,
    to_iso,
    utcnow,
    write_audit,
)
from app.models.auth import User
from app.models.traffic import CaptureTask, DnsRecord, Flow, PcapFile, RecoveredFile, TlsSession, TlsSessionKey

from . import analyzer, interfaces, pcap_io, service, storage, tls_decrypt, tls_keys
from . import schemas as sc

logger = logging.getLogger("ndr.capture.api")

router = APIRouter(prefix="/capture", tags=["capture"])

_VIEWER = require_role("viewer")


def _task_response(task: CaptureTask) -> dict[str, Any]:
    """Serialize a capture task with t21 in-flight analyzed counters."""
    payload = sc.task_to_dict(task)
    payload.update(service.live_counter_overlay(
        task.id, int(payload.get("packets_captured") or 0), int(payload.get("bytes_captured") or 0),
    ))
    writer = service.live_writer_snapshot(task.id)
    if writer is not None:
        payload["writer"] = writer
    return payload


_FLOW_LIST_COUNT_CAP = 20000

FLOW_SORTS: dict[str, tuple[Any, Any]] = {
    "-start_time": (Flow.start_time.desc(), Flow.id.desc()),
    "start_time": (Flow.start_time.asc(), Flow.id.asc()),
    "-bytes_total": (Flow.bytes_total.desc(), Flow.id.desc()),
    "-packets_total": (Flow.packets_total.desc(), Flow.id.desc()),
    "-risk_score": (Flow.risk_score.desc(), Flow.id.desc()),
    "-alert_count": (Flow.alert_count.desc(), Flow.id.desc()),
}


def _audit(
    db: Session,
    request: Request | None,
    user: Any,
    action: str,
    resource_type: str,
    resource_id: Any = None,
    detail: dict[str, Any] | None = None,
) -> None:
    try:
        write_audit(
            db,
            request=request,
            user=user,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            detail=detail,
        )
    except Exception:  # pragma: no cover - auditing must never break the request flow
        logger.exception("capture audit failed: action=%s", action)


def _optional_range(
    start: str | None,
    end: str | None,
    *,
    max_days: int = 90,
    default_hours: int = 24,
) -> tuple[datetime | None, datetime | None]:
    if (start is None or str(start).strip() == "") and (end is None or str(end).strip() == ""):
        return None, None
    return parse_time_range(start, end, default_hours=default_hours, max_days=max_days)


def _bad_sort(value: str, allowed: list[str]) -> None:
    if value not in allowed:
        raise ValidationAppError(
            f"不支持的排序字段: {value}",
            details=[{"field": "sort", "message": f"sort 只能为: {', '.join(allowed)}"}],
        )


def _non_empty_json(column: Any) -> Any:
    return and_(column.isnot(None), cast(column, String) != "[]")


def _parse_bool(value: str | None, field: str) -> bool | None:
    if value is None or str(value).strip() == "":
        return None
    lowered = str(value).strip().lower()
    if lowered in ("1", "true", "yes", "on"):
        return True
    if lowered in ("0", "false", "no", "off"):
        return False
    raise ValidationAppError(
        f"{field} 必须为 true/false", details=[{"field": field, "message": "必须为 true 或 false"}]
    )


# ===========================================================================
# interfaces
# ===========================================================================
@router.get("/interfaces", summary="采集接口枚举与推荐网卡")
def capture_interfaces(
    db: Session = Depends(get_db),
    _user: User = Depends(_VIEWER),
) -> dict[str, Any]:
    data = interfaces.list_interfaces(db)
    try:
        db.commit()
    except Exception:
        db.rollback()
    return data


# ===========================================================================
# tasks
# ===========================================================================
@router.get("/tasks", summary="抓包任务列表")
def list_tasks(
    status: str | None = Query(None),
    mode: str | None = Query(None),
    q: str | None = Query(None),
    sort: str = Query("-created_at"),
    params: PageParams = Depends(),
    db: Session = Depends(get_db),
    _user: User = Depends(_VIEWER),
) -> dict[str, Any]:
    _bad_sort(sort, ["-created_at", "created_at"])
    stmt = select(CaptureTask)
    if status:
        stmt = stmt.where(CaptureTask.status == status)
    if mode:
        stmt = stmt.where(CaptureTask.mode == mode)
    if q:
        stmt = stmt.where(CaptureTask.name.ilike(f"%{q.strip('%')}%"))
    if sort == "-created_at":
        stmt = stmt.order_by(CaptureTask.created_at.desc(), CaptureTask.id.desc())
    else:
        stmt = stmt.order_by(CaptureTask.created_at.asc(), CaptureTask.id.asc())
    return paginate(db, stmt, params, schema=_task_response)


@router.post("/tasks", status_code=201, summary="创建抓包任务")
def create_task(
    body: sc.TaskCreate,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_analyst),
) -> dict[str, Any]:
    task = service.create_task(db, body, user=user)
    _audit(
        db, request, user, "capture.task.create", "capture_task", task.id,
        {
            "name": task.name, "mode": task.mode, "status": task.status,
            "interface": task.interface, "is_simulated": task.is_simulated,
            "degraded": task.mode == "demo" and bool((task.config or {}).get("degraded_from")),
        },
    )
    db.commit()
    db.refresh(task)
    return _task_response(task)


@router.get("/tasks/{task_id}", summary="抓包任务详情")
def get_task(
    task_id: int,
    db: Session = Depends(get_db),
    _user: User = Depends(_VIEWER),
) -> dict[str, Any]:
    task = service.get_task(db, task_id)
    return _task_response(task)


@router.post("/tasks/{task_id}/start", summary="启动抓包任务")
def start_task(
    task_id: int,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_analyst),
) -> dict[str, Any]:
    task = service.get_task(db, task_id)
    task = service.start_task(db, task, user=user)
    _audit(db, request, user, "capture.task.start", "capture_task", task.id, {"status": task.status})
    db.commit()
    db.refresh(task)
    return _task_response(task)


@router.post("/tasks/{task_id}/pause", summary="暂停抓包任务")
def pause_task(
    task_id: int,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_analyst),
) -> dict[str, Any]:
    task = service.get_task(db, task_id)
    task = service.pause_task(db, task, user=user)
    _audit(db, request, user, "capture.task.pause", "capture_task", task.id, {"status": task.status})
    db.commit()
    db.refresh(task)
    return _task_response(task)


@router.post("/tasks/{task_id}/resume", summary="恢复抓包任务")
def resume_task(
    task_id: int,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_analyst),
) -> dict[str, Any]:
    task = service.get_task(db, task_id)
    task = service.resume_task(db, task, user=user)
    _audit(db, request, user, "capture.task.resume", "capture_task", task.id, {"status": task.status})
    db.commit()
    db.refresh(task)
    return _task_response(task)


@router.post("/tasks/{task_id}/stop", summary="停止抓包任务")
def stop_task(
    task_id: int,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_analyst),
) -> dict[str, Any]:
    task = service.get_task(db, task_id)
    task = service.stop_task(db, task, user=user)
    _audit(db, request, user, "capture.task.stop", "capture_task", task.id, {"status": task.status})
    db.commit()
    db.refresh(task)
    return _task_response(task)


@router.delete("/tasks/{task_id}", status_code=204, summary="删除抓包任务")
def delete_task(
    task_id: int,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_analyst),
) -> Response:
    task = service.get_task(db, task_id)
    info = {"name": task.name, "mode": task.mode}
    service.delete_task(db, task, user=user)
    _audit(db, request, user, "capture.task.delete", "capture_task", task_id, info)
    db.commit()
    return Response(status_code=204)


@router.post("/tasks/batch-delete", summary="批量删除抓包任务")
def batch_delete_tasks(
    payload: BatchDeleteIn,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_analyst),
) -> dict[str, Any]:
    result = service.batch_delete_tasks(db, list(payload.ids), user=user)
    _audit(db, request, user, "capture.task.batch_delete", "capture_task", None, {"deleted": result["deleted"]})
    db.commit()
    return result


@router.patch("/tasks/{task_id}", summary="更新抓包任务（运行/暂停中仅允许修改 restart_policy）")
def patch_task(
    task_id: int,
    request: Request,
    body: sc.TaskUpdate,
    db: Session = Depends(get_db),
    user: User = Depends(require_analyst),
) -> dict[str, Any]:
    task = service.get_task(db, task_id)
    task = service.update_task(db, task, body, user=user)
    _audit(
        db, request, user, "capture.task.update", "capture_task", task.id,
        {
            "fields": sorted(body.model_fields_set),
            "restart_policy": task.restart_policy,
            "status": task.status,
        },
    )
    db.commit()
    db.refresh(task)
    return _task_response(task)


@router.post("/replay", status_code=201, summary="快速回放 PCAP")
def quick_replay(
    body: sc.ReplayCreate,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_analyst),
) -> dict[str, Any]:
    if not body.pcap_file_id and not body.pcap_path:
        raise ValidationAppError(
            "回放需要提供 pcap_file_id 或 pcap_path",
            details=[{"field": "pcap_path", "message": "必须提供 pcap_file_id 或 pcap_path"}],
        )
    label = ""
    if body.pcap_file_id:
        pf = db.get(PcapFile, int(body.pcap_file_id))
        if pf is None:
            raise NotFoundError("PCAP 文件不存在")
        label = pf.filename
    elif body.pcap_path:
        label = Path(body.pcap_path.replace("\\", "/")).name
    stamp = utcnow().strftime("%Y%m%d-%H%M%S")
    name = (body.name or "").strip() or f"回放 {label or 'pcap'} {stamp}"[:128]
    config = dict(body.config or {})
    config["loop"] = bool(body.loop)
    config["quick_replay"] = True
    payload = SimpleNamespace(
        name=name,
        mode="replay",
        interface=None,
        bpf_filter=body.bpf_filter,
        pcap_path=body.pcap_path,
        pcap_file_id=body.pcap_file_id,
        replay_speed=body.speed,
        packet_limit=body.packet_limit,
        duration_seconds=body.duration_seconds,
        config=config,
        auto_start=True,
    )
    task = service.create_task(db, payload, user=user)
    _audit(
        db, request, user, "capture.replay", "capture_task", task.id,
        {"name": task.name, "pcap_file_id": body.pcap_file_id, "pcap_path": body.pcap_path, "loop": bool(body.loop)},
    )
    db.commit()
    db.refresh(task)
    return _task_response(task)


@router.get("/stats", summary="采集统计")
def capture_stats(
    db: Session = Depends(get_db),
    _user: User = Depends(_VIEWER),
) -> dict[str, Any]:
    return service.capture_stats(db)


# ===========================================================================
# PCAP files
# ===========================================================================
@router.get("/pcaps", summary="PCAP 文件列表")
def list_pcaps(
    source: str | None = Query(None),
    capture_task_id: int | None = Query(None),
    related_alert_id: int | None = Query(None),
    related_incident_id: int | None = Query(None),
    probe_id: str | None = Query(None),
    start: str | None = Query(None),
    end: str | None = Query(None),
    q: str | None = Query(None),
    sort: str = Query("-created_at"),
    params: PageParams = Depends(),
    db: Session = Depends(get_db),
    _user: User = Depends(_VIEWER),
) -> dict[str, Any]:
    _bad_sort(sort, ["-created_at", "created_at"])
    start_dt, end_dt = _optional_range(start, end)
    stmt = select(PcapFile)
    if source:
        stmt = stmt.where(PcapFile.source == source)
    if capture_task_id is not None:
        stmt = stmt.where(PcapFile.capture_task_id == capture_task_id)
    if related_alert_id is not None:
        stmt = stmt.where(PcapFile.related_alert_id == related_alert_id)
    if related_incident_id is not None:
        stmt = stmt.where(PcapFile.related_incident_id == related_incident_id)
    if probe_id:
        stmt = stmt.where(PcapFile.probe_id == probe_id)
    if start_dt is not None:
        stmt = stmt.where(PcapFile.created_at >= start_dt)
    if end_dt is not None:
        stmt = stmt.where(PcapFile.created_at < end_dt)
    if q:
        stmt = stmt.where(PcapFile.filename.ilike(f"%{q.strip('%')}%"))
    if sort == "-created_at":
        stmt = stmt.order_by(PcapFile.created_at.desc(), PcapFile.id.desc())
    else:
        stmt = stmt.order_by(PcapFile.created_at.asc(), PcapFile.id.asc())
    return paginate(db, stmt, params, schema=sc.pcap_to_dict)


@router.post("/pcaps", summary="上传 PCAP 文件", status_code=201)
async def upload_pcap(
    request: Request,
    file: UploadFile = File(...),
    description: str | None = Form(None),
    interface: str | None = Form(None),
    db: Session = Depends(get_db),
    user: User = Depends(require_analyst),
) -> JSONResponse:
    limit = service._max_upload_bytes(db)
    data = await file.read(limit + 1)
    if len(data) > limit:
        raise AppError(
            413, "PAYLOAD_TOO_LARGE",
            f"PCAP 文件超过上传限制 {limit // (1024 * 1024)} MB",
            details={"max_upload_mb": limit // (1024 * 1024), "size_bytes": len(data)},
        )
    pf, duplicate = service.ingest_pcap_upload(
        db,
        filename=file.filename or "upload.pcap",
        data=data,
        description=description,
        interface=interface,
        user=user,
    )
    _audit(
        db, request, user, "capture.pcap.upload", "pcap_file", pf.id,
        {"filename": pf.filename, "size_bytes": pf.size_bytes, "sha256": pf.sha256, "duplicate": duplicate},
    )
    db.commit()
    db.refresh(pf)
    payload = sc.pcap_to_dict(pf)
    payload["duplicate"] = duplicate
    return JSONResponse(content=payload, status_code=200 if duplicate else 201)


@router.get("/pcaps/{pcap_id}", summary="PCAP 文件详情")
def get_pcap(
    pcap_id: int,
    db: Session = Depends(get_db),
    _user: User = Depends(_VIEWER),
) -> dict[str, Any]:
    return sc.pcap_to_dict(service.get_pcap(db, pcap_id))


@router.get("/pcaps/{pcap_id}/download", summary="下载 PCAP 文件")
def download_pcap(
    pcap_id: int,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(_VIEWER),
) -> FileResponse:
    pf = service.get_pcap(db, pcap_id)
    try:
        path = storage.resolve_data_path(pf.storage_path, must_exist=True)
    except Exception as exc:
        raise AppError(
            409, "PCAP_UNAVAILABLE", "PCAP 文件内容不存在或已被清理", details={"reason": str(exc)}
        )
    if not path.is_file():
        raise AppError(409, "PCAP_UNAVAILABLE", "PCAP 文件内容不存在或已被清理", details={"reason": "file missing"})
    _audit(
        db, request, user, "capture.pcap.download", "pcap_file", pf.id,
        {"filename": pf.filename, "sha256": pf.sha256, "size_bytes": pf.size_bytes},
    )
    db.commit()
    return FileResponse(
        path=str(path),
        media_type="application/octet-stream",
        filename=pf.filename or f"pcap-{pf.id}.pcap",
        headers={"X-Content-Type-Options": "nosniff"},
    )


@router.delete("/pcaps/{pcap_id}", status_code=204, summary="删除 PCAP 文件")
def delete_pcap(
    pcap_id: int,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_analyst),
) -> Response:
    pf = service.get_pcap(db, pcap_id)
    info = {"filename": pf.filename, "sha256": pf.sha256, "source": pf.source}
    service.delete_pcap(db, pf, user=user)
    _audit(db, request, user, "capture.pcap.delete", "pcap_file", pcap_id, info)
    db.commit()
    return Response(status_code=204)


@router.post("/pcaps/batch-delete", summary="批量删除 PCAP 文件")
def batch_delete_pcaps(
    payload: BatchDeleteIn,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_analyst),
) -> dict[str, Any]:
    result = service.batch_delete_pcaps(db, list(payload.ids), user=user)
    _audit(db, request, user, "capture.pcap.batch_delete", "pcap_file", None, {"deleted": result["deleted"]})
    db.commit()
    return result


# ===========================================================================
# flows
# ===========================================================================
@router.get("/flows", summary="会话流列表")
def list_flows(
    start: str | None = Query(None),
    end: str | None = Query(None),
    src_ip: str | None = Query(None),
    dst_ip: str | None = Query(None),
    ip: str | None = Query(None),
    src_port: int | None = Query(None),
    dst_port: int | None = Query(None),
    port: int | None = Query(None),
    protocol: str | None = Query(None),
    app_protocol: str | None = Query(None),
    direction: str | None = Query(None),
    src_asset_id: int | None = Query(None),
    dst_asset_id: int | None = Query(None),
    probe_id: str | None = Query(None),
    capture_task_id: int | None = Query(None),
    has_alert: bool | None = Query(None),
    min_bytes: int | None = Query(None, ge=0),
    q: str | None = Query(None),
    include_meta: bool = Query(False),
    sort: str = Query("-start_time"),
    params: PageParams = Depends(),
    db: Session = Depends(get_db),
    _user: User = Depends(_VIEWER),
) -> dict[str, Any]:
    if sort not in FLOW_SORTS:
        _bad_sort(sort, list(FLOW_SORTS))
    start_dt, end_dt = parse_time_range(start, end, default_hours=24, max_days=90)
    stmt = select(Flow).where(Flow.start_time >= start_dt, Flow.start_time < end_dt)
    if src_ip:
        stmt = stmt.where(Flow.src_ip == src_ip)
    if dst_ip:
        stmt = stmt.where(Flow.dst_ip == dst_ip)
    if ip:
        stmt = stmt.where(or_(Flow.src_ip == ip, Flow.dst_ip == ip))
    if src_port is not None:
        stmt = stmt.where(Flow.src_port == src_port)
    if dst_port is not None:
        stmt = stmt.where(Flow.dst_port == dst_port)
    if port is not None:
        stmt = stmt.where(or_(Flow.src_port == port, Flow.dst_port == port))
    if protocol:
        stmt = stmt.where(func.upper(Flow.protocol) == protocol.upper())
    if app_protocol:
        stmt = stmt.where(func.lower(Flow.app_protocol) == app_protocol.lower())
    if direction:
        stmt = stmt.where(Flow.direction == direction)
    if src_asset_id is not None:
        stmt = stmt.where(Flow.src_asset_id == src_asset_id)
    if dst_asset_id is not None:
        stmt = stmt.where(Flow.dst_asset_id == dst_asset_id)
    if probe_id:
        stmt = stmt.where(Flow.probe_id == probe_id)
    if capture_task_id is not None:
        stmt = stmt.where(Flow.capture_task_id == capture_task_id)
    if has_alert is True:
        stmt = stmt.where(Flow.alert_count > 0)
    elif has_alert is False:
        stmt = stmt.where(or_(Flow.alert_count == 0, Flow.alert_count.is_(None)))
    if min_bytes is not None:
        stmt = stmt.where(Flow.bytes_total >= min_bytes)
    if q:
        needle = q.strip()
        stmt = stmt.where(
            or_(
                Flow.flow_key.ilike(f"%{needle}%"),
                Flow.src_ip.ilike(f"%{needle}%"),
                Flow.dst_ip.ilike(f"%{needle}%"),
                cast(Flow.meta, Text).ilike(f"%{needle}%"),
                cast(Flow.http, Text).ilike(f"%{needle}%"),
            )
        )
    stmt = stmt.order_by(*FLOW_SORTS[sort])
    # Bounded count: count at most cap+1 matching rows.  The subquery keeps
    # only the primary key and the ORDER BY columns, preserves the requested
    # ordering (an ordered LIMIT stops after cap+1 rows on the time/id index
    # instead of scanning the whole window) and never triggers a second exact
    # COUNT(*) on huge filtered sets.  On a very large TimescaleDB hypertable
    # a predicate without a matching index (e.g. direction='external' over
    # 24h) can still exceed the statement budget; degrade the total to the
    # safe lower bound instead of failing the whole list request.
    cap = _FLOW_LIST_COUNT_CAP
    total = cap + 1
    if params.offset < cap:
        narrow = stmt.with_only_columns(Flow.id).limit(cap + 1).subquery()
        previous_timeout: str | None = None
        try:
            if db.get_bind().dialect.name == "postgresql":
                previous_timeout = str(db.scalar(text("SHOW statement_timeout")) or "0")
            with db.begin_nested():
                if previous_timeout is not None:
                    db.execute(text("SET LOCAL statement_timeout = '3000ms'"))
                counted = db.scalar(select(func.count()).select_from(narrow))
            if counted is not None and int(counted) <= cap:
                total = int(counted)
        except OperationalError:
            logger.warning("flows list bounded count timed out; returning lower-bound total", exc_info=True)
        finally:
            if previous_timeout is not None:
                try:
                    db.execute(
                        text("SELECT set_config('statement_timeout', :value, true)"),
                        {"value": previous_timeout},
                    )
                except Exception:  # noqa: BLE001 - restoring a hint must not fail the request
                    pass
    rows = db.scalars(stmt.offset(params.offset).limit(params.limit)).all()
    items = [sc.flow_to_dict(row, include_meta=include_meta) for row in rows]
    page = page_response(items, total, params.page, params.page_size)
    if total > cap:
        page["total_is_lower_bound"] = True
    return page


@router.post("/flows", status_code=201, summary="手动导入会话流")
def import_flow(
    body: sc.FlowCreate,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_analyst),
) -> dict[str, Any]:
    start_time = ensure_utc(body.start_time) if body.start_time else utcnow()
    end_time = ensure_utc(body.end_time) if body.end_time else start_time
    if end_time < start_time:
        raise ValidationAppError(
            "end_time 不能早于 start_time", details=[{"field": "end_time", "message": "end_time 必须不早于 start_time"}]
        )
    packets_total = body.packets_total if body.packets_total is not None else body.packets_fwd + body.packets_rev
    bytes_total = body.bytes_total if body.bytes_total is not None else body.bytes_fwd + body.bytes_rev
    flow_key = body.flow_key or analyzer.make_flow_key(
        body.protocol.upper(), body.src_ip, body.src_port, body.dst_ip, body.dst_port
    )
    meta = dict(body.metadata or {})
    meta["simulated"] = True
    meta["manual"] = True
    flow = Flow(
        flow_key=flow_key[:128],
        capture_task_id=None,
        probe_id=None,
        src_ip=body.src_ip,
        src_port=body.src_port,
        dst_ip=body.dst_ip,
        dst_port=body.dst_port,
        src_mac=body.src_mac,
        dst_mac=body.dst_mac,
        protocol=body.protocol.upper()[:16],
        app_protocol=body.app_protocol[:32],
        direction=body.direction,
        start_time=start_time,
        end_time=end_time,
        duration_ms=max(0.0, (end_time - start_time).total_seconds() * 1000.0),
        packets_fwd=body.packets_fwd,
        packets_rev=body.packets_rev,
        bytes_fwd=body.bytes_fwd,
        bytes_rev=body.bytes_rev,
        packets_total=packets_total,
        bytes_total=bytes_total,
        tcp_state=body.tcp_state,
        alert_count=0,
        risk_score=float(body.risk_score or 0),
        http=body.http,
        meta=meta,
    )
    db.add(flow)
    db.flush()
    publish_after_commit(
        db,
        "flow.created",
        {
            "flow_id": flow.id,
            "flow_key": flow.flow_key,
            "src_ip": flow.src_ip,
            "src_port": flow.src_port,
            "dst_ip": flow.dst_ip,
            "dst_port": flow.dst_port,
            "src_mac": flow.src_mac,
            "dst_mac": flow.dst_mac,
            "protocol": flow.protocol,
            "app_protocol": flow.app_protocol,
            "direction": flow.direction,
            "start_time": to_iso(flow.start_time),
            "end_time": to_iso(flow.end_time),
            "bytes_total": flow.bytes_total,
            "packets_total": flow.packets_total,
            "simulated": True,
        },
    )
    _audit(
        db, request, user, "capture.flow.import", "flow", flow.id,
        {"flow_key": flow.flow_key, "src_ip": flow.src_ip, "dst_ip": flow.dst_ip, "simulated": True},
    )
    db.commit()
    db.refresh(flow)
    return sc.flow_to_dict(flow, include_meta=True)


@router.get("/flows/{flow_id}", summary="会话流详情")
def get_flow(
    flow_id: int,
    db: Session = Depends(get_db),
    _user: User = Depends(_VIEWER),
) -> dict[str, Any]:
    flow = db.get(Flow, flow_id)
    if flow is None:
        raise NotFoundError("会话流不存在")
    return sc.flow_to_dict(flow, include_meta=True)


@router.get("/flows/{flow_id}/pcap", summary="会话流 PCAP 切片")
def flow_pcap(
    flow_id: int,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(_VIEWER),
) -> dict[str, Any]:
    flow = db.get(Flow, flow_id)
    if flow is None:
        raise NotFoundError("会话流不存在")
    pf = service.slice_flow_pcap(db, flow, user=user)
    _audit(
        db, request, user, "capture.flow.pcap_slice", "pcap_file", pf.id,
        {"flow_id": flow_id, "filename": pf.filename, "sha256": pf.sha256, "packet_count": pf.packet_count},
    )
    db.commit()
    db.refresh(pf)
    return sc.pcap_to_dict(pf)


# ===========================================================================
# DNS records
# ===========================================================================
@router.get("/dns", summary="DNS 记录列表")
def list_dns(
    start: str | None = Query(None),
    end: str | None = Query(None),
    src_ip: str | None = Query(None),
    dst_ip: str | None = Query(None),
    query_name: str | None = Query(None),
    query_type: str | None = Query(None),
    response_code: str | None = Query(None),
    asset_id: int | None = Query(None),
    threat: str | None = Query(None),
    q: str | None = Query(None),
    sort: str = Query("-query_time"),
    params: PageParams = Depends(),
    db: Session = Depends(get_db),
    _user: User = Depends(_VIEWER),
) -> dict[str, Any]:
    _bad_sort(sort, ["-query_time", "query_time"])
    start_dt, end_dt = _optional_range(start, end)
    stmt = select(DnsRecord)
    if start_dt is not None:
        stmt = stmt.where(DnsRecord.query_time >= start_dt)
    if end_dt is not None:
        stmt = stmt.where(DnsRecord.query_time < end_dt)
    if src_ip:
        stmt = stmt.where(DnsRecord.src_ip == src_ip)
    if dst_ip:
        stmt = stmt.where(DnsRecord.dst_ip == dst_ip)
    if query_name:
        stmt = stmt.where(DnsRecord.query_name.ilike(f"%{query_name.strip('%')}%"))
    if query_type:
        stmt = stmt.where(func.upper(DnsRecord.query_type) == query_type.upper())
    if response_code:
        stmt = stmt.where(func.upper(DnsRecord.response_code) == response_code.upper())
    if asset_id is not None:
        stmt = stmt.where(DnsRecord.asset_id == asset_id)
    threat_bool = _parse_bool(threat, "threat")
    if threat_bool is True:
        stmt = stmt.where(_non_empty_json(DnsRecord.threat_flags))
    elif threat_bool is False:
        stmt = stmt.where(or_(DnsRecord.threat_flags.is_(None), cast(DnsRecord.threat_flags, String) == "[]"))
    if q:
        needle = q.strip()
        stmt = stmt.where(
            or_(
                DnsRecord.query_name.ilike(f"%{needle}%"),
                DnsRecord.src_ip.ilike(f"%{needle}%"),
                DnsRecord.dst_ip.ilike(f"%{needle}%"),
            )
        )
    if sort == "-query_time":
        stmt = stmt.order_by(DnsRecord.query_time.desc(), DnsRecord.id.desc())
    else:
        stmt = stmt.order_by(DnsRecord.query_time.asc(), DnsRecord.id.asc())
    return paginate(db, stmt, params, schema=sc.dns_to_dict)


@router.get("/dns/{record_id}", summary="DNS 记录详情")
def get_dns(
    record_id: int,
    db: Session = Depends(get_db),
    _user: User = Depends(_VIEWER),
) -> dict[str, Any]:
    rec = db.get(DnsRecord, record_id)
    if rec is None:
        raise NotFoundError("DNS 记录不存在")
    return sc.dns_to_dict(rec)


# ===========================================================================
# TLS sessions
# ===========================================================================
@router.get("/tls", summary="TLS 会话列表")
def list_tls(
    start: str | None = Query(None),
    end: str | None = Query(None),
    src_ip: str | None = Query(None),
    dst_ip: str | None = Query(None),
    sni: str | None = Query(None),
    ja3: str | None = Query(None),
    ja4: str | None = Query(None),
    cert_sha256: str | None = Query(None),
    self_signed: str | None = Query(None),
    expired: str | None = Query(None),
    risk: str | None = Query(None),
    asset_id: int | None = Query(None),
    q: str | None = Query(None),
    sort: str = Query("-handshake_time"),
    params: PageParams = Depends(),
    db: Session = Depends(get_db),
    _user: User = Depends(_VIEWER),
) -> dict[str, Any]:
    _bad_sort(sort, ["-handshake_time", "handshake_time"])
    start_dt, end_dt = _optional_range(start, end)
    stmt = select(TlsSession)
    if start_dt is not None:
        stmt = stmt.where(TlsSession.handshake_time >= start_dt)
    if end_dt is not None:
        stmt = stmt.where(TlsSession.handshake_time < end_dt)
    if src_ip:
        stmt = stmt.where(TlsSession.src_ip == src_ip)
    if dst_ip:
        stmt = stmt.where(TlsSession.dst_ip == dst_ip)
    if sni:
        stmt = stmt.where(TlsSession.sni.ilike(f"%{sni.strip('%')}%"))
    if ja3:
        stmt = stmt.where(TlsSession.ja3 == ja3.strip().lower())
    if ja4:
        stmt = stmt.where(TlsSession.ja4 == ja4.strip())
    if cert_sha256:
        stmt = stmt.where(TlsSession.cert_sha256 == cert_sha256.strip().lower())
    self_signed_bool = _parse_bool(self_signed, "self_signed")
    if self_signed_bool is not None:
        stmt = stmt.where(TlsSession.cert_is_self_signed.is_(self_signed_bool))
    expired_bool = _parse_bool(expired, "expired")
    if expired_bool is not None:
        stmt = stmt.where(TlsSession.cert_is_expired.is_(expired_bool))
    risk_bool = _parse_bool(risk, "risk")
    if risk_bool is True:
        stmt = stmt.where(_non_empty_json(TlsSession.risk_flags))
    elif risk_bool is False:
        stmt = stmt.where(or_(TlsSession.risk_flags.is_(None), cast(TlsSession.risk_flags, String) == "[]"))
    if asset_id is not None:
        stmt = stmt.where(TlsSession.asset_id == asset_id)
    if q:
        needle = q.strip()
        stmt = stmt.where(
            or_(
                TlsSession.sni.ilike(f"%{needle}%"),
                TlsSession.ja3.ilike(f"%{needle}%"),
                TlsSession.ja4.ilike(f"%{needle}%"),
                TlsSession.cert_sha256.ilike(f"%{needle}%"),
                TlsSession.cert_subject.ilike(f"%{needle}%"),
            )
        )
    if sort == "-handshake_time":
        stmt = stmt.order_by(TlsSession.handshake_time.desc(), TlsSession.id.desc())
    else:
        stmt = stmt.order_by(TlsSession.handshake_time.asc(), TlsSession.id.asc())
    return paginate(db, stmt, params, schema=sc.tls_to_dict)


# ===========================================================================
# TLS decryption key-log store (NSS SSLKEYLOGFILE)
# ===========================================================================
_KEYLOG_MAX_REJECTED_IN_RESPONSE = 50


async def _read_limited_request_body(request: Request, limit: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        if not chunk:
            continue
        total += len(chunk)
        if total > limit:
            raise AppError(
                413,
                "PAYLOAD_TOO_LARGE",
                "key-log 超过大小限制",
                details={"max_bytes": limit},
            )
        chunks.append(chunk)
    return b"".join(chunks)


def _keylog_source_name(filename: str | None) -> str | None:
    if not filename:
        return None
    name = str(filename).replace("\\", "/").rsplit("/", 1)[-1].strip()
    return name[:255] or None


@router.post("/tls/keys/import", summary="导入 NSS key-log 密钥")
async def import_tls_keys(
    request: Request,
    file: UploadFile | None = File(None),
    keylog: UploadFile | None = File(None),
    db: Session = Depends(get_db),
    user: User = Depends(require_admin),
) -> dict[str, Any]:
    limit = tls_decrypt.MAX_KEYLOG_BYTES
    content_type = (request.headers.get("content-type") or "").lower()
    upload = file or keylog
    filename: str | None = None
    if content_type.startswith("multipart/form-data") or upload is not None:
        if upload is None:
            raise ValidationAppError(
                "缺少 key-log 文件",
                details=[{"field": "file", "message": "请以 multipart 字段 file 上传 key-log 文件"}],
            )
        filename = upload.filename
        data = await upload.read(limit + 1)
    else:
        data = await _read_limited_request_body(request, limit)
    if len(data) > limit:
        raise AppError(
            413,
            "PAYLOAD_TOO_LARGE",
            "key-log 超过大小限制",
            details={"max_bytes": limit},
        )
    if not data or not data.strip():
        raise ValidationAppError(
            "key-log 内容为空或没有有效条目",
            details=[{"field": "file", "reason": "no_valid_entries", "message": "未找到可导入的密钥行"}],
        )
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise ValidationAppError(
            "key-log 文件必须为 UTF-8 文本",
            details=[{"field": "file", "reason": "invalid_encoding", "message": "无法按 UTF-8 解码"}],
        )
    try:
        parsed = tls_decrypt.parse_keylog_text(text)
    except tls_decrypt.KeylogFormatError as exc:
        message = "key-log 行数超过限制" if exc.reason == "too_many_lines" else "key-log 格式无效"
        raise ValidationAppError(
            message,
            details=[{
                "field": "file",
                "reason": exc.reason,
                "message": f"最多 {tls_decrypt.MAX_KEYLOG_LINES} 行",
            }],
        )
    if not parsed.entries:
        raise ValidationAppError(
            "key-log 中没有可导入的有效密钥行",
            details=[{
                "field": "file",
                "reason": "no_valid_entries",
                "rejected": len(parsed.rejected),
                "rejected_lines": parsed.rejected[:_KEYLOG_MAX_REJECTED_IN_RESPONSE],
            }],
        )
    source = _keylog_source_name(filename) or "api:text"
    result = tls_keys.import_keylog_entries(
        db, parsed, source=source, user_id=getattr(user, "id", None)
    )
    _audit(
        db, request, user, "capture.tls_key.import", "tls_key", None,
        {
            "source": source,
            "imported": result["imported"],
            "updated": result["updated"],
            "duplicates": result["duplicates"],
            "rejected": result["rejected"],
            "total_lines": result["total_lines"],
        },
    )
    db.commit()
    return result


@router.get("/tls/keys", summary="TLS 解密密钥列表")
def list_tls_keys(
    label: str | None = Query(None),
    params: PageParams = Depends(),
    db: Session = Depends(get_db),
    _user: User = Depends(_VIEWER),
) -> dict[str, Any]:
    stmt = select(TlsSessionKey)
    if label:
        stmt = stmt.where(TlsSessionKey.label == label.strip())
    stmt = stmt.order_by(TlsSessionKey.id.desc())
    return paginate(db, stmt, params, schema=sc.tls_key_to_dict)


@router.delete("/tls/keys", summary="清空 TLS 解密密钥")
def clear_tls_keys(
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_admin),
) -> dict[str, Any]:
    deleted = tls_keys.clear_keys(db)
    _audit(
        db, request, user, "capture.tls_key.clear", "tls_key", None,
        {"deleted": deleted},
    )
    db.commit()
    return {"deleted": deleted}


@router.delete("/tls/keys/{key_id}", summary="删除 TLS 解密密钥")
def delete_tls_key(
    key_id: int,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_admin),
) -> Response:
    row = db.get(TlsSessionKey, key_id)
    if row is None:
        raise NotFoundError("TLS 密钥不存在")
    meta = {"label": row.label, "client_random": row.client_random}
    tls_keys.delete_key(db, key_id)
    _audit(
        db, request, user, "capture.tls_key.delete", "tls_key", key_id,
        meta,
    )
    db.commit()
    return Response(status_code=204)


@router.get("/tls/{session_id}", summary="TLS 会话详情")
def get_tls(
    session_id: int,
    db: Session = Depends(get_db),
    _user: User = Depends(_VIEWER),
) -> dict[str, Any]:
    sess = db.get(TlsSession, session_id)
    if sess is None:
        raise NotFoundError("TLS 会话不存在")
    return sc.tls_to_dict(sess)


# ===========================================================================
# recovered files
# ===========================================================================
@router.get("/files", summary="还原文件列表")
def list_files(
    start: str | None = Query(None),
    end: str | None = Query(None),
    mime_type: str | None = Query(None),
    file_type: str | None = Query(None),
    extension: str | None = Query(None),
    av_verdict: str | None = Query(None),
    source_protocol: str | None = Query(None),
    direction: str | None = Query(None),
    sha256: str | None = Query(None),
    md5: str | None = Query(None),
    filename: str | None = Query(None),
    quarantined: str | None = Query(None),
    sort: str = Query("-first_seen"),
    params: PageParams = Depends(),
    db: Session = Depends(get_db),
    _user: User = Depends(_VIEWER),
) -> dict[str, Any]:
    _bad_sort(sort, ["-first_seen", "first_seen"])
    start_dt, end_dt = _optional_range(start, end)
    stmt = select(RecoveredFile)
    if start_dt is not None:
        stmt = stmt.where(RecoveredFile.first_seen >= start_dt)
    if end_dt is not None:
        stmt = stmt.where(RecoveredFile.first_seen < end_dt)
    if mime_type:
        stmt = stmt.where(RecoveredFile.mime_type == mime_type)
    if file_type:
        stmt = stmt.where(RecoveredFile.file_type == file_type)
    if extension:
        ext = extension.strip().lower().lstrip(".")
        stmt = stmt.where(func.lower(RecoveredFile.extension) == ext)
    if av_verdict:
        verdict_filter = "unknown" if av_verdict == "unscanned" else av_verdict
        stmt = stmt.where(RecoveredFile.av_verdict == verdict_filter)
    if source_protocol:
        stmt = stmt.where(func.upper(RecoveredFile.source_protocol) == source_protocol.upper())
    if direction:
        stmt = stmt.where(RecoveredFile.direction == direction)
    if sha256:
        stmt = stmt.where(RecoveredFile.sha256 == sha256.strip().lower())
    if md5:
        stmt = stmt.where(RecoveredFile.md5 == md5.strip().lower())
    if filename:
        stmt = stmt.where(RecoveredFile.filename.ilike(f"%{filename.strip('%')}%"))
    quarantined_bool = _parse_bool(quarantined, "quarantined")
    if quarantined_bool is not None:
        stmt = stmt.where(RecoveredFile.quarantined.is_(quarantined_bool))
    if sort == "-first_seen":
        stmt = stmt.order_by(RecoveredFile.first_seen.desc(), RecoveredFile.id.desc())
    else:
        stmt = stmt.order_by(RecoveredFile.first_seen.asc(), RecoveredFile.id.asc())
    return paginate(db, stmt, params, schema=sc.file_to_dict)


@router.get("/files/{file_id}", summary="还原文件详情")
def get_file(
    file_id: int,
    db: Session = Depends(get_db),
    _user: User = Depends(_VIEWER),
) -> dict[str, Any]:
    rf = db.get(RecoveredFile, file_id)
    if rf is None:
        raise NotFoundError("还原文件不存在")
    return sc.file_to_dict(rf)


@router.get("/files/{file_id}/download", summary="下载隔离区还原文件")
def download_file(
    file_id: int,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_analyst),
) -> FileResponse:
    rf = db.get(RecoveredFile, file_id)
    if rf is None:
        raise NotFoundError("还原文件不存在")
    try:
        path = storage.resolve_data_path(rf.storage_path, must_exist=True)
    except Exception as exc:
        raise AppError(
            409, "FILE_UNAVAILABLE", "还原文件内容不存在或已被清理", details={"reason": str(exc)}
        )
    if not path.is_file():
        raise AppError(409, "FILE_UNAVAILABLE", "还原文件内容不存在或已被清理", details={"reason": "file missing"})
    _audit(
        db, request, user, "capture.file.download", "recovered_file", rf.id,
        {"filename": rf.filename, "sha256": rf.sha256, "size_bytes": rf.size_bytes, "av_verdict": rf.av_verdict},
    )
    db.commit()
    return FileResponse(
        path=str(path),
        media_type="application/octet-stream",
        filename=rf.filename or f"file-{rf.id}.bin",
        headers={
            "X-Content-Type-Options": "nosniff",
            "X-NDR-File-SHA256": rf.sha256 or "",
        },
    )


# ===========================================================================
# startup hook
# ===========================================================================
def on_startup(app: Any) -> None:
    try:
        result = service.startup_capture_tasks()
        if any((result.get("recovered"), result.get("resumed"), result.get("failed"), result.get("auto_created"))) or result.get("note"):
            logger.info("capture startup tasks: %s", result)
    except Exception:  # pragma: no cover
        logger.exception("capture startup task recovery failed")
    service.ensure_scheduler_jobs()


routers = [router]
