"""Response domain routes: /response (vendors, firewalls, policies, actions, stats)."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Query, Request, Response
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.core import (
    NotFoundError,
    PageParams,
    get_db,
    page_response,
    parse_datetime,
    require_admin,
    require_analyst,
    require_role,
    get_current_user,
    utcnow,
    to_iso,
)
from app.core.schemas import BatchDeleteIn
from app.core.time import ensure_utc
from app.models.enums import Role
from app.models.response import FirewallDevice, ResponseAction, ResponseActionLog, ResponsePolicy

from . import service
from .schemas import (
    ActionApproveIn,
    ActionRejectIn,
    FirewallDeviceCreate,
    FirewallDeviceUpdate,
    ResponseActionCreate,
    ResponsePolicyCreate,
    ResponsePolicyUpdate,
)
from .vendors import list_vendors, verification_matrix

router = APIRouter(prefix="/response", tags=["response"])


def on_startup(app: Any) -> None:
    service.install_hooks(app)


def _get(db: Session, model: Any, obj_id: int, name: str) -> Any:
    obj = db.get(model, obj_id)
    if obj is None:
        raise NotFoundError(f"{name}不存在", details={"id": obj_id})
    return obj


# ---------------------------------------------------------------------------
# Vendors
# ---------------------------------------------------------------------------
@router.get("/vendors", summary="内置防火墙厂商预设")
def get_vendors(user: Any = Depends(require_role(Role.VIEWER))) -> dict[str, Any]:
    return {"items": list_vendors()}


@router.get("/vendors/verification-matrix", summary="防火墙厂商联动验证矩阵（真实设备/协议级/模拟）")
def get_vendor_verification_matrix(user: Any = Depends(require_role(Role.VIEWER))) -> dict[str, Any]:
    return verification_matrix()


# ---------------------------------------------------------------------------
# Firewall devices
# ---------------------------------------------------------------------------
@router.get("/firewalls", summary="响应设备列表")
def list_firewalls(
    vendor: str | None = Query(None),
    mode: str | None = Query(None),
    enabled: bool | None = Query(None),
    q: str | None = Query(None, max_length=128),
    params: PageParams = Depends(),
    user: Any = Depends(require_role(Role.VIEWER)),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    stmt = select(FirewallDevice)
    count_stmt = select(func.count()).select_from(FirewallDevice)
    conds = []
    if vendor:
        conds.append(FirewallDevice.vendor == vendor)
    if mode:
        conds.append(FirewallDevice.mode == mode)
    if enabled is not None:
        conds.append(FirewallDevice.enabled.is_(bool(enabled)))
    if q:
        like = f"%{q.strip()}%"
        conds.append(or_(FirewallDevice.name.ilike(like), FirewallDevice.host.ilike(like),
                         FirewallDevice.base_url.ilike(like)))
    for c in conds:
        stmt = stmt.where(c)
        count_stmt = count_stmt.where(c)
    total = int(db.scalar(count_stmt) or 0)
    rows = db.scalars(
        stmt.order_by(FirewallDevice.id.desc()).offset(params.offset).limit(params.limit)
    ).all()
    return page_response([service.serialize_device(d) for d in rows], total, params.page, params.page_size)


@router.post("/firewalls", status_code=201, summary="新增响应设备")
def create_firewall(
    body: FirewallDeviceCreate,
    request: Request,
    user: Any = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    device = service.create_device(db, body.model_dump(), request=request, user=user)
    db.commit()
    db.refresh(device)
    return service.serialize_device(device)


@router.get("/firewalls/{device_id}", summary="响应设备详情")
def get_firewall(
    device_id: int,
    user: Any = Depends(require_role(Role.VIEWER)),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    return service.serialize_device(_get(db, FirewallDevice, device_id, "响应设备"))


@router.patch("/firewalls/{device_id}", summary="修改响应设备")
def update_firewall(
    device_id: int,
    body: FirewallDeviceUpdate,
    request: Request,
    user: Any = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    device = _get(db, FirewallDevice, device_id, "响应设备")
    service.update_device(db, device, body.model_dump(exclude_unset=True), request=request, user=user)
    db.commit()
    db.refresh(device)
    return service.serialize_device(device)


@router.delete("/firewalls/{device_id}", status_code=204, summary="删除响应设备")
def delete_firewall(
    device_id: int,
    request: Request,
    user: Any = Depends(require_admin),
    db: Session = Depends(get_db),
) -> Response:
    device = _get(db, FirewallDevice, device_id, "响应设备")
    service.delete_device(db, device, request=request, user=user)
    db.commit()
    return Response(status_code=204)


@router.post("/firewalls/batch-delete", summary="批量删除响应设备")
def batch_delete_firewalls(
    body: BatchDeleteIn,
    request: Request,
    user: Any = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    return service.batch_delete_devices(db, list(body.ids), request=request, user=user)


@router.post("/firewalls/{device_id}/test", summary="测试设备连接")
def test_firewall(
    device_id: int,
    request: Request,
    user: Any = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    device = _get(db, FirewallDevice, device_id, "响应设备")
    result = service.test_device(db, device, request=request, user=user)
    db.commit()
    return result


# ---------------------------------------------------------------------------
# Policies
# ---------------------------------------------------------------------------
@router.get("/policies", summary="响应策略列表")
def list_policies(
    enabled: bool | None = Query(None),
    mode: str | None = Query(None),
    action_type: str | None = Query(None),
    device_id: int | None = Query(None),
    params: PageParams = Depends(),
    user: Any = Depends(require_role(Role.VIEWER)),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    conds = []
    if enabled is not None:
        conds.append(ResponsePolicy.enabled.is_(bool(enabled)))
    if mode:
        conds.append(ResponsePolicy.mode == mode)
    if action_type:
        conds.append(ResponsePolicy.action_type == action_type)
    if device_id is not None:
        conds.append(ResponsePolicy.device_id == device_id)
    total = int(db.scalar(select(func.count()).select_from(ResponsePolicy).where(*conds)) or 0)
    rows = db.scalars(
        select(ResponsePolicy).where(*conds)
        .order_by(ResponsePolicy.priority.asc(), ResponsePolicy.id.asc())
        .offset(params.offset).limit(params.limit)
    ).all()
    return page_response([service.serialize_policy(p) for p in rows], total, params.page, params.page_size)


@router.post("/policies", status_code=201, summary="新增响应策略")
def create_policy(
    body: ResponsePolicyCreate,
    request: Request,
    user: Any = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    policy = service.create_policy(db, body.model_dump(), request=request, user=user)
    db.commit()
    db.refresh(policy)
    return service.serialize_policy(policy)


@router.get("/policies/{policy_id}", summary="响应策略详情")
def get_policy(
    policy_id: int,
    user: Any = Depends(require_role(Role.VIEWER)),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    return service.serialize_policy(_get(db, ResponsePolicy, policy_id, "响应策略"))


@router.patch("/policies/{policy_id}", summary="修改响应策略")
def update_policy(
    policy_id: int,
    body: ResponsePolicyUpdate,
    request: Request,
    user: Any = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    policy = _get(db, ResponsePolicy, policy_id, "响应策略")
    service.update_policy(db, policy, body.model_dump(exclude_unset=True), request=request, user=user)
    db.commit()
    db.refresh(policy)
    return service.serialize_policy(policy)


@router.delete("/policies/{policy_id}", status_code=204, summary="删除响应策略")
def delete_policy(
    policy_id: int,
    request: Request,
    user: Any = Depends(require_admin),
    db: Session = Depends(get_db),
) -> Response:
    policy = _get(db, ResponsePolicy, policy_id, "响应策略")
    service.delete_policy(db, policy, request=request, user=user)
    db.commit()
    return Response(status_code=204)


@router.post("/policies/batch-delete", summary="批量删除响应策略")
def batch_delete_policies(
    body: BatchDeleteIn,
    request: Request,
    user: Any = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    return service.batch_delete_policies(db, list(body.ids), request=request, user=user)


# ---------------------------------------------------------------------------
# Actions
# ---------------------------------------------------------------------------
def _device_names(db: Session, actions: list[ResponseAction]) -> dict[int, str]:
    ids = {a.firewall_device_id for a in actions if a.firewall_device_id is not None}
    if not ids:
        return {}
    rows = db.execute(select(FirewallDevice.id, FirewallDevice.name).where(FirewallDevice.id.in_(ids))).all()
    return {int(r[0]): r[1] for r in rows}


@router.get("/actions", summary="响应动作列表")
def list_actions(
    status: list[str] | None = Query(None),
    action_type: str | None = Query(None),
    firewall_device_id: int | None = Query(None),
    incident_id: int | None = Query(None),
    alert_id: int | None = Query(None),
    is_simulated: bool | None = Query(None),
    dry_run: bool | None = Query(None),
    approval_status: str | None = Query(None),
    requested_by: int | None = Query(None),
    start: str | None = Query(None),
    end: str | None = Query(None),
    q: str | None = Query(None, max_length=256),
    include: str | None = Query(None),
    sort: str = Query("-created_at"),
    params: PageParams = Depends(),
    user: Any = Depends(require_role(Role.VIEWER)),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    conds = []
    if status:
        conds.append(ResponseAction.status.in_(status))
    if action_type:
        conds.append(ResponseAction.action_type == action_type)
    if firewall_device_id is not None:
        conds.append(ResponseAction.firewall_device_id == firewall_device_id)
    if incident_id is not None:
        conds.append(ResponseAction.incident_id == incident_id)
    if alert_id is not None:
        conds.append(ResponseAction.alert_id == alert_id)
    if is_simulated is not None:
        conds.append(ResponseAction.is_simulated.is_(bool(is_simulated)))
    if dry_run is not None:
        conds.append(ResponseAction.dry_run.is_(bool(dry_run)))
    if approval_status:
        conds.append(ResponseAction.approval_status == approval_status)
    if requested_by is not None:
        conds.append(ResponseAction.requested_by == requested_by)
    if start:
        conds.append(ResponseAction.created_at >= parse_datetime(start, "start"))
    if end:
        conds.append(ResponseAction.created_at <= parse_datetime(end, "end"))
    if q:
        like = f"%{q.strip()}%"
        conds.append(or_(ResponseAction.target_value.ilike(like), ResponseAction.action_uid.ilike(like)))
    total = int(db.scalar(select(func.count()).select_from(ResponseAction).where(*conds)) or 0)
    sort_map = {
        "created_at": ResponseAction.created_at.asc(),
        "-created_at": ResponseAction.created_at.desc(),
        "finished_at": ResponseAction.finished_at.asc(),
        "-finished_at": ResponseAction.finished_at.desc(),
        "id": ResponseAction.id.asc(),
        "-id": ResponseAction.id.desc(),
        "updated_at": ResponseAction.updated_at.asc(),
        "-updated_at": ResponseAction.updated_at.desc(),
    }
    order = sort_map.get(sort or "-created_at", ResponseAction.created_at.desc())
    rows = db.scalars(
        select(ResponseAction).where(*conds).order_by(order, ResponseAction.id.desc())
        .offset(params.offset).limit(params.limit)
    ).all()
    names = _device_names(db, rows)
    with_result = include is not None and "result" in [x.strip() for x in include.split(",")]
    items = [
        service.serialize_action(a, device_name=names.get(a.firewall_device_id), include_result=with_result)
        for a in rows
    ]
    return page_response(items, total, params.page, params.page_size)


@router.post("/actions", status_code=201, summary="创建响应动作")
def create_action(
    body: ResponseActionCreate,
    request: Request,
    user: Any = Depends(require_analyst),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    action = service.create_action(
        db,
        action_type=body.action_type,
        target_value=body.target_value,
        target_asset_id=body.target_asset_id,
        target_type=body.target_type,
        firewall_device_id=body.firewall_device_id,
        policy_id=body.policy_id,
        incident_id=body.incident_id,
        alert_id=body.alert_id,
        parameters=body.parameters,
        dry_run=body.dry_run,
        reason=body.reason,
        confirm_token=body.confirm_token,
        request=request,
        user=user,
    )
    db.commit()
    db.refresh(action)
    device = db.get(FirewallDevice, action.firewall_device_id) if action.firewall_device_id else None
    return service.serialize_action(action, device_name=device.name if device else None)


@router.get("/actions/{action_id}", summary="响应动作详情")
def get_action(
    action_id: int,
    user: Any = Depends(require_role(Role.VIEWER)),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    action = _get(db, ResponseAction, action_id, "响应动作")
    logs = db.scalars(
        select(ResponseActionLog).where(ResponseActionLog.action_id == action.id)
        .order_by(ResponseActionLog.attempt.asc(), ResponseActionLog.id.asc())
    ).all()
    device = db.get(FirewallDevice, action.firewall_device_id) if action.firewall_device_id else None
    return service.serialize_action(action, device_name=device.name if device else None, logs=list(logs))


@router.get("/actions/{action_id}/logs", summary="响应动作执行日志")
def get_action_logs(
    action_id: int,
    user: Any = Depends(require_role(Role.VIEWER)),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    action = _get(db, ResponseAction, action_id, "响应动作")
    logs = db.scalars(
        select(ResponseActionLog).where(ResponseActionLog.action_id == action.id)
        .order_by(ResponseActionLog.attempt.asc(), ResponseActionLog.id.asc())
    ).all()
    return {"items": [service.serialize_log(x) for x in logs], "total": len(logs)}


@router.post("/actions/{action_id}/approve", summary="审批通过并执行")
def approve_action(
    action_id: int,
    request: Request,
    body: ActionApproveIn | None = None,
    user: Any = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    action = _get(db, ResponseAction, action_id, "响应动作")
    service.approve_action(db, action, request=request, user=user,
                           note=body.note if body else None)
    db.commit()
    db.refresh(action)
    logs = db.scalars(
        select(ResponseActionLog).where(ResponseActionLog.action_id == action.id)
        .order_by(ResponseActionLog.attempt.asc(), ResponseActionLog.id.asc())
    ).all()
    device = db.get(FirewallDevice, action.firewall_device_id) if action.firewall_device_id else None
    return service.serialize_action(action, device_name=device.name if device else None, logs=list(logs))


@router.post("/actions/{action_id}/reject", summary="审批拒绝")
def reject_action(
    action_id: int,
    request: Request,
    body: ActionRejectIn | None = None,
    user: Any = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    action = _get(db, ResponseAction, action_id, "响应动作")
    service.reject_action(db, action, request=request, user=user, reason=body.reason if body else None)
    db.commit()
    db.refresh(action)
    device = db.get(FirewallDevice, action.firewall_device_id) if action.firewall_device_id else None
    return service.serialize_action(action, device_name=device.name if device else None, logs=[])


@router.post("/actions/{action_id}/cancel", summary="取消响应动作")
def cancel_action(
    action_id: int,
    request: Request,
    user: Any = Depends(require_analyst),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    action = _get(db, ResponseAction, action_id, "响应动作")
    service.cancel_action(db, action, request=request, user=user)
    db.commit()
    db.refresh(action)
    device = db.get(FirewallDevice, action.firewall_device_id) if action.firewall_device_id else None
    return service.serialize_action(action, device_name=device.name if device else None)


@router.post("/actions/{action_id}/retry", summary="重试失败动作")
def retry_action(
    action_id: int,
    request: Request,
    user: Any = Depends(require_analyst),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    action = _get(db, ResponseAction, action_id, "响应动作")
    service.retry_action(db, action, request=request, user=user)
    db.commit()
    db.refresh(action)
    logs = db.scalars(
        select(ResponseActionLog).where(ResponseActionLog.action_id == action.id)
        .order_by(ResponseActionLog.attempt.asc(), ResponseActionLog.id.asc())
    ).all()
    device = db.get(FirewallDevice, action.firewall_device_id) if action.firewall_device_id else None
    return service.serialize_action(action, device_name=device.name if device else None, logs=list(logs))


@router.post("/actions/{action_id}/rollback", status_code=201, summary="回滚已成功动作")
def rollback_action(
    action_id: int,
    request: Request,
    user: Any = Depends(require_analyst),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    action = _get(db, ResponseAction, action_id, "响应动作")
    comp = service.rollback_action(db, action, request=request, user=user)
    db.commit()
    db.refresh(comp)
    db.refresh(action)
    device = db.get(FirewallDevice, comp.firewall_device_id) if comp.firewall_device_id else None
    return {
        "action": service.serialize_action(comp, device_name=device.name if device else None),
        "original_action_id": action.id,
        "original_status": action.status,
    }


# ---------------------------------------------------------------------------
# Stats
# ---------------------------------------------------------------------------
def _bucket_key(dt: Any, hourly: bool) -> str:
    dt = ensure_utc(dt)
    if hourly:
        return dt.strftime("%Y-%m-%dT%H:00:00Z")
    return dt.strftime("%Y-%m-%d")


@router.get("/stats", summary="响应动作统计")
def response_stats(
    start: str | None = Query(None),
    end: str | None = Query(None),
    user: Any = Depends(require_role(Role.VIEWER)),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    now = utcnow()
    from datetime import timedelta
    end_dt = parse_datetime(end, "end") if end else now
    start_dt = parse_datetime(start, "start") if start else end_dt - timedelta(days=7)
    if start_dt >= end_dt:
        from app.core import ValidationAppError
        raise ValidationAppError("start 必须早于 end", details=[{"field": "start", "message": "start 必须早于 end"}])
    span_days = (end_dt - start_dt).total_seconds() / 86400.0
    if span_days > 366:
        from app.core import ValidationAppError
        raise ValidationAppError("统计时间跨度不能超过 366 天", details=[{"field": "start", "message": "跨度不超过 366 天"}])
    rows = db.scalars(
        select(ResponseAction).where(ResponseAction.created_at >= start_dt, ResponseAction.created_at <= end_dt)
    ).all()
    by_status: dict[str, int] = {}
    type_acc: dict[str, dict[str, int]] = {}
    device_acc: dict[int | None, int] = {}
    simulated = live = pending_approval = 0
    durations: list[float] = []
    hourly = span_days <= 2.0
    timeline: dict[str, int] = {}
    for a in rows:
        by_status[a.status] = by_status.get(a.status, 0) + 1
        t = type_acc.setdefault(a.action_type, {"count": 0, "success": 0, "failed": 0})
        t["count"] += 1
        if a.status == "success":
            t["success"] += 1
        elif a.status == "failed":
            t["failed"] += 1
        if a.firewall_device_id is not None:
            device_acc[a.firewall_device_id] = device_acc.get(a.firewall_device_id, 0) + 1
        if a.is_simulated:
            simulated += 1
        else:
            live += 1
        if a.status == "pending_approval":
            pending_approval += 1
        if a.started_at and a.finished_at:
            s = ensure_utc(a.started_at); f = ensure_utc(a.finished_at)
            if s is not None and f is not None and f >= s:
                durations.append((f - s).total_seconds() * 1000.0)
        if a.created_at is not None:
            k = _bucket_key(a.created_at, hourly)
            timeline[k] = timeline.get(k, 0) + 1
    by_device = []
    if device_acc:
        devs = {d.id: d for d in db.scalars(select(FirewallDevice).where(FirewallDevice.id.in_(list(device_acc)))).all()}
        for did, cnt in sorted(device_acc.items(), key=lambda kv: -kv[1]):
            d = devs.get(did)
            by_device.append({
                "device_id": did,
                "name": d.name if d else None,
                "vendor": d.vendor if d else None,
                "count": cnt,
            })
    out: dict[str, Any] = {
        "total": len(rows),
        "by_status": by_status,
        "by_action_type": [
            {"action_type": k, **v} for k, v in sorted(type_acc.items(), key=lambda kv: -kv[1]["count"])
        ],
        "by_device": by_device,
        "simulated": simulated,
        "live": live,
        "pending_approval": pending_approval,
        "timeline": [{"bucket": k, "count": timeline[k]} for k in sorted(timeline.keys())],
        "start": to_iso(start_dt),
        "end": to_iso(end_dt),
        "bucket": "hour" if hourly else "day",
    }
    if durations:
        out["avg_duration_ms"] = round(sum(durations) / len(durations), 1)
    return out
