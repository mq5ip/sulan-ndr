"""Notifications and broadcasts HTTP routers."""
from __future__ import annotations

from datetime import timedelta
from typing import Any

from fastapi import APIRouter, Depends, Query, Request, Response
from sqlalchemy import and_, case, func, or_, select
from sqlalchemy.orm import Session

from app.core import (
    NotFoundError,
    ValidationAppError,
    get_db,
    page_response,
    parse_datetime,
    require_admin,
    require_analyst,
    require_role,
    to_iso,
    utcnow,
    write_audit,
)
from app.core.pagination import PageParams
from app.core.schemas import BatchDeleteIn
from app.models.enums import Role
from app.models.notification import (
    Broadcast,
    NotificationChannel,
    NotificationDelivery,
    NotificationRoute,
)

from . import service
from .schemas import (
    BroadcastAckIn,
    BroadcastCreateIn,
    BroadcastSuppressIn,
    ChannelCreateIn,
    ChannelUpdateIn,
    RouteCreateIn,
    RouteUpdateIn,
)

router_notifications = APIRouter(prefix="/notifications", tags=["notifications"])
router_broadcasts = APIRouter(prefix="/broadcasts", tags=["broadcasts"])
routers = [router_notifications, router_broadcasts]


def on_startup(app: Any) -> None:
    service.install_hooks(app)


def _viewer():
    return require_role(Role.VIEWER)


def _parse_time_range(start: str | None, end: str | None, *, default_days: int | None = 7) -> tuple[Any, Any]:
    now = utcnow()
    start_dt = parse_datetime(start, "start") if start else None
    end_dt = parse_datetime(end, "end") if end else None
    if end_dt is None:
        end_dt = now
    if start_dt is None and default_days is not None:
        start_dt = end_dt - timedelta(days=default_days)
    if start_dt is not None and start_dt >= end_dt:
        raise ValidationAppError("start 必须早于 end", details=[{"field": "start", "message": "start 必须早于 end"}])
    return start_dt, end_dt


# ===========================================================================
# Channels
# ===========================================================================
@router_notifications.get("/channels")
def list_channels(
    type: str | None = Query(None),
    enabled: bool | None = Query(None),
    q: str | None = Query(None),
    params: PageParams = Depends(),
    db: Session = Depends(get_db),
    user: Any = Depends(_viewer()),
):
    stmt = select(NotificationChannel)
    if type:
        stmt = stmt.where(NotificationChannel.type == type)
    if enabled is not None:
        stmt = stmt.where(NotificationChannel.enabled.is_(enabled))
    if q and q.strip():
        like = f"%{q.strip()}%"
        stmt = stmt.where(or_(NotificationChannel.name.ilike(like), NotificationChannel.type.ilike(like)))
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = db.scalars(
        stmt.order_by(NotificationChannel.id.asc())
        .offset((params.page - 1) * params.page_size).limit(params.page_size)
    ).all()
    return page_response([service.serialize_channel(c) for c in rows], int(total), params.page, params.page_size)


@router_notifications.post("/channels", status_code=201)
def create_channel(
    body: ChannelCreateIn,
    request: Request,
    db: Session = Depends(get_db),
    user: Any = Depends(require_admin),
):
    ch = service.create_channel(db, body.model_dump(exclude_unset=True), request=request, user=user)
    db.commit()
    db.refresh(ch)
    return service.serialize_channel(ch)


@router_notifications.get("/channels/{channel_id}")
def get_channel(
    channel_id: int,
    db: Session = Depends(get_db),
    user: Any = Depends(_viewer()),
):
    ch = db.get(NotificationChannel, channel_id)
    if ch is None:
        raise NotFoundError("通知渠道不存在")
    return service.serialize_channel(ch)


@router_notifications.patch("/channels/{channel_id}")
def update_channel(
    channel_id: int,
    body: ChannelUpdateIn,
    request: Request,
    db: Session = Depends(get_db),
    user: Any = Depends(require_admin),
):
    ch = db.get(NotificationChannel, channel_id)
    if ch is None:
        raise NotFoundError("通知渠道不存在")
    service.update_channel(db, ch, body.model_dump(exclude_unset=True), request=request, user=user)
    db.commit()
    db.refresh(ch)
    return service.serialize_channel(ch)


@router_notifications.delete("/channels/{channel_id}", status_code=204)
def delete_channel(
    channel_id: int,
    request: Request,
    db: Session = Depends(get_db),
    user: Any = Depends(require_admin),
):
    ch = db.get(NotificationChannel, channel_id)
    if ch is None:
        raise NotFoundError("通知渠道不存在")
    service.delete_channel(db, ch, request=request, user=user)
    db.commit()
    return Response(status_code=204)


@router_notifications.post("/channels/batch-delete", summary="批量删除通知渠道")
def batch_delete_channels(
    body: BatchDeleteIn,
    request: Request,
    db: Session = Depends(get_db),
    user: Any = Depends(require_admin),
):
    return service.batch_delete_channels(db, list(body.ids), request=request, user=user)


@router_notifications.post("/channels/{channel_id}/test")
def test_channel(
    channel_id: int,
    request: Request,
    db: Session = Depends(get_db),
    user: Any = Depends(require_admin),
):
    ch = db.get(NotificationChannel, channel_id)
    if ch is None:
        raise NotFoundError("通知渠道不存在")
    result = service.test_channel(db, ch, request=request, user=user)
    db.commit()
    return result


# ===========================================================================
# Routes
# ===========================================================================
def _channel_names(db: Session, ids: set[int]) -> dict[int, str]:
    if not ids:
        return {}
    rows = db.execute(select(NotificationChannel.id, NotificationChannel.name).where(NotificationChannel.id.in_(ids))).all()
    return {int(r[0]): r[1] for r in rows}


@router_notifications.get("/routes")
def list_routes(
    channel_id: int | None = Query(None),
    enabled: bool | None = Query(None),
    q: str | None = Query(None),
    params: PageParams = Depends(),
    db: Session = Depends(get_db),
    user: Any = Depends(_viewer()),
):
    stmt = select(NotificationRoute)
    if channel_id is not None:
        stmt = stmt.where(NotificationRoute.channel_id == channel_id)
    if enabled is not None:
        stmt = stmt.where(NotificationRoute.enabled.is_(enabled))
    if q and q.strip():
        stmt = stmt.where(NotificationRoute.name.ilike(f"%{q.strip()}%"))
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = db.scalars(
        stmt.order_by(NotificationRoute.priority.asc(), NotificationRoute.id.asc())
        .offset((params.page - 1) * params.page_size).limit(params.page_size)
    ).all()
    names = _channel_names(db, {r.channel_id for r in rows})
    items = [service.serialize_route(r, names.get(r.channel_id)) for r in rows]
    return page_response(items, int(total), params.page, params.page_size)


@router_notifications.post("/routes", status_code=201)
def create_route(
    body: RouteCreateIn,
    request: Request,
    db: Session = Depends(get_db),
    user: Any = Depends(require_admin),
):
    route = service.create_route(db, body.model_dump(exclude_unset=True), request=request, user=user)
    db.commit()
    db.refresh(route)
    names = _channel_names(db, {route.channel_id})
    return service.serialize_route(route, names.get(route.channel_id))


@router_notifications.get("/routes/{route_id}")
def get_route(
    route_id: int,
    db: Session = Depends(get_db),
    user: Any = Depends(_viewer()),
):
    route = db.get(NotificationRoute, route_id)
    if route is None:
        raise NotFoundError("通知路由不存在")
    names = _channel_names(db, {route.channel_id})
    return service.serialize_route(route, names.get(route.channel_id))


@router_notifications.patch("/routes/{route_id}")
def update_route(
    route_id: int,
    body: RouteUpdateIn,
    request: Request,
    db: Session = Depends(get_db),
    user: Any = Depends(require_admin),
):
    route = db.get(NotificationRoute, route_id)
    if route is None:
        raise NotFoundError("通知路由不存在")
    service.update_route(db, route, body.model_dump(exclude_unset=True), request=request, user=user)
    db.commit()
    db.refresh(route)
    names = _channel_names(db, {route.channel_id})
    return service.serialize_route(route, names.get(route.channel_id))


@router_notifications.delete("/routes/{route_id}", status_code=204)
def delete_route(
    route_id: int,
    request: Request,
    db: Session = Depends(get_db),
    user: Any = Depends(require_admin),
):
    route = db.get(NotificationRoute, route_id)
    if route is None:
        raise NotFoundError("通知路由不存在")
    service.delete_route(db, route, request=request, user=user)
    db.commit()
    return Response(status_code=204)


@router_notifications.post("/routes/batch-delete", summary="批量删除通知路由")
def batch_delete_routes(
    body: BatchDeleteIn,
    request: Request,
    db: Session = Depends(get_db),
    user: Any = Depends(require_admin),
):
    return service.batch_delete_routes(db, list(body.ids), request=request, user=user)


# ===========================================================================
# Deliveries
# ===========================================================================
@router_notifications.get("/deliveries")
def list_deliveries(
    channel_id: int | None = Query(None),
    route_id: int | None = Query(None),
    event_type: str | None = Query(None),
    status: list[str] | None = Query(None),
    ref_type: str | None = Query(None),
    ref_id: int | None = Query(None),
    start: str | None = Query(None),
    end: str | None = Query(None),
    sort: str = Query("-created_at"),
    params: PageParams = Depends(),
    db: Session = Depends(get_db),
    user: Any = Depends(_viewer()),
):
    start_dt, end_dt = _parse_time_range(start, end, default_days=7)
    stmt = select(NotificationDelivery).where(
        NotificationDelivery.created_at >= start_dt, NotificationDelivery.created_at <= end_dt
    )
    if channel_id is not None:
        stmt = stmt.where(NotificationDelivery.channel_id == channel_id)
    if route_id is not None:
        stmt = stmt.where(NotificationDelivery.route_id == route_id)
    if event_type:
        stmt = stmt.where(NotificationDelivery.event_type == event_type)
    if status:
        stmt = stmt.where(NotificationDelivery.status.in_(status))
    if ref_type:
        stmt = stmt.where(NotificationDelivery.ref_type == ref_type)
    if ref_id is not None:
        # ref_id is a VARCHAR column; passing an int binds an INTEGER parameter
        # and PostgreSQL rejects varchar = integer (t31, SQLite tolerated it).
        stmt = stmt.where(NotificationDelivery.ref_id == str(ref_id))
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    order_cols = {"created_at": NotificationDelivery.created_at, "id": NotificationDelivery.id,
                  "updated_at": NotificationDelivery.updated_at, "sent_at": NotificationDelivery.sent_at}
    sort_key = sort or "-created_at"
    desc = sort_key.startswith("-")
    key = sort_key.lstrip("+-")
    col = order_cols.get(key, NotificationDelivery.created_at)
    order = col.desc() if desc else col.asc()
    rows = db.scalars(
        stmt.order_by(order, NotificationDelivery.id.desc())
        .offset((params.page - 1) * params.page_size).limit(params.page_size)
    ).all()
    items = [service.serialize_delivery(d) for d in rows]
    return page_response(items, int(total), params.page, params.page_size)


@router_notifications.get("/deliveries/{delivery_id}")
def get_delivery(
    delivery_id: int,
    db: Session = Depends(get_db),
    user: Any = Depends(_viewer()),
):
    d = db.get(NotificationDelivery, delivery_id)
    if d is None:
        raise NotFoundError("通知投递记录不存在")
    return service.serialize_delivery(d, detail=True, truncate_payload=False)


@router_notifications.post("/deliveries/{delivery_id}/retry")
def retry_delivery(
    delivery_id: int,
    request: Request,
    db: Session = Depends(get_db),
    user: Any = Depends(require_admin),
):
    d = db.get(NotificationDelivery, delivery_id)
    if d is None:
        raise NotFoundError("通知投递记录不存在")
    previous_status = d.status
    service.retry_delivery_sync(db, d)
    write_audit(
        db, request=request, user=user, action="notification.delivery.retry",
        resource_type="notification_delivery", resource_id=d.id,
        detail={"channel_id": d.channel_id, "previous_status": previous_status, "status": d.status},
    )
    db.commit()
    db.refresh(d)
    return service.serialize_delivery(d, detail=True, truncate_payload=False)


@router_notifications.get("/stats")
def delivery_stats(
    start: str | None = Query(None),
    end: str | None = Query(None),
    db: Session = Depends(get_db),
    user: Any = Depends(_viewer()),
):
    now = utcnow()
    start_dt = parse_datetime(start, "start") if start else None
    end_dt = parse_datetime(end, "end") if end else None
    if start_dt is not None and end_dt is not None and start_dt >= end_dt:
        raise ValidationAppError("start 必须早于 end", details=[{"field": "start", "message": "start 必须早于 end"}])
    base: list[Any] = []
    if start_dt is not None:
        base.append(NotificationDelivery.created_at >= start_dt)
    if end_dt is not None:
        base.append(NotificationDelivery.created_at <= end_dt)

    total = int(db.scalar(select(func.count(NotificationDelivery.id)).where(*base)) or 0)
    by_status = {s: 0 for s in ("pending", "sent", "failed", "suppressed", "retrying")}
    for st, cnt in db.execute(
        select(NotificationDelivery.status, func.count()).where(*base).group_by(NotificationDelivery.status)
    ).all():
        by_status[st] = int(cnt)

    by_channel: list[dict[str, Any]] = []
    rows = db.execute(
        select(
            NotificationChannel.id, NotificationChannel.name, NotificationChannel.type,
            func.count(NotificationDelivery.id),
            func.sum(case((NotificationDelivery.status == "sent", 1), else_=0)),
            func.sum(case((NotificationDelivery.status == "failed", 1), else_=0)),
            func.sum(case((NotificationDelivery.status == "suppressed", 1), else_=0)),
        )
        .select_from(NotificationChannel)
        .outerjoin(
            NotificationDelivery,
            and_(NotificationDelivery.channel_id == NotificationChannel.id, *base),
        )
        .group_by(NotificationChannel.id, NotificationChannel.name, NotificationChannel.type)
        .order_by(NotificationChannel.id.asc())
    ).all()
    for cid, cname, ctype, cnt, sent, failed, suppressed in rows:
        by_channel.append({
            "channel_id": int(cid), "name": cname, "type": ctype,
            "sent": int(sent or 0), "failed": int(failed or 0), "suppressed": int(suppressed or 0),
            "total": int(cnt or 0),
        })

    by_event_type = [
        {"event_type": et, "count": int(cnt)}
        for et, cnt in db.execute(
            select(NotificationDelivery.event_type, func.count()).where(*base)
            .group_by(NotificationDelivery.event_type).order_by(func.count().desc())
        ).all()
    ]

    anchor = end_dt if end_dt is not None else now
    cutoff = anchor - timedelta(hours=24)
    last_24h = {"sent": 0, "failed": 0, "suppressed": 0}
    for st, cnt in db.execute(
        select(NotificationDelivery.status, func.count()).where(
            NotificationDelivery.created_at >= cutoff, NotificationDelivery.created_at <= anchor,
            NotificationDelivery.status.in_(("sent", "failed", "suppressed")),
        ).group_by(NotificationDelivery.status)
    ).all():
        last_24h[st] = int(cnt)
    last_sent_at = db.scalar(select(func.max(NotificationDelivery.sent_at)).where(*base)) if base else db.scalar(select(func.max(NotificationDelivery.sent_at)))
    return {
        "total": total, "by_status": by_status, "by_channel": by_channel,
        "by_event_type": by_event_type, "last_24h": last_24h, "last_sent_at": to_iso(last_sent_at),
    }


# ===========================================================================
# Broadcasts
# ===========================================================================
_PRIORITY_ORDER = case(
    (Broadcast.priority == "urgent", 0),
    (Broadcast.priority == "high", 1),
    (Broadcast.priority == "normal", 2),
    (Broadcast.priority == "low", 3),
    else_=4,
)


@router_broadcasts.get("/queue")
def broadcast_queue(
    db: Session = Depends(get_db),
    user: Any = Depends(_viewer()),
):
    now = utcnow()
    active = (
        Broadcast.status.in_(("pending", "queued")),
        or_(Broadcast.expires_at.is_(None), Broadcast.expires_at > now),
        or_(Broadcast.scheduled_at.is_(None), Broadcast.scheduled_at <= now),
    )
    # Opportunistically transition a bounded batch of expired rows before the
    # queue read.  The scheduler job runs once a minute; on a busy host with
    # thousands of stale "pending" alerts the unfiltered queue scan was one of
    # the slowest endpoints (152s observed).  Bounded LIMIT keeps this cheap.
    try:
        stale = db.scalars(
            select(Broadcast)
            .where(
                Broadcast.status.in_(("pending", "queued")),
                Broadcast.expires_at.isnot(None),
                Broadcast.expires_at <= now,
            )
            .order_by(Broadcast.id.asc())
            .limit(2000)
        ).all()
        for b in stale:
            b.status = "expired"
            service.publish_broadcast_updated(db, b)
        if stale:
            db.commit()
    except Exception:
        db.rollback()
    stmt = (
        select(Broadcast)
        .where(*active)
        .order_by(_PRIORITY_ORDER.asc(), Broadcast.created_at.asc(), Broadcast.id.asc())
        .limit(200)
    )
    rows = db.scalars(stmt).all()
    items = [service.serialize_broadcast(b) for b in rows]
    return {"items": items, "total": len(items), "server_time": to_iso(now)}


@router_broadcasts.get("")
def list_broadcasts(
    status: list[str] | None = Query(None),
    priority: str | None = Query(None),
    broadcast_type: str | None = Query(None),
    mode: str | None = Query(None),
    ref_type: str | None = Query(None),
    ref_id: int | None = Query(None),
    start: str | None = Query(None),
    end: str | None = Query(None),
    q: str | None = Query(None),
    sort: str = Query("-created_at"),
    params: PageParams = Depends(),
    db: Session = Depends(get_db),
    user: Any = Depends(_viewer()),
):
    stmt = select(Broadcast)
    if status:
        stmt = stmt.where(Broadcast.status.in_(status))
    if priority:
        stmt = stmt.where(Broadcast.priority == priority)
    if broadcast_type:
        stmt = stmt.where(Broadcast.broadcast_type == broadcast_type)
    if mode:
        stmt = stmt.where(Broadcast.mode == mode)
    if ref_type:
        stmt = stmt.where(Broadcast.ref_type == ref_type)
    if ref_id is not None:
        stmt = stmt.where(Broadcast.ref_id == str(ref_id))
    if start:
        stmt = stmt.where(Broadcast.created_at >= parse_datetime(start, "start"))
    if end:
        stmt = stmt.where(Broadcast.created_at <= parse_datetime(end, "end"))
    if q and q.strip():
        like = f"%{q.strip()}%"
        stmt = stmt.where(or_(Broadcast.text.ilike(like), Broadcast.tts_text.ilike(like), Broadcast.broadcast_uid.ilike(like)))
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    key = (sort or "-created_at").lstrip("+-")
    desc = (sort or "-created_at").startswith("-")
    if key == "priority":
        order = _PRIORITY_ORDER.desc() if desc else _PRIORITY_ORDER.asc()
    else:
        col = {"created_at": Broadcast.created_at, "scheduled_at": Broadcast.scheduled_at,
               "expires_at": Broadcast.expires_at, "id": Broadcast.id}.get(key, Broadcast.created_at)
        order = col.desc() if desc else col.asc()
    rows = db.scalars(
        stmt.order_by(order, Broadcast.id.desc())
        .offset((params.page - 1) * params.page_size).limit(params.page_size)
    ).all()
    items = [service.serialize_broadcast(b) for b in rows]
    return page_response(items, int(total), params.page, params.page_size)


@router_broadcasts.post("", status_code=201)
def create_broadcast(
    body: BroadcastCreateIn,
    request: Request,
    db: Session = Depends(get_db),
    user: Any = Depends(require_analyst),
):
    b = service.create_broadcast(db, body.model_dump(exclude_unset=True), user=user, request=request)
    db.commit()
    db.refresh(b)
    return service.serialize_broadcast(b)


@router_broadcasts.get("/{broadcast_id}")
def get_broadcast(
    broadcast_id: int,
    db: Session = Depends(get_db),
    user: Any = Depends(_viewer()),
):
    b = db.get(Broadcast, broadcast_id)
    if b is None:
        raise NotFoundError("播报不存在")
    return service.serialize_broadcast(b)


@router_broadcasts.post("/{broadcast_id}/ack")
def ack_broadcast(
    broadcast_id: int,
    body: BroadcastAckIn,
    request: Request,
    db: Session = Depends(get_db),
    user: Any = Depends(require_analyst),
):
    b = db.get(Broadcast, broadcast_id)
    if b is None:
        raise NotFoundError("播报不存在")
    service.ack_broadcast(db, b, body.model_dump(exclude_unset=True), user=user, request=request)
    db.commit()
    db.refresh(b)
    return service.serialize_broadcast(b)


@router_broadcasts.post("/{broadcast_id}/suppress")
def suppress_broadcast(
    broadcast_id: int,
    request: Request,
    body: BroadcastSuppressIn | None = None,
    db: Session = Depends(get_db),
    user: Any = Depends(require_analyst),
):
    b = db.get(Broadcast, broadcast_id)
    if b is None:
        raise NotFoundError("播报不存在")
    reason = body.reason if body is not None else None
    service.suppress_broadcast(db, b, reason=reason, user=user, request=request)
    db.commit()
    db.refresh(b)
    return service.serialize_broadcast(b)


@router_broadcasts.post("/{broadcast_id}/replay", status_code=201)
def replay_broadcast(
    broadcast_id: int,
    request: Request,
    db: Session = Depends(get_db),
    user: Any = Depends(require_analyst),
):
    orig = db.get(Broadcast, broadcast_id)
    if orig is None:
        raise NotFoundError("播报不存在")
    b = service.replay_broadcast(db, orig, user=user, request=request)
    db.commit()
    db.refresh(b)
    return service.serialize_broadcast(b)
