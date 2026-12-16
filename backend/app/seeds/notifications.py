"""Seed step: disabled notification channels/route and two pending broadcasts.

Channels are created disabled and point at reserved .invalid hosts, so no
outbound network call is ever attempted by the seed. Broadcasts are queued in
the pending state with apply_quiet_hours=False so they are visible in the
console broadcast player regardless of the wall clock."""
from __future__ import annotations

from sqlalchemy import select

from app.core.db import session_scope
from app.models import Broadcast, Incident, NotificationChannel, NotificationRoute

from .common import seed_user
from .data import DEMO_BROADCASTS, DEMO_NOTIFY_CHANNELS, DEMO_NOTIFY_ROUTE


def seed_notifications() -> dict:
    from app.domains.notifications import service as notif_service

    with session_scope() as db:
        inc = db.scalar(select(Incident).order_by(Incident.id.asc()).limit(1))
        incident_id = int(inc.id) if inc is not None else None

    channels_created = 0
    routes_created = 0
    channel_ids: dict[str, int] = {}
    route_id: int | None = None
    broadcasts_created = 0
    with session_scope() as db:
        user = seed_user(db)
        for spec in DEMO_NOTIFY_CHANNELS:
            ch = db.scalar(select(NotificationChannel).where(NotificationChannel.name == spec["name"]))
            if ch is None:
                ch = notif_service.create_channel(db, dict(spec), user=user)
                channels_created += 1
            channel_ids[spec["name"]] = int(ch.id)
        route_spec = dict(DEMO_NOTIFY_ROUTE)
        route_spec["channel_id"] = channel_ids[DEMO_NOTIFY_CHANNELS[0]["name"]]
        route = db.scalar(select(NotificationRoute).where(NotificationRoute.name == route_spec["name"]))
        if route is None:
            route = notif_service.create_route(db, route_spec, user=user)
            routes_created += 1
        route_id = int(route.id)
        for idx, spec in enumerate(DEMO_BROADCASTS):
            payload = dict(spec)
            if idx == 0 and incident_id is not None:
                payload["ref_type"] = "incident"
                payload["ref_id"] = incident_id
            exists = db.scalar(select(Broadcast).where(Broadcast.text == payload["text"]).limit(1))
            if exists is not None:
                continue
            notif_service.create_broadcast(db, payload, user=user, apply_quiet_hours=False)
            broadcasts_created += 1
        db.commit()
    with session_scope() as db:
        pending_count = len(
            db.scalars(select(Broadcast.id).where(Broadcast.status == "pending")).all()
        )
        total_broadcasts = len(db.scalars(select(Broadcast.id)).all())
    return {
        "channels_created": channels_created,
        "channel_ids": channel_ids,
        "route_id": route_id,
        "routes_created": routes_created,
        "broadcasts_created": broadcasts_created,
        "pending_broadcasts": pending_count,
        "total_broadcasts": total_broadcasts,
    }
