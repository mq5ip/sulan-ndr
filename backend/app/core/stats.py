"""Periodic stats.tick publisher for the realtime dashboard."""
from __future__ import annotations

import logging
from datetime import timedelta

from sqlalchemy import func, select

from app.models.alert import Alert
from app.models.distributed import ProbeNode
from app.models.incident import Incident
from app.models.traffic import Flow

from .db import session_scope
from .events import event_bus
from .time import to_iso, utcnow

logger = logging.getLogger("ndr.stats")

_ACTIVE_INCIDENT_STATUSES = ("open", "investigating", "contained")


def emit_stats_tick() -> dict | None:
    """Compute lightweight counters and publish a stats.tick event."""
    try:
        now = utcnow()
        with session_scope() as db:
            alerts_last_hour = db.scalar(
                select(func.count()).select_from(Alert).where(Alert.created_at >= now - timedelta(hours=1))
            )
            active_incidents = db.scalar(
                select(func.count())
                .select_from(Incident)
                .where(Incident.status.in_(_ACTIVE_INCIDENT_STATUSES))
            )
            probes_online = db.scalar(
                select(func.count()).select_from(ProbeNode).where(ProbeNode.status == "online")
            )
            recent_flows = db.scalar(
                select(func.count()).select_from(Flow).where(Flow.start_time >= now - timedelta(seconds=5))
            )
        data = {
            "alerts_last_hour": int(alerts_last_hour or 0),
            "active_incidents": int(active_incidents or 0),
            "probes_online": int(probes_online or 0),
            "flows_per_sec": round(int(recent_flows or 0) / 5.0, 2),
            "generated_at": to_iso(now),
        }
        event_bus.publish("stats.tick", data)
        return data
    except Exception:  # tables may not exist during shutdown/tests
        logger.debug("stats tick skipped", exc_info=True)
        return None
