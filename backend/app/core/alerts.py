"""Alert creation / dedup base service shared by detection engines.

Every engine funnels alerts through upsert_alert() so that dedup semantics,
severity escalation and realtime events stay consistent across the product.
"""
from __future__ import annotations

import logging
import uuid
from datetime import timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.alert import Alert
from app.models.enums import AlertStatus, Severity

from .errors import ValidationAppError
from .events import publish_after_commit
from .settings_service import get_setting
from .time import ensure_utc, to_iso, utcnow

logger = logging.getLogger("ndr.alerts")

SEVERITY_RANK: dict[str, int] = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

_UPDATEABLE_REFERENCES = (
    "incident_id", "asset_id", "flow_id", "dns_record_id", "tls_session_id",
    "file_id", "pcap_file_id", "ioc_id", "probe_id", "assignee_id",
)


def generate_alert_uid() -> str:
    return "AL-" + uuid.uuid4().hex[:12].upper()


def alert_event_payload(alert: Alert) -> dict[str, Any]:
    """Realtime event payload per docs/API.md 19.3 (alert.created / updated)."""
    return {
        "id": alert.id,
        "alert_uid": alert.alert_uid,
        "severity": alert.severity,
        "status": alert.status,
        "source": alert.source,
        "title": alert.title,
        "src_ip": alert.src_ip,
        "dst_ip": alert.dst_ip,
        "incident_id": alert.incident_id,
        "created_at": to_iso(alert.created_at),
    }


def upsert_alert(
    db: Session,
    *,
    title: str,
    source: str,
    severity: str = "medium",
    engine: str | None = None,
    alert_type: str | None = None,
    description: str | None = None,
    dedup_key: str | None = None,
    dedup_window_seconds: int | None = None,
    confidence: float | None = None,
    status: str | None = None,
    alert_uid: str | None = None,
    **fields: Any,
) -> tuple[Alert, bool]:
    """Create an alert or merge it into a recent alert with the same dedup_key.

    Returns (alert, created). Caller is responsible for committing the session;
    realtime events are published after commit via publish_after_commit().
    """
    if severity not in Severity.ALL:
        raise ValidationAppError(
            "告警严重级别非法",
            details=[{"field": "severity", "message": f"必须为 {', '.join(Severity.ALL)} 之一"}],
        )
    if status is not None and status not in AlertStatus.ALL:
        raise ValidationAppError(
            "告警状态非法",
            details=[{"field": "status", "message": f"必须为 {', '.join(AlertStatus.ALL)} 之一"}],
        )
    if not title:
        raise ValidationAppError(
            "title 不能为空", details=[{"field": "title", "message": "必填"}]
        )
    now = utcnow()
    if dedup_window_seconds is None:
        try:
            dedup_window_seconds = int(get_setting(db, "detection.dedup_window_seconds", 300))
        except Exception:
            dedup_window_seconds = 300
    window = int(dedup_window_seconds or 0)

    existing: Alert | None = None
    if dedup_key and window > 0:
        candidate = db.scalar(
            select(Alert)
            .where(Alert.dedup_key == dedup_key)
            .order_by(Alert.last_seen.desc(), Alert.id.desc())
            .limit(1)
        )
        if candidate is not None:
            last_seen = ensure_utc(candidate.last_seen)
            expired = last_seen is not None and last_seen < now - timedelta(seconds=window)
            if not expired and candidate.status not in (AlertStatus.CLOSED, AlertStatus.FALSE_POSITIVE):
                existing = candidate

    if existing is not None:
        existing.last_seen = now
        existing.hit_count = int(existing.hit_count or 0) + 1
        if SEVERITY_RANK.get(severity, 0) > SEVERITY_RANK.get(existing.severity, 0):
            existing.severity = severity
        if confidence is not None:
            try:
                existing.confidence = max(float(existing.confidence or 0.0), float(confidence))
            except (TypeError, ValueError):
                pass
        merged = dict(existing.evidence or {})
        new_ev = fields.get("evidence")
        if isinstance(new_ev, dict):
            merged.update(new_ev)
        existing.evidence = merged
        for ref in _UPDATEABLE_REFERENCES:
            if fields.get(ref) is not None:
                setattr(existing, ref, fields[ref])
        if status and status != existing.status and existing.status == AlertStatus.NEW:
            existing.status = status
        if description and not existing.description:
            existing.description = description
        if fields.get("tags"):
            tags = list(existing.tags or [])
            for t in fields["tags"]:
                if t not in tags:
                    tags.append(t)
            existing.tags = tags
        db.flush()
        publish_after_commit(db, "alert.updated", alert_event_payload(existing))
        return existing, False

    allowed_columns = {c.name for c in Alert.__table__.columns}
    data: dict[str, Any] = {k: v for k, v in fields.items() if k in allowed_columns}
    for internal in ("id", "alert_uid", "first_seen", "last_seen", "hit_count", "evidence", "tags", "created_at"):
        data.pop(internal, None)
    first_seen = fields.get("first_seen") or now
    last_seen = fields.get("last_seen") or now
    evidence = fields.get("evidence")
    tags = fields.get("tags")
    alert = Alert(
        alert_uid=alert_uid or generate_alert_uid(),
        title=str(title)[:255],
        description=description,
        severity=severity,
        confidence=0.5 if confidence is None else float(confidence),
        status=status or AlertStatus.NEW,
        source=source,
        engine=engine or source,
        alert_type=alert_type,
        dedup_key=dedup_key,
        hit_count=int(fields.get("hit_count") or 1),
        first_seen=first_seen,
        last_seen=last_seen,
        evidence=dict(evidence) if isinstance(evidence, dict) else {},
        tags=list(tags) if isinstance(tags, (list, tuple)) else [],
        created_at=fields.get("created_at") or now,
        **data,
    )
    db.add(alert)
    db.flush()
    publish_after_commit(db, "alert.created", alert_event_payload(alert))
    return alert, True
