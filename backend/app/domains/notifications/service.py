"""Notifications & broadcasts service: channels, routes, deliveries, retries, broadcasts."""
from __future__ import annotations

import json
import logging
import queue
import re
import threading
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import and_, func, or_, select
from sqlalchemy.orm import Session

from app.core import (
    AppError,
    ConflictError,
    NotFoundError,
    ValidationAppError,
    event_bus,
    get_setting,
    publish_after_commit,
    session_scope,
    settings,
    to_iso,
    utcnow,
    write_audit,
)
from app.core.db import register_after_batch_commit
from app.core.time import ensure_utc
from app.models.alert import Alert
from app.models.enums import BroadcastPriority, BroadcastStatus, DeliveryStatus, Severity
from app.models.incident import Incident
from app.models.notification import (
    Broadcast,
    NotificationChannel,
    NotificationDelivery,
    NotificationRoute,
)

from . import channels
from .channels import mask_config, has_config_secret, merge_config, validate_config

logger = logging.getLogger("ndr.notifications")

SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
# 播报文本全中文：严重级英文枚举统一映射为中文称呼
SEVERITY_ZH = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危", "info": "提示"}
# 表情符号/图形符号/变体选择符/零宽连接符：朗读时一律剔除
_SPEECH_SYMBOL_RE = re.compile(
    "["
    "\U0001F000-\U0001FAFF"
    "\U00002600-\U000027BF"
    "\U0001F1E6-\U0001F1FF"
    "\u2190-\u21FF\u2300-\u23FF\u2B00-\u2BFF"
    "\uFE0E\uFE0F\u200D\u20E3"
    "]"
)
_SPEECH_TAG_RE = re.compile(r"^\s*(?:\[[^\]]{1,24}\]|【[^】]{1,24}】)\s*")
_SPEECH_MARKUP_RE = re.compile(r"[`*_~#>|]")
_SPEECH_SPACE_RE = re.compile(r"\s+")


def sanitize_speech_text(text: Any) -> str:
    """Normalize text for Chinese speech: drop emoji/symbols, leading [ENG] tags and markup."""
    value = str(text or "")
    value = _SPEECH_SYMBOL_RE.sub("", value)
    value = _SPEECH_TAG_RE.sub("", value)
    value = _SPEECH_MARKUP_RE.sub(" ", value)
    value = _SPEECH_SPACE_RE.sub(" ", value).strip()
    return value


def _broadcast_speech(title: Any, default_title: str) -> str:
    title_text = sanitize_speech_text(title or default_title) or default_title
    return title_text[:200]
PRIORITY_RANK = {"low": 0, "normal": 1, "high": 2, "urgent": 3}
PRIORITY_TO_SEVERITY = {"low": "low", "normal": "medium", "high": "high", "urgent": "critical"}
BROADCAST_TYPES = ("alert", "incident", "system", "manual")
BROADCAST_MODES = ("tts", "text", "chime")

DEFAULT_ROUTE_RATE_LIMIT = 10
DEFAULT_ROUTE_DEDUP_SECONDS = 0
DEFAULT_QUIET_HOURS = {"enabled": False, "start": "22:00", "end": "07:00",
                       "timezone": "Asia/Shanghai", "allow_priority": "urgent"}
DEFAULT_BROADCAST_EXPIRY_SECONDS = 600
MAX_BROADCAST_EXPIRY_SECONDS = 86400
DEFAULT_AUTO_BROADCAST_MAX_PER_MINUTE = 20

NOTIFY_EVENTS = ("alert.created", "alert.updated", "incident.created", "incident.updated",
                 "response.updated", "broadcast.created", "broadcast.updated")
AUTO_BROADCAST_EVENTS = ("alert.created", "incident.created")

TEMPLATE_VARS = ("title", "severity", "summary", "src_ip", "dst_ip", "alert_type", "incident_uid", "link")
EVENT_FIELDS = ("title", "summary", "severity", "source", "engine", "alert_type", "src_ip", "dst_ip",
                "incident_uid", "link", "ref_type", "ref_id", "event_type", "status")
MATCH_OPS = ("eq", "ne", "in", "not_in", "contains", "startswith", "endswith", "gte", "lte", "exists")

_TZ_FALLBACKS = {
    "UTC": timezone.utc, "Etc/UTC": timezone.utc,
    "Asia/Shanghai": timezone(timedelta(hours=8)),
    "Asia/Chongqing": timezone(timedelta(hours=8)),
    "Asia/Hong_Kong": timezone(timedelta(hours=8)),
    "Asia/Taipei": timezone(timedelta(hours=8)),
    "Asia/Singapore": timezone(timedelta(hours=8)),
    "Asia/Tokyo": timezone(timedelta(hours=9)),
    "Asia/Seoul": timezone(timedelta(hours=9)),
}


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------
def _uid(prefix: str, table: Any, db: Session, now: datetime | None = None) -> str:
    stamp = (now or utcnow()).strftime("%Y%m%d")
    for _ in range(20):
        uid = f"{prefix}-{stamp}-{uuid.uuid4().hex[:6].upper()}"
        if db.scalar(select(table.id).where(table.broadcast_uid == uid)) is None:
            return uid
    return f"{prefix}-{uuid.uuid4().hex[:16].upper()}"  # pragma: no cover


def _publish(db: Session, event_type: str, data: dict[str, Any]) -> None:
    publish_after_commit(db, event_type, data)


def _sev_rank(sev: Any) -> int:
    return SEV_RANK.get(str(sev or "").lower(), -1)


def _username(user: Any) -> str | None:
    return getattr(user, "username", None) if user is not None else None


def _user_id(user: Any) -> int | None:
    return getattr(user, "id", None) if user is not None else None


def _get_tz(name: Any) -> Any:
    key = str(name or "").strip() or "Asia/Shanghai"
    try:
        from zoneinfo import ZoneInfo
        return ZoneInfo(key)
    except Exception:
        pass
    if key in _TZ_FALLBACKS:
        return _TZ_FALLBACKS[key]
    # try country/city suffix e.g. "PRC" -> unknown
    raise ValidationAppError("时区非法", details=[{"field": "timezone", "message": f"未知时区: {key}"}])


def _parse_hhmm(value: Any, field: str) -> int:
    if not isinstance(value, str):
        raise ValidationAppError("时间格式非法", details=[{"field": field, "message": "必须为 HH:MM 格式（00:00–23:59）"}])
    parts = value.strip().split(":")
    if len(parts) != 2 or not parts[0].isdigit() or not parts[1].isdigit():
        raise ValidationAppError("时间格式非法", details=[{"field": field, "message": "必须为 HH:MM 格式（00:00–23:59）"}])
    h, m = int(parts[0]), int(parts[1])
    if h < 0 or h > 23 or m < 0 or m > 59:
        raise ValidationAppError("时间格式非法", details=[{"field": field, "message": "必须为 HH:MM 格式（00:00–23:59）"}])
    return h * 60 + m


def _json_setting(db: Session, key: str, default: Any) -> Any:
    try:
        val = get_setting(db, key, default)
    except Exception:
        val = default
    if isinstance(val, str):
        try:
            return json.loads(val)
        except Exception:
            return default
    return default if val is None else val


def _now_local(now: datetime, tz_name: Any) -> datetime:
    now = ensure_utc(now)
    return now.astimezone(_get_tz(tz_name))


def _in_quiet_window(qh: Any, now: datetime, default_tz: str = "Asia/Shanghai") -> bool:
    if not isinstance(qh, dict) or qh.get("enabled") is False or not qh:
        return False
    if not qh.get("start") or not qh.get("end"):
        return False
    try:
        start = _parse_hhmm(qh.get("start"), "start")
        end = _parse_hhmm(qh.get("end"), "end")
    except AppError:
        return False
    if start == end:
        return False
    local = _now_local(now, qh.get("timezone") or default_tz)
    cur = local.hour * 60 + local.minute
    if start < end:
        return start <= cur < end
    return cur >= start or cur < end


def _severity_bypasses(severity: Any, allow_priority: Any) -> bool:
    allow = str(allow_priority or "").lower()
    sev = str(severity or "").lower()
    if not allow:
        return False
    if allow == "urgent":
        return sev == "critical"
    if allow == "high":
        return sev in ("high", "critical")
    return False


def _priority_bypasses(priority: Any, allow_priority: Any) -> bool:
    allow = str(allow_priority or "").lower()
    pri = str(priority or "").lower()
    if not allow:
        return False
    if allow == "urgent":
        return pri == "urgent"
    if allow == "high":
        return pri in ("high", "urgent")
    return False


def _truncate_text(value: Any, limit: int = 2048) -> Any:
    if value is None:
        return None
    s = str(value)
    if len(s) <= limit:
        return s
    return s[: limit - 3] + "..."


def _truncate_payload(payload: Any, limit: int = 2048) -> Any:
    if payload is None:
        return {}
    try:
        raw = json.dumps(payload, ensure_ascii=False)
    except Exception:
        raw = str(payload)
    if len(raw) <= limit:
        return payload
    return {"_truncated": True, "preview": raw[: limit - 40], "size": len(raw)}


# ---------------------------------------------------------------------------
# Serializers
# ---------------------------------------------------------------------------
def serialize_channel(ch: NotificationChannel) -> dict[str, Any]:
    cfg = ch.config if isinstance(ch.config, dict) else {}
    return {
        "id": ch.id,
        "name": ch.name,
        "type": ch.type,
        "enabled": bool(ch.enabled),
        "config": mask_config(cfg),
        "has_config_secret": has_config_secret(cfg),
        "events": list(ch.events) if isinstance(ch.events, list) else [],
        "min_severity": ch.min_severity or "high",
        "timeout_seconds": ch.timeout_seconds,
        "last_test_at": to_iso(ch.last_test_at),
        "last_test_status": ch.last_test_status,
        "last_test_message": ch.last_test_message,
        "created_at": to_iso(ch.created_at),
        "updated_at": to_iso(ch.updated_at),
    }


def serialize_route(route: NotificationRoute, channel_name: str | None = None) -> dict[str, Any]:
    return {
        "id": route.id,
        "name": route.name,
        "channel_id": route.channel_id,
        "channel_name": channel_name,
        "enabled": bool(route.enabled),
        "priority": route.priority,
        "match": route.match or {},
        "quiet_hours": route.quiet_hours,
        "rate_limit_per_minute": route.rate_limit_per_minute,
        "dedup_window_seconds": route.dedup_window_seconds,
        "template": route.template,
        "created_by": route.created_by,
        "created_at": to_iso(route.created_at),
        "updated_at": to_iso(route.updated_at),
    }


def serialize_delivery(d: NotificationDelivery, *, detail: bool = False, truncate_payload: bool = True) -> dict[str, Any]:
    payload = _truncate_payload(d.payload, 2048) if truncate_payload else (d.payload or {})
    return {
        "id": d.id,
        "channel_id": d.channel_id,
        "route_id": d.route_id,
        "event_type": d.event_type,
        "ref_type": d.ref_type,
        "ref_id": d.ref_id,
        "title": d.title,
        "payload": payload,
        "status": d.status,
        "attempts": d.attempts,
        "response_code": d.response_code,
        "response_body": _truncate_text(d.response_body, 2048),
        "error": d.error,
        "next_retry_at": to_iso(d.next_retry_at),
        "sent_at": to_iso(d.sent_at),
        "created_at": to_iso(d.created_at),
        "updated_at": to_iso(d.updated_at),
    }


def serialize_broadcast(b: Broadcast) -> dict[str, Any]:
    created = to_iso(b.created_at)
    return {
        "id": b.id,
        "broadcast_uid": b.broadcast_uid,
        "broadcast_type": b.broadcast_type,
        "text": b.text,
        "tts_text": b.tts_text,
        "priority": b.priority,
        "mode": b.mode,
        "status": b.status,
        "suppressed_reason": b.suppressed_reason,
        "ref_type": b.ref_type,
        "ref_id": b.ref_id,
        "template": b.template,
        "source": b.source,
        "duration_seconds": b.duration_seconds,
        "scheduled_at": to_iso(b.scheduled_at),
        "expires_at": to_iso(b.expires_at),
        "spoken_at": to_iso(b.spoken_at),
        "created_by": b.created_by,
        "created_at": created,
        "updated_at": created,
    }


def _ws_broadcast(b: Broadcast) -> dict[str, Any]:
    return {
        "id": b.id, "broadcast_uid": b.broadcast_uid, "text": b.text, "tts_text": b.tts_text,
        "priority": b.priority, "mode": b.mode, "status": b.status, "created_at": to_iso(b.created_at),
    }


# ===========================================================================
# CHANNELS
# ===========================================================================
def _normalize_name(value: Any, field: str = "name", max_len: int = 128) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValidationAppError(f"{field} 不能为空", details=[{"field": field, "message": "必须为非空字符串"}])
    name = value.strip()
    if len(name) > max_len:
        raise ValidationAppError(f"{field} 过长", details=[{"field": field, "message": f"最长 {max_len} 字符"}])
    return name


def _validate_events(events: Any) -> list[str]:
    if events is None:
        return list(channels.DEFAULT_EVENTS)
    if not isinstance(events, list) or len(events) > 50:
        raise ValidationAppError("events 必须为字符串数组", details=[{"field": "events", "message": "最多 50 个事件类型"}])
    out: list[str] = []
    for e in events:
        if not isinstance(e, str) or not e.strip() or len(e.strip()) > 100:
            raise ValidationAppError("events 元素非法", details=[{"field": "events", "message": "必须为非空字符串（≤100）"}])
        out.append(e.strip())
    return out


def _validate_min_severity(value: Any) -> str:
    sev = str(value or "").lower()
    if sev not in Severity.ALL:
        raise ValidationAppError("min_severity 非法", details=[{"field": "min_severity", "message": f"必须为 {', '.join(Severity.ALL)} 之一"}])
    return sev


def _validate_timeout(value: Any, low: float = 1.0, high: float = 30.0, default: float = 5.0) -> float:
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValidationAppError("timeout_seconds 格式非法", details=[{"field": "timeout_seconds", "message": "必须为数字"}])
    val = float(value)
    if val < low or val > high:
        raise ValidationAppError(f"timeout_seconds 必须在 {low:g}–{high:g} 之间", details=[{"field": "timeout_seconds", "message": f"范围 {low:g}–{high:g}"}])
    return val


def _ensure_channel_name_unique(db: Session, name: str, exclude_id: int | None = None) -> None:
    stmt = select(NotificationChannel.id).where(NotificationChannel.name == name)
    if exclude_id is not None:
        stmt = stmt.where(NotificationChannel.id != exclude_id)
    if db.scalar(stmt) is not None:
        raise ConflictError("渠道名称已存在", details={"field": "name"})


def create_channel(db: Session, payload: dict[str, Any], *, request: Any = None, user: Any = None) -> NotificationChannel:
    name = _normalize_name(payload.get("name"))
    ctype = payload.get("type")
    if ctype not in channels.CHANNEL_TYPES:
        raise ValidationAppError("通知渠道类型非法", details=[{"field": "type", "message": f"必须为 {', '.join(channels.CHANNEL_TYPES)} 之一"}])
    _ensure_channel_name_unique(db, name)
    if payload.get("config") is None:
        raise ValidationAppError("config 必填", details=[{"field": "config", "message": "必须提供渠道配置对象"}])
    cfg, private = validate_config(ctype, payload.get("config"))
    events = _validate_events(payload.get("events") if "events" in payload else None)
    min_severity = _validate_min_severity(payload.get("min_severity") or channels.DEFAULT_MIN_SEVERITY)
    timeout_seconds = _validate_timeout(payload.get("timeout_seconds"))
    enabled = payload.get("enabled", True)
    if enabled is None:
        enabled = True
    now = utcnow()
    ch = NotificationChannel(
        name=name, type=ctype, enabled=bool(enabled), config=cfg, events=events,
        min_severity=min_severity, timeout_seconds=timeout_seconds, created_at=now, updated_at=now,
    )
    db.add(ch)
    db.flush()
    write_audit(db, request=request, user=user, action="notification.channel.create",
                resource_type="notification_channel", resource_id=ch.id,
                detail={"name": name, "type": ctype, "enabled": bool(enabled), "events": events,
                        "min_severity": min_severity, "private_network": bool(private),
                        "has_secret": has_config_secret(cfg)})
    return ch


def update_channel(db: Session, ch: NotificationChannel, payload: dict[str, Any], *,
                   request: Any = None, user: Any = None) -> NotificationChannel:
    if "name" in payload:
        name = _normalize_name(payload.get("name"))
        _ensure_channel_name_unique(db, name, exclude_id=ch.id)
        ch.name = name
    if "type" in payload and payload.get("type") is not None and payload.get("type") != ch.type:
        raise ValidationAppError("渠道类型不可修改", details=[{"field": "type", "message": "请新建渠道"}])
    if "config" in payload and payload.get("config") is not None:
        merged = merge_config(ch.config, payload.get("config"))
        cfg, private = validate_config(ch.type, merged)
        ch.config = cfg
    else:
        cfg, private = validate_config(ch.type, ch.config), False
    if "events" in payload and payload.get("events") is not None:
        ch.events = _validate_events(payload.get("events"))
    if "min_severity" in payload and payload.get("min_severity") is not None:
        ch.min_severity = _validate_min_severity(payload.get("min_severity"))
    if "timeout_seconds" in payload and payload.get("timeout_seconds") is not None:
        ch.timeout_seconds = _validate_timeout(payload.get("timeout_seconds"))
    if "enabled" in payload and payload.get("enabled") is not None:
        ch.enabled = bool(payload.get("enabled"))
    ch.updated_at = utcnow()
    db.flush()
    write_audit(db, request=request, user=user, action="notification.channel.update",
                resource_type="notification_channel", resource_id=ch.id,
                detail={"name": ch.name, "type": ch.type, "enabled": bool(ch.enabled),
                        "private_network": bool(private), "has_secret": has_config_secret(ch.config)})
    return ch


def delete_channel(db: Session, ch: NotificationChannel, *, request: Any = None, user: Any = None) -> None:
    for d in db.scalars(select(NotificationDelivery).where(NotificationDelivery.channel_id == ch.id)).all():
        db.delete(d)
    for r in db.scalars(select(NotificationRoute).where(NotificationRoute.channel_id == ch.id)).all():
        db.delete(r)
    cid, cname = ch.id, ch.name
    db.flush()
    db.delete(ch)
    db.flush()
    write_audit(db, request=request, user=user, action="notification.channel.delete",
                resource_type="notification_channel", resource_id=cid, detail={"name": cname})


def batch_delete_channels(db: Session, channel_ids: list[int], *, request: Any = None, user: Any = None) -> dict[str, Any]:
    ids = _dedupe_ids(channel_ids)
    if not ids:
        raise ValidationAppError("ids 不能为空", details=[{"field": "ids", "message": "至少包含一项"}])
    found = {c.id: c for c in db.scalars(select(NotificationChannel).where(NotificationChannel.id.in_(ids))).all()}
    deleted_ids: list[int] = []
    missing_ids: list[int] = []
    for cid in ids:
        ch = found.get(cid)
        if ch is None:
            missing_ids.append(cid)
            continue
        for d in db.scalars(select(NotificationDelivery).where(NotificationDelivery.channel_id == ch.id)).all():
            db.delete(d)
        for r in db.scalars(select(NotificationRoute).where(NotificationRoute.channel_id == ch.id)).all():
            db.delete(r)
        db.flush()
        db.delete(ch)
        deleted_ids.append(cid)
    db.flush()
    write_audit(
        db, request=request, user=user, action="notification.channel.batch_delete",
        resource_type="notification_channel", resource_id=None,
        detail={"deleted": len(deleted_ids), "deleted_ids": deleted_ids[:100], "missing_ids": missing_ids[:100]},
    )
    db.commit()
    return {"deleted": len(deleted_ids), "deleted_ids": deleted_ids, "missing_ids": missing_ids}


def batch_delete_routes(db: Session, route_ids: list[int], *, request: Any = None, user: Any = None) -> dict[str, Any]:
    ids = _dedupe_ids(route_ids)
    if not ids:
        raise ValidationAppError("ids 不能为空", details=[{"field": "ids", "message": "至少包含一项"}])
    found = {r.id: r for r in db.scalars(select(NotificationRoute).where(NotificationRoute.id.in_(ids))).all()}
    deleted_ids: list[int] = []
    missing_ids: list[int] = []
    for rid in ids:
        route = found.get(rid)
        if route is None:
            missing_ids.append(rid)
            continue
        for d in db.scalars(select(NotificationDelivery).where(NotificationDelivery.route_id == route.id)).all():
            d.route_id = None
        db.flush()
        db.delete(route)
        deleted_ids.append(rid)
    db.flush()
    write_audit(
        db, request=request, user=user, action="notification.route.batch_delete",
        resource_type="notification_route", resource_id=None,
        detail={"deleted": len(deleted_ids), "deleted_ids": deleted_ids[:100], "missing_ids": missing_ids[:100]},
    )
    db.commit()
    return {"deleted": len(deleted_ids), "deleted_ids": deleted_ids, "missing_ids": missing_ids}


def _dedupe_ids(raw_ids: Any) -> list[int]:
    ids: list[int] = []
    for raw in raw_ids or []:
        try:
            value = int(raw)
        except (TypeError, ValueError):
            continue
        if value > 0 and value not in ids:
            ids.append(value)
    return ids


def _delivery_event_payload(d: NotificationDelivery) -> dict[str, Any]:
    return {"id": d.id, "channel_id": d.channel_id, "event_type": d.event_type, "status": d.status,
            "ref_type": d.ref_type, "ref_id": d.ref_id}


def deliver_delivery_sync(db: Session, d: NotificationDelivery) -> NotificationDelivery:
    """Attempt a delivery within the caller's session (does not commit)."""
    now = utcnow()
    if d.status in ("sent", "suppressed"):
        return d
    ch = db.get(NotificationChannel, d.channel_id)
    if ch is None:
        d.status = "failed"
        d.error = "通知渠道不存在"
        d.next_retry_at = None
        d.updated_at = now
        db.flush()
        _publish(db, "notification.delivery", _delivery_event_payload(d))
        return d
    try:
        max_attempts = int(get_setting(db, "notification.retry_max_attempts", 5))
    except Exception:
        max_attempts = 5
    max_attempts = max(1, max_attempts)
    title = d.title or ""
    payload = d.payload if isinstance(d.payload, dict) else {}
    text = build_message_text(title, payload)
    res = channels.send_channel(ch.type, ch.config if isinstance(ch.config, dict) else {}, title, text, payload)
    d.attempts = int(d.attempts or 0) + 1
    d.response_code = res.status_code
    if res.response_body:
        d.response_body = _truncate_text(res.response_body, 2048)
    d.updated_at = now
    if res.ok:
        d.status = "sent"
        d.sent_at = now
        d.error = None
        d.next_retry_at = None
    else:
        d.error = _truncate_text(res.error or "发送失败", 1000)
        if d.attempts < max_attempts:
            delay = min(30 * (2 ** (d.attempts - 1)), 3600)
            d.status = "retrying"
            d.next_retry_at = now + timedelta(seconds=delay)
        else:
            d.status = "failed"
            d.next_retry_at = None
    db.flush()
    _publish(db, "notification.delivery", _delivery_event_payload(d))
    return d


def build_message_text(title: str, payload: dict[str, Any]) -> str:
    parts: list[str] = []
    if title:
        parts.append(str(title))
    summary = None
    if isinstance(payload, dict):
        summary = payload.get("summary") or payload.get("description")
    if summary and str(summary) != str(title):
        parts.append(str(summary))
    return "\n".join(parts) if parts else "溯澜 NDR 通知"


def test_channel(db: Session, ch: NotificationChannel, *, request: Any = None, user: Any = None) -> dict[str, Any]:
    import time as _time

    now = utcnow()
    title, text = channels.test_message(ch.type)
    if not ch.enabled:
        result = {"ok": False, "status": "skipped", "message": "渠道已停用，未发送测试消息", "latency_ms": 0}
        ch.last_test_at = now
        ch.last_test_status = "skipped"
        ch.last_test_message = result["message"]
        ch.updated_at = now
        db.flush()
        write_audit(db, request=request, user=user, action="notification.channel.test",
                    resource_type="notification_channel", resource_id=ch.id, outcome="failure",
                    detail={"name": ch.name, "status": "skipped", "message": result["message"]})
        return result
    d = NotificationDelivery(
        channel_id=ch.id, route_id=None, event_type="test", ref_type="channel", ref_id=str(ch.id),
        title=title, payload={"event_type": "test", "title": title, "summary": text, "channel_id": ch.id},
        status="pending", attempts=0, created_at=now, updated_at=now,
    )
    db.add(d)
    db.flush()
    started = _time.perf_counter()
    deliver_delivery_sync(db, d)
    latency_ms = round((_time.perf_counter() - started) * 1000, 1)
    ok = d.status == "sent"
    message = "测试消息已发送" if ok else (d.error or "测试消息发送失败")
    ch.last_test_at = utcnow()
    ch.last_test_status = "ok" if ok else "failed"
    ch.last_test_message = _truncate_text(message, 1000)
    ch.updated_at = utcnow()
    db.flush()
    write_audit(db, request=request, user=user, action="notification.channel.test",
                resource_type="notification_channel", resource_id=ch.id,
                outcome="success" if ok else "failure",
                detail={"name": ch.name, "status": "ok" if ok else "failed", "delivery_id": d.id,
                        "latency_ms": latency_ms, "error": None if ok else message})
    return {
        "ok": ok, "status": "ok" if ok else "failed", "message": message,
        "latency_ms": latency_ms, "delivery_id": d.id,
    }


# ===========================================================================
# ROUTES
# ===========================================================================
def _ensure_route_name_unique(db: Session, name: str, exclude_id: int | None = None) -> None:
    stmt = select(NotificationRoute.id).where(NotificationRoute.name == name)
    if exclude_id is not None:
        stmt = stmt.where(NotificationRoute.id != exclude_id)
    if db.scalar(stmt) is not None:
        raise ConflictError("路由名称已存在", details={"field": "name"})


def _str_list(value: Any, field: str, *, allowed: tuple[str, ...] | None = None, max_items: int = 50) -> list[str]:
    if not isinstance(value, list) or len(value) > max_items:
        raise ValidationAppError(f"{field} 必须为字符串数组", details=[{"field": field, "message": f"最多 {max_items} 项"}])
    out: list[str] = []
    for item in value:
        if not isinstance(item, str) or not item.strip() or len(item.strip()) > 100:
            raise ValidationAppError(f"{field} 元素非法", details=[{"field": field, "message": "必须为非空字符串（≤100）"}])
        v = item.strip()
        if allowed is not None and v not in allowed:
            raise ValidationAppError(f"{field} 元素非法", details=[{"field": field, "message": f"必须为 {', '.join(allowed)} 之一"}])
        out.append(v)
    return out


def _validate_match_conditions(value: Any) -> list[dict[str, Any]]:
    if value is None:
        return []
    if not isinstance(value, list) or len(value) > 30:
        raise ValidationAppError("match.conditions 必须为条件数组", details=[{"field": "match.conditions", "message": "最多 30 项"}])
    out: list[dict[str, Any]] = []
    for item in value:
        if not isinstance(item, dict):
            raise ValidationAppError("match.conditions 元素非法", details=[{"field": "match.conditions", "message": "必须为对象"}])
        field = item.get("field")
        op = item.get("op")
        v = item.get("value")
        if field not in EVENT_FIELDS:
            raise ValidationAppError("match.conditions.field 非法", details=[{"field": "match.conditions.field", "message": f"必须为 {', '.join(EVENT_FIELDS)} 之一"}])
        if op not in MATCH_OPS:
            raise ValidationAppError("match.conditions.op 非法", details=[{"field": "match.conditions.op", "message": f"必须为 {', '.join(MATCH_OPS)} 之一"}])
        if op in ("in", "not_in"):
            if not isinstance(v, list) or len(v) > 100 or any(isinstance(x, (dict, list)) for x in v):
                raise ValidationAppError("match.conditions.value 非法", details=[{"field": "match.conditions.value", "message": f"{op} 需要数组值"}])
        elif v is not None and isinstance(v, (dict, list)):
            raise ValidationAppError("match.conditions.value 非法", details=[{"field": "match.conditions.value", "message": "必须为标量值"}])
        out.append({"field": field, "op": op, "value": v})
    return out


def validate_match(match: Any) -> dict[str, Any]:
    if match is None:
        return {}
    if not isinstance(match, dict):
        raise ValidationAppError("match 必须为对象", details=[{"field": "match", "message": "必须为 JSON 对象"}])
    allowed_keys = {"events", "severities", "sources", "engines", "min_severity", "conditions"}
    unknown = [k for k in match.keys() if k not in allowed_keys]
    if unknown:
        raise ValidationAppError("match 包含未知字段", details=[{"field": "match", "message": f"未知字段: {', '.join(unknown)}"}])
    out: dict[str, Any] = {}
    if match.get("events") is not None:
        out["events"] = _str_list(match.get("events"), "match.events")
    if match.get("severities") is not None:
        out["severities"] = _str_list(match.get("severities"), "match.severities", allowed=Severity.ALL)
    if match.get("sources") is not None:
        out["sources"] = _str_list(match.get("sources"), "match.sources")
    if match.get("engines") is not None:
        out["engines"] = _str_list(match.get("engines"), "match.engines")
    if match.get("min_severity") is not None:
        out["min_severity"] = _validate_min_severity(match.get("min_severity"))
    if match.get("conditions") is not None:
        out["conditions"] = _validate_match_conditions(match.get("conditions"))
    return out


def validate_quiet_hours(qh: Any, *, require_enabled_key: bool = False) -> dict[str, Any] | None:
    if qh is None:
        return None
    if not isinstance(qh, dict):
        raise ValidationAppError("quiet_hours 必须为对象或 null", details=[{"field": "quiet_hours", "message": "必须为 JSON 对象"}])
    if not qh:
        return None
    allowed = {"start", "end", "timezone", "allow_priority", "enabled"}
    unknown = [k for k in qh.keys() if k not in allowed]
    if unknown:
        raise ValidationAppError("quiet_hours 包含未知字段", details=[{"field": "quiet_hours", "message": f"未知字段: {', '.join(unknown)}"}])
    start = qh.get("start") or "22:00"
    end = qh.get("end") or "07:00"
    _parse_hhmm(start, "quiet_hours.start")
    _parse_hhmm(end, "quiet_hours.end")
    tz_name = qh.get("timezone") or "Asia/Shanghai"
    if not isinstance(tz_name, str) or len(tz_name) > 64:
        raise ValidationAppError("quiet_hours.timezone 非法", details=[{"field": "quiet_hours.timezone", "message": "必须为 IANA 时区名"}])
    _get_tz(tz_name)
    allow = qh.get("allow_priority")
    if allow is not None and allow not in ("urgent", "high"):
        raise ValidationAppError("quiet_hours.allow_priority 非法", details=[{"field": "quiet_hours.allow_priority", "message": "必须为 urgent、high 或 null"}])
    enabled = qh.get("enabled", True)
    if not isinstance(enabled, bool):
        raise ValidationAppError("quiet_hours.enabled 非法", details=[{"field": "quiet_hours.enabled", "message": "必须为布尔值"}])
    out: dict[str, Any] = {"start": start, "end": end, "timezone": tz_name, "allow_priority": allow}
    out["enabled"] = enabled
    return out


def _validate_rate_limit(value: Any) -> int:
    if value is None:
        return DEFAULT_ROUTE_RATE_LIMIT
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationAppError("rate_limit_per_minute 非法", details=[{"field": "rate_limit_per_minute", "message": "必须为 0 或 1–600 的整数"}])
    if value != 0 and (value < 1 or value > 600):
        raise ValidationAppError("rate_limit_per_minute 超出范围", details=[{"field": "rate_limit_per_minute", "message": "必须为 0（不限）或 1–600"}])
    return value


def _validate_dedup(value: Any) -> int:
    if value is None:
        return DEFAULT_ROUTE_DEDUP_SECONDS
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationAppError("dedup_window_seconds 非法", details=[{"field": "dedup_window_seconds", "message": "必须为 0–86400 的整数"}])
    if value < 0 or value > 86400:
        raise ValidationAppError("dedup_window_seconds 超出范围", details=[{"field": "dedup_window_seconds", "message": "必须为 0–86400 的整数"}])
    return value


def _validate_priority(value: Any) -> int:
    if value is None:
        return 100
    if isinstance(value, bool) or not isinstance(value, int) or value < 0 or value > 1000:
        raise ValidationAppError("priority 非法", details=[{"field": "priority", "message": "必须为 0–1000 的整数"}])
    return value


def _channel_for_route(db: Session, channel_id: Any) -> NotificationChannel:
    if channel_id is None:
        raise ValidationAppError("channel_id 必填", details=[{"field": "channel_id", "message": "路由必须绑定通知渠道"}])
    try:
        cid = int(channel_id)
    except (TypeError, ValueError):
        raise ValidationAppError("channel_id 非法", details=[{"field": "channel_id", "message": "必须为整数"}])
    ch = db.get(NotificationChannel, cid)
    if ch is None:
        raise ValidationAppError("通知渠道不存在", details=[{"field": "channel_id", "message": "渠道不存在"}])
    return ch


def _validate_template(value: Any) -> str | None:
    if value is None or value == "":
        return None
    if not isinstance(value, str) or len(value) > 2000:
        raise ValidationAppError("template 非法", details=[{"field": "template", "message": "必须为不超过 2000 字符的字符串"}])
    return value


def create_route(db: Session, payload: dict[str, Any], *, request: Any = None, user: Any = None) -> NotificationRoute:
    name = _normalize_name(payload.get("name"))
    _ensure_route_name_unique(db, name)
    ch = _channel_for_route(db, payload.get("channel_id"))
    enabled = payload.get("enabled", True)
    if enabled is None:
        enabled = True
    priority = _validate_priority(payload.get("priority"))
    match = validate_match(payload.get("match"))
    quiet = validate_quiet_hours(payload.get("quiet_hours"))
    rate = _validate_rate_limit(payload.get("rate_limit_per_minute"))
    dedup = _validate_dedup(payload.get("dedup_window_seconds"))
    template = _validate_template(payload.get("template"))
    now = utcnow()
    route = NotificationRoute(
        name=name, channel_id=ch.id, enabled=bool(enabled), priority=priority, match=match,
        quiet_hours=quiet, rate_limit_per_minute=rate, dedup_window_seconds=dedup,
        template=template, created_by=_user_id(user), created_at=now, updated_at=now,
    )
    db.add(route)
    db.flush()
    write_audit(db, request=request, user=user, action="notification.route.create",
                resource_type="notification_route", resource_id=route.id,
                detail={"name": name, "channel_id": ch.id, "priority": priority, "enabled": bool(enabled), "match": match})
    return route


def update_route(db: Session, route: NotificationRoute, payload: dict[str, Any], *,
                 request: Any = None, user: Any = None) -> NotificationRoute:
    if "name" in payload:
        name = _normalize_name(payload.get("name"))
        _ensure_route_name_unique(db, name, exclude_id=route.id)
        route.name = name
    if "channel_id" in payload and payload.get("channel_id") is not None:
        ch = _channel_for_route(db, payload.get("channel_id"))
        route.channel_id = ch.id
    if "enabled" in payload and payload.get("enabled") is not None:
        route.enabled = bool(payload.get("enabled"))
    if "priority" in payload and payload.get("priority") is not None:
        route.priority = _validate_priority(payload.get("priority"))
    if "match" in payload:
        route.match = validate_match(payload.get("match"))
    if "quiet_hours" in payload:
        route.quiet_hours = validate_quiet_hours(payload.get("quiet_hours"))
    if "rate_limit_per_minute" in payload and payload.get("rate_limit_per_minute") is not None:
        route.rate_limit_per_minute = _validate_rate_limit(payload.get("rate_limit_per_minute"))
    if "dedup_window_seconds" in payload and payload.get("dedup_window_seconds") is not None:
        route.dedup_window_seconds = _validate_dedup(payload.get("dedup_window_seconds"))
    if "template" in payload:
        route.template = _validate_template(payload.get("template"))
    route.updated_at = utcnow()
    db.flush()
    write_audit(db, request=request, user=user, action="notification.route.update",
                resource_type="notification_route", resource_id=route.id,
                detail={"name": route.name, "channel_id": route.channel_id, "priority": route.priority,
                        "enabled": bool(route.enabled)})
    return route


def delete_route(db: Session, route: NotificationRoute, *, request: Any = None, user: Any = None) -> None:
    for d in db.scalars(select(NotificationDelivery).where(NotificationDelivery.route_id == route.id)).all():
        d.route_id = None
    rid, rname = route.id, route.name
    db.flush()
    db.delete(route)
    db.flush()
    write_audit(db, request=request, user=user, action="notification.route.delete",
                resource_type="notification_route", resource_id=rid, detail={"name": rname})


# ===========================================================================
# Event context + matching
# ===========================================================================
def _event_ctx(event_type: str, *, ref_type: str | None, ref_id: int | None, title: str, summary: str,
               severity: str, source: str, engine: str, alert_type: str, src_ip: str, dst_ip: str,
               incident_uid: str | None, link: str | None, payload: dict[str, Any]) -> dict[str, Any]:
    return {
        "event_type": event_type, "ref_type": ref_type,
        # t31: ref_id is stored as VARCHAR; bind a string so PostgreSQL never
        # compares varchar to integer in dedup/quota queries (SQLite hid this).
        "ref_id": None if ref_id is None else str(ref_id),
        "title": (title or "")[:300], "summary": (summary or "")[:3000], "severity": severity,
        "source": source or "", "engine": engine or "", "alert_type": alert_type or "",
        "src_ip": src_ip or "", "dst_ip": dst_ip or "", "incident_uid": incident_uid or "",
        "link": link or "", "status": str(payload.get("status") or ""), "payload": payload,
    }


def build_event_context(db: Session, event_type: str, data: dict[str, Any]) -> dict[str, Any] | None:
    if not isinstance(data, dict):
        return None
    if event_type in ("alert.created", "alert.updated"):
        alert = None
        try:
            if data.get("id") is not None:
                alert = db.get(Alert, int(data.get("id")))
        except Exception:
            alert = None
        incident_uid = ""
        if alert is not None and alert.incident_id:
            inc = db.get(Incident, alert.incident_id)
            if inc is not None:
                incident_uid = inc.incident_uid or ""
        if alert is not None:
            title = alert.title or "未命名告警"
            summary = alert.description or title
            payload = {
                "id": alert.id, "alert_uid": alert.alert_uid, "title": alert.title, "severity": alert.severity,
                "status": alert.status, "source": alert.source, "engine": alert.engine,
                "alert_type": alert.alert_type, "src_ip": alert.src_ip, "dst_ip": alert.dst_ip,
                "dst_port": alert.dst_port, "protocol": alert.protocol, "confidence": alert.confidence,
                "incident_id": alert.incident_id, "incident_uid": incident_uid,
                "description": (alert.description or "")[:1000],
                "link": f"/alerts/{alert.id}", "created_at": to_iso(alert.created_at),
            }
            return _event_ctx(
                event_type, ref_type="alert", ref_id=alert.id, title=title, summary=summary,
                severity=alert.severity or "medium", source=alert.source or "", engine=alert.engine or "",
                alert_type=alert.alert_type or "", src_ip=alert.src_ip or "", dst_ip=alert.dst_ip or "",
                incident_uid=incident_uid, link=f"/alerts/{alert.id}", payload=payload,
            )
        if data.get("title"):
            title = str(data.get("title") or "")
            payload = dict(data)
            payload.setdefault("alert_uid", data.get("alert_uid"))
            payload.setdefault("link", f"/alerts/{data.get('id')}" if data.get("id") is not None else "")
            return _event_ctx(
                event_type, ref_type="alert", ref_id=data.get("id"), title=title, summary=title,
                severity=str(data.get("severity") or "medium"), source=str(data.get("source") or ""),
                engine=str(data.get("engine") or ""), alert_type=str(data.get("alert_type") or ""),
                src_ip=str(data.get("src_ip") or ""), dst_ip=str(data.get("dst_ip") or ""),
                incident_uid=str(data.get("incident_uid") or ""), link=str(payload.get("link") or ""),
                payload=payload,
            )
        return None
    if event_type in ("incident.created", "incident.updated"):
        inc = None
        try:
            if data.get("id") is not None:
                inc = db.get(Incident, int(data.get("id")))
        except Exception:
            inc = None
        if inc is not None:
            title = inc.title or "未命名事件"
            summary = inc.summary or title
            payload = {
                "id": inc.id, "incident_uid": inc.incident_uid, "title": inc.title, "summary": inc.summary,
                "severity": inc.severity, "status": inc.status, "attack_type": inc.attack_type,
                "attack_stage": inc.attack_stage, "src_ip": inc.src_ip, "dst_ip": inc.dst_ip,
                "risk_score": inc.risk_score, "alert_count": inc.alert_count,
                "link": f"/incidents/{inc.id}", "created_at": to_iso(inc.created_at),
            }
            return _event_ctx(
                event_type, ref_type="incident", ref_id=inc.id, title=title, summary=summary,
                severity=inc.severity or "medium", source="correlation", engine="incident",
                alert_type=inc.attack_type or "incident", src_ip=inc.src_ip or "", dst_ip=inc.dst_ip or "",
                incident_uid=inc.incident_uid or "", link=f"/incidents/{inc.id}", payload=payload,
            )
        if data.get("title"):
            title = str(data.get("title") or "")
            payload = dict(data)
            payload.setdefault("link", f"/incidents/{data.get('id')}" if data.get("id") is not None else "")
            return _event_ctx(
                event_type, ref_type="incident", ref_id=data.get("id"), title=title, summary=str(data.get("summary") or title),
                severity=str(data.get("severity") or "medium"), source="correlation", engine="incident",
                alert_type=str(data.get("attack_type") or "incident"), src_ip=str(data.get("src_ip") or ""),
                dst_ip=str(data.get("dst_ip") or ""), incident_uid=str(data.get("incident_uid") or ""),
                link=str(payload.get("link") or ""), payload=payload,
            )
        return None
    if event_type == "response.updated":
        action_type = str(data.get("action_type") or "response")
        target_value = str(data.get("target_value") or "")
        status = str(data.get("status") or "")
        is_simulated = bool(data.get("is_simulated", True))
        title = f"响应动作 {action_type}：{target_value}（{status}）"
        payload = dict(data)
        payload["summary"] = title
        payload["status"] = status
        payload["link"] = "/response"
        return _event_ctx(
            event_type, ref_type="response_action", ref_id=data.get("id"), title=title, summary=title,
            severity="medium" if is_simulated else "high", source="response", engine="response",
            alert_type=action_type, src_ip=target_value if str(data.get("target_type") or "") == "ip" else "",
            dst_ip="", incident_uid="", link="/response", payload=payload,
        )
    if event_type in ("broadcast.created", "broadcast.updated"):
        text = str(data.get("text") or "")
        priority = str(data.get("priority") or "normal")
        severity = PRIORITY_TO_SEVERITY.get(priority, "medium")
        payload = dict(data)
        payload["summary"] = text
        payload["link"] = "/broadcasts"
        return _event_ctx(
            event_type, ref_type="broadcast", ref_id=data.get("id"), title=text, summary=text,
            severity=severity, source="broadcast", engine="broadcast",
            alert_type=str(data.get("broadcast_type") or ""), src_ip="", dst_ip="",
            incident_uid="", link="/broadcasts", payload=payload,
        )
    return None


def _as_number(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    try:
        return float(str(value))
    except (TypeError, ValueError):
        return None


def eval_condition_items(items: list[dict[str, Any]], record: dict[str, Any]) -> bool:
    for item in items or []:
        field = item.get("field")
        op = item.get("op")
        expected = item.get("value")
        actual = record.get(field)
        actual_missing = actual is None or actual == ""
        if op == "exists":
            want = True if expected is None else bool(expected)
            if (not actual_missing) != want:
                return False
            continue
        if actual_missing:
            if op in ("ne", "not_in"):
                continue
            return False
        if op == "eq":
            if isinstance(expected, bool):
                ok = str(actual).lower() == str(expected).lower()
            else:
                ok = _as_number(actual) == _as_number(expected) if (_as_number(actual) is not None and _as_number(expected) is not None and not isinstance(actual, str) or (isinstance(actual, (int, float)) and isinstance(expected, (int, float)))) else str(actual).lower() == str(expected).lower()
            if not ok:
                return False
        elif op == "ne":
            if str(actual).lower() == str(expected).lower():
                return False
        elif op == "in":
            if isinstance(expected, list) and str(actual).lower() not in [str(x).lower() for x in expected]:
                return False
        elif op == "not_in":
            if isinstance(expected, list) and str(actual).lower() in [str(x).lower() for x in expected]:
                return False
        elif op == "contains":
            if str(expected).lower() not in str(actual).lower():
                return False
        elif op == "startswith":
            if not str(actual).lower().startswith(str(expected).lower()):
                return False
        elif op == "endswith":
            if not str(actual).lower().endswith(str(expected).lower()):
                return False
        elif op in ("gte", "lte"):
            if field == "severity":
                a = _sev_rank(actual)
                b = _sev_rank(expected)
            else:
                a = _as_number(actual)
                b = _as_number(expected)
            if a is None or b is None:
                return False
            if (op == "gte" and a < b) or (op == "lte" and a > b):
                return False
    return True


def route_matches(match: Any, ctx: dict[str, Any]) -> bool:
    if not isinstance(match, dict) or not match:
        return True
    events = match.get("events")
    if events and ctx.get("event_type") not in events:
        return False
    severities = match.get("severities")
    if severities and ctx.get("severity") not in severities:
        return False
    sources = match.get("sources")
    if sources and ctx.get("source") not in sources:
        return False
    engines = match.get("engines")
    if engines and ctx.get("engine") not in engines:
        return False
    min_sev = match.get("min_severity")
    if min_sev and _sev_rank(ctx.get("severity")) < _sev_rank(min_sev):
        return False
    conditions = match.get("conditions")
    if conditions and not eval_condition_items(conditions, ctx):
        return False
    return True


def render_template(template: str | None, ctx: dict[str, Any]) -> str | None:
    if not template:
        return None
    out = template
    for key in TEMPLATE_VARS:
        token = "{{" + key + "}}"
        if token in out:
            val = ctx.get(key)
            out = out.replace(token, "" if val is None else str(val))
    return out


# ===========================================================================
# Event routing / deliveries
# ===========================================================================
def _create_delivery(db: Session, ch: NotificationChannel, route: NotificationRoute | None,
                     ctx: dict[str, Any], *, status: str, error: str | None, now: datetime) -> NotificationDelivery:
    title = None
    if route is not None and route.template:
        title = render_template(route.template, ctx)
    if not title:
        title = ctx.get("title") or "溯澜 NDR 通知"
    d = NotificationDelivery(
        channel_id=ch.id, route_id=route.id if route is not None else None,
        event_type=ctx["event_type"], ref_type=ctx.get("ref_type"), ref_id=ctx.get("ref_id"),
        title=str(title)[:500], payload=ctx.get("payload") or {}, status=status,
        attempts=0, error=error, created_at=now, updated_at=now,
    )
    db.add(d)
    db.flush()
    return d


def _suppressed_recent(db: Session, route_id: int, ctx: dict[str, Any], error: str,
                       window_seconds: int, now: datetime) -> bool:
    if not window_seconds or window_seconds <= 0:
        return False
    cutoff = now - timedelta(seconds=int(window_seconds))
    stmt = select(NotificationDelivery.id).where(
        NotificationDelivery.route_id == route_id,
        NotificationDelivery.status == "suppressed",
        NotificationDelivery.error == error,
        NotificationDelivery.ref_type == ctx.get("ref_type"),
        NotificationDelivery.ref_id == (None if ctx.get("ref_id") is None else str(ctx.get("ref_id"))),
        NotificationDelivery.created_at >= cutoff,
    ).limit(1)
    return db.scalar(stmt) is not None


def route_event(db: Session, ctx: dict[str, Any], *, now: datetime | None = None) -> list[int]:
    """Evaluate enabled routes/channels for an event. Returns delivery ids to send."""
    now = ensure_utc(now or utcnow())
    send_ids: list[int] = []
    channels_rows = db.scalars(
        select(NotificationChannel).where(NotificationChannel.enabled.is_(True)).order_by(NotificationChannel.id.asc())
    ).all()
    ch_by_id = {c.id: c for c in channels_rows}
    # With no enabled channels neither a route nor a direct delivery can
    # produce an id.  Avoid loading routes/settings (and, in handle_event,
    # avoid hydrating the alert/incident only to route it nowhere).
    if not ch_by_id:
        return []
    routes = db.scalars(
        select(NotificationRoute).where(NotificationRoute.enabled.is_(True))
        .order_by(NotificationRoute.priority.asc(), NotificationRoute.id.asc())
    ).all()
    routed_channel_ids = {r.channel_id for r in routes}
    default_tz = "Asia/Shanghai"
    try:
        default_tz = str(get_setting(db, "site.timezone", "Asia/Shanghai") or "Asia/Shanghai")
    except Exception:
        pass

    for route in routes:
        ch = ch_by_id.get(route.channel_id)
        if ch is None:
            continue
        if not route_matches(route.match or {}, ctx):
            continue
        reason: str | None = None
        qh = route.quiet_hours if isinstance(route.quiet_hours, dict) else None
        if qh and _in_quiet_window(qh, now, default_tz):
            allow = qh.get("allow_priority")
            if not _severity_bypasses(ctx.get("severity"), allow):
                reason = "suppressed:quiet_hours"
        if reason is None:
            limit = int(route.rate_limit_per_minute or 0)
            if limit > 0:
                cutoff = now - timedelta(seconds=60)
                cnt = db.scalar(
                    select(func.count()).select_from(NotificationDelivery).where(
                        NotificationDelivery.route_id == route.id,
                        NotificationDelivery.status != "suppressed",
                        NotificationDelivery.created_at >= cutoff,
                    )
                ) or 0
                if int(cnt) >= limit:
                    reason = "suppressed:rate_limit"
        if reason is None:
            dedup = int(route.dedup_window_seconds or 0)
            if dedup > 0:
                cutoff = now - timedelta(seconds=dedup)
                exists = db.scalar(
                    select(NotificationDelivery.id).where(
                        NotificationDelivery.route_id == route.id,
                        NotificationDelivery.status != "suppressed",
                        NotificationDelivery.ref_type == ctx.get("ref_type"),
                        NotificationDelivery.ref_id == (None if ctx.get("ref_id") is None else str(ctx.get("ref_id"))),
                        NotificationDelivery.created_at >= cutoff,
                    ).limit(1)
                )
                if exists is not None:
                    reason = "suppressed:dedup"
        if reason is not None:
            if _suppressed_recent(db, route.id, ctx, reason, int(route.dedup_window_seconds or 0), now):
                continue
            d = _create_delivery(db, ch, route, ctx, status="suppressed", error=reason, now=now)
            write_audit(db, request=None, user=None, action="notification.suppressed",
                        resource_type="notification_delivery", resource_id=d.id,
                        actor_type="system", username="system", outcome="failure",
                        detail={"channel_id": ch.id, "route_id": route.id, "reason": reason,
                                "event_type": ctx["event_type"], "ref_type": ctx.get("ref_type"),
                                "ref_id": ctx.get("ref_id"), "event": ctx["event_type"]})
            _publish(db, "notification.delivery", _delivery_event_payload(d))
            continue
        d = _create_delivery(db, ch, route, ctx, status="pending", error=None, now=now)
        _publish(db, "notification.delivery", _delivery_event_payload(d))
        send_ids.append(d.id)

    # channels without any enabled routes: direct send by channel.events / min_severity
    for ch in channels_rows:
        if ch.id in routed_channel_ids:
            continue
        events = ch.events if isinstance(ch.events, list) else []
        if events and ctx["event_type"] not in events:
            continue
        min_sev = ch.min_severity or "high"
        if _sev_rank(ctx.get("severity")) < _sev_rank(min_sev):
            continue
        d = _create_delivery(db, ch, None, ctx, status="pending", error=None, now=now)
        _publish(db, "notification.delivery", _delivery_event_payload(d))
        send_ids.append(d.id)
    return send_ids


def handle_event(event: dict[str, Any]) -> None:
    try:
        etype = str(event.get("type") or "")
        data = event.get("data") or {}
        if etype not in NOTIFY_EVENTS:
            return
        send_ids: list[int] = []
        with session_scope() as db:
            if etype in AUTO_BROADCAST_EVENTS:
                try:
                    maybe_auto_broadcast(db, etype, data)
                except Exception:
                    logger.exception("auto broadcast failed for %s", etype)
            # r22: no enabled channel is a stronger, read-only short cut.
            # Both branches produce zero deliveries; probing first avoids a
            # pointless settings read on the common no-channel path.
            has_channel = db.scalar(
                select(NotificationChannel.id)
                .where(NotificationChannel.enabled.is_(True))
                .limit(1)
            )
            if has_channel is not None:
                try:
                    enabled = bool(get_setting(db, "notification.enabled", True))
                except Exception:
                    enabled = True
                if enabled:
                    ctx = build_event_context(db, etype, data)
                    if ctx is not None:
                        send_ids = route_event(db, ctx)
        for did in send_ids:
            # r15: inside an EventBus batch the delivery rows are not durable
            # until the cycle's group commit. Wake the sender only after that
            # commit succeeded (outside a batch: unchanged immediate enqueue).
            wake = lambda delivery_id=did: enqueue_delivery(delivery_id)  # noqa: E731
            if not register_after_batch_commit(wake):
                wake()
    except Exception:  # pragma: no cover - background safety
        logger.exception("notification event handler failed")


# ---------------------------------------------------------------------------
# Sender queue (single daemon worker thread)
# ---------------------------------------------------------------------------
_send_queue: "queue.Queue[int]" = queue.Queue()
_worker_lock = threading.Lock()
_worker_thread: threading.Thread | None = None


def _worker_loop() -> None:
    while True:
        delivery_id = _send_queue.get()
        try:
            deliver_by_id(delivery_id)
        except Exception:  # pragma: no cover - defensive
            logger.exception("delivery worker failed for %s", delivery_id)
        finally:
            try:
                _send_queue.task_done()
            except Exception:
                pass


def _ensure_worker() -> None:
    global _worker_thread
    with _worker_lock:
        if _worker_thread is None or not _worker_thread.is_alive():
            _worker_thread = threading.Thread(target=_worker_loop, name="ndr-notify-sender", daemon=True)
            _worker_thread.start()


def enqueue_delivery(delivery_id: int) -> None:
    _ensure_worker()
    _send_queue.put(int(delivery_id))


def deliver_by_id(delivery_id: int) -> str | None:
    with session_scope() as db:
        d = db.get(NotificationDelivery, int(delivery_id))
        if d is None:
            return None
        if d.status in ("sent", "suppressed"):
            return d.status
        deliver_delivery_sync(db, d)
        return d.status


def retry_due_deliveries(now: datetime | None = None) -> int:
    now = ensure_utc(now or utcnow())
    ids: list[int] = []
    with session_scope() as db:
        rows = db.scalars(
            select(NotificationDelivery.id).where(
                or_(
                    and_(NotificationDelivery.status == "retrying",
                         NotificationDelivery.next_retry_at.isnot(None),
                         NotificationDelivery.next_retry_at <= now),
                    and_(NotificationDelivery.status == "pending",
                         NotificationDelivery.created_at <= now - timedelta(seconds=60)),
                )
            ).order_by(NotificationDelivery.id.asc()).limit(200)
        ).all()
        ids = [int(x) for x in rows]
        if ids:
            for d in db.scalars(select(NotificationDelivery).where(NotificationDelivery.id.in_(ids))).all():
                if d.status == "pending":
                    d.next_retry_at = now
    for did in ids:
        enqueue_delivery(did)
    return len(ids)


def retry_delivery_sync(db: Session, d: NotificationDelivery) -> NotificationDelivery:
    """Manual retry (synchronous) for a failed delivery."""
    if d.status == "failed":
        pass
    elif d.status == "retrying" and d.next_retry_at is None:
        pass
    else:
        raise AppError(409, "CONFLICT", "仅失败的通知投递可以重试", details={"reason": "not_failed", "status": d.status})
    deliver_delivery_sync(db, d)
    return d


# ===========================================================================
# BROADCASTS
# ===========================================================================
def _resolve_ref(db: Session, ref_type: Any, ref_id: Any) -> tuple[str | None, str | None]:
    if ref_type in (None, ""):
        return None, None
    if not isinstance(ref_type, str) or ref_type not in ("alert", "incident"):
        raise ValidationAppError("ref_type 非法", details=[{"field": "ref_type", "message": "必须为 alert 或 incident"}])
    if ref_id is None or ref_id == "":
        raise ValidationAppError("ref_type 给定后 ref_id 必填", details=[{"field": "ref_id", "message": "必须提供引用对象 ID"}])
    try:
        rid = int(ref_id)
    except (TypeError, ValueError):
        raise ValidationAppError("ref_id 非法", details=[{"field": "ref_id", "message": "必须为整数"}])
    model = Alert if ref_type == "alert" else Incident
    if db.get(model, rid) is None:
        raise ValidationAppError("引用的对象不存在", details=[{"field": "ref_id", "message": f"{ref_type} #{rid} 不存在"}])
    return ref_type, str(rid)


def _broadcast_quiet_hours(db: Session) -> dict[str, Any]:
    qh = _json_setting(db, "broadcast.quiet_hours", DEFAULT_QUIET_HOURS)
    if not isinstance(qh, dict):
        return dict(DEFAULT_QUIET_HOURS)
    merged = dict(DEFAULT_QUIET_HOURS)
    merged.update({k: qh[k] for k in ("enabled", "start", "end", "timezone", "allow_priority") if k in qh})
    return merged


def create_broadcast(db: Session, payload: dict[str, Any], *, user: Any = None, request: Any = None,
                     now: datetime | None = None, apply_quiet_hours: bool = True) -> Broadcast:
    now = ensure_utc(now or utcnow())
    text = payload.get("text")
    if not isinstance(text, str) or not text.strip():
        raise ValidationAppError("text 不能为空", details=[{"field": "text", "message": "必须为 1–1000 字符"}])
    text = text.strip()
    if len(text) > 1000:
        raise ValidationAppError("text 过长", details=[{"field": "text", "message": "必须为 1–1000 字符"}])
    tts_text = payload.get("tts_text")
    if tts_text is not None:
        if not isinstance(tts_text, str) or len(tts_text) > 1000:
            raise ValidationAppError("tts_text 非法", details=[{"field": "tts_text", "message": "必须为不超过 1000 字符的字符串"}])
        tts_text = tts_text.strip() or None
    priority = payload.get("priority") or "normal"
    if priority not in BroadcastPriority.ALL:
        raise ValidationAppError("priority 非法", details=[{"field": "priority", "message": "必须为 low/normal/high/urgent 之一"}])
    mode = payload.get("mode") or "tts"
    if mode not in BROADCAST_MODES:
        raise ValidationAppError("mode 非法", details=[{"field": "mode", "message": "必须为 tts/text/chime 之一"}])
    btype = payload.get("broadcast_type") or "manual"
    if btype not in BROADCAST_TYPES:
        raise ValidationAppError("broadcast_type 非法", details=[{"field": "broadcast_type", "message": "必须为 alert/incident/system/manual 之一"}])
    ref_type, ref_id = _resolve_ref(db, payload.get("ref_type"), payload.get("ref_id"))
    template = payload.get("template")
    if template is not None and (not isinstance(template, str) or len(template) > 500):
        raise ValidationAppError("template 非法", details=[{"field": "template", "message": "最长 500 字符"}])
    source = payload.get("source") or "manual"
    if not isinstance(source, str) or len(source) > 128:
        raise ValidationAppError("source 非法", details=[{"field": "source", "message": "最长 128 字符"}])

    from app.core.time import parse_datetime

    scheduled_at = payload.get("scheduled_at")
    if scheduled_at in (None, ""):
        scheduled_at = now
    elif isinstance(scheduled_at, str):
        scheduled_at = parse_datetime(scheduled_at, "scheduled_at")
    else:
        raise ValidationAppError("scheduled_at 非法", details=[{"field": "scheduled_at", "message": "必须为 ISO-8601 带时区时间字符串"}])
    expires_at = payload.get("expires_at")
    if expires_at in (None, ""):
        expires_at = scheduled_at + timedelta(seconds=DEFAULT_BROADCAST_EXPIRY_SECONDS)
    elif isinstance(expires_at, str):
        expires_at = parse_datetime(expires_at, "expires_at")
    else:
        raise ValidationAppError("expires_at 非法", details=[{"field": "expires_at", "message": "必须为 ISO-8601 带时区时间字符串"}])
    if expires_at <= scheduled_at:
        raise ValidationAppError("expires_at 必须晚于 scheduled_at", details=[{"field": "expires_at", "message": "必须晚于 scheduled_at"}])
    if (expires_at - scheduled_at).total_seconds() > MAX_BROADCAST_EXPIRY_SECONDS:
        raise ValidationAppError("expires_at 距 scheduled_at 不能超过 24 小时", details=[{"field": "expires_at", "message": "最长 24 小时"}])

    status = "pending"
    suppressed_reason: str | None = None
    if apply_quiet_hours:
        qh = _broadcast_quiet_hours(db)
        site_tz = "Asia/Shanghai"
        try:
            site_tz = str(get_setting(db, "site.timezone", "Asia/Shanghai") or "Asia/Shanghai")
        except Exception:
            pass
        if qh.get("enabled") and _in_quiet_window(qh, now, site_tz):
            if not _priority_bypasses(priority, qh.get("allow_priority")):
                status = "suppressed"
                suppressed_reason = "quiet_hours"

    b = Broadcast(
        broadcast_uid=_uid("BC", Broadcast, db, now), broadcast_type=btype, text=text, tts_text=tts_text,
        priority=priority, mode=mode, status=status, suppressed_reason=suppressed_reason,
        ref_type=ref_type, ref_id=ref_id, template=template, source=source,
        scheduled_at=scheduled_at, expires_at=expires_at, created_by=_user_id(user), created_at=now,
    )
    db.add(b)
    db.flush()
    write_audit(db, request=request, user=user, action="broadcast.create",
                resource_type="broadcast", resource_id=b.id,
                actor_type="system" if user is None else "user",
                username=None if user is None else _username(user),
                detail={"broadcast_uid": b.broadcast_uid, "broadcast_type": btype, "priority": priority,
                        "mode": mode, "status": status, "source": source,
                        "ref_type": ref_type, "ref_id": ref_id})
    _publish(db, "broadcast.created", _ws_broadcast(b))
    return b


def ack_broadcast(db: Session, b: Broadcast, payload: dict[str, Any], *, user: Any = None,
                  request: Any = None) -> Broadcast:
    target = payload.get("status")
    if target not in ("queued", "spoken", "suppressed"):
        raise ValidationAppError("status 非法", details=[{"field": "status", "message": "必须为 queued、spoken 或 suppressed"}])
    cur = b.status
    now = utcnow()
    if target == "queued":
        allowed = cur == "pending"
    elif target == "spoken":
        allowed = cur in ("pending", "queued")
    else:
        allowed = cur in ("pending", "queued")
    if not allowed:
        raise AppError(409, "CONFLICT", "非法的播报状态转换",
                       details={"reason": "invalid_status_transition", "status": cur, "target": target})
    if target == "queued":
        b.status = "queued"
    elif target == "spoken":
        b.status = "spoken"
        b.spoken_at = now
        if "duration_seconds" in payload and payload.get("duration_seconds") is not None:
            dur = payload.get("duration_seconds")
            if isinstance(dur, bool) or not isinstance(dur, (int, float)) or dur < 0 or dur > 86400:
                raise ValidationAppError("duration_seconds 非法", details=[{"field": "duration_seconds", "message": "必须为 0–86400 的数字"}])
            b.duration_seconds = float(dur)
    else:
        b.status = "suppressed"
        reason = payload.get("reason")
        if reason is not None and (not isinstance(reason, str) or len(reason) > 200):
            raise ValidationAppError("reason 非法", details=[{"field": "reason", "message": "最长 200 字符"}])
        b.suppressed_reason = (reason or "").strip() or "manual"
    db.flush()
    write_audit(db, request=request, user=user, action="broadcast.ack",
                resource_type="broadcast", resource_id=b.id,
                detail={"broadcast_uid": b.broadcast_uid, "from": cur, "to": b.status})
    _publish(db, "broadcast.updated", _ws_broadcast(b))
    return b


def suppress_broadcast(db: Session, b: Broadcast, *, reason: str | None = None, user: Any = None,
                       request: Any = None) -> Broadcast:
    if b.status not in ("pending", "queued"):
        raise AppError(409, "CONFLICT", "仅待播报或已排队的播报可以抑制",
                       details={"reason": "invalid_status_transition", "status": b.status})
    if reason is not None and (not isinstance(reason, str) or len(reason) > 200):
        raise ValidationAppError("reason 非法", details=[{"field": "reason", "message": "最长 200 字符"}])
    cur = b.status
    b.status = "suppressed"
    b.suppressed_reason = (reason or "").strip() or "manual"
    db.flush()
    write_audit(db, request=request, user=user, action="broadcast.suppress",
                resource_type="broadcast", resource_id=b.id,
                detail={"broadcast_uid": b.broadcast_uid, "from": cur, "reason": b.suppressed_reason})
    _publish(db, "broadcast.updated", _ws_broadcast(b))
    return b


def replay_broadcast(db: Session, orig: Broadcast, *, user: Any = None, request: Any = None) -> Broadcast:
    now = utcnow()
    b = Broadcast(
        broadcast_uid=_uid("BC", Broadcast, db, now), broadcast_type=orig.broadcast_type,
        text=orig.text, tts_text=orig.tts_text, priority=orig.priority, mode=orig.mode,
        status="pending", suppressed_reason=None, ref_type=orig.ref_type, ref_id=orig.ref_id,
        template=orig.template, source=f"replay:{orig.broadcast_uid}",
        scheduled_at=now, expires_at=now + timedelta(seconds=DEFAULT_BROADCAST_EXPIRY_SECONDS),
        created_by=_user_id(user), created_at=now,
    )
    db.add(b)
    db.flush()
    write_audit(db, request=request, user=user, action="broadcast.replay",
                resource_type="broadcast", resource_id=b.id,
                detail={"broadcast_uid": b.broadcast_uid, "original_uid": orig.broadcast_uid})
    _publish(db, "broadcast.created", _ws_broadcast(b))
    return b


def publish_broadcast_updated(db: Session, b: Broadcast) -> None:
    _publish(db, "broadcast.updated", _ws_broadcast(b))


def expire_broadcasts(now: datetime | None = None) -> int:
    now = ensure_utc(now or utcnow())
    with session_scope() as db:
        rows = db.scalars(
            select(Broadcast).where(
                Broadcast.status.in_(("pending", "queued")),
                Broadcast.expires_at.isnot(None),
                Broadcast.expires_at < now,
            ).limit(500)
        ).all()
        for b in rows:
            b.status = "expired"
            _publish(db, "broadcast.updated", _ws_broadcast(b))
        return len(rows)


def maybe_auto_broadcast(db: Session, event_type: str, data: dict[str, Any],
                         now: datetime | None = None) -> Broadcast | None:
    now = ensure_utc(now or utcnow())
    if event_type == "alert.created":
        alert = None
        try:
            alert = db.get(Alert, int(data.get("id"))) if data.get("id") is not None else None
        except Exception:
            alert = None
        if alert is None:
            return None
        severity = str(alert.severity or "").lower()
        if severity not in ("critical", "high"):
            return None
        sev_zh = SEVERITY_ZH.get(severity, "高危")
        title = _broadcast_speech(alert.title, "未命名告警")
        src = str(alert.src_ip or "未知").strip() or "未知"
        dst = str(alert.dst_ip or "未知").strip() or "未知"
        text = f"发现{sev_zh}告警：{title}，来源地址 {src}，目的地址 {dst}"[:1000]
        priority = "urgent" if severity == "critical" else "high"
        btype, ref_type, ref_id = "alert", "alert", str(alert.id)
    elif event_type == "incident.created":
        inc = None
        try:
            inc = db.get(Incident, int(data.get("id"))) if data.get("id") is not None else None
        except Exception:
            inc = None
        if inc is None:
            return None
        severity = str(inc.severity or "").lower()
        if severity not in ("critical", "high"):
            return None
        sev_zh = SEVERITY_ZH.get(severity, "高危")
        title = _broadcast_speech(inc.title, "未命名事件")
        src = str(inc.src_ip or "未知").strip() or "未知"
        dst = str(inc.dst_ip or "未知").strip() or "未知"
        text = f"发现{sev_zh}安全事件：{title}，来源地址 {src}，目的地址 {dst}"[:1000]
        priority = "urgent" if severity == "critical" else "high"
        btype, ref_type, ref_id = "incident", "incident", str(inc.id)
    else:
        return None
    source = f"auto:{event_type}"
    # Alert-storm storm control: on the real host a noisy IDS rule generated
    # thousands of high alerts per minute, and each one created its own auto
    # broadcast (millions of rows + nonstop big-screen TTS).  Beyond the
    # per-object 60s dedup, cap auto broadcasts per source to a configurable
    # rate (default 20/min; manual/system broadcasts are untouched).
    try:
        max_per_minute = int(get_setting(db, "broadcast.auto_max_per_minute", DEFAULT_AUTO_BROADCAST_MAX_PER_MINUTE))
    except Exception:
        max_per_minute = DEFAULT_AUTO_BROADCAST_MAX_PER_MINUTE
    if max_per_minute > 0:
        recent = db.scalar(
            select(func.count()).select_from(Broadcast).where(
                Broadcast.source == source,
                Broadcast.created_at >= now - timedelta(seconds=60),
            )
        ) or 0
        if int(recent) >= int(max_per_minute):
            return None
    # Same-title storm within the dedup window: collapse identical alert titles
    # (different IPs) so the big screen does not read the same headline 100x/min.
    cutoff = now - timedelta(seconds=60)
    dup = db.scalar(
        select(Broadcast.id).where(
            Broadcast.source == source,
            Broadcast.ref_type == ref_type,
            Broadcast.ref_id == ref_id,
            Broadcast.created_at >= cutoff,
        ).limit(1)
    )
    if dup is not None:
        return None
    if event_type == "alert.created":
        # Collapse identical alert headlines regardless of the src/dst IP in
        # the spoken text: a storm from one noisy IDS rule differs only in IP.
        title_prefix = f"发现{sev_zh}告警：{title}，"
        same_title = db.scalar(
            select(Broadcast.id).where(
                Broadcast.source == source,
                Broadcast.text.startswith(title_prefix, autoescape=True),
                Broadcast.created_at >= cutoff,
            ).limit(1)
        )
        if same_title is not None:
            return None
    try:
        tts_enabled = bool(get_setting(db, "broadcast.tts_enabled", True))
    except Exception:
        tts_enabled = True
    mode = "tts" if tts_enabled else "text"
    tts_text = sanitize_speech_text(text) if tts_enabled else None
    return create_broadcast(
        db,
        {"text": text, "tts_text": tts_text, "priority": priority, "mode": mode,
         "broadcast_type": btype, "ref_type": ref_type, "ref_id": ref_id,
         "source": source, "template": "auto"},
        user=None, request=None, now=now,
    )


# ===========================================================================
# Startup hook (idempotent across repeated lifespan entries)
# ===========================================================================
def install_hooks(app: Any) -> None:
    if getattr(app.state, "ndr_notifications_hooks_installed", False):
        return
    for etype in NOTIFY_EVENTS:
        event_bus.subscribe(etype, handle_event)
    try:
        from app.core import scheduler
        scheduler.register("notifications.retry", retry_due_deliveries, 30.0, initial_delay=30.0)
        scheduler.register("broadcasts.expire", expire_broadcasts, 60.0, initial_delay=60.0)
    except Exception:  # pragma: no cover
        logger.exception("failed to register notification scheduler jobs")
    app.state.ndr_notifications_hooks_installed = True
