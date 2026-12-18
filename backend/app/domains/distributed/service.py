"""Distributed probe center services: enrollment, nodes, commands, ingest, stats.

The center accepts data from remote capture probes over the /probe protocol
(see docs/API.md section 9). Batches are idempotent by batch_id, per-record
upserts deduplicate by natural keys, and probe_sync_states tracks the
per-(node, data_type) cursor used for gap detection / resumption.
"""
from __future__ import annotations

import gzip
import hashlib
import hmac
import io
import json
import logging
import os
import re
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable

from sqlalchemy import func, or_, select, text, update
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session
from sqlalchemy.orm.attributes import set_committed_value

from app.core import (
    AppError,
    ConflictError,
    NotFoundError,
    ValidationAppError,
    alert_event_payload,
    ensure_utc,
    get_setting,
    publish_after_commit,
    scheduler,
    to_iso,
    utcnow,
)
from app.core.security import generate_probe_token, hash_token
from app.models.alert import Alert
from app.models.distributed import (
    IngestBatch,
    ProbeCommand,
    ProbeEnrollmentToken,
    ProbeNode,
    ProbeSyncState,
)
from app.models.enums import AlertStatus, Severity
from app.models.log import LogEntry
from app.models.traffic import DnsRecord, Flow, PcapFile, RecoveredFile, TlsSession

logger = logging.getLogger("ndr.distributed")

DATA_TYPES = ("flows", "dns", "tls", "files", "alerts", "logs")
COMMANDS = (
    "reload_config",
    "restart_capture",
    "start_capture",
    "stop_capture",
    "sync_now",
    "upgrade",
    "ping",
)
TERMINAL_COMMAND_STATUSES = ("success", "failed", "expired", "cancelled")
ACTIVE_COMMAND_STATUSES = ("pending", "delivered")
MAX_INGEST_ERRORS = 20
MAX_COMMAND_PAYLOAD_ERROR = 500
FLOW_MERGE_WINDOW_SECONDS = 300
DEFAULT_QUEUE_MAX_MB = 512
CONFIG_FIELDS = ("capture_interface", "bpf_filter", "sampling_rate", "config")


# ---------------------------------------------------------------------------
# small parsing helpers (records from probes are untrusted JSON)
# ---------------------------------------------------------------------------
def _s(value: Any, limit: int | None = None) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    return text[:limit] if limit else text


def _i(value: Any, default: int | None = None) -> int | None:
    try:
        if value is None or value == "":
            return default
        return int(value)
    except (TypeError, ValueError):
        return default


def _f(value: Any, default: float | None = None) -> float | None:
    try:
        if value is None or value == "":
            return default
        return float(value)
    except (TypeError, ValueError):
        return default


def _b(value: Any, default: bool = False) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes", "on")
    return default


def _dt(value: Any, default: datetime | None = None) -> datetime | None:
    if value is None or value == "":
        return default
    if isinstance(value, datetime):
        return ensure_utc(value)
    text = str(value).strip()
    if not text:
        return default
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"非法时间戳: {text[:40]}") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _json_safe(value: Any) -> Any:
    if isinstance(value, datetime):
        return to_iso(value)
    if isinstance(value, dict):
        return {str(k): _json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe(v) for v in value]
    return value


def _secret_node_id(db: Session) -> str:
    for _ in range(20):
        candidate = "probe-" + secrets.token_hex(4)
        if db.get(ProbeNode, candidate) is None:
            return candidate
    return "probe-" + secrets.token_hex(8)


# ---------------------------------------------------------------------------
# serializers
# ---------------------------------------------------------------------------
def node_to_dict(node: ProbeNode) -> dict[str, Any]:
    return {
        "node_id": node.node_id,
        "name": node.name,
        "group_name": node.group_name,
        "description": node.description,
        "status": node.status,
        "enabled": bool(node.enabled),
        "version": node.version,
        "platform": node.platform,
        "hostname": node.hostname,
        "ip_address": node.ip_address,
        "capture_interface": node.capture_interface,
        "bpf_filter": node.bpf_filter,
        "sampling_rate": node.sampling_rate,
        "center_url": node.center_url,
        "config": node.config or {},
        "config_version": node.config_version,
        "last_heartbeat_at": to_iso(node.last_heartbeat_at),
        "registered_at": to_iso(node.registered_at),
        "last_seen": to_iso(node.last_seen),
        "backlog_count": node.backlog_count,
        "backlog_bytes": node.backlog_bytes,
        "dropped_count": node.dropped_count,
        "sent_count": node.sent_count,
        "cpu_usage": node.cpu_usage,
        "memory_usage": node.memory_usage,
        "disk_usage": node.disk_usage,
        "capture_packets": node.capture_packets,
        "capture_bytes": node.capture_bytes,
        "clock_offset_ms": node.clock_offset_ms,
        "tags": list(node.tags or []),
        "is_demo": bool(node.is_demo),
        "last_error": node.last_error,
        "created_at": to_iso(node.created_at),
        "updated_at": to_iso(node.updated_at),
    }


def sync_state_to_dict(row: ProbeSyncState) -> dict[str, Any]:
    return {
        "id": row.id,
        "node_id": row.node_id,
        "data_type": row.data_type,
        "last_seq": row.last_seq,
        "last_batch_id": row.last_batch_id,
        "last_sync_at": to_iso(row.last_sync_at),
        "created_at": to_iso(row.created_at),
        "updated_at": to_iso(row.updated_at),
    }


def command_to_dict(cmd: ProbeCommand) -> dict[str, Any]:
    return {
        "id": cmd.id,
        "node_id": cmd.node_id,
        "command": cmd.command,
        "payload": cmd.payload or {},
        "status": cmd.status,
        "issued_by": cmd.issued_by,
        "issued_at": to_iso(cmd.issued_at),
        "delivered_at": to_iso(cmd.delivered_at),
        "acked_at": to_iso(cmd.acked_at),
        "completed_at": to_iso(cmd.completed_at),
        "result": cmd.result or {},
        "error": cmd.error,
        "expires_at": to_iso(cmd.expires_at),
        "created_at": to_iso(cmd.created_at),
    }


def batch_to_dict(batch: IngestBatch) -> dict[str, Any]:
    return {
        "id": batch.id,
        "batch_id": batch.batch_id,
        "node_id": batch.node_id,
        "data_type": batch.data_type,
        "record_count": batch.record_count,
        "byte_size": batch.byte_size,
        "checksum_sha256": batch.checksum_sha256,
        "status": batch.status,
        "applied_count": batch.applied_count,
        "duplicate_count": batch.duplicate_count,
        "failed_count": batch.failed_count,
        "error": batch.error,
        "seq_start": batch.seq_start,
        "seq_end": batch.seq_end,
        "received_at": to_iso(batch.received_at),
        "processed_at": to_iso(batch.processed_at),
        "created_at": to_iso(batch.created_at),
    }


def token_to_dict(token: ProbeEnrollmentToken, now: datetime | None = None) -> dict[str, Any]:
    now = now or utcnow()
    expires = ensure_utc(token.expires_at)
    revoked = token.revoked_at is not None
    active = (not revoked) and (expires is None or expires > now) and int(token.used_count or 0) < int(token.max_uses or 0)
    return {
        "id": token.id,
        "token_prefix": token.token_prefix,
        "description": token.description,
        "group_name": token.group_name,
        "max_uses": token.max_uses,
        "used_count": token.used_count,
        "expires_at": to_iso(token.expires_at),
        "revoked_at": to_iso(token.revoked_at),
        "created_by": token.created_by,
        "created_at": to_iso(token.created_at),
        "is_active": active,
    }


# ---------------------------------------------------------------------------
# enrollment tokens
# ---------------------------------------------------------------------------
def create_enrollment_token(db: Session, *, description: str | None, group_name: str | None,
                            max_uses: int = 1, expires_in_hours: int = 24,
                            user_id: int | None = None) -> tuple[ProbeEnrollmentToken, str]:
    plain, prefix, token_hash = generate_probe_token()
    now = utcnow()
    token = ProbeEnrollmentToken(
        token_prefix=prefix,
        token_hash=token_hash,
        description=description,
        group_name=group_name,
        max_uses=int(max_uses),
        used_count=0,
        expires_at=now + timedelta(hours=int(expires_in_hours)),
        created_by=user_id,
    )
    db.add(token)
    db.flush()
    return token, plain


def revoke_enrollment_token(db: Session, token_id: int) -> ProbeEnrollmentToken:
    token = db.get(ProbeEnrollmentToken, token_id)
    if token is None:
        raise NotFoundError("注册令牌不存在")
    if token.revoked_at is None:
        token.revoked_at = utcnow()
        db.flush()
    return token


def _validate_enrollment_token(db: Session, plain: str | None, now: datetime) -> ProbeEnrollmentToken:
    if not plain:
        raise AppError(401, "UNAUTHENTICATED", "缺少注册令牌")
    token_hash = hash_token(plain.strip())
    token = db.scalar(select(ProbeEnrollmentToken).where(ProbeEnrollmentToken.token_hash == token_hash))
    if token is None:
        raise AppError(401, "UNAUTHENTICATED", "注册令牌无效")
    if token.revoked_at is not None:
        raise AppError(409, "CONFLICT", "注册令牌已吊销", details={"reason": "token_revoked"})
    expires = ensure_utc(token.expires_at)
    if expires is not None and expires <= now:
        raise AppError(409, "CONFLICT", "注册令牌已过期", details={"reason": "token_expired"})
    if int(token.used_count or 0) >= int(token.max_uses or 0):
        raise AppError(409, "CONFLICT", "注册令牌已用尽", details={"reason": "token_exhausted"})
    return token


# ---------------------------------------------------------------------------
# config helpers
# ---------------------------------------------------------------------------
def _setting_int(db: Session, key: str, default: int) -> int:
    try:
        return int(get_setting(db, key, default))
    except Exception:  # noqa: BLE001
        return default


def probe_limits(db: Session) -> dict[str, int]:
    return {
        "batch_max_mb": max(1, _setting_int(db, "probe.batch_max_mb", 50)),
        "pcap_max_mb": max(1, _setting_int(db, "probe.pcap_max_mb", 200)),
        "heartbeat_interval_seconds": max(1, _setting_int(db, "probe.heartbeat_interval_seconds", 30)),
        "offline_timeout_seconds": max(1, _setting_int(db, "probe.offline_timeout_seconds", 90)),
    }


def node_config_payload(db: Session, node: ProbeNode) -> dict[str, Any]:
    limits = probe_limits(db)
    cfg = dict(node.config or {})
    queue_max_mb = _i(cfg.get("queue_max_mb"), DEFAULT_QUEUE_MAX_MB) or DEFAULT_QUEUE_MAX_MB
    config = {
        "capture_interface": node.capture_interface,
        "bpf_filter": node.bpf_filter,
        "sampling_rate": node.sampling_rate,
        "batch_max_mb": limits["batch_max_mb"],
        "pcap_max_mb": limits["pcap_max_mb"],
        "queue_max_mb": queue_max_mb,
        "heartbeat_interval_seconds": limits["heartbeat_interval_seconds"],
        "offline_timeout_seconds": limits["offline_timeout_seconds"],
        "upload_interval_seconds": _f(cfg.get("upload_interval_seconds"), 5.0) or 5.0,
        "retry_base_seconds": _f(cfg.get("retry_base_seconds"), 1.0) or 1.0,
        "retry_max_seconds": _f(cfg.get("retry_max_seconds"), 60.0) or 60.0,
        "capture_interval_seconds": _f(cfg.get("capture_interval_seconds"), 10.0) or 10.0,
        "pcap_upload": _b(cfg.get("pcap_upload"), True),
        "extra": cfg,
    }
    return {
        "node_id": node.node_id,
        "name": node.name,
        "group_name": node.group_name,
        "config_version": node.config_version,
        "capture_interface": node.capture_interface,
        "bpf_filter": node.bpf_filter,
        "sampling_rate": node.sampling_rate,
        "batch_max_mb": limits["batch_max_mb"],
        "pcap_max_mb": limits["pcap_max_mb"],
        "queue_max_mb": queue_max_mb,
        "heartbeat_interval_seconds": limits["heartbeat_interval_seconds"],
        "upload": {
            "interval_seconds": config["upload_interval_seconds"],
            "retry_base_seconds": config["retry_base_seconds"],
            "retry_max_seconds": config["retry_max_seconds"],
        },
        "config": config,
    }


# ---------------------------------------------------------------------------
# node enrollment / management
# ---------------------------------------------------------------------------
def enroll_probe(db: Session, *, enrollment_token: str | None, data: dict[str, Any],
                 center_url: str | None = None) -> dict[str, Any]:
    now = utcnow()
    token = _validate_enrollment_token(db, enrollment_token, now)
    name = _s(data.get("name"), 128)
    if not name:
        raise ValidationAppError("name 必填", details=[{"field": "name", "message": "必填"}])
    existing = db.scalar(select(ProbeNode).where(ProbeNode.name == name))
    if existing is not None:
        raise AppError(409, "CONFLICT", "节点名称已存在", details={"reason": "name_exists", "existing_node_id": existing.node_id})
    node_id = _secret_node_id(db)
    node_secret = "tjs_" + secrets.token_urlsafe(32)
    cfg = dict(token and {} or {})
    node_cfg = {
        "queue_max_mb": DEFAULT_QUEUE_MAX_MB,
        "upload_interval_seconds": 5.0,
        "retry_base_seconds": 1.0,
        "retry_max_seconds": 60.0,
        "capture_interval_seconds": 10.0,
        "pcap_upload": True,
        "enrollment_token_prefix": token.token_prefix,
    }
    try:
        default_iface = get_setting(db, "capture.default_interface", "")
    except Exception:  # noqa: BLE001
        default_iface = ""
    try:
        default_bpf = get_setting(db, "capture.bpf_filter", "")
    except Exception:  # noqa: BLE001
        default_bpf = ""
    node = ProbeNode(
        node_id=node_id,
        name=name,
        group_name=token.group_name,
        description=None,
        status="online",
        enabled=True,
        secret_hash=hash_token(node_secret),
        version=_s(data.get("version"), 32),
        platform=_s(data.get("platform"), 64),
        hostname=_s(data.get("hostname"), 128),
        ip_address=_s(data.get("ip_address"), 64),
        capture_interface=_s(data.get("capture_interface"), 64) or (_s(default_iface, 64) or None),
        bpf_filter=_s(default_bpf, 512),
        sampling_rate=1.0,
        center_url=_s(center_url, 512),
        config=node_cfg,
        config_version=1,
        last_heartbeat_at=now,
        registered_at=now,
        last_seen=now,
        tags=[],
        is_demo=False,
    )
    db.add(node)
    token.used_count = int(token.used_count or 0) + 1
    db.flush()
    payload = node_config_payload(db, node)
    return {
        "node_id": node_id,
        "node_secret": node_secret,
        "config": {
            "capture_interface": payload["capture_interface"],
            "bpf_filter": payload["bpf_filter"],
            "sampling_rate": payload["sampling_rate"],
            "batch_max_mb": payload["batch_max_mb"],
            "pcap_max_mb": payload["pcap_max_mb"],
            "queue_max_mb": payload["queue_max_mb"],
            "heartbeat_interval_seconds": payload["heartbeat_interval_seconds"],
            "upload": payload["upload"],
            "pcap_upload": payload["config"]["pcap_upload"],
            "capture_interval_seconds": payload["config"]["capture_interval_seconds"],
        },
        "heartbeat_interval_seconds": payload["heartbeat_interval_seconds"],
        "config_version": node.config_version,
        "center_time": to_iso(now),
    }


def get_node_or_404(db: Session, node_id: str) -> ProbeNode:
    node = db.get(ProbeNode, node_id)
    if node is None:
        raise NotFoundError("探针节点不存在")
    return node


def _enqueue_command(db: Session, node: ProbeNode, command: str, payload: dict[str, Any] | None = None,
                     *, issued_by: int | None = None, expires_in_seconds: int = 300,
                     dedupe: bool = False, now: datetime | None = None) -> ProbeCommand | None:
    now = now or utcnow()
    if dedupe:
        existing = db.scalar(
            select(ProbeCommand)
            .where(
                ProbeCommand.node_id == node.node_id,
                ProbeCommand.command == command,
                ProbeCommand.status.in_(ACTIVE_COMMAND_STATUSES),
            )
            .order_by(ProbeCommand.id.desc())
            .limit(1)
        )
        if existing is not None:
            expires = ensure_utc(existing.expires_at)
            if expires is None or expires > now:
                if command == "reload_config" and isinstance(payload, dict) and payload:
                    # A newer config version supersedes the queued command's payload so
                    # the probe never applies an obsolete configuration.
                    existing.payload = payload
                    existing.issued_at = now
                    existing.expires_at = now + timedelta(seconds=int(expires_in_seconds))
                    db.flush()
                return existing
    cmd = ProbeCommand(
        node_id=node.node_id,
        command=command,
        payload=payload or {},
        status="pending",
        issued_by=issued_by,
        issued_at=now,
        expires_at=now + timedelta(seconds=int(expires_in_seconds)),
    )
    db.add(cmd)
    db.flush()
    return cmd


def create_command(db: Session, node: ProbeNode, *, command: str, payload: dict[str, Any] | None = None,
                   expires_in_seconds: int = 300, issued_by: int | None = None) -> ProbeCommand:
    if command not in COMMANDS:
        raise ValidationAppError("非法命令", details=[{"field": "command", "message": f"必须为 {', '.join(COMMANDS)} 之一"}])
    return _enqueue_command(db, node, command, payload or {}, issued_by=issued_by,
                            expires_in_seconds=int(expires_in_seconds))


def update_node(db: Session, node: ProbeNode, changes: dict[str, Any], *, admin_id: int | None = None) -> ProbeNode:
    now = utcnow()
    old_scalars = (node.capture_interface, node.bpf_filter, node.sampling_rate)
    if "name" in changes and changes["name"] is not None:
        new_name = _s(changes["name"], 128)
        if not new_name:
            raise ValidationAppError("name 不能为空", details=[{"field": "name", "message": "必填"}])
        if new_name != node.name:
            other = db.scalar(select(ProbeNode).where(ProbeNode.name == new_name, ProbeNode.node_id != node.node_id))
            if other is not None:
                raise AppError(409, "CONFLICT", "节点名称已存在", details={"reason": "name_exists", "existing_node_id": other.node_id})
            node.name = new_name
    for simple in ("group_name", "description", "capture_interface", "bpf_filter"):
        if simple in changes:
            value = changes[simple]
            if simple == "description":
                node.description = _s(value, 2000)
            elif simple == "group_name":
                node.group_name = _s(value, 128)
            elif simple == "capture_interface":
                node.capture_interface = _s(value, 64)
            else:
                node.bpf_filter = _s(value, 512)
    if "sampling_rate" in changes and changes["sampling_rate"] is not None:
        rate = _f(changes["sampling_rate"], None)
        if rate is None or rate < 0.01 or rate > 1.0:
            raise ValidationAppError("sampling_rate 必须位于 0.01–1.0", details=[{"field": "sampling_rate", "message": "范围 0.01–1.0"}])
        node.sampling_rate = float(rate)
    if "tags" in changes and changes["tags"] is not None:
        tags = changes["tags"]
        if not isinstance(tags, list):
            raise ValidationAppError("tags 必须为字符串数组", details=[{"field": "tags", "message": "必须为数组"}])
        cleaned: list[str] = []
        for tag in tags:
            t = _s(tag, 64)
            if t and t not in cleaned:
                cleaned.append(t)
        node.tags = cleaned
    config_changed = False
    if "config" in changes and changes["config"] is not None:
        cfg = changes["config"]
        if not isinstance(cfg, dict):
            raise ValidationAppError("config 必须为对象", details=[{"field": "config", "message": "必须为对象"}])
        merged_cfg = dict(node.config or {})
        merged_cfg.update(cfg)
        if merged_cfg != (node.config or {}):
            node.config = merged_cfg
            config_changed = True
    scalar_changed = old_scalars != (node.capture_interface, node.bpf_filter, node.sampling_rate)
    enabled_change: bool | None = None
    if "enabled" in changes and changes["enabled"] is not None:
        new_enabled = bool(changes["enabled"])
        if new_enabled != bool(node.enabled):
            enabled_change = new_enabled
            node.enabled = new_enabled

    limits = probe_limits(db)
    if scalar_changed or config_changed:
        node.config_version = int(node.config_version or 1) + 1
        if node.enabled:
            _enqueue_command(db, node, "reload_config", node_config_payload(db, node), issued_by=admin_id, dedupe=True)
    if enabled_change is False:
        node.status = "disabled"
        _enqueue_command(db, node, "stop_capture", {}, issued_by=admin_id, dedupe=True)
    elif enabled_change is True:
        hb = ensure_utc(node.last_heartbeat_at)
        fresh = hb is not None and (now - hb).total_seconds() <= limits["offline_timeout_seconds"]
        node.status = "online" if fresh else "offline"
        reload_payload = node_config_payload(db, node)
        _enqueue_command(db, node, "reload_config", reload_payload, issued_by=admin_id, dedupe=True)
        _enqueue_command(db, node, "start_capture", {"config_version": node.config_version}, issued_by=admin_id, dedupe=True)
    db.flush()
    return node


def delete_node(db: Session, node: ProbeNode) -> None:
    """Delete the node with its commands / sync states / ingest history.

    Already ingested capture data stays (flows/alerts keep probe_id = node_id).
    """
    db.execute(IngestBatch.__table__.delete().where(IngestBatch.node_id == node.node_id))
    db.execute(ProbeCommand.__table__.delete().where(ProbeCommand.node_id == node.node_id))
    db.execute(ProbeSyncState.__table__.delete().where(ProbeSyncState.node_id == node.node_id))
    db.flush()
    db.delete(node)
    db.flush()


# ---------------------------------------------------------------------------
# probe auth
# ---------------------------------------------------------------------------
def authenticate_probe(db: Session, probe_id: str | None, probe_secret: str | None) -> ProbeNode:
    if not probe_id or not probe_secret:
        raise AppError(401, "UNAUTHENTICATED", "缺少探针凭据")
    node = db.get(ProbeNode, probe_id)
    if node is None:
        raise AppError(401, "UNAUTHENTICATED", "探针凭据无效")
    expected = node.secret_hash or ""
    provided = hash_token(probe_secret)
    if not expected or not hmac.compare_digest(expected, provided):
        raise AppError(401, "UNAUTHENTICATED", "探针凭据无效")
    if not node.enabled:
        raise AppError(403, "FORBIDDEN", "探针节点已被禁用", details={"reason": "node_disabled"})
    return node


# ---------------------------------------------------------------------------
# heartbeat / config / commands (probe side)
# ---------------------------------------------------------------------------
def _expire_commands(db: Session, now: datetime) -> None:
    rows = db.scalars(
        select(ProbeCommand).where(
            ProbeCommand.status.in_(ACTIVE_COMMAND_STATUSES),
            ProbeCommand.expires_at.is_not(None),
            ProbeCommand.expires_at <= now,
        )
    ).all()
    for cmd in rows:
        cmd.status = "expired"
        cmd.completed_at = cmd.completed_at or now
    if rows:
        db.flush()


def _pending_command_count(db: Session, node_id: str, now: datetime) -> int:
    stmt = select(func.count(ProbeCommand.id)).where(
        ProbeCommand.node_id == node_id,
        ProbeCommand.status.in_(ACTIVE_COMMAND_STATUSES),
        or_(ProbeCommand.expires_at.is_(None), ProbeCommand.expires_at > now),
    )
    return int(db.scalar(stmt) or 0)


def heartbeat(db: Session, node: ProbeNode, data: dict[str, Any]) -> dict[str, Any]:
    now = utcnow()
    _expire_commands(db, now)
    for attr in ("version", "last_error"):
        if attr in data:
            value = data.get(attr)
            if attr == "version":
                setattr(node, attr, _s(value, 32))
            else:
                setattr(node, attr, _s(value, 2000))
    for attr, limit in (("cpu_usage", 100.0), ("memory_usage", 100.0), ("disk_usage", 100.0)):
        if attr in data and data.get(attr) is not None:
            value = _f(data.get(attr), None)
            if value is not None:
                setattr(node, attr, max(0.0, min(100.0, value)))
    for attr in ("backlog_count", "backlog_bytes", "dropped_count", "sent_count", "capture_packets", "capture_bytes"):
        if attr in data and data.get(attr) is not None:
            value = _i(data.get(attr), None)
            if value is not None and value >= 0:
                setattr(node, attr, value)
    if "clock_offset_ms" in data and data.get("clock_offset_ms") is not None:
        node.clock_offset_ms = _i(data.get("clock_offset_ms"), node.clock_offset_ms)
    node.last_heartbeat_at = now
    node.last_seen = now
    if node.enabled:
        node.status = "online"
    reported = _i(data.get("config_version"), None)
    if reported is not None and reported < int(node.config_version or 1):
        _enqueue_command(db, node, "reload_config", node_config_payload(db, node), dedupe=True, now=now)
    db.flush()
    return {
        "ack": True,
        "server_time": to_iso(now),
        "config_version": node.config_version,
        "commands_pending": _pending_command_count(db, node.node_id, now),
        "node_id": node.node_id,
    }


def list_commands_for_probe(db: Session, node: ProbeNode) -> list[dict[str, Any]]:
    now = utcnow()
    _expire_commands(db, now)
    rows = db.scalars(
        select(ProbeCommand)
        .where(
            ProbeCommand.node_id == node.node_id,
            ProbeCommand.status.in_(ACTIVE_COMMAND_STATUSES),
            or_(ProbeCommand.expires_at.is_(None), ProbeCommand.expires_at > now),
        )
        .order_by(ProbeCommand.issued_at.asc(), ProbeCommand.id.asc())
        .limit(50)
    ).all()
    items: list[dict[str, Any]] = []
    for cmd in rows:
        if cmd.status == "pending":
            cmd.status = "delivered"
            cmd.delivered_at = now
        items.append({
            "id": cmd.id,
            "command": cmd.command,
            "payload": cmd.payload or {},
            "status": cmd.status,
            "issued_at": to_iso(cmd.issued_at),
            "expires_at": to_iso(cmd.expires_at),
            "delivered_at": to_iso(cmd.delivered_at),
        })
    if rows:
        db.flush()
    return items


def ack_command(db: Session, node: ProbeNode, command_id: int, *, status: str, result: dict[str, Any] | None = None,
                error: str | None = None) -> dict[str, Any]:
    cmd = db.get(ProbeCommand, command_id)
    if cmd is None or cmd.node_id != node.node_id:
        raise NotFoundError("命令不存在")
    if cmd.status in TERMINAL_COMMAND_STATUSES:
        raise AppError(409, "CONFLICT", "命令已结束", details={"reason": "command_already_completed"})
    if status not in ("success", "failed"):
        raise ValidationAppError("status 非法", details=[{"field": "status", "message": "必须为 success 或 failed"}])
    now = utcnow()
    cmd.status = status
    cmd.result = _json_safe(result or {})
    cmd.error = _s(error, 2000)
    cmd.acked_at = now
    cmd.completed_at = now
    cmd.delivered_at = cmd.delivered_at or now
    db.flush()
    return {"id": cmd.id, "status": cmd.status, "acked_at": to_iso(now)}


# ---------------------------------------------------------------------------
# ingest: per-record upserts
# ---------------------------------------------------------------------------
def _flow_event_payload(flow: Flow) -> dict[str, Any]:
    meta = flow.meta or {}
    return {
        "flow_id": flow.id,
        "flow_key": flow.flow_key,
        "capture_task_id": flow.capture_task_id,
        "probe_id": flow.probe_id,
        "src_ip": flow.src_ip,
        "src_port": flow.src_port,
        "dst_ip": flow.dst_ip,
        "dst_port": flow.dst_port,
        "protocol": flow.protocol,
        "app_protocol": flow.app_protocol,
        "direction": flow.direction,
        "start_time": to_iso(flow.start_time),
        "end_time": to_iso(flow.end_time),
        "duration_ms": flow.duration_ms,
        "packets_fwd": flow.packets_fwd,
        "packets_rev": flow.packets_rev,
        "bytes_fwd": flow.bytes_fwd,
        "bytes_rev": flow.bytes_rev,
        "packets_total": flow.packets_total,
        "bytes_total": flow.bytes_total,
        "tcp_state": flow.tcp_state,
        "risk_score": flow.risk_score,
        "attack_flags": list(meta.get("attack_flags") or []),
    }


def _link_flow(db: Session, node_id: str, rec: dict[str, Any]) -> Flow | None:
    flow_key = _s(rec.get("flow_key"), 128)
    if not flow_key:
        return None
    return db.scalar(
        select(Flow)
        .where(Flow.flow_key == flow_key, Flow.probe_id == node_id)
        .order_by(Flow.start_time.desc(), Flow.id.desc())
        .limit(1)
    )


def _max_dt(a: datetime | None, b: datetime | None) -> datetime | None:
    a = ensure_utc(a)
    b = ensure_utc(b)
    if a is None:
        return b
    if b is None:
        return a
    return a if a >= b else b


def _apply_flow(db: Session, node_id: str, rec: dict[str, Any], now: datetime) -> tuple[str, Flow]:
    if not isinstance(rec, dict):
        raise ValueError("record 必须为对象")
    flow_key = _s(rec.get("flow_key"), 128)
    if not flow_key:
        raise ValueError("flow_key 必填")
    start_time = _dt(rec.get("start_time"), now) or now
    end_time = _dt(rec.get("end_time"), None)
    meta_in = rec.get("metadata")
    if not isinstance(meta_in, dict):
        meta_in = rec.get("meta") if isinstance(rec.get("meta"), dict) else {}
    http_in = rec.get("http") if isinstance(rec.get("http"), dict) else None
    values: dict[str, Any] = {
        "capture_task_id": None,
        "probe_id": node_id,
        "src_ip": _s(rec.get("src_ip"), 64),
        "src_port": _i(rec.get("src_port"), 0) or 0,
        "dst_ip": _s(rec.get("dst_ip"), 64),
        "dst_port": _i(rec.get("dst_port"), 0) or 0,
        "protocol": (_s(rec.get("protocol"), 16) or "TCP").upper(),
        "app_protocol": _s(rec.get("app_protocol"), 32) or "Unknown",
        "direction": _s(rec.get("direction"), 16) or "unknown",
        "start_time": start_time,
        "end_time": end_time,
        "duration_ms": _f(rec.get("duration_ms"), 0.0) or 0.0,
        "packets_fwd": _i(rec.get("packets_fwd"), 0) or 0,
        "packets_rev": _i(rec.get("packets_rev"), 0) or 0,
        "bytes_fwd": _i(rec.get("bytes_fwd"), 0) or 0,
        "bytes_rev": _i(rec.get("bytes_rev"), 0) or 0,
        "packets_total": _i(rec.get("packets_total"), 0) or 0,
        "bytes_total": _i(rec.get("bytes_total"), 0) or 0,
        "tcp_state": _s(rec.get("tcp_state"), 16),
        "risk_score": _f(rec.get("risk_score"), 0.0) or 0.0,
        "http": http_in,
        "meta": _json_safe(meta_in),
    }
    if values["packets_total"] == 0:
        values["packets_total"] = values["packets_fwd"] + values["packets_rev"]
    if values["bytes_total"] == 0:
        values["bytes_total"] = values["bytes_fwd"] + values["bytes_rev"]
    candidates = db.scalars(
        select(Flow)
        .where(Flow.flow_key == flow_key, Flow.probe_id == node_id)
        .order_by(Flow.start_time.desc(), Flow.id.desc())
        .limit(8)
    ).all()
    existing: Flow | None = None
    for cand in candidates:
        cs = ensure_utc(cand.start_time)
        if cs is not None and abs((cs - start_time).total_seconds()) <= FLOW_MERGE_WINDOW_SECONDS:
            existing = cand
            break
    if existing is not None:
        _merge_flow(db, existing, values)
        db.flush()
        return "duplicate", existing
    flow = Flow(flow_key=flow_key, alert_count=0, **values)
    db.add(flow)
    db.flush()
    publish_after_commit(db, "flow.created", _flow_event_payload(flow))
    return "applied", flow


def _merge_flow(db: Session, existing: Flow, values: dict[str, Any]) -> None:
    existing.start_time = _max_dt(existing.start_time, values["start_time"]) if False else (
        values["start_time"] if ensure_utc(existing.start_time) is None or values["start_time"] < ensure_utc(existing.start_time) else existing.start_time
    )
    existing.end_time = _max_dt(existing.end_time, values.get("end_time"))
    for key in (
        "duration_ms", "packets_fwd", "packets_rev", "bytes_fwd", "bytes_rev",
        "packets_total", "bytes_total", "risk_score",
    ):
        try:
            setattr(existing, key, max(float(getattr(existing, key) or 0.0), float(values.get(key) or 0.0)))
        except (TypeError, ValueError):
            continue
    if values.get("tcp_state"):
        existing.tcp_state = values["tcp_state"]
    if existing.direction in (None, "", "unknown") and values.get("direction"):
        existing.direction = values["direction"]
    if values.get("app_protocol") not in (None, "", "Unknown"):
        existing.app_protocol = values["app_protocol"]
    if values.get("http"):
        existing.http = values["http"]
    incoming_meta = values.get("meta") or {}
    if incoming_meta and db.get_bind().dialect.name == "sqlite":
        # Mirror _merge_flow's dict.update semantics with JSON_SET keyed by
        # each incoming metadata field.  Only those keys are written, so an
        # asynchronous app_identification (or another metadata writer) that
        # commits concurrently is not overwritten by this stale ORM snapshot.
        args: list[Any] = [func.coalesce(Flow.meta, func.json("{}"))]
        for key, value in incoming_meta.items():
            path = "$." + json.dumps(str(key), ensure_ascii=False)
            args.append(path)
            args.append(func.json(json.dumps(value, ensure_ascii=False, separators=(",", ":"))))
        stmt = (
            update(Flow)
            .where(Flow.id == existing.id)
            .values(meta=func.json_set(*args))
            .execution_options(synchronize_session=False)
        )
        db.execute(stmt)
        merged = dict(existing.meta or {})
        merged.update(incoming_meta)
        set_committed_value(existing, "meta", merged)
        db.expire(existing, ["meta"])
    else:
        merged = dict(existing.meta or {})
        merged.update(incoming_meta)
        existing.meta = merged


def _apply_dns(db: Session, node_id: str, rec: dict[str, Any], now: datetime) -> tuple[str, Any]:
    if not isinstance(rec, dict):
        raise ValueError("record 必须为对象")
    query_name = _s(rec.get("query_name"), 255)
    if not query_name:
        raise ValueError("query_name 必填")
    query_time = _dt(rec.get("query_time"), now) or now
    src_ip = _s(rec.get("src_ip"), 64)
    dst_ip = _s(rec.get("dst_ip"), 64)
    query_type = (_s(rec.get("query_type"), 16) or "A").upper()
    txid = _i(rec.get("transaction_id"), None)
    existing = db.scalar(
        select(DnsRecord.id)
        .where(
            DnsRecord.probe_id == node_id,
            DnsRecord.query_time == query_time,
            DnsRecord.src_ip == src_ip,
            DnsRecord.dst_ip == dst_ip,
            DnsRecord.query_name == query_name,
            DnsRecord.query_type == query_type,
            DnsRecord.transaction_id == txid,
        )
        .limit(1)
    )
    if existing is not None:
        return "duplicate", None
    flow = _link_flow(db, node_id, rec)
    answers = rec.get("answers") if isinstance(rec.get("answers"), list) else []
    record = DnsRecord(
        flow_id=flow.id if flow else None,
        probe_id=node_id,
        query_time=query_time,
        src_ip=src_ip,
        src_port=_i(rec.get("src_port"), 0) or 0,
        dst_ip=dst_ip,
        dst_port=_i(rec.get("dst_port"), 53) or 53,
        transaction_id=txid,
        query_name=query_name,
        query_type=query_type,
        query_class=(_s(rec.get("query_class"), 16) or "IN").upper(),
        response_code=(_s(rec.get("response_code"), 16) or None),
        answers=_json_safe(answers),
        ttl=_i(rec.get("ttl"), None),
        response_size=_i(rec.get("response_size"), 0) or 0,
        latency_ms=_f(rec.get("latency_ms"), None),
        threat_flags=[str(x) for x in (rec.get("threat_flags") or []) if x] if isinstance(rec.get("threat_flags"), list) else [],
    )
    db.add(record)
    db.flush()
    publish_after_commit(db, "dns.created", {
        "dns_record_id": record.id,
        "flow_id": record.flow_id,
        "probe_id": node_id,
        "query_time": to_iso(record.query_time),
        "src_ip": record.src_ip,
        "src_port": record.src_port,
        "dst_ip": record.dst_ip,
        "dst_port": record.dst_port,
        "transaction_id": record.transaction_id,
        "query_name": record.query_name,
        "query_type": record.query_type,
        "query_class": record.query_class,
        "response_code": record.response_code,
        "answers": record.answers,
        "ttl": record.ttl,
        "response_size": record.response_size,
        "latency_ms": record.latency_ms,
        "threat_flags": record.threat_flags,
    })
    return "applied", record


def _apply_tls(db: Session, node_id: str, rec: dict[str, Any], now: datetime) -> tuple[str, Any]:
    if not isinstance(rec, dict):
        raise ValueError("record 必须为对象")
    handshake_time = _dt(rec.get("handshake_time"), now) or now
    flow = _link_flow(db, node_id, rec)
    src_ip = _s(rec.get("src_ip"), 64) or (flow.src_ip if flow else None)
    dst_ip = _s(rec.get("dst_ip"), 64) or (flow.dst_ip if flow else None)
    if not src_ip or not dst_ip:
        raise ValueError("tls record requires src_ip/dst_ip or a matching flow")
    src_port = _i(rec.get("src_port"), 0) or (flow.src_port if flow else 0) or 0
    dst_port = _i(rec.get("dst_port"), 443) or (flow.dst_port if flow else 443) or 443
    sni = _s(rec.get("sni"), 255)
    cert_sha = _s(rec.get("cert_sha256"), 64)
    existing = db.scalar(
        select(TlsSession.id)
        .where(
            TlsSession.probe_id == node_id,
            TlsSession.handshake_time == handshake_time,
            TlsSession.src_ip == src_ip,
            TlsSession.src_port == src_port,
            TlsSession.dst_ip == dst_ip,
            TlsSession.dst_port == dst_port,
            TlsSession.sni == sni,
            TlsSession.cert_sha256 == cert_sha,
        )
        .limit(1)
    )
    if existing is not None:
        return "duplicate", None
    alpn = rec.get("alpn") if isinstance(rec.get("alpn"), list) else []
    pls = rec.get("packet_length_stats") if isinstance(rec.get("packet_length_stats"), dict) else {}
    ts = rec.get("timing_stats") if isinstance(rec.get("timing_stats"), dict) else {}
    rf = rec.get("risk_flags") if isinstance(rec.get("risk_flags"), list) else []
    session = TlsSession(
        flow_id=flow.id if flow else None,
        probe_id=node_id,
        src_ip=src_ip,
        src_port=src_port,
        dst_ip=dst_ip,
        dst_port=dst_port,
        sni=sni,
        tls_version=_s(rec.get("tls_version"), 32),
        cipher_suite=_s(rec.get("cipher_suite"), 128),
        ja3=_s(rec.get("ja3"), 64),
        ja3s=_s(rec.get("ja3s"), 64),
        ja4=_s(rec.get("ja4"), 128),
        ja4s=_s(rec.get("ja4s"), 128),
        alpn=[str(x) for x in alpn],
        cert_subject=_s(rec.get("cert_subject"), 512),
        cert_issuer=_s(rec.get("cert_issuer"), 512),
        cert_sha256=cert_sha,
        cert_serial=_s(rec.get("cert_serial"), 128),
        cert_not_before=_dt(rec.get("cert_not_before"), None),
        cert_not_after=_dt(rec.get("cert_not_after"), None),
        cert_is_self_signed=_b(rec.get("cert_is_self_signed"), False),
        cert_is_expired=_b(rec.get("cert_is_expired"), False),
        handshake_time=handshake_time,
        client_bytes=_i(rec.get("client_bytes"), 0) or 0,
        server_bytes=_i(rec.get("server_bytes"), 0) or 0,
        packet_length_stats=_json_safe(pls),
        timing_stats=_json_safe(ts),
        risk_flags=[str(x) for x in rf],
    )
    db.add(session)
    db.flush()
    publish_after_commit(db, "tls.created", {
        "tls_session_id": session.id,
        "flow_id": session.flow_id,
        "probe_id": node_id,
        "handshake_time": to_iso(session.handshake_time),
        "src_ip": session.src_ip,
        "src_port": session.src_port,
        "dst_ip": session.dst_ip,
        "dst_port": session.dst_port,
        "sni": session.sni,
        "tls_version": session.tls_version,
        "cipher_suite": session.cipher_suite,
        "ja3": session.ja3,
        "ja3s": session.ja3s,
        "ja4": session.ja4,
        "ja4s": session.ja4s,
        "alpn": session.alpn,
        "cert_subject": session.cert_subject,
        "cert_issuer": session.cert_issuer,
        "cert_sha256": session.cert_sha256,
        "cert_is_self_signed": session.cert_is_self_signed,
        "cert_is_expired": session.cert_is_expired,
        "risk_flags": session.risk_flags,
        "packet_length_stats": session.packet_length_stats,
        "timing_stats": session.timing_stats,
    })
    return "applied", session


def _apply_file(db: Session, node_id: str, rec: dict[str, Any], now: datetime) -> tuple[str, Any]:
    if not isinstance(rec, dict):
        raise ValueError("record 必须为对象")
    sha256 = _s(rec.get("sha256"), 64)
    filename = _s(rec.get("filename"), 255)
    if not sha256:
        raise ValueError("sha256 必填")
    filename = filename or sha256[:16]
    direction = _s(rec.get("direction"), 16) or "download"
    existing = db.scalar(
        select(RecoveredFile.id)
        .where(
            RecoveredFile.probe_id == node_id,
            RecoveredFile.sha256 == sha256,
            RecoveredFile.filename == filename,
            RecoveredFile.direction == direction,
        )
        .limit(1)
    )
    if existing is not None:
        return "duplicate", None
    flow = _link_flow(db, node_id, rec)
    first_seen = _dt(rec.get("first_seen"), now) or now
    row = RecoveredFile(
        flow_id=flow.id if flow else None,
        probe_id=node_id,
        filename=filename,
        storage_path="",
        size_bytes=_i(rec.get("size_bytes"), 0) or 0,
        md5=_s(rec.get("md5"), 32),
        sha1=_s(rec.get("sha1"), 40),
        sha256=sha256,
        mime_type=_s(rec.get("mime_type"), 128),
        file_type=_s(rec.get("file_type"), 64),
        extension=_s(rec.get("extension"), 32),
        source_protocol=(_s(rec.get("source_protocol"), 16) or "HTTP"),
        direction=direction,
        source_url=_s(rec.get("source_url"), 1024),
        source_ip=_s(rec.get("source_ip"), 64),
        dest_ip=_s(rec.get("dest_ip"), 64),
        quarantined=_b(rec.get("quarantined"), True),
        av_verdict=(_s(rec.get("av_verdict"), 16) or "unknown"),
        av_signature=_s(rec.get("av_signature"), 255),
        malware_family=_s(rec.get("malware_family"), 128),
        first_seen=first_seen,
    )
    db.add(row)
    db.flush()
    publish_after_commit(db, "file.recovered", {
        "file_id": row.id,
        "flow_id": row.flow_id,
        "probe_id": node_id,
        "filename": row.filename,
        "size_bytes": row.size_bytes,
        "md5": row.md5,
        "sha1": row.sha1,
        "sha256": row.sha256,
        "mime_type": row.mime_type,
        "file_type": row.file_type,
        "extension": row.extension,
        "source_protocol": row.source_protocol,
        "direction": row.direction,
        "source_url": row.source_url,
        "source_ip": row.source_ip,
        "dest_ip": row.dest_ip,
        "quarantined": row.quarantined,
        "av_verdict": row.av_verdict,
        "av_signature": row.av_signature,
        "first_seen": to_iso(row.first_seen),
    })
    return "applied", row


def _apply_alert(db: Session, node_id: str, rec: dict[str, Any], now: datetime) -> tuple[str, Any]:
    if not isinstance(rec, dict):
        raise ValueError("record 必须为对象")
    alert_uid = _s(rec.get("alert_uid"), 64)
    if not alert_uid:
        raise ValueError("alert_uid 必填")
    title = _s(rec.get("title"), 255) or "探针告警"
    existing = db.scalar(select(Alert).where(Alert.alert_uid == alert_uid).limit(1))
    last_seen = _dt(rec.get("last_seen"), now) or now
    if existing is not None:
        rank = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
        incoming_sev = _s(rec.get("severity"), 16)
        if incoming_sev in Severity.ALL and rank.get(incoming_sev, 0) > rank.get(existing.severity, 0):
            existing.severity = incoming_sev
        incoming_conf = _f(rec.get("confidence"), None)
        if incoming_conf is not None:
            existing.confidence = max(float(existing.confidence or 0.0), incoming_conf)
        incoming_hits = _i(rec.get("hit_count"), 1) or 1
        existing.hit_count = max(int(existing.hit_count or 1), incoming_hits)
        existing.last_seen = _max_dt(existing.last_seen, last_seen)
        evidence = dict(existing.evidence or {})
        new_ev = rec.get("evidence") if isinstance(rec.get("evidence"), dict) else {}
        evidence.update(new_ev)
        existing.evidence = evidence
        tags = list(existing.tags or [])
        for tag in (rec.get("tags") or []):
            if tag not in tags:
                tags.append(str(tag))
        existing.tags = tags
        if rec.get("description") and not existing.description:
            existing.description = _s(rec.get("description"), 4000)
        db.flush()
        return "duplicate", existing
    severity = _s(rec.get("severity"), 16)
    if severity not in Severity.ALL:
        severity = "medium"
    status = _s(rec.get("status"), 20)
    if status not in AlertStatus.ALL:
        status = "new"
    flow = _link_flow(db, node_id, rec)
    first_seen = _dt(rec.get("first_seen"), last_seen) or last_seen
    evidence = rec.get("evidence") if isinstance(rec.get("evidence"), dict) else {}
    tags = [str(t) for t in (rec.get("tags") or []) if t is not None] if isinstance(rec.get("tags"), list) else []
    alert = Alert(
        alert_uid=alert_uid,
        title=title,
        description=_s(rec.get("description"), 4000),
        severity=severity,
        confidence=_f(rec.get("confidence"), 0.5) if _f(rec.get("confidence"), None) is not None else 0.5,
        status=status,
        source=(_s(rec.get("source"), 20) or "probe"),
        engine=(_s(rec.get("engine"), 32) or "probe"),
        alert_type=_s(rec.get("alert_type"), 64),
        rule_id=_s(rec.get("rule_id"), 64),
        rule_sid=_s(rec.get("rule_sid"), 64),
        av_signature_id=_s(rec.get("av_signature_id"), 64),
        mitre_tactic=_s(rec.get("mitre_tactic"), 64),
        mitre_technique=_s(rec.get("mitre_technique"), 64),
        kill_chain_phase=_s(rec.get("kill_chain_phase"), 64),
        src_ip=_s(rec.get("src_ip"), 64),
        src_port=_i(rec.get("src_port"), None),
        dst_ip=_s(rec.get("dst_ip"), 64),
        dst_port=_i(rec.get("dst_port"), None),
        protocol=_s(rec.get("protocol"), 16),
        app_protocol=_s(rec.get("app_protocol"), 32),
        flow_id=flow.id if flow else None,
        probe_id=node_id,
        dedup_key=_s(rec.get("dedup_key"), 255),
        hit_count=_i(rec.get("hit_count"), 1) or 1,
        first_seen=first_seen,
        last_seen=last_seen,
        evidence=_json_safe(evidence),
        tags=tags,
        false_positive=_b(rec.get("false_positive"), False),
    )
    db.add(alert)
    db.flush()
    publish_after_commit(db, "alert.created", alert_event_payload(alert))
    return "applied", alert


def _apply_log(db: Session, node_id: str, rec: dict[str, Any], now: datetime, seen: set[tuple[Any, ...]]) -> tuple[str, Any]:
    if not isinstance(rec, dict):
        raise ValueError("record 必须为对象")
    event_time = _dt(rec.get("event_time"), now) or now
    raw_value = rec.get("raw")
    if isinstance(raw_value, str) and raw_value != "":
        raw_text = raw_value
    else:
        raw_text = json.dumps(rec, ensure_ascii=False, default=str, sort_keys=True)
    raw_hash = hashlib.sha256(raw_text.encode("utf-8", "replace")).hexdigest()
    dedup_key = (event_time.isoformat(), raw_hash)
    if dedup_key in seen:
        return "duplicate", None
    seen.add(dedup_key)
    source_name = f"probe:{node_id}"
    rows = db.execute(
        select(LogEntry.raw).where(LogEntry.source_name == source_name, LogEntry.event_time == event_time).limit(1000)
    ).all()
    for (existing_raw,) in rows:
        if hashlib.sha256((existing_raw or "").encode("utf-8", "replace")).hexdigest() == raw_hash:
            return "duplicate", None
    fields = rec.get("fields") if isinstance(rec.get("fields"), dict) else {}
    merged_fields = dict(fields)
    merged_fields.setdefault("probe_id", node_id)
    message = rec.get("message")
    if not isinstance(message, str) or not message:
        message = raw_text
    entry = LogEntry(
        source_id=None,
        source_name=source_name,
        received_at=now,
        event_time=event_time,
        host=_s(rec.get("host"), 255),
        device=_s(rec.get("device"), 128),
        vendor=_s(rec.get("vendor"), 128),
        product=_s(rec.get("product"), 128),
        facility=_s(rec.get("facility"), 32),
        severity=_s(rec.get("severity"), 16) or "info",
        level_raw=_s(rec.get("level_raw"), 32),
        src_ip=_s(rec.get("src_ip"), 64),
        dst_ip=_s(rec.get("dst_ip"), 64),
        src_port=_i(rec.get("src_port"), None),
        dst_port=_i(rec.get("dst_port"), None),
        user_name=_s(rec.get("user_name"), 128),
        action=_s(rec.get("action"), 128),
        log_type=_s(rec.get("log_type"), 32),
        message=message[:8000],
        raw=raw_text[:16000],
        parse_status=_s(rec.get("parse_status"), 16) or "parsed",
        parse_error=_s(rec.get("parse_error"), 500),
        format=_s(rec.get("format"), 16) or "probe",
        fields=_json_safe(merged_fields),
    )
    db.add(entry)
    db.flush()
    return "applied", entry


def _apply_record(db: Session, node_id: str, data_type: str, rec: Any, now: datetime, seen: set[tuple[Any, ...]]) -> str:
    if data_type == "flows":
        status, _ = _apply_flow(db, node_id, rec, now)
    elif data_type == "dns":
        status, _ = _apply_dns(db, node_id, rec, now)
    elif data_type == "tls":
        status, _ = _apply_tls(db, node_id, rec, now)
    elif data_type == "files":
        status, _ = _apply_file(db, node_id, rec, now)
    elif data_type == "alerts":
        status, _ = _apply_alert(db, node_id, rec, now)
    elif data_type == "logs":
        status, _ = _apply_log(db, node_id, rec, now, seen)
    else:  # pragma: no cover - router validates
        raise ValueError(f"未知数据类型: {data_type}")
    return status


def _sync_state(db: Session, node_id: str, data_type: str) -> ProbeSyncState:
    state = db.scalar(
        select(ProbeSyncState).where(ProbeSyncState.node_id == node_id, ProbeSyncState.data_type == data_type)
    )
    if state is None:
        state = ProbeSyncState(node_id=node_id, data_type=data_type, last_seq=0)
        db.add(state)
        db.flush()
    return state


def _duplicate_batch_response(db: Session, batch: IngestBatch, data_type: str) -> dict[str, Any]:
    state = db.scalar(
        select(ProbeSyncState).where(ProbeSyncState.node_id == batch.node_id, ProbeSyncState.data_type == data_type)
    )
    return {
        "batch_id": batch.batch_id,
        "status": "duplicate",
        "received": 0,
        "applied": 0,
        "duplicates": int(batch.record_count or 0),
        "failed": 0,
        "errors": [],
        "server_seq": int(state.last_seq or 0) if state else 0,
    }


def decompress_body(raw: bytes, encoding: str | None, max_bytes: int) -> bytes:
    """Decompress a gzip request body while enforcing a decompressed size cap."""
    if not raw:
        return b""
    if encoding and "gzip" in encoding.lower():
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(raw)) as fh:
                data = fh.read(max_bytes + 1)
        except (OSError, EOFError) as exc:
            raise ValidationAppError("gzip 请求体无效") from exc
        if len(data) > max_bytes:
            raise AppError(413, "PAYLOAD_TOO_LARGE", "批次超过大小上限")
        return data
    if len(raw) > max_bytes:
        raise AppError(413, "PAYLOAD_TOO_LARGE", "批次超过大小上限")
    return raw


def compute_batch_checksum(body: dict[str, Any]) -> str:
    """SHA-256 of the canonical JSON of the ingest envelope without its checksum field.

    The checksum cannot cover its own textual representation, so both probe and
    center canonicalise the envelope (UTF-8, sort_keys=True, compact separators)
    after removing checksum_sha256. The checksum is always computed over the
    decompressed (plain) envelope, never over gzip bytes.
    """
    check_body = {k: v for k, v in body.items() if k != "checksum_sha256"}
    canonical = json.dumps(check_body, ensure_ascii=False, separators=(",", ":"), sort_keys=True, default=str).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def ingest_batch(db: Session, node: ProbeNode, data_type: str, raw_body: bytes) -> dict[str, Any]:
    """Validate and apply one probe ingest batch. Commits on unexpected failure paths only."""
    if data_type not in DATA_TYPES:
        raise AppError(404, "NOT_FOUND", f"未知数据类型: {data_type}")
    limits = probe_limits(db)
    max_bytes = limits["batch_max_mb"] * 1024 * 1024
    if len(raw_body) > max_bytes:
        raise AppError(413, "PAYLOAD_TOO_LARGE", "批次超过大小上限")
    raw_sha = hashlib.sha256(raw_body).hexdigest()
    try:
        body = json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ValidationAppError("请求体必须为合法 JSON") from exc
    if not isinstance(body, dict):
        raise ValidationAppError("请求体必须为 JSON 对象")
    batch_id = _s(body.get("batch_id"), 64)
    if not batch_id:
        raise ValidationAppError("batch_id 必填", details=[{"field": "batch_id", "message": "必填且长度 ≤ 64"}])
    checksum = _s(body.get("checksum_sha256"), 64)
    expected_checksum = compute_batch_checksum(body)
    if not checksum or checksum.lower() != expected_checksum:
        raise AppError(422, "CHECKSUM_MISMATCH", "批次校验和不匹配",
                       details={"expected": expected_checksum, "provided": checksum,
                                "algorithm": "sha256(canonical-json(request-body without checksum_sha256), sort_keys, compact)"})
    records = body.get("records")
    if records is None:
        records = []
    if not isinstance(records, list):
        raise ValidationAppError("records 必须为数组", details=[{"field": "records", "message": "必须为数组"}])
    seq_start = _i(body.get("seq_start"), None)
    seq_end = _i(body.get("seq_end"), None)

    now = utcnow()
    existing = db.scalar(select(IngestBatch).where(IngestBatch.batch_id == batch_id))
    if existing is not None and existing.status != "failed":
        return _duplicate_batch_response(db, existing, data_type)

    if existing is not None:
        batch = existing
        batch.node_id = node.node_id
        batch.data_type = data_type
        batch.record_count = len(records)
        batch.byte_size = len(raw_body)
        batch.checksum_sha256 = raw_sha
        batch.status = "processing"
        batch.applied_count = 0
        batch.duplicate_count = 0
        batch.failed_count = 0
        batch.error = None
        batch.seq_start = seq_start
        batch.seq_end = seq_end
        batch.received_at = now
        batch.processed_at = None
    else:
        batch = IngestBatch(
            batch_id=batch_id,
            node_id=node.node_id,
            data_type=data_type,
            record_count=len(records),
            byte_size=len(raw_body),
            checksum_sha256=raw_sha,
            status="processing",
            received_at=now,
            seq_start=seq_start,
            seq_end=seq_end,
        )
        db.add(batch)
    db.flush()

    applied = 0
    duplicates = 0
    failed = 0
    errors: list[dict[str, Any]] = []
    seen_logs: set[tuple[Any, ...]] = set()
    try:
        for index, rec in enumerate(records):
            try:
                with db.begin_nested():
                    outcome = _apply_record(db, node.node_id, data_type, rec, now, seen_logs)
                if outcome == "applied":
                    applied += 1
                else:
                    duplicates += 1
            except Exception as exc:  # noqa: BLE001 - per-record isolation
                failed += 1
                if len(errors) < MAX_INGEST_ERRORS:
                    message = str(exc).strip().splitlines()[0] if str(exc).strip() else exc.__class__.__name__
                    errors.append({"index": index, "message": message[:200]})
        state = _sync_state(db, node.node_id, data_type)
        if seq_end is not None and int(seq_end) > int(state.last_seq or 0):
            state.last_seq = int(seq_end)
        state.last_batch_id = batch_id
        state.last_sync_at = now
        batch.applied_count = applied
        batch.duplicate_count = duplicates
        batch.failed_count = failed
        batch.status = "applied" if failed == 0 else "partial"
        batch.error = "; ".join(f"#{e['index']}: {e['message']}" for e in errors[:3])[:1000] if errors else None
        batch.processed_at = utcnow()
        node.last_seen = now
        db.flush()
        publish_after_commit(db, "probe.ingest", {
            "node_id": node.node_id,
            "batch_id": batch_id,
            "data_type": data_type,
            "status": batch.status,
            "applied": applied,
            "duplicates": duplicates,
            "failed": failed,
        })
        return {
            "batch_id": batch_id,
            "status": batch.status,
            "received": len(records),
            "applied": applied,
            "duplicates": duplicates,
            "failed": failed,
            "errors": errors,
            "server_seq": int(state.last_seq or 0),
        }
    except Exception as exc:  # noqa: BLE001 - batch-level failure: no half results
        logger.exception("ingest batch %s failed", batch_id)
        try:
            db.rollback()
        except Exception:  # noqa: BLE001
            pass
        try:
            now2 = utcnow()
            fresh = db.scalar(select(IngestBatch).where(IngestBatch.batch_id == batch_id))
            if fresh is None:
                fresh = IngestBatch(batch_id=batch_id, node_id=node.node_id, data_type=data_type,
                                    record_count=len(records), byte_size=len(raw_body),
                                    checksum_sha256=raw_sha, seq_start=seq_start, seq_end=seq_end)
                db.add(fresh)
            fresh.status = "failed"
            fresh.error = (str(exc) or exc.__class__.__name__)[:1000]
            fresh.received_at = now2
            fresh.processed_at = now2
            db.commit()
        except Exception:  # noqa: BLE001
            db.rollback()
        raise AppError(500, "INGEST_FAILED", "批次处理失败，可稍后重试") from exc


# ---------------------------------------------------------------------------
# PCAP upload from probes
# ---------------------------------------------------------------------------
_PCAP_SUFFIX = {".pcap": ".pcap", ".pcapng": ".pcapng", ".cap": ".pcap"}


def ingest_pcap(db: Session, node: ProbeNode, *, raw: bytes, filename: str | None, batch_id: str | None,
                sha256_header: str | None) -> tuple[dict[str, Any], int]:
    from app.domains.capture import file_carver, pcap_io
    from app.domains.capture.storage import data_dir

    limits = probe_limits(db)
    max_bytes = limits["pcap_max_mb"] * 1024 * 1024
    if not batch_id:
        raise ValidationAppError("X-Batch-Id 必填", details=[{"field": "X-Batch-Id", "message": "必填"}])
    batch_id = batch_id.strip()[:64]
    if not filename:
        raise ValidationAppError("X-File-Name 必填", details=[{"field": "X-File-Name", "message": "必填"}])
    if not sha256_header:
        raise ValidationAppError("X-File-Sha256 必填", details=[{"field": "X-File-Sha256", "message": "必填"}])
    if len(raw) > max_bytes:
        raise AppError(413, "PAYLOAD_TOO_LARGE", "PCAP 超过大小上限")
    if not raw:
        raise ValidationAppError("PCAP 内容为空")
    actual_sha = hashlib.sha256(raw).hexdigest()
    if actual_sha.lower() != sha256_header.strip().lower():
        raise AppError(422, "CHECKSUM_MISMATCH", "PCAP 校验和不匹配", details={"expected": actual_sha, "provided": sha256_header})
    now = utcnow()
    safe_name = file_carver.sanitize_filename(filename, default="upload.pcap", max_len=180)

    existing_batch = db.scalar(select(IngestBatch).where(IngestBatch.batch_id == batch_id))
    if existing_batch is not None and existing_batch.status != "failed":
        pc = db.scalar(
            select(PcapFile).where(PcapFile.probe_id == node.node_id, PcapFile.sha256 == actual_sha)
            .order_by(PcapFile.id.desc()).limit(1)
        )
        return {
            "id": existing_batch.id,
            "filename": pc.filename if pc else safe_name,
            "size_bytes": int(pc.size_bytes if pc else existing_batch.byte_size or len(raw)),
            "status": "duplicate",
            "pcap_file_id": pc.id if pc else None,
        }, 200

    duplicate_pc = db.scalar(
        select(PcapFile).where(PcapFile.probe_id == node.node_id, PcapFile.sha256 == actual_sha)
        .order_by(PcapFile.id.desc()).limit(1)
    )
    if duplicate_pc is not None:
        batch = IngestBatch(
            batch_id=batch_id, node_id=node.node_id, data_type="pcap", record_count=1,
            byte_size=len(raw), checksum_sha256=actual_sha, status="duplicate",
            applied_count=0, duplicate_count=1, received_at=now, processed_at=now,
        )
        db.add(batch)
        db.flush()
        return {
            "id": batch.id,
            "filename": duplicate_pc.filename,
            "size_bytes": int(duplicate_pc.size_bytes or len(raw)),
            "status": "duplicate",
            "pcap_file_id": duplicate_pc.id,
        }, 200

    try:
        summary = pcap_io.validate_pcap(raw)
    except pcap_io.PcapError as exc:
        raise ValidationAppError(f"PCAP 文件无效: {exc}") from exc
    fmt = summary.format or "pcap"
    if not os.path.splitext(safe_name)[1]:
        safe_name += ".pcapng" if fmt == "pcapng" else ".pcap"
    base = data_dir()
    node_dir_name = f"probe_{re.sub(r'[^A-Za-z0-9_.-]', '_', node.node_id)[:64]}"
    target_dir = base / "pcaps" / node_dir_name
    target_dir.mkdir(parents=True, exist_ok=True)
    target = target_dir / safe_name
    if target.exists():
        if target.is_file() and hashlib.sha256(target.read_bytes()).hexdigest() == actual_sha:
            pass
        else:
            target = target_dir / f"{actual_sha[:12]}-{safe_name}"
    tmp_path = target.with_name(target.name + f".{secrets.token_hex(4)}.tmp")
    tmp_path.write_bytes(raw)
    os.replace(tmp_path, target)
    rel_path = f"pcaps/{node_dir_name}/{target.name}"
    pcap_row = PcapFile(
        filename=safe_name,
        storage_path=rel_path,
        size_bytes=len(raw),
        sha256=actual_sha,
        packet_count=summary.packet_count,
        start_time=summary.start_time,
        end_time=summary.end_time,
        capture_task_id=None,
        source="probe",
        interface=node.capture_interface,
        link_type=summary.link_type,
        probe_id=node.node_id,
        description=f"探针 {node.name}（{node.node_id}）上传",
    )
    db.add(pcap_row)
    db.flush()
    batch = existing_batch
    if batch is None:
        batch = IngestBatch(batch_id=batch_id, node_id=node.node_id, data_type="pcap")
        db.add(batch)
    batch.node_id = node.node_id
    batch.data_type = "pcap"
    batch.record_count = 1
    batch.byte_size = len(raw)
    batch.checksum_sha256 = actual_sha
    batch.status = "applied"
    batch.applied_count = 1
    batch.duplicate_count = 0
    batch.failed_count = 0
    batch.error = None
    batch.received_at = now
    batch.processed_at = now
    node.last_seen = now
    db.flush()
    return {
        "id": batch.id,
        "filename": safe_name,
        "size_bytes": len(raw),
        "status": "stored",
        "pcap_file_id": pcap_row.id,
    }, 201


# ---------------------------------------------------------------------------
# stats
# ---------------------------------------------------------------------------
def distributed_stats(db: Session) -> dict[str, Any]:
    now = utcnow()
    since = now - timedelta(hours=24)
    nodes = db.scalars(select(ProbeNode)).all()
    node_counts = {"total": len(nodes), "online": 0, "offline": 0, "degraded": 0, "disabled": 0, "demo": 0}
    backlog_total = 0
    dropped_total = 0
    for n in nodes:
        status_key = n.status if n.status in ("online", "offline", "degraded", "disabled") else None
        if status_key:
            node_counts[status_key] += 1
        if n.enabled is False:
            node_counts["disabled"] += 1 if status_key != "disabled" else 0
        if n.is_demo:
            node_counts["demo"] += 1
        backlog_total += int(n.backlog_count or 0)
        dropped_total += int(n.dropped_count or 0)
    # t21: aggregate batches in SQL (indexed received_at). Loading every
    # batch row into the request's ORM identity map made /stats grow with
    # probe upload volume even after the per-table COUNTs were indexed.
    batch_query = select(
        IngestBatch.status,
        func.count(),
        func.coalesce(func.sum(IngestBatch.byte_size), 0),
        func.max(IngestBatch.received_at),
    ).where(IngestBatch.received_at >= since).group_by(IngestBatch.status)
    # SQLite otherwise favors ix_ingest_batches_status to satisfy GROUP BY
    # without a sort, scanning the whole history instead of the 24h slice.
    # Force the time index (falling back to the portable grouped query if an
    # older DB has not received the additive index migration yet).
    if db.get_bind().dialect.name == "sqlite":
        try:
            batch_rows = db.execute(
                text(
                    "SELECT status, COUNT(*), COALESCE(SUM(byte_size), 0), MAX(received_at) "
                    "FROM ingest_batches INDEXED BY ix_ingest_batches_received_at "
                    "WHERE received_at >= :since GROUP BY status"
                ),
                {"since": since},
            ).all()
        except OperationalError:
            db.rollback()
            batch_rows = db.execute(batch_query).all()
    else:
        batch_rows = db.execute(batch_query).all()
    batches = {"total": 0, "applied": 0, "duplicate": 0, "failed": 0, "partial": 0}
    bytes_24h = 0
    last_batch_at: datetime | None = None
    for batch_status, row_count, row_bytes, row_max in batch_rows:
        count = int(row_count or 0)
        batches["total"] += count
        if batch_status in batches:
            batches[batch_status] += count
        bytes_24h += int(row_bytes or 0)
        if isinstance(row_max, str):
            row_max = datetime.fromisoformat(row_max)
        recv = ensure_utc(row_max)
        if recv is not None and (last_batch_at is None or recv > last_batch_at):
            last_batch_at = recv
    if last_batch_at is None:
        last_batch_at = ensure_utc(db.scalar(select(func.max(IngestBatch.received_at))))

    def _count(model, time_col, extra=None) -> int:
        stmt = select(func.count()).select_from(model).where(time_col >= since)
        if extra is not None:
            stmt = stmt.where(extra)
        return int(db.scalar(stmt) or 0)

    records = {
        "flows": _count(Flow, Flow.created_at, Flow.probe_id.is_not(None)),
        "dns": _count(DnsRecord, DnsRecord.created_at, DnsRecord.probe_id.is_not(None)),
        "tls": _count(TlsSession, TlsSession.created_at, TlsSession.probe_id.is_not(None)),
        "files": _count(RecoveredFile, RecoveredFile.created_at, RecoveredFile.probe_id.is_not(None)),
        "alerts": _count(Alert, Alert.created_at, Alert.probe_id.is_not(None)),
        "logs": _count(LogEntry, LogEntry.created_at, LogEntry.source_name.like("probe:%")),
    }
    return {
        "nodes": node_counts,
        "batches_24h": batches,
        "records_24h": records,
        "bytes_24h": bytes_24h,
        "backlog_total": backlog_total,
        "dropped_total": dropped_total,
        "last_batch_at": to_iso(last_batch_at),
    }


# ---------------------------------------------------------------------------
# watchdog / scheduler
# ---------------------------------------------------------------------------
def watchdog_tick() -> None:
    """Mark stale probes offline and expire overdue commands."""
    from app.core import session_scope

    try:
        with session_scope() as db:
            now = utcnow()
            timeout = probe_limits(db)["offline_timeout_seconds"]
            _expire_commands(db, now)
            nodes = db.scalars(
                select(ProbeNode).where(ProbeNode.enabled.is_(True), ProbeNode.status.in_(("online", "degraded")))
            ).all()
            for node in nodes:
                hb = ensure_utc(node.last_heartbeat_at)
                if hb is not None and (now - hb).total_seconds() > timeout:
                    node.status = "offline"
            db.flush()
    except Exception:  # noqa: BLE001
        logger.exception("distributed watchdog tick failed")


def ensure_scheduler_jobs() -> None:
    if not scheduler.has_job("distributed.watchdog"):
        scheduler.register("distributed.watchdog", watchdog_tick, 15, initial_delay=5)


def list_node_sync_states(db: Session, node_id: str) -> list[ProbeSyncState]:
    return db.scalars(
        select(ProbeSyncState).where(ProbeSyncState.node_id == node_id).order_by(ProbeSyncState.data_type.asc())
    ).all()


# ---------------------------------------------------------------------------
# probe deployment metadata (read-only, additive for UI / docs)
# ---------------------------------------------------------------------------
PROBE_PACKAGE_ARCHES = ("x86_64", "aarch64")
PROBE_CENTER_PLACEHOLDER = "https://<center-host>:9443"
PROBE_DOCS_PATH = "deploy/probe/README.md"


def probe_package_filename(version: str, arch: str) -> str:
    """Deterministic name produced by scripts/build-probe-release.sh & build-release.sh."""
    return f"sulan-probe-{version}-linux-{arch}.zip"


def probe_deploy_info() -> dict[str, Any]:
    """Return read-only probe deployment instructions derived from the running build.

    The payload is additive for the console (T53 renders it directly) and contains
    no credentials, node secrets or tokens — only command templates with placeholders
    and packaging metadata matching the release artifacts.
    """
    from app.core.version import get_version_info

    info = get_version_info()
    version = str(info.get("version") or "")
    build = str(info.get("build") or "dev")
    packages = [
        {
            "arch": arch,
            "filename": probe_package_filename(version, arch),
            "format": "zip",
            "unpack_dir": f"sulan-probe-{version}",
            "installer": "install-probe.sh",
        }
        for arch in PROBE_PACKAGE_ARCHES
    ]
    install_command = (
        f"sudo ./install-probe.sh --center {PROBE_CENTER_PLACEHOLDER} "
        "--token-file <token-file> --name <probe-name> --interface <interface>"
    )
    install_command_template = (
        "sudo ./install-probe.sh --center {center_url} --token-file {token_file} "
        "--name {probe_name} [--group {group}] [--interface {interface}] "
        "[--ca-cert {ca_cert} | --insecure]"
    )
    unpack_template = (
        f"python3 -m zipfile -e sulan-probe-{version}-linux-{{arch}}.zip . && "
        f"cd sulan-probe-{version}"
    )
    return {
        "product": "Sulan NDR Probe",
        "version": version,
        "build": build,
        "packages": packages,
        "center_url_placeholder": PROBE_CENTER_PLACEHOLDER,
        "unpack_command_template": unpack_template,
        "install_command": install_command,
        "install_command_template": install_command_template,
        "install_script": "install-probe.sh",
        "requirements": {
            "os": "openEuler 24.03 LTS（Linux），x86_64 或 aarch64",
            "python": "3.11（离线 wheelhouse 随探针包提供，无需联网 pip）",
            "privilege": "root（安装、systemd 注册与原始套接字采集需要 root 或 CAP_NET_RAW）",
            "disk_mb": 300,
            "memory_mb": 512,
            "network": "探针主机需能出站访问中心 9443/tcp（HTTPS 与 WSS），中心无需入站访问探针",
        },
        "token_endpoint": "/api/v1/distributed/enrollment-tokens",
        "docs_path": PROBE_DOCS_PATH,
        "options": {
            "center": "中心地址必须以 https:// 开头，例如 https://192.0.2.138:9443",
            "enrollment_token": "在中心「分布式探针」创建注册令牌，写入仅 root 可读的文件（如 /root/probe-token）后通过 --token-file 传入；不要直接写在命令行或环境变量历史中",
            "tls": "默认校验中心证书；自签证书用 --ca-cert <pem> 导入信任，仅在明确知情时使用 --insecure（并告警）",
            "capture": "生产默认真实旁路采集（需要网卡与 CAP_NET_RAW）；可用 --interface 指定监听网卡，或使用 --no-start 仅安装",
            "uninstall": "sudo ./install-probe.sh uninstall（默认保留数据目录；--purge 同时删除）",
        },
        "notes": [
            "探针主动出站访问中心 9443/tcp（/api/v1/probe 与 /api/v1/ws），中心无需访问探针端口",
            "下载与中心构建同版本的探针包（sulan-probe-<version>-linux-<arch>.zip）并核对 SHA256SUMS；openEuler 无 unzip 时可用 python3 -m zipfile -e 解压",
            "安装器支持重复执行作为升级，并在失败时回滚到旧版本",
            "自签证书默认校验失败时请使用 --ca-cert 导入中心 CA，不要长期使用 --insecure",
            "详细步骤见 deploy/probe/README.md 与 docs/DEPLOYMENT.md 探针章节",
        ],
    }
