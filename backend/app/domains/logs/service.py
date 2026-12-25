"""Business logic for the logs domain: sources, ingestion, search, stats.

All log content is treated as inert text: nothing parsed from a log is ever
executed or evaluated. Every log record is persisted even when parsing fails
(parse_status="failed"); a bad record never raises a 5xx.
"""
from __future__ import annotations

import csv
import io
import json
import logging
import os
import random
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable

from sqlalchemy import Integer, delete, func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.outbound import safe_csv_cell
from app.core.settings_service import demo_setting_disabled

from app.core import (
    AppError,
    BadRequestError,
    ConflictError,
    NotFoundError,
    ValidationAppError,
    get_setting,
    paginate,
    publish_after_commit,
    scheduler,
    session_scope,
    settings,
    to_iso,
    utcnow,
    write_audit,
)
from app.models.asset import Asset
from app.models.log import LogEntry, LogSource

from . import listeners, parser
from .listeners import PortInUseError

logger = logging.getLogger("ndr.logs.service")

DEFAULT_SYSLOG_PORT = 5514
PORT_ENV = "NDR_SYSLOG_PORT"
SOURCE_TYPES = ("syslog_udp", "syslog_tcp", "http", "file", "demo")
SYSLOG_TYPES = ("syslog_udp", "syslog_tcp")
SEVERITIES = parser.VALID_SEVERITIES
MAX_INGEST_BYTES = 5 * 1024 * 1024
MAX_IMPORT_BYTES = 50 * 1024 * 1024
EXPORT_LIMIT = 50000
RAW_DETAIL_LIMIT = 16 * 1024
MESSAGE_LIST_LIMIT = 500
FAILED_SAMPLE_LIMIT = 5
FAILED_SAMPLE_RAW_LIMIT = 500
ERROR_LIMIT = 20
PREVIEW_LIMIT = 50
MAX_POLL_BYTES = 2 * 1024 * 1024
MAX_DIR_FILES = 200
DEMO_BATCH = 4
FILE_POLL_INTERVAL = 15.0
RETENTION_INTERVAL = 3600.0
DEMO_INTERVAL = 30.0

_file_state: dict[int, dict[str, int]] = {}
_file_state_lock = threading.RLock()

_mask_re = threading.local()

_SECRET_KEY_RE = (
    r"(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|"
    r"authorization|session[_-]?id|private[_-]?key|credential)"
)


# ---------------------------------------------------------------------------
# small helpers
# ---------------------------------------------------------------------------
def _get_re_mask():
    import re

    pattern = getattr(_mask_re, "pattern", None)
    if pattern is None:
        pattern = re.compile(
            r"(?i)\b" + _SECRET_KEY_RE + r"\b\s*([=:])\s*(\"[^\"]*\"|'[^']*'|Bearer\s+[^\s,;]+|[^\s,;]+)"
        )
        _mask_re.pattern = pattern
    return pattern


def mask_text(text: str | None, limit: int = FAILED_SAMPLE_RAW_LIMIT) -> str:
    """Mask common secret-looking values and truncate for safe display."""
    if not text:
        return ""
    try:
        masked = _get_re_mask().sub(lambda m: f"{m.group(1)}{m.group(2)}***", text)
    except Exception:  # pragma: no cover - defensive
        masked = text
    return masked[:limit]


def _as_naive_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt
    return dt.astimezone(timezone.utc).replace(tzinfo=None)


def _ci_contains(column, value: str):
    return func.lower(column).contains(value.lower(), autoescape=True)


def _parse_range(start: str | None, end: str | None) -> tuple[datetime | None, datetime | None]:
    from app.core import parse_datetime

    start_dt = parse_datetime(start, "start") if start else None
    end_dt = parse_datetime(end, "end") if end else None
    if start_dt is not None and end_dt is not None and start_dt >= end_dt:
        raise ValidationAppError(
            "start 必须早于 end", details=[{"field": "start", "message": "start 必须早于 end"}]
        )
    return start_dt, end_dt


def demo_enabled() -> bool:
    if getattr(settings, "is_release", False):
        return False
    env = os.environ.get("NDR_DEMO_MODE", "").strip().lower()
    if env in ("1", "true", "yes", "on"):
        return True
    if env in ("0", "false", "no", "off"):
        return False
    try:
        value = settings.demo_mode
    except Exception:  # pragma: no cover - defensive
        value = None
    if value is not None:
        return bool(value)
    try:
        return bool(getattr(settings, "tj_demo_mode", False))
    except Exception:  # pragma: no cover
        return False


# ---------------------------------------------------------------------------
# validation helpers
# ---------------------------------------------------------------------------
def _validate_format(fmt: str | None) -> str:
    value = (fmt or "auto").strip().lower() or "auto"
    if value not in parser.VALID_FORMATS:
        raise ValidationAppError(
            f"不支持的日志格式: {fmt}",
            details=[{"field": "format", "message": "可选值: " + ", ".join(parser.VALID_FORMATS)}],
        )
    return value


def validate_name(name: Any) -> str:
    if not isinstance(name, str) or not name.strip():
        raise ValidationAppError("日志源名称不能为空", details=[{"field": "name", "message": "必填"}])
    value = name.strip()
    if len(value) > 128:
        raise ValidationAppError("日志源名称过长", details=[{"field": "name", "message": "最多 128 字符"}])
    if any(ord(ch) < 32 for ch in value):
        raise ValidationAppError("日志源名称包含控制字符", details=[{"field": "name", "message": "非法字符"}])
    return value


def _validate_port(value: Any, field: str = "port") -> int:
    try:
        port = int(value)
    except (TypeError, ValueError):
        raise ValidationAppError(
            "端口必须是 1-65535 的整数", details=[{"field": field, "message": "非法端口"}]
        ) from None
    if not 1 <= port <= 65535:
        raise ValidationAppError(
            "端口必须在 1-65535 之间", details=[{"field": field, "message": "超出范围"}]
        )
    return port


def resolve_syslog_port(port: Any, config: dict | None = None) -> int:
    """Resolve syslog port: explicit > config.port > env > 5514."""
    if port is not None:
        return _validate_port(port, "port")
    cfg = config if isinstance(config, dict) else {}
    if cfg.get("port") not in (None, ""):
        return _validate_port(cfg.get("port"), "config.port")
    env_value = os.environ.get(PORT_ENV)
    if env_value:
        try:
            value = int(env_value)
            if 1 <= value <= 65535:
                return value
        except (TypeError, ValueError):
            pass
    return DEFAULT_SYSLOG_PORT


def logs_data_dir() -> Path:
    try:
        base = Path(settings.data_dir)
    except Exception:  # pragma: no cover
        base = Path(os.environ.get("NDR_DATA_DIR", "."))
    target = (base / "logs").resolve()
    target.mkdir(parents=True, exist_ok=True)
    return target


def normalize_file_path(file_path: Any) -> str:
    if not isinstance(file_path, str) or not file_path.strip():
        raise ValidationAppError(
            "file 类型日志源必须提供 file_path",
            details=[{"field": "file_path", "message": "必填"}],
        )
    raw = file_path.strip()
    if "\x00" in raw:
        raise ValidationAppError(
            "file_path 非法", details=[{"field": "file_path", "message": "包含非法字符"}]
        )
    base = logs_data_dir()
    candidate = Path(raw)
    if not candidate.is_absolute():
        candidate = base / raw
    try:
        resolved = candidate.resolve()
    except OSError:
        resolved = candidate
    base_s = os.path.normcase(str(base))
    resolved_s = os.path.normcase(str(resolved))
    if resolved_s != base_s and not resolved_s.startswith(base_s + os.sep):
        raise ValidationAppError(
            "file_path 必须位于数据目录 logs 子目录内",
            details=[{"field": "file_path", "message": "路径越界"}],
        )
    if resolved_s == base_s:
        raise ValidationAppError(
            "file_path 不能指向 logs 目录本身",
            details=[{"field": "file_path", "message": "必须为文件或子目录"}],
        )
    return str(resolved)


def _validate_config(config: Any) -> dict:
    if config is None:
        return {}
    if not isinstance(config, dict):
        raise ValidationAppError("config 必须为对象", details=[{"field": "config", "message": "必须为 JSON 对象"}])
    try:
        encoded = json.dumps(config, ensure_ascii=False)
    except (TypeError, ValueError):
        raise ValidationAppError("config 必须可序列化为 JSON", details=[{"field": "config", "message": "非法 JSON 值"}]) from None
    if len(encoded) > 16384:
        raise ValidationAppError("config 过大", details=[{"field": "config", "message": "最多 16KB"}])
    return config


def _validate_source_type(source_type: Any) -> str:
    if source_type not in SOURCE_TYPES:
        raise ValidationAppError(
            "不支持的日志源类型", details=[{"field": "source_type", "message": "可选值: " + ", ".join(SOURCE_TYPES)}]
        )
    return source_type


# ---------------------------------------------------------------------------
# serialization
# ---------------------------------------------------------------------------
def source_to_dict(source: LogSource) -> dict:
    return {
        "id": source.id,
        "name": source.name,
        "description": source.description,
        "source_type": source.source_type,
        "enabled": bool(source.enabled),
        "bind_host": source.bind_host,
        "port": source.port,
        "format": source.format,
        "file_path": source.file_path,
        "config": source.config if isinstance(source.config, dict) else {},
        "status": source.status,
        "last_received_at": to_iso(source.last_received_at),
        "last_error": source.last_error,
        "received_count": int(source.received_count or 0),
        "parsed_count": int(source.parsed_count or 0),
        "parse_failed_count": int(source.parse_failed_count or 0),
        "created_at": to_iso(source.created_at),
        "updated_at": to_iso(source.updated_at),
    }


def _entry_list_dict(entry: LogEntry) -> dict:
    message = entry.message or ""
    return {
        "id": entry.id,
        "source_id": entry.source_id,
        "source_name": entry.source_name,
        "received_at": to_iso(entry.received_at),
        "event_time": to_iso(entry.event_time),
        "host": entry.host,
        "device": entry.device,
        "vendor": entry.vendor,
        "product": entry.product,
        "severity": entry.severity,
        "level_raw": entry.level_raw,
        "src_ip": entry.src_ip,
        "dst_ip": entry.dst_ip,
        "src_port": entry.src_port,
        "dst_port": entry.dst_port,
        "user_name": entry.user_name,
        "action": entry.action,
        "log_type": entry.log_type,
        "message": message[:MESSAGE_LIST_LIMIT],
        "parse_status": entry.parse_status,
        "format": entry.format,
    }


def _entry_detail_dict(entry: LogEntry) -> dict:
    data = _entry_list_dict(entry)
    data["message"] = entry.message or ""
    raw = entry.raw or ""
    data.update(
        {
            "facility": entry.facility,
            "src_asset_id": entry.src_asset_id,
            "dst_asset_id": entry.dst_asset_id,
            "raw": raw[:RAW_DETAIL_LIMIT],
            "raw_truncated": len(raw) > RAW_DETAIL_LIMIT,
            "fields": entry.fields if isinstance(entry.fields, dict) else {},
            "parse_error": entry.parse_error,
            "created_at": to_iso(entry.created_at),
        }
    )
    return data


def _entry_export_dict(entry: LogEntry) -> dict:
    data = _entry_list_dict(entry)
    data["message"] = entry.message or ""
    data["facility"] = entry.facility
    return data


def _status_payload(source: LogSource) -> dict:
    return {
        "source_id": source.id,
        "name": source.name,
        "status": source.status,
        "received_count": int(source.received_count or 0),
    }


def recent_failures(db: Session, source_id: int, limit: int = FAILED_SAMPLE_LIMIT) -> list[dict]:
    rows = db.scalars(
        select(LogEntry)
        .where(LogEntry.source_id == source_id, LogEntry.parse_status == "failed")
        .order_by(LogEntry.received_at.desc(), LogEntry.id.desc())
        .limit(limit)
    ).all()
    samples: list[dict] = []
    for entry in rows:
        samples.append(
            {
                "id": entry.id,
                "event_time": to_iso(entry.event_time),
                "received_at": to_iso(entry.received_at),
                "format": entry.format,
                "severity": entry.severity,
                "parse_error": entry.parse_error,
                "raw_preview": mask_text(entry.raw, FAILED_SAMPLE_RAW_LIMIT),
            }
        )
    return samples


# ---------------------------------------------------------------------------
# source lookup / active state
# ---------------------------------------------------------------------------
def get_source_or_404(db: Session, source_id: int) -> LogSource:
    source = db.get(LogSource, source_id)
    if source is None:
        raise NotFoundError("日志源不存在", details={"resource": "log_source", "id": source_id})
    return source


def _ensure_name_unique(db: Session, name: str, exclude_id: int | None = None) -> None:
    stmt = select(LogSource.id).where(func.lower(LogSource.name) == name.lower())
    if exclude_id is not None:
        stmt = stmt.where(LogSource.id != exclude_id)
    if db.scalar(stmt.limit(1)) is not None:
        raise ConflictError("日志源名称已存在", details={"reason": "name_exists", "field": "name"})


def _is_source_active(source: LogSource) -> bool:
    if source.source_type in SYSLOG_TYPES:
        return listeners.manager.is_running(source.id)
    return source.status == "running"


def running_source_payload(source: LogSource) -> dict:
    return {"id": source.id, "status": source.status, "enabled": bool(source.enabled)}


# ---------------------------------------------------------------------------
# start / stop primitives
# ---------------------------------------------------------------------------
def _start_source(db: Session, source: LogSource) -> dict:
    """Attempt to start one source; mutates it. Raises ConflictError on port conflicts."""
    source.enabled = True
    stype = source.source_type
    if stype in SYSLOG_TYPES:
        port = resolve_syslog_port(source.port, source.config or {})
        source.port = port
        bind_host = (source.bind_host or "0.0.0.0").strip() or "0.0.0.0"
        try:
            if stype == "syslog_udp":
                listeners.manager.start_udp(source.id, bind_host, port)
            else:
                listeners.manager.start_tcp(source.id, bind_host, port)
        except PortInUseError as exc:
            source.status = "error"
            source.last_error = str(exc)[:1000]
            raise ConflictError(
                f"端口 {port} 已被占用", details={"reason": "port_in_use", "port": port, "bind_host": bind_host}
            ) from exc
        except OSError as exc:
            source.status = "error"
            source.last_error = f"监听启动失败: {exc}"[:1000]
            return {"started": False}
        source.status = "running"
        source.last_error = None
        return {"started": True}

    if stype == "file" and not source.file_path:
        source.status = "error"
        source.last_error = "未配置 file_path"
        return {"started": False}
    if stype == "demo" and not demo_enabled():
        source.status = "error"
        if getattr(settings, "is_release", False):
            source.last_error = "正式版已禁用演示日志源（NDR_EDITION=release）"
        else:
            source.last_error = "demo 模式未开启（NDR_DEMO_MODE）"
        return {"started": False}
    source.status = "running"
    source.last_error = None
    return {"started": True}


def start_source(db: Session, source: LogSource, *, request=None, user=None) -> dict:
    if source.source_type == "demo" and getattr(settings, "is_release", False):
        raise demo_setting_disabled(
            "logs_demo_source",
            "正式版已禁用演示日志源（NDR_EDITION=release）",
            source_id=source.id,
        )
    already = _is_source_active(source)
    started_listener = False
    try:
        if already:
            source.enabled = True
            if source.status != "running":
                source.status = "running"
                source.last_error = None
            publish_after_commit(db, "log.source.status", _status_payload(source))
            write_audit(
                db, request=request, user=user, action="logs.source.start",
                resource_type="log_source", resource_id=source.id,
                detail={"already_running": True},
            )
            db.commit()
            return {
                "id": source.id, "status": "running", "started": True,
                "already_running": True, "enabled": True,
            }
        result = _start_source(db, source)
        started_listener = bool(result.get("started")) or source.source_type in ("http", "file", "demo")
        publish_after_commit(db, "log.source.status", _status_payload(source))
        write_audit(
            db, request=request, user=user, action="logs.source.start",
            resource_type="log_source", resource_id=source.id,
            detail={"started": bool(result.get("started")), "status": source.status,
                    "error": source.last_error},
        )
        db.commit()
        payload = {
            "id": source.id, "status": source.status, "started": bool(result.get("started")),
            "already_running": False, "enabled": bool(source.enabled),
        }
        if source.last_error:
            payload["last_error"] = source.last_error
        return payload
    except ConflictError:
        db.rollback()
        raise
    except Exception:
        db.rollback()
        if started_listener:
            try:
                listeners.manager.stop(source.id)
            except Exception:  # pragma: no cover
                pass
        raise


def _stop_runtime(source: LogSource) -> bool:
    was_active = _is_source_active(source)
    if source.source_type in SYSLOG_TYPES:
        listeners.manager.stop(source.id)
    _reset_file_state(source.id)
    source.enabled = False
    source.status = "stopped"
    source.last_error = None
    return was_active


def stop_source(db: Session, source: LogSource, *, request=None, user=None) -> dict:
    was_active = _stop_runtime(source)
    publish_after_commit(db, "log.source.status", _status_payload(source))
    write_audit(
        db, request=request, user=user, action="logs.source.stop",
        resource_type="log_source", resource_id=source.id,
        detail={"was_running": was_active},
    )
    db.commit()
    return {"id": source.id, "status": "stopped", "stopped": True, "already_stopped": not was_active, "enabled": False}


def mark_listener_error(source_id: int, message: str) -> None:
    """Called from listener threads when a fatal socket error occurs."""
    try:
        with session_scope() as db:
            source = db.get(LogSource, source_id)
            if source is None or not source.enabled or source.status == "stopped":
                return
            source.status = "error"
            source.last_error = (message or "监听异常")[:1000]
            publish_after_commit(db, "log.source.status", _status_payload(source))
    except Exception:  # pragma: no cover - defensive
        logger.exception("failed to mark source %s as error", source_id)


# ---------------------------------------------------------------------------
# source CRUD
# ---------------------------------------------------------------------------
def create_source(db: Session, data: dict, *, request=None, user=None) -> LogSource:
    started_new = False
    source: LogSource | None = None
    try:
        name = validate_name(data.get("name"))
        _ensure_name_unique(db, name)
        source_type = _validate_source_type(data.get("source_type"))
        fmt = _validate_format(data.get("format") or "auto")
        enabled = bool(data.get("enabled", True))
        bind_host = str(data.get("bind_host") or "0.0.0.0").strip() or "0.0.0.0"
        if len(bind_host) > 64:
            raise ValidationAppError("bind_host 过长", details=[{"field": "bind_host", "message": "最多 64 字符"}])
        config = _validate_config(data.get("config"))
        description = data.get("description")
        if description is not None:
            description = str(description).strip() or None
        if source_type in SYSLOG_TYPES:
            port = resolve_syslog_port(data.get("port"), config)
            file_path = None
        else:
            port = data.get("port")
            if port is not None:
                port = _validate_port(port)
            if source_type == "file":
                file_path = normalize_file_path(data.get("file_path"))
            else:
                file_path = None
        if source_type == "demo" and not demo_enabled():
            if getattr(settings, "is_release", False):
                raise demo_setting_disabled(
                    "logs_demo_source",
                    "正式版已禁用演示日志源（NDR_EDITION=release）",
                    source_type=source_type,
                )
            raise ValidationAppError(
                "demo 模式未开启（NDR_DEMO_MODE）", details=[{"field": "source_type", "message": "demo 源仅在演示模式可用"}]
            )
        source = LogSource(
            name=name,
            description=description,
            source_type=source_type,
            enabled=enabled,
            bind_host=bind_host,
            port=port,
            format=fmt,
            file_path=file_path,
            config=config,
            status="stopped",
            received_count=0,
            parsed_count=0,
            parse_failed_count=0,
        )
        db.add(source)
        db.flush()
        if enabled:
            result = _start_source(db, source)
            started_new = bool(result.get("started")) or source_type in ("http", "file", "demo")
        publish_after_commit(db, "log.source.status", _status_payload(source))
        write_audit(
            db, request=request, user=user, action="logs.source.create",
            resource_type="log_source", resource_id=source.id,
            detail={
                "name": name, "source_type": source_type, "enabled": enabled,
                "port": source.port, "format": fmt, "status": source.status,
            },
        )
        db.commit()
    except ConflictError:
        db.rollback()
        raise
    except ValidationAppError:
        db.rollback()
        raise
    except IntegrityError:
        db.rollback()
        raise ConflictError("日志源名称已存在", details={"reason": "name_exists", "field": "name"}) from None
    except Exception:
        db.rollback()
        if started_new and source is not None and source.id is not None:
            try:
                listeners.manager.stop(source.id)
            except Exception:  # pragma: no cover
                pass
        raise
    assert source is not None
    db.refresh(source)
    return source


def update_source(db: Session, source: LogSource, changes: dict, *, request=None, user=None) -> LogSource:
    started_new = False
    try:
        old_type = source.source_type
        old_name = source.name
        old_port = source.port
        old_bind = source.bind_host
        if "enabled" in changes and changes["enabled"] is None:
            raise ValidationAppError(
                "enabled 不能为空", details=[{"field": "enabled", "message": "必须为 true 或 false"}]
            )
        running = _is_source_active(source)
        if "source_type" in changes and changes["source_type"] is not None:
            new_type = _validate_source_type(changes["source_type"])
        else:
            new_type = old_type
        if "bind_host" in changes and changes["bind_host"] is not None:
            new_bind = str(changes["bind_host"]).strip() or "0.0.0.0"
            if len(new_bind) > 64:
                raise ValidationAppError("bind_host 过长", details=[{"field": "bind_host", "message": "最多 64 字符"}])
        else:
            new_bind = old_bind
        new_port_value = changes["port"] if "port" in changes else source.port
        if running:
            for field, old_val, new_val in (
                ("source_type", old_type, new_type),
                ("bind_host", old_bind, new_bind),
                ("port", old_port, new_port_value),
            ):
                if "port" in changes and new_type not in SYSLOG_TYPES and new_port_value is not None:
                    new_port_value = _validate_port(new_port_value)
                if old_val != new_val:
                    raise ConflictError(
                        "日志源运行中，不能修改 source_type/bind_host/port，请先停止",
                        details={"reason": "running", "field": field},
                    )

        if "name" in changes:
            name = validate_name(changes["name"])
            if name.lower() != source.name.lower():
                _ensure_name_unique(db, name, exclude_id=source.id)
            source.name = name
        if "description" in changes:
            desc = changes["description"]
            if desc is not None:
                desc = str(desc).strip()
                if len(desc) > 1000:
                    raise ValidationAppError("description 过长", details=[{"field": "description", "message": "最多 1000 字符"}])
                desc = desc or None
            source.description = desc
        if "format" in changes:
            source.format = _validate_format(changes["format"])
        if "config" in changes:
            source.config = _validate_config(changes["config"])

        source.source_type = new_type
        source.bind_host = new_bind
        if new_type in SYSLOG_TYPES:
            if "port" in changes and changes["port"] is None:
                source.port = resolve_syslog_port(None, source.config or {})
            elif "port" in changes:
                source.port = _validate_port(changes["port"])
            elif old_type not in SYSLOG_TYPES:
                source.port = resolve_syslog_port(None, source.config or {})
            else:
                source.port = old_port
        else:
            if "port" in changes:
                source.port = _validate_port(changes["port"]) if changes["port"] is not None else None
            elif old_type in SYSLOG_TYPES:
                source.port = None
        if new_type == "file":
            fp_raw = changes["file_path"] if "file_path" in changes else source.file_path
            normalized = normalize_file_path(fp_raw)
            if normalized != source.file_path:
                source.file_path = normalized
                _reset_file_state(source.id)
        else:
            source.file_path = None
        if "enabled" in changes:
            enabled = bool(changes["enabled"])
            if enabled:
                if _is_source_active(source) and source.status == "running":
                    source.enabled = True
                elif _is_source_active(source):
                    source.enabled = True
                    source.status = "running"
                    source.last_error = None
                else:
                    result = _start_source(db, source)
                    started_new = bool(result.get("started")) or source.source_type in ("http", "file", "demo")
            else:
                _stop_runtime_from_db(source)
        publish_after_commit(db, "log.source.status", _status_payload(source))
        write_audit(
            db, request=request, user=user, action="logs.source.update",
            resource_type="log_source", resource_id=source.id,
            detail={"fields": sorted(changes.keys()), "name_changed": source.name != old_name},
        )
        db.commit()
    except ConflictError:
        db.rollback()
        raise
    except ValidationAppError:
        db.rollback()
        raise
    except IntegrityError:
        db.rollback()
        raise ConflictError("日志源名称已存在", details={"reason": "name_exists", "field": "name"}) from None
    except Exception:
        db.rollback()
        if started_new:
            try:
                listeners.manager.stop(source.id)
            except Exception:  # pragma: no cover
                pass
        raise
    db.refresh(source)
    return source


def _stop_runtime_from_db(source: LogSource) -> None:
    if source.source_type in SYSLOG_TYPES:
        listeners.manager.stop(source.id)
    _reset_file_state(source.id)
    source.enabled = False
    source.status = "stopped"
    source.last_error = None


def delete_source(db: Session, source: LogSource, *, request=None, user=None) -> int:
    try:
        listeners.manager.stop(source.id)
        _reset_file_state(source.id)
        source_id = source.id
        name = source.name
        status_payload = {**_status_payload(source), "status": "deleted"}
        entry_count = int(
            db.scalar(select(func.count()).select_from(LogEntry).where(LogEntry.source_id == source_id)) or 0
        )
        db.execute(delete(LogEntry).where(LogEntry.source_id == source_id))
        db.delete(source)
        publish_after_commit(db, "log.source.status", status_payload)
        write_audit(
            db, request=request, user=user, action="logs.source.delete",
            resource_type="log_source", resource_id=source_id,
            detail={"name": name, "deleted_entries": entry_count},
        )
        db.commit()
        return entry_count
    except Exception:
        db.rollback()
        raise


def batch_delete_sources(db: Session, source_ids: list[int], *, request=None, user=None) -> dict[str, Any]:
    """Delete multiple log sources (and their entries) in one transaction."""
    ids: list[int] = []
    for raw in source_ids:
        try:
            value = int(raw)
        except (TypeError, ValueError):
            continue
        if value > 0 and value not in ids:
            ids.append(value)
    if not ids:
        raise ValidationAppError("ids 不能为空", details=[{"field": "ids", "message": "至少包含一项"}])
    found = {s.id: s for s in db.scalars(select(LogSource).where(LogSource.id.in_(ids))).all()}
    deleted_ids: list[int] = []
    missing_ids: list[int] = []
    deleted_entries = 0
    for sid in ids:
        source = found.get(sid)
        if source is None:
            missing_ids.append(sid)
            continue
        try:
            listeners.manager.stop(source.id)
            _reset_file_state(source.id)
            source_id = source.id
            status_payload = {**_status_payload(source), "status": "deleted"}
            entry_count = int(
                db.scalar(select(func.count()).select_from(LogEntry).where(LogEntry.source_id == source_id)) or 0
            )
            db.execute(delete(LogEntry).where(LogEntry.source_id == source_id))
            db.delete(source)
            publish_after_commit(db, "log.source.status", status_payload)
            deleted_entries += entry_count
            deleted_ids.append(sid)
        except Exception:
            db.rollback()
            raise
    write_audit(
        db, request=request, user=user, action="logs.source.batch_delete",
        resource_type="log_source", resource_id=None,
        detail={"deleted": len(deleted_ids), "deleted_ids": deleted_ids[:100], "missing_ids": missing_ids[:100], "deleted_entries": deleted_entries},
    )
    db.commit()
    return {"deleted": len(deleted_ids), "deleted_ids": deleted_ids, "missing_ids": missing_ids, "deleted_entries": deleted_entries}


# ---------------------------------------------------------------------------
# ingestion
# ---------------------------------------------------------------------------
def iter_records(text: str, fmt: str = "auto", content_type: str | None = None) -> list[tuple[int, str]]:
    """Turn a request body / file into a list of (line_no, raw_record).

    A whole-document JSON object/array yields one record per item; everything
    else is split into non-empty lines. Offsets/line numbers are 1-based.
    """
    fmt_norm = (fmt or "auto").strip().lower()
    ct = (content_type or "").lower()
    raw_text = (text or "").lstrip("\ufeff")
    stripped = raw_text.strip()
    if not stripped:
        return []
    json_hint = ("json" in ct and "ndjson" not in ct and "jsonl" not in ct) or fmt_norm == "json"
    if not json_hint and fmt_norm == "auto" and stripped[0] in "[{":
        json_hint = True
    if json_hint:
        try:
            data = json.loads(stripped)
        except (json.JSONDecodeError, ValueError):
            data = None
        else:
            if isinstance(data, list):
                out: list[tuple[int, str]] = []
                for idx, item in enumerate(data, start=1):
                    if isinstance(item, str):
                        out.append((idx, item))
                    else:
                        out.append((idx, json.dumps(item, ensure_ascii=False, default=str)))
                return out
            if isinstance(data, dict):
                return [(1, json.dumps(data, ensure_ascii=False, default=str))]
            return [(1, stripped)]
    normalized = raw_text.replace("\r\n", "\n").replace("\r", "\n")
    return [(idx, line.strip()) for idx, line in enumerate(normalized.split("\n"), start=1) if line.strip()]


class _IngestOutcome:
    def __init__(self) -> None:
        self.received = 0
        self.parsed = 0
        self.failed = 0
        self.entries: list[LogEntry] = []
        self.errors: list[dict] = []


def _link_assets(db: Session, entries: list[LogEntry]) -> None:
    ips: set[str] = set()
    for entry in entries:
        if entry.src_ip:
            ips.add(entry.src_ip)
        if entry.dst_ip:
            ips.add(entry.dst_ip)
    if not ips:
        return
    ip_to_id: dict[str, int] = {}
    ip_list = sorted(ips)
    for idx in range(0, len(ip_list), 400):
        chunk = ip_list[idx:idx + 400]
        rows = db.execute(
            select(Asset.id, Asset.ip).where(
                Asset.ip.in_(chunk), or_(Asset.status.is_(None), Asset.status != "merged")
            )
        ).all()
        for asset_id, ip in rows:
            if ip:
                ip_to_id.setdefault(ip, asset_id)
    if not ip_to_id:
        return
    for entry in entries:
        if entry.src_ip and entry.src_ip in ip_to_id:
            entry.src_asset_id = ip_to_id[entry.src_ip]
        if entry.dst_ip and entry.dst_ip in ip_to_id:
            entry.dst_asset_id = ip_to_id[entry.dst_ip]


def ingest_records(
    db: Session,
    source: LogSource,
    records: Iterable[tuple[int, str]],
    *,
    fmt: str | None = None,
    received_at: datetime | None = None,
) -> _IngestOutcome:
    """Parse and persist records for a source. Never raises on malformed data."""
    outcome = _IngestOutcome()
    recs = list(records)
    if not recs:
        return outcome
    now = _as_naive_utc(received_at or utcnow())
    chosen_fmt = _validate_format(fmt if fmt is not None else (source.format or "auto"))
    entries: list[LogEntry] = []
    for line_no, raw in recs:
        try:
            result = parser.parse_log(raw, fmt=chosen_fmt, received_at=now)
        except Exception as exc:  # pragma: no cover - parser is defensive; belt and braces
            logger.exception("unexpected parser error on line %s", line_no)
            result = parser.ParseResult(
                parse_status="failed", parse_error=f"解析异常: {exc}"[:500], format=None,
                event_time=now, severity="unknown", message=raw[:2000], fields={},
            )
        kwargs = result.as_kwargs(raw)
        if kwargs.get("event_time") is None:
            kwargs["event_time"] = now
        entry = LogEntry(
            **kwargs,
            received_at=now,
            source_id=source.id,
            source_name=source.name,
        )
        entries.append(entry)
        if result.parse_status == "parsed":
            outcome.parsed += 1
        else:
            outcome.failed += 1
            if len(outcome.errors) < 50:
                outcome.errors.append({"line": line_no, "message": result.parse_error or "解析失败"})
    try:
        _link_assets(db, entries)
    except Exception:  # noqa: BLE001
        logger.exception("asset linking failed for source %s", source.id)
    db.add_all(entries)
    db.flush()
    outcome.received = len(entries)
    outcome.entries = entries
    source.received_count = int(source.received_count or 0) + outcome.received
    source.parsed_count = int(source.parsed_count or 0) + outcome.parsed
    source.parse_failed_count = int(source.parse_failed_count or 0) + outcome.failed
    source.last_received_at = now
    payload = {
        "source_id": source.id,
        "source_name": source.name,
        "source_type": source.source_type,
        "received": outcome.received,
        "parsed": outcome.parsed,
        "failed": outcome.failed,
        "entry_ids": [e.id for e in entries[:200]],
        "src_ips": sorted({e.src_ip for e in entries if e.src_ip})[:50],
        "dst_ips": sorted({e.dst_ip for e in entries if e.dst_ip})[:50],
        "hosts": sorted({e.host for e in entries if e.host})[:30],
        "users": sorted({e.user_name for e in entries if e.user_name})[:30],
        "received_at": to_iso(now),
    }
    publish_after_commit(db, "log.ingested", payload)
    return outcome


def ingest_text(
    db: Session,
    source: LogSource,
    text: str,
    *,
    fmt: str | None = None,
    content_type: str | None = None,
    received_at: datetime | None = None,
) -> _IngestOutcome:
    chosen = fmt if fmt is not None else (source.format or "auto")
    records = iter_records(text, chosen, content_type)
    return ingest_records(db, source, records, fmt=chosen, received_at=received_at)


def ingest_from_listener(source_id: int, messages: list[str]) -> None:
    """Persist a batch of listener-delivered messages in its own session."""
    now = utcnow()
    try:
        with session_scope() as db:
            source = db.get(LogSource, source_id)
            if source is None:
                return
            fmt = source.format if source.format in parser.VALID_FORMATS else "auto"
            records = [(idx + 1, msg) for idx, msg in enumerate(messages) if isinstance(msg, str) and msg.strip()]
            if not records:
                return
            ingest_records(db, source, records, fmt=fmt, received_at=now)
    except Exception:  # noqa: BLE001
        logger.exception("log ingestion failed for source %s", source_id)
        mark_listener_error(source_id, "日志入库失败")


def _ingest_summary(outcome: _IngestOutcome) -> list[dict]:
    items: list[dict] = []
    for entry in outcome.entries[:10]:
        message = entry.message or ""
        items.append(
            {
                "id": entry.id,
                "event_time": to_iso(entry.event_time),
                "host": entry.host,
                "severity": entry.severity,
                "short_message": message[:200],
            }
        )
    return items


def ingest_http(
    db: Session,
    source: LogSource,
    text: str,
    *,
    content_type: str | None = None,
    request=None,
    user=None,
) -> dict:
    if source.source_type != "http":
        raise ValidationAppError(
            "仅 http 类型的日志源支持该接收接口",
            details=[{"field": "source_id", "message": "需要 source_type=http"}],
        )
    if not (text or "").strip():
        raise BadRequestError("日志内容为空", details={"reason": "empty_body"})
    try:
        outcome = ingest_text(db, source, text, fmt=source.format or "auto", content_type=content_type)
        write_audit(
            db, request=request, user=user, action="logs.ingest",
            resource_type="log_source", resource_id=source.id,
            detail={"received": outcome.received, "parsed": outcome.parsed, "failed": outcome.failed},
        )
        db.commit()
    except Exception:
        db.rollback()
        raise
    return {
        "received": outcome.received,
        "parsed": outcome.parsed,
        "failed": outcome.failed,
        "entries": _ingest_summary(outcome),
    }


# ---------------------------------------------------------------------------
# import
# ---------------------------------------------------------------------------
def _sanitize_filename(filename: str | None) -> str:
    name = os.path.basename((filename or "upload.log").replace("\\", "/")).strip()
    name = "".join(ch for ch in name if ord(ch) >= 32).strip() or "upload.log"
    return name[:120]


def _get_or_create_named_source(db: Session, name: str, prefix: str) -> LogSource:
    name = name[:128]
    existing = db.scalars(select(LogSource).where(func.lower(LogSource.name) == name.lower())).first()
    if existing is not None:
        return existing
    source = LogSource(
        name=name,
        description=prefix,
        source_type="file",
        enabled=False,
        bind_host="0.0.0.0",
        port=None,
        format="auto",
        file_path=None,
        config={"upload": True},
        status="stopped",
        received_count=0,
        parsed_count=0,
        parse_failed_count=0,
    )
    db.add(source)
    db.flush()
    return source


def _decode_bytes(data: bytes) -> str:
    if data.startswith(b"\xff\xfe") or data.startswith(b"\xfe\xff"):
        try:
            return data.decode("utf-16")
        except UnicodeDecodeError:
            pass
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return data.decode("utf-8", errors="replace")


def import_upload(
    db: Session,
    *,
    filename: str | None,
    content: bytes,
    fmt: str | None = None,
    source_id: int | None = None,
    request=None,
    user=None,
) -> dict:
    started = time.perf_counter()
    try:
        safe_name = _sanitize_filename(filename)
        if len(content) > MAX_IMPORT_BYTES:
            raise AppError(
                status_code=413, code="PAYLOAD_TOO_LARGE", message="上传文件超过 50MB 上限",
                details={"max_bytes": MAX_IMPORT_BYTES},
            )
        chosen_fmt = _validate_format(fmt) if fmt else "auto"
        if source_id is not None:
            source = get_source_or_404(db, source_id)
        else:
            source = _get_or_create_named_source(db, "upload:" + safe_name, "离线导入上传")
        text = _decode_bytes(content)
        effective_fmt = chosen_fmt
        if fmt is None:
            effective_fmt = source.format if source.format in parser.VALID_FORMATS else "auto"
        records = iter_records(text, effective_fmt, None)
        outcome = ingest_records(db, source, records, fmt=effective_fmt, received_at=utcnow())
        errors = outcome.errors[:ERROR_LIMIT]
        duration_ms = int((time.perf_counter() - started) * 1000)
        write_audit(
            db, request=request, user=user, action="logs.import",
            resource_type="log_source", resource_id=source.id,
            detail={
                "filename": safe_name, "format": effective_fmt, "total": outcome.received,
                "imported": outcome.received, "parsed": outcome.parsed, "failed": outcome.failed,
                "duration_ms": duration_ms,
            },
        )
        db.commit()
    except Exception:
        db.rollback()
        raise
    return {
        "source_id": source.id,
        "source_name": source.name,
        "total": outcome.received,
        "imported": outcome.received,
        "parsed": outcome.parsed,
        "failed": outcome.failed,
        "errors": errors,
        "duration_ms": duration_ms,
    }


def import_directory(
    db: Session,
    *,
    path: str,
    fmt: str | None = None,
    source_id: int | None = None,
    request=None,
    user=None,
) -> dict:
    """Import every file under a directory located inside the logs data dir."""
    started = time.perf_counter()
    try:
        if not isinstance(path, str) or not path.strip():
            raise ValidationAppError("path 不能为空", details=[{"field": "path", "message": "必填"}])
        normalized = normalize_file_path(path)
        directory = Path(normalized)
        if not directory.exists():
            raise ValidationAppError("目录不存在", details=[{"field": "path", "message": "路径不存在"}])
        if not directory.is_dir():
            raise ValidationAppError("path 必须为目录", details=[{"field": "path", "message": "不是目录"}])
        chosen_fmt = _validate_format(fmt) if fmt else "auto"
        if source_id is not None:
            source = get_source_or_404(db, source_id)
        else:
            source = _get_or_create_named_source(db, "dir:" + directory.name[:120], "目录导入")
        effective_fmt = chosen_fmt
        if fmt is None:
            effective_fmt = source.format if source.format in parser.VALID_FORMATS else "auto"
        files = sorted(
            p for p in directory.rglob("*")
            if p.is_file() and not p.name.startswith(".") and p.resolve().is_relative_to(directory.resolve())
        )[:MAX_DIR_FILES]
        total_bytes = 0
        total_records = 0
        parsed = 0
        failed = 0
        errors: list[dict] = []
        now = utcnow()
        per_file: list[dict] = []
        for file_path in files:
            try:
                size = file_path.stat().st_size
            except OSError:
                continue
            if total_bytes + size > MAX_IMPORT_BYTES:
                errors.append({"line": 0, "file": file_path.name, "message": "累计大小超过 50MB 上限，后续文件被跳过"})
                break
            total_bytes += size
            try:
                data = file_path.read_bytes()
            except OSError as exc:
                errors.append({"line": 0, "file": file_path.name, "message": f"读取失败: {exc}"})
                continue
            text = _decode_bytes(data)
            records = iter_records(text, effective_fmt, None)
            if not records:
                continue
            outcome = ingest_records(db, source, records, fmt=effective_fmt, received_at=now)
            total_records += outcome.received
            parsed += outcome.parsed
            failed += outcome.failed
            per_file.append(
                {"file": file_path.name, "total": outcome.received, "parsed": outcome.parsed, "failed": outcome.failed}
            )
            for err in outcome.errors:
                if len(errors) < ERROR_LIMIT:
                    errors.append({"line": err["line"], "file": file_path.name, "message": err["message"]})
            if len(errors) >= ERROR_LIMIT and len(per_file) >= MAX_DIR_FILES:
                break
        duration_ms = int((time.perf_counter() - started) * 1000)
        write_audit(
            db, request=request, user=user, action="logs.import_dir",
            resource_type="log_source", resource_id=source.id,
            detail={
                "directory": directory.name, "files": len(per_file), "total": total_records,
                "parsed": parsed, "failed": failed, "duration_ms": duration_ms,
            },
        )
        db.commit()
    except Exception:
        db.rollback()
        raise
    return {
        "source_id": source.id,
        "source_name": source.name,
        "directory": directory.name,
        "files": len(per_file),
        "total": total_records,
        "imported": total_records,
        "parsed": parsed,
        "failed": failed,
        "errors": errors[:ERROR_LIMIT],
        "file_results": per_file[:MAX_DIR_FILES],
        "duration_ms": duration_ms,
    }


# ---------------------------------------------------------------------------
# entries query / retrieval / export
# ---------------------------------------------------------------------------
FILTER_KEYS = (
    "source_id", "severity", "level", "src_ip", "dst_ip", "user_name", "action",
    "log_type", "host", "device", "vendor", "start", "end", "q", "parse_status",
)


def _build_conditions(filters: dict) -> list:
    conds: list = []
    source_id = filters.get("source_id")
    if source_id is not None:
        conds.append(LogEntry.source_id == int(source_id))
    severity = filters.get("severity")
    if severity:
        sev = str(severity).strip().lower()
        if sev not in SEVERITIES:
            raise ValidationAppError(
                f"非法的 severity: {severity}",
                details=[{"field": "severity", "message": "可选值: " + ", ".join(SEVERITIES)}],
            )
        conds.append(LogEntry.severity == sev)
    level = filters.get("level")
    if level is not None and str(level).strip() != "":
        lv = str(level).strip().lower()
        conds.append(
            or_(func.lower(LogEntry.severity) == lv, func.lower(LogEntry.level_raw) == lv)
        )
    for field, column in (
        ("src_ip", LogEntry.src_ip),
        ("dst_ip", LogEntry.dst_ip),
        ("user_name", LogEntry.user_name),
        ("action", LogEntry.action),
        ("log_type", LogEntry.log_type),
    ):
        value = filters.get(field)
        if value is not None and str(value).strip() != "":
            conds.append(column == str(value).strip())
    for field, column in (
        ("host", LogEntry.host),
        ("device", LogEntry.device),
        ("vendor", LogEntry.vendor),
    ):
        value = filters.get(field)
        if value is not None and str(value).strip() != "":
            conds.append(_ci_contains(column, str(value).strip()))
    parse_status = filters.get("parse_status")
    if parse_status:
        ps = str(parse_status).strip().lower()
        if ps not in ("parsed", "failed"):
            raise ValidationAppError(
                "非法的 parse_status", details=[{"field": "parse_status", "message": "可选值: parsed, failed"}]
            )
        conds.append(LogEntry.parse_status == ps)
    start_dt, end_dt = _parse_range(filters.get("start"), filters.get("end"))
    if start_dt is not None:
        conds.append(LogEntry.event_time >= _as_naive_utc(start_dt))
    if end_dt is not None:
        conds.append(LogEntry.event_time < _as_naive_utc(end_dt))
    q = filters.get("q")
    if q is not None and str(q).strip() != "":
        text = str(q).strip()
        conds.append(
            or_(
                _ci_contains(LogEntry.message, text),
                _ci_contains(LogEntry.host, text),
                _ci_contains(LogEntry.user_name, text),
                _ci_contains(LogEntry.raw, text),
            )
        )
    return conds


_SORT_COLUMNS = {
    "event_time": LogEntry.event_time,
    "received_at": LogEntry.received_at,
    "id": LogEntry.id,
    "severity": LogEntry.severity,
}


def _apply_sort(stmt, sort: str | None):
    raw = (sort or "-event_time").strip()
    desc = raw.startswith("-")
    key = raw.lstrip("+-").strip().lower()
    if key not in _SORT_COLUMNS:
        raise ValidationAppError(
            f"非法的 sort: {sort}",
            details=[{"field": "sort", "message": "可选值: event_time, received_at, id, severity，可加前缀 -"}],
        )
    column = _SORT_COLUMNS[key]
    order = column.desc() if desc else column.asc()
    tie = LogEntry.id.desc() if desc else LogEntry.id.asc()
    return stmt.order_by(order, tie)


def query_entries_page(db: Session, params, filters: dict, sort: str | None = None) -> dict:
    stmt = select(LogEntry)
    for cond in _build_conditions(filters):
        stmt = stmt.where(cond)
    stmt = _apply_sort(stmt, sort)
    return paginate(db, stmt, params, _entry_list_dict)


def get_entry_or_404(db: Session, entry_id: int) -> LogEntry:
    entry = db.get(LogEntry, entry_id)
    if entry is None:
        raise NotFoundError("日志条目不存在", details={"resource": "log_entry", "id": entry_id})
    return entry


def export_entries(
    db: Session,
    *,
    fmt: str = "csv",
    filters: dict | None = None,
    request=None,
    user=None,
) -> dict:
    fmt_norm = (fmt or "csv").strip().lower()
    if fmt_norm not in ("csv", "json"):
        raise ValidationAppError("导出格式仅支持 csv 或 json", details=[{"field": "format", "message": "可选值: csv, json"}])
    stmt = select(LogEntry)
    for cond in _build_conditions(filters or {}):
        stmt = stmt.where(cond)
    stmt = stmt.order_by(LogEntry.event_time.desc(), LogEntry.id.desc()).limit(EXPORT_LIMIT + 1)
    rows = db.scalars(stmt).all()
    if len(rows) > EXPORT_LIMIT:
        raise ValidationAppError(
            "导出结果超过 50000 行上限，请缩小过滤范围",
            details=[{"field": "filters", "message": "最多导出 50000 行"}],
        )
    items = [_entry_export_dict(entry) for entry in rows]
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    if fmt_norm == "csv":
        columns = [
            "id", "source_id", "source_name", "received_at", "event_time", "host", "device",
            "vendor", "product", "facility", "severity", "level_raw", "src_ip", "dst_ip",
            "src_port", "dst_port", "user_name", "action", "log_type", "message",
            "parse_status", "format",
        ]
        buffer = io.StringIO()
        writer = csv.DictWriter(buffer, fieldnames=columns, extrasaction="ignore", lineterminator="\n")
        writer.writeheader()
        for item in items:
            writer.writerow({key: safe_csv_cell("" if item.get(key) is None else item.get(key)) for key in columns})
        content = buffer.getvalue()
        media_type = "text/csv; charset=utf-8"
        filename = f"logs_{stamp}.csv"
    else:
        content = json.dumps(items, ensure_ascii=False, indent=2)
        media_type = "application/json; charset=utf-8"
        filename = f"logs_{stamp}.json"
    write_audit(
        db, request=request, user=user, action="logs.export",
        resource_type="log_entry", resource_id=None,
        detail={"format": fmt_norm, "rows": len(items), "filters": {k: v for k, v in (filters or {}).items() if v not in (None, "")}},
    )
    db.commit()
    return {"content": content, "media_type": media_type, "filename": filename, "rows": len(items)}


# ---------------------------------------------------------------------------
# stats
# ---------------------------------------------------------------------------
def _epoch_expr(dialect: str):
    # t31: PostgreSQL is the only supported dialect (epoch seconds as bigint).
    if dialect in ("postgresql", "postgres"):
        return func.cast(func.extract("epoch", LogEntry.event_time), Integer)
    return None


def compute_stats(db: Session, *, source_id: int | None = None, start: str | None = None, end: str | None = None) -> dict:
    start_dt, end_dt = _parse_range(start, end)
    conds: list = []
    if source_id is not None:
        conds.append(LogEntry.source_id == int(source_id))
    if start_dt is not None:
        conds.append(LogEntry.event_time >= _as_naive_utc(start_dt))
    if end_dt is not None:
        conds.append(LogEntry.event_time < _as_naive_utc(end_dt))

    total = int(db.scalar(select(func.count()).select_from(LogEntry).where(*conds)) or 0)
    parse_failed = int(
        db.scalar(
            select(func.count()).select_from(LogEntry).where(*conds, LogEntry.parse_status == "failed")
        ) or 0
    )

    by_severity = {sev: 0 for sev in ("critical", "high", "medium", "low", "info", "unknown")}
    for sev, count in db.execute(
        select(LogEntry.severity, func.count()).where(*conds).group_by(LogEntry.severity)
    ).all():
        key = sev if sev in by_severity else "unknown"
        by_severity[key] += int(count or 0)

    names: dict[int, str] = {}
    for sid, name in db.execute(select(LogSource.id, LogSource.name)).all():
        names[sid] = name
    by_source_map: dict[int | None, dict] = {}
    for sid, sname, count in db.execute(
        select(LogEntry.source_id, LogEntry.source_name, func.count())
        .where(*conds)
        .group_by(LogEntry.source_id, LogEntry.source_name)
    ).all():
        key = sid
        entry = by_source_map.setdefault(key, {"source_id": sid, "source_name": None, "count": 0})
        entry["count"] += int(count or 0)
        if not entry["source_name"] and sname:
            entry["source_name"] = sname
        if sid is not None and names.get(sid):
            entry["source_name"] = names[sid]
    by_source = sorted(by_source_map.values(), key=lambda item: (-item["count"], item["source_id"] or 0))

    by_log_type: list[dict] = []
    for ltype, count in db.execute(
        select(LogEntry.log_type, func.count()).where(*conds).group_by(LogEntry.log_type)
        .order_by(func.count().desc()).limit(50)
    ).all():
        by_log_type.append({"log_type": ltype or "unknown", "count": int(count or 0)})

    top_src_ips: list[dict] = []
    for ip, count in db.execute(
        select(LogEntry.src_ip, func.count()).where(*conds, LogEntry.src_ip.is_not(None), LogEntry.src_ip != "")
        .group_by(LogEntry.src_ip).order_by(func.count().desc(), LogEntry.src_ip.asc()).limit(10)
    ).all():
        top_src_ips.append({"ip": ip, "count": int(count or 0)})

    top_dst_ips: list[dict] = []
    for ip, count in db.execute(
        select(LogEntry.dst_ip, func.count()).where(*conds, LogEntry.dst_ip.is_not(None), LogEntry.dst_ip != "")
        .group_by(LogEntry.dst_ip).order_by(func.count().desc(), LogEntry.dst_ip.asc()).limit(10)
    ).all():
        top_dst_ips.append({"ip": ip, "count": int(count or 0)})

    timeline = _compute_timeline(db, conds, start_dt, end_dt)
    return {
        "total": total,
        "by_severity": by_severity,
        "by_source": by_source,
        "by_log_type": by_log_type,
        "top_src_ips": top_src_ips,
        "top_dst_ips": top_dst_ips,
        "timeline": timeline,
        "parse_failed": parse_failed,
        "updated_at": to_iso(utcnow()),
    }


def _compute_timeline(db: Session, conds: list, start_dt: datetime | None, end_dt: datetime | None) -> list[dict]:
    now = utcnow()
    eff_start = _as_naive_utc(start_dt)
    eff_end = _as_naive_utc(end_dt)
    if eff_start is None or eff_end is None:
        min_t, max_t = db.execute(select(func.min(LogEntry.event_time), func.max(LogEntry.event_time)).where(*conds)).one()
        if eff_start is None:
            eff_start = min_t
        if eff_end is None:
            eff_end = max_t if max_t is not None else now
            if eff_start is not None and eff_end <= eff_start:
                eff_end = eff_start + timedelta(minutes=5)
    span = (eff_end - eff_start).total_seconds() if eff_start is not None and eff_end is not None else 86400.0
    if span <= 24 * 3600:
        bucket_seconds = 300 if span <= 6 * 3600 else 3600
    else:
        bucket_seconds = 86400

    dialect = ""
    try:
        dialect = db.get_bind().dialect.name
    except Exception:  # pragma: no cover
        dialect = ""
    epoch = _epoch_expr(dialect)
    raw: dict[int, int] = {}
    if epoch is not None:
        try:
            bucket_expr = func.cast(epoch / bucket_seconds, Integer) * bucket_seconds
            rows = db.execute(
                select(bucket_expr.label("bucket"), func.count()).where(*conds)
                .group_by(bucket_expr).order_by(bucket_expr)
            ).all()
            for bucket, count in rows:
                raw[int(bucket)] = raw.get(int(bucket), 0) + int(count or 0)
        except Exception:  # pragma: no cover - fallback below
            logger.exception("SQL timeline bucketing failed; falling back to python bucketing")
            raw = {}
            epoch = None
    if epoch is None:
        rows = db.execute(select(LogEntry.event_time).where(*conds)).all()
        for (ts,) in rows:
            if ts is None:
                continue
            if ts.tzinfo is None:
                ts = ts.replace(tzinfo=timezone.utc)
            sec = int(ts.timestamp())
            raw[sec - (sec % bucket_seconds)] = raw.get(sec - (sec % bucket_seconds), 0) + 1

    def fmt_bucket(epoch_sec: int) -> str:
        dt = datetime.fromtimestamp(epoch_sec, tz=timezone.utc)
        return to_iso(dt)

    if not raw:
        return []
    data_min = min(raw)
    data_max = max(raw)
    lo = data_min
    hi = data_max
    if eff_start is not None and eff_end is not None:
        range_lo = int(_as_naive_utc(eff_start).replace(tzinfo=timezone.utc).timestamp())
        # end is exclusive: the last bucket starts one second before it
        range_hi = int(_as_naive_utc(eff_end).replace(tzinfo=timezone.utc).timestamp()) - 1
        range_lo -= range_lo % bucket_seconds
        range_hi -= range_hi % bucket_seconds
        if (range_hi - range_lo) // bucket_seconds <= 2000:
            lo = min(lo, range_lo)
            hi = max(hi, range_hi)
    bucket_count = (hi - lo) // bucket_seconds + 1
    if bucket_count > 2000:
        return [{"bucket": fmt_bucket(epoch_key), "count": raw[epoch_key]} for epoch_key in sorted(raw)]
    result: list[dict] = []
    cur = lo
    while cur <= hi:
        result.append({"bucket": fmt_bucket(cur), "count": raw.get(cur, 0)})
        cur += bucket_seconds
    return result


# ---------------------------------------------------------------------------
# parser preview
# ---------------------------------------------------------------------------
def preview_parse(*, raw: str | None = None, lines: list[str] | None = None, fmt: str | None = "auto") -> dict:
    chosen = _validate_format(fmt)
    records: list[tuple[int, str]] = []
    if lines:
        cleaned = [str(item) for item in lines if isinstance(item, str) and item.strip()]
        if len(cleaned) > PREVIEW_LIMIT:
            raise ValidationAppError(
                f"一次最多预览 {PREVIEW_LIMIT} 条日志", details=[{"field": "lines", "message": f"最多 {PREVIEW_LIMIT} 条"}]
            )
        records = [(idx + 1, item.strip()) for idx, item in enumerate(cleaned)]
    elif raw is not None:
        if len(raw.encode("utf-8", errors="replace")) > 1024 * 1024:
            raise ValidationAppError("raw 内容过大", details=[{"field": "raw", "message": "最多 1MB"}])
        records = iter_records(raw, chosen, None)
        if len(records) > PREVIEW_LIMIT:
            records = records[:PREVIEW_LIMIT]
    if not records:
        raise ValidationAppError("请提供 raw 或 lines", details=[{"field": "raw", "message": "内容不能为空"}])
    now = utcnow()
    results: list[dict] = []
    for line_no, text in records:
        parsed = parser.parse_log(text, fmt=chosen, received_at=now)
        entry_fields = dict(parsed.fields or {})
        results.append(
            {
                "line": line_no,
                "raw_preview": text[:500],
                "parse_status": parsed.parse_status,
                "parse_error": parsed.parse_error,
                "format": parsed.format,
                "event_time": to_iso(parsed.event_time),
                "host": parsed.host,
                "device": parsed.device,
                "vendor": parsed.vendor,
                "product": parsed.product,
                "facility": parsed.facility,
                "severity": parsed.severity,
                "level_raw": parsed.level_raw,
                "src_ip": parsed.src_ip,
                "dst_ip": parsed.dst_ip,
                "src_port": parsed.src_port,
                "dst_port": parsed.dst_port,
                "user_name": parsed.user_name,
                "action": parsed.action,
                "log_type": parsed.log_type,
                "message": (parsed.message or "")[:500],
                "fields": entry_fields,
            }
        )
    return {
        "format": chosen,
        "count": len(results),
        "parsed": sum(1 for item in results if item["parse_status"] == "parsed"),
        "failed": sum(1 for item in results if item["parse_status"] == "failed"),
        "results": results,
    }


# ---------------------------------------------------------------------------
# file replay state
# ---------------------------------------------------------------------------
def _reset_file_state(source_id: int | None) -> None:
    if source_id is None:
        return
    with _file_state_lock:
        _file_state.pop(int(source_id), None)


def _source_file_list(path: Path) -> list[Path]:
    if path.is_dir():
        out: list[Path] = []
        for candidate in sorted(path.rglob("*")):
            if len(out) >= MAX_DIR_FILES:
                break
            if candidate.is_file() and not candidate.name.startswith("."):
                out.append(candidate)
        return out
    return [path]


class _RecoverableError(Exception):
    pass


def _poll_one_file_source(db: Session, source: LogSource, now: datetime) -> None:
    if not source.file_path:
        raise _RecoverableError("未配置文件路径")
    path = Path(source.file_path)
    if not path.exists():
        raise _RecoverableError("文件或目录不存在")
    files = _source_file_list(path)
    fmt = source.format if source.format in parser.VALID_FORMATS else "auto"
    with _file_state_lock:
        state = _file_state.setdefault(source.id, {})
    for file_path in files:
        try:
            key = str(file_path.resolve())
        except OSError:
            key = str(file_path)
        try:
            size = file_path.stat().st_size
        except OSError:
            continue
        offset = state.get(key, 0)
        if size < offset:
            offset = 0
            state[key] = 0
        if size == offset:
            continue
        try:
            with open(file_path, "rb") as handle:
                handle.seek(offset)
                chunk = handle.read(min(MAX_POLL_BYTES, size - offset))
        except OSError as exc:
            raise _RecoverableError(f"读取文件失败: {exc}") from exc
        if not chunk:
            continue
        state[key] = offset + len(chunk)
        text = _decode_bytes(chunk)
        records = iter_records(text, fmt, None)
        if records:
            ingest_records(db, source, records, fmt=fmt, received_at=now)
    if source.status != "running" or source.last_error:
        source.status = "running"
        source.last_error = None
        publish_after_commit(db, "log.source.status", _status_payload(source))


def _mark_source_error(source_id: int, message: str, *, only_if_running: bool = False) -> None:
    try:
        with session_scope() as db:
            source = db.get(LogSource, source_id)
            if source is None or not source.enabled or source.status == "stopped":
                return
            if only_if_running and source.status != "running":
                return
            source.status = "error"
            source.last_error = (message or "采集异常")[:1000]
            publish_after_commit(db, "log.source.status", _status_payload(source))
    except Exception:  # pragma: no cover - defensive
        logger.exception("failed to mark source %s as error", source_id)


def poll_files() -> None:
    """Scheduled job: tail file/directory sources from their last offsets."""
    try:
        with session_scope() as db:
            source_ids = db.scalars(
                select(LogSource.id).where(
                    LogSource.source_type == "file", LogSource.enabled.is_(True)
                ).order_by(LogSource.id.asc())
            ).all()
        for source_id in source_ids:
            with session_scope() as db:
                source = db.get(LogSource, source_id)
                if source is None or source.source_type != "file" or not source.enabled:
                    continue
                try:
                    _poll_one_file_source(db, source, _as_naive_utc(utcnow()))
                    db.commit()
                except _RecoverableError as exc:
                    db.rollback()
                    _mark_source_error(source_id, str(exc), only_if_running=True)
                except Exception:  # noqa: BLE001
                    db.rollback()
                    logger.exception("file poll failed for source %s", source_id)
                    _mark_source_error(source_id, "文件回放失败", only_if_running=True)
    except Exception:  # noqa: BLE001
        logger.exception("logs.file_poll job failed")


def demo_tick() -> None:
    """Scheduled job: generate demo logs for enabled demo sources."""
    if getattr(settings, "is_release", False) or not demo_enabled():
        return
    try:
        with session_scope() as db:
            source_ids = db.scalars(
                select(LogSource.id).where(
                    LogSource.source_type == "demo", LogSource.enabled.is_(True)
                ).order_by(LogSource.id.asc())
            ).all()
        for source_id in source_ids:
            with session_scope() as db:
                source = db.get(LogSource, source_id)
                if source is None or source.source_type != "demo" or not source.enabled:
                    continue
                try:
                    fmt = source.format if source.format in parser.VALID_FORMATS else "auto"
                    now = utcnow()
                    lines = parser.generate_demo_logs(n=DEMO_BATCH, fmt=fmt, now=now)
                    records = [(idx + 1, line) for idx, line in enumerate(lines) if line.strip()]
                    if records:
                        ingest_records(db, source, records, fmt=fmt, received_at=now)
                    db.commit()
                except Exception:  # noqa: BLE001
                    db.rollback()
                    logger.exception("demo tick failed for source %s", source_id)
                    _mark_source_error(source_id, "演示日志生成失败", only_if_running=False)
    except Exception:  # noqa: BLE001
        logger.exception("logs.demo_tick job failed")


def retention_sweep() -> None:
    """Scheduled job: delete log entries older than retention.log_days."""
    try:
        with session_scope() as db:
            raw_days = get_setting(db, "retention.log_days", 30)
            try:
                days = int(raw_days)
            except (TypeError, ValueError):
                days = 30
            if days <= 0:
                return
            cutoff = utcnow() - timedelta(days=days)
            result = db.execute(delete(LogEntry).where(LogEntry.event_time < _as_naive_utc(cutoff)))
            deleted = int(result.rowcount or 0)
            write_audit(
                db, action="logs.retention", resource_type="log_entry", resource_id=None,
                actor_type="system", outcome="success",
                detail={"days": days, "deleted": deleted},
            )
            db.commit()
            if deleted:
                logger.info("logs retention removed %d entries older than %d days", deleted, days)
    except Exception:  # noqa: BLE001
        logger.exception("logs.retention job failed")


# ---------------------------------------------------------------------------
# startup
# ---------------------------------------------------------------------------
def register_jobs() -> None:
    scheduler.register("logs.retention", retention_sweep, RETENTION_INTERVAL, initial_delay=600.0, jitter=30.0)
    scheduler.register("logs.file_poll", poll_files, FILE_POLL_INTERVAL, initial_delay=FILE_POLL_INTERVAL, jitter=2.0)
    if not getattr(settings, "is_release", False):
        scheduler.register("logs.demo_tick", demo_tick, DEMO_INTERVAL, initial_delay=DEMO_INTERVAL, jitter=3.0)


def on_startup(app=None) -> None:
    """Domain startup hook: stop stale listeners, register jobs, auto-start sources."""
    try:
        listeners.manager.stop_all()
    except Exception:  # noqa: BLE001
        logger.exception("failed to stop stale listeners")
    try:
        register_jobs()
    except Exception:  # noqa: BLE001
        logger.exception("failed to register logs scheduler jobs")
    try:
        with session_scope() as db:
            sources = db.scalars(
                select(LogSource).where(LogSource.enabled.is_(True)).order_by(LogSource.id.asc())
            ).all()
            for source in sources:
                try:
                    _start_source(db, source)
                except ConflictError as exc:
                    source.status = "error"
                    source.last_error = exc.message[:1000]
                except ValidationAppError as exc:
                    source.status = "error"
                    source.last_error = exc.message[:1000]
                except Exception as exc:  # noqa: BLE001
                    logger.exception("failed to auto-start log source %s", source.id)
                    source.status = "error"
                    source.last_error = f"启动失败: {exc}"[:1000]
                publish_after_commit(db, "log.source.status", _status_payload(source))
    except Exception:  # noqa: BLE001
        logger.exception("logs startup hook failed")
