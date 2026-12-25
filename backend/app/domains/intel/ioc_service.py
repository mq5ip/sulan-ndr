"""IOC library service: CRUD, batch operations, import/export and statistics."""
from __future__ import annotations

import copy
import csv
import io
import json
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.core.outbound import safe_csv_cell
from app.core import (
    AppError,
    ConflictError,
    NotFoundError,
    ValidationAppError,
    ensure_utc,
    parse_datetime,
    to_iso,
    utcnow,
    write_audit,
)
from app.models import Ioc

from .normalize import (
    HASH_TYPES,
    IOC_TYPES,
    THREAT_LEVELS,
    TLP_LEVELS,
    IocValidationError,
    infer_ioc_type,
    normalize_ioc,
)

MAX_IMPORT_BYTES = 2 * 1024 * 1024
MAX_IMPORT_ITEMS = 20000
MAX_EXPORT_ROWS = 50000
CSV_COLUMNS: tuple[str, ...] = (
    "ioc_type",
    "value",
    "threat_type",
    "threat_level",
    "confidence",
    "description",
    "tags",
    "expires_at",
    "source",
)
JSON_EXPORT_FIELDS: tuple[str, ...] = (
    "ioc_type",
    "value",
    "threat_type",
    "threat_level",
    "confidence",
    "description",
    "tags",
    "expires_at",
    "source",
    "source_ref",
    "tlp",
    "first_seen",
    "last_seen",
    "is_active",
)
_SORTABLE = {
    "created_at": Ioc.created_at,
    "updated_at": Ioc.updated_at,
    "last_seen": Ioc.last_seen,
    "first_seen": Ioc.first_seen,
    "last_hit_at": Ioc.last_hit_at,
    "confidence": Ioc.confidence,
    "hit_count": Ioc.hit_count,
    "value": Ioc.value,
    "id": Ioc.id,
}


# ---------------------------------------------------------------------------
# Serialization
# ---------------------------------------------------------------------------
def ioc_to_dict(ioc: Ioc) -> dict[str, Any]:
    return {
        "id": ioc.id,
        "ioc_type": ioc.ioc_type,
        "value": ioc.value,
        "normalized_value": ioc.normalized_value,
        "threat_type": ioc.threat_type,
        "threat_level": ioc.threat_level,
        "confidence": ioc.confidence,
        "source": ioc.source,
        "source_ref": ioc.source_ref,
        "description": ioc.description,
        "tags": list(ioc.tags or []),
        "tlp": ioc.tlp,
        "first_seen": to_iso(ioc.first_seen) if ioc.first_seen else None,
        "last_seen": to_iso(ioc.last_seen) if ioc.last_seen else None,
        "expires_at": to_iso(ioc.expires_at) if ioc.expires_at else None,
        "is_active": bool(ioc.is_active),
        "hit_count": int(ioc.hit_count or 0),
        "last_hit_at": to_iso(ioc.last_hit_at) if ioc.last_hit_at else None,
        "created_by": ioc.created_by,
        "created_at": to_iso(ioc.created_at) if ioc.created_at else None,
        "updated_at": to_iso(ioc.updated_at) if ioc.updated_at else None,
    }


# ---------------------------------------------------------------------------
# Field parsing helpers
# ---------------------------------------------------------------------------
def _clean_tags(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        raw = [t.strip() for t in value.replace(";", "|").split("|")]
    elif isinstance(value, (list, tuple)):
        raw = [str(t).strip() for t in value]
    else:
        raise IocValidationError("tags 必须为字符串数组或以 | 分隔的字符串")
    tags: list[str] = []
    for tag in raw:
        if not tag:
            continue
        if len(tag) > 64:
            raise IocValidationError("单个标签长度不能超过 64")
        if tag not in tags:
            tags.append(tag)
    if len(tags) > 50:
        raise IocValidationError("标签数量不能超过 50")
    return tags


def _clean_threat_level(value: Any, *, default: str = "malicious") -> str:
    if value is None or value == "":
        return default
    text = str(value).strip().lower()
    if text not in THREAT_LEVELS:
        raise IocValidationError(f"threat_level 必须为 {', '.join(THREAT_LEVELS)} 之一")
    return text


def _clean_tlp(value: Any, *, default: str = "amber") -> str:
    if value is None or value == "":
        return default
    text = str(value).strip().lower()
    if text not in TLP_LEVELS:
        raise IocValidationError(f"tlp 必须为 {', '.join(TLP_LEVELS)} 之一")
    return text


def _clean_confidence(value: Any, *, default: float = 80.0) -> float:
    if value is None or value == "":
        return default
    if isinstance(value, bool):
        raise IocValidationError("confidence 必须为 0-100 的数字")
    try:
        number = float(value)
    except (TypeError, ValueError):
        raise IocValidationError("confidence 必须为 0-100 的数字")
    if number != number or number < 0 or number > 100:
        raise IocValidationError("confidence 必须在 0-100 之间")
    return round(number, 2)


def _clean_time(value: Any, field: str) -> datetime | None:
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        if value.tzinfo is None:
            raise IocValidationError(f"{field} 必须包含时区信息")
        return value
    try:
        return parse_datetime(str(value), field)
    except AppError as exc:
        raise IocValidationError(f"{field} 时间格式非法（需要带时区的 ISO-8601）") from exc


def _clean_text(value: Any, field: str, max_len: int) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    if len(text) > max_len:
        raise IocValidationError(f"{field} 长度不能超过 {max_len}")
    return text


def _clean_source(value: Any, *, default: str) -> str:
    text = str(value).strip() if value not in (None, "") else default
    if not text:
        text = default
    if len(text) > 32:
        raise IocValidationError("source 长度不能超过 32")
    return text


# ---------------------------------------------------------------------------
# CRUD
# ---------------------------------------------------------------------------
def _find_existing(db: Session, ioc_type: str, normalized: str) -> Ioc | None:
    return db.scalar(
        select(Ioc).where(Ioc.ioc_type == ioc_type, Ioc.normalized_value == normalized)
    )


def _apply_row(
    ioc: Ioc,
    raw: dict[str, Any],
    *,
    default_source: str,
    normalized: str,
    ioc_type: str,
) -> None:
    """Apply incoming fields to a new or existing IOC (validates everything first)."""
    ioc.ioc_type = ioc_type
    ioc.normalized_value = normalized
    if "value" in raw and raw.get("value") not in (None, ""):
        ioc.value = str(raw["value"]).strip()
    if raw.get("threat_type") not in (None, ""):
        ioc.threat_type = str(raw["threat_type"]).strip()[:64]
    elif ioc.threat_type is None:
        ioc.threat_type = "unknown"
    if raw.get("threat_level") not in (None, ""):
        ioc.threat_level = _clean_threat_level(raw.get("threat_level"))
    elif ioc.id is None:
        ioc.threat_level = "malicious"
    if raw.get("confidence") not in (None, ""):
        ioc.confidence = _clean_confidence(raw.get("confidence"))
    elif ioc.id is None:
        ioc.confidence = 80.0
    if "description" in raw:
        ioc.description = _clean_text(raw.get("description"), "description", 4000)
    if "tags" in raw and raw.get("tags") not in (None, ""):
        ioc.tags = _clean_tags(raw.get("tags"))
    elif ioc.id is None:
        ioc.tags = []
    if raw.get("tlp") not in (None, ""):
        ioc.tlp = _clean_tlp(raw.get("tlp"))
    elif ioc.id is None:
        ioc.tlp = "amber"
    if "source_ref" in raw:
        ioc.source_ref = _clean_text(raw.get("source_ref"), "source_ref", 512)
    if "expires_at" in raw:
        ioc.expires_at = _clean_time(raw.get("expires_at"), "expires_at")
    if "first_seen" in raw:
        ioc.first_seen = _clean_time(raw.get("first_seen"), "first_seen")
    if "last_seen" in raw:
        ioc.last_seen = _clean_time(raw.get("last_seen"), "last_seen")
    if raw.get("is_active") not in (None, ""):
        if isinstance(raw["is_active"], bool):
            ioc.is_active = raw["is_active"]
        elif str(raw["is_active"]).strip().lower() in ("true", "1", "yes"):
            ioc.is_active = True
        elif str(raw["is_active"]).strip().lower() in ("false", "0", "no"):
            ioc.is_active = False
        else:
            raise IocValidationError("is_active 必须为布尔值")
    elif ioc.id is None:
        ioc.is_active = True
    if raw.get("source") not in (None, ""):
        ioc.source = _clean_source(raw.get("source"), default=default_source)
    elif ioc.id is None:
        ioc.source = default_source


def create_ioc(
    db: Session,
    payload: dict[str, Any],
    *,
    user: Any = None,
    request: Any = None,
    default_source: str = "manual",
    audit: bool = True,
    commit: bool = True,
) -> Ioc:
    ioc_type = str(payload.get("ioc_type") or "").strip().lower()
    raw_value = payload.get("value")
    try:
        normalized = normalize_ioc(ioc_type, raw_value)
        _clean_threat_level(payload.get("threat_level"), default="malicious")
        _clean_confidence(payload.get("confidence"), default=80.0)
        _clean_tags(payload.get("tags"))
        _clean_tlp(payload.get("tlp"), default="amber")
    except IocValidationError as exc:
        raise ValidationAppError(str(exc), details=[{"field": "value", "message": str(exc)}])
    existing = _find_existing(db, ioc_type, normalized)
    if existing is not None:
        raise ConflictError(
            "IOC 已存在",
            details={"existing_id": existing.id, "ioc_type": ioc_type, "normalized_value": normalized},
        )
    ioc = Ioc()
    try:
        _apply_row(
            ioc,
            payload,
            default_source=default_source,
            normalized=normalized,
            ioc_type=ioc_type,
        )
    except IocValidationError as exc:
        raise ValidationAppError(str(exc), details=[{"field": "value", "message": str(exc)}])
    ioc.value = str(raw_value).strip()
    ioc.created_by = getattr(user, "id", None)
    db.add(ioc)
    db.flush()
    if audit:
        write_audit(
            db,
            request=request,
            user=user,
            action="intel.ioc.create",
            resource_type="ioc",
            resource_id=ioc.id,
            detail={"ioc_type": ioc.ioc_type, "value": ioc.value, "threat_level": ioc.threat_level},
            actor_type="user" if user is not None else "system",
        )
    if commit:
        db.commit()
        db.refresh(ioc)
    return ioc


def get_ioc(db: Session, ioc_id: int) -> Ioc:
    ioc = db.get(Ioc, ioc_id)
    if ioc is None:
        raise NotFoundError("IOC 不存在", details={"id": ioc_id})
    return ioc


def patch_ioc(
    db: Session,
    ioc: Ioc,
    payload: dict[str, Any],
    *,
    user: Any = None,
    request: Any = None,
    audit: bool = True,
    commit: bool = True,
) -> Ioc:
    changed: list[str] = []
    try:
        if "threat_type" in payload:
            ioc.threat_type = _clean_text(payload.get("threat_type"), "threat_type", 64) or "unknown"
            changed.append("threat_type")
        if "threat_level" in payload:
            ioc.threat_level = _clean_threat_level(payload.get("threat_level"), default="unknown")
            changed.append("threat_level")
        if "confidence" in payload:
            ioc.confidence = _clean_confidence(payload.get("confidence"), default=float(ioc.confidence or 0))
            changed.append("confidence")
        if "description" in payload:
            ioc.description = _clean_text(payload.get("description"), "description", 4000)
            changed.append("description")
        if "tags" in payload:
            ioc.tags = _clean_tags(payload.get("tags"))
            changed.append("tags")
        if "tlp" in payload:
            ioc.tlp = _clean_tlp(payload.get("tlp"), default=ioc.tlp or "amber")
            changed.append("tlp")
        if "expires_at" in payload:
            ioc.expires_at = _clean_time(payload.get("expires_at"), "expires_at")
            changed.append("expires_at")
        if "is_active" in payload:
            if not isinstance(payload.get("is_active"), bool):
                raise IocValidationError("is_active 必须为布尔值")
            ioc.is_active = payload["is_active"]
            changed.append("is_active")
        if "source_ref" in payload:
            ioc.source_ref = _clean_text(payload.get("source_ref"), "source_ref", 512)
            changed.append("source_ref")
    except IocValidationError as exc:
        raise ValidationAppError(str(exc), details=[{"field": "value", "message": str(exc)}])
    ioc.updated_at = utcnow()
    db.flush()
    if audit:
        write_audit(
            db,
            request=request,
            user=user,
            action="intel.ioc.update",
            resource_type="ioc",
            resource_id=ioc.id,
            detail={"fields": changed},
            actor_type="user" if user is not None else "system",
        )
    if commit:
        db.commit()
        db.refresh(ioc)
    return ioc


def delete_ioc(
    db: Session,
    ioc: Ioc,
    *,
    user: Any = None,
    request: Any = None,
    audit: bool = True,
    commit: bool = True,
) -> None:
    ioc_id = ioc.id
    detail = {"ioc_type": ioc.ioc_type, "value": ioc.value}
    db.delete(ioc)
    db.flush()
    if audit:
        write_audit(
            db,
            request=request,
            user=user,
            action="intel.ioc.delete",
            resource_type="ioc",
            resource_id=ioc_id,
            detail=detail,
            actor_type="user" if user is not None else "system",
        )
    if commit:
        db.commit()


# ---------------------------------------------------------------------------
# Filtering / listing
# ---------------------------------------------------------------------------
def _apply_filters(
    stmt: Any,
    *,
    ioc_type: str | None = None,
    threat_type: str | None = None,
    threat_level: str | None = None,
    source: str | None = None,
    is_active: bool | None = None,
    expired: bool | None = None,
    start: datetime | None = None,
    end: datetime | None = None,
    q: str | None = None,
) -> Any:
    now = utcnow()
    if ioc_type:
        stmt = stmt.where(Ioc.ioc_type == ioc_type.strip().lower())
    if threat_type:
        stmt = stmt.where(Ioc.threat_type == threat_type)
    if threat_level:
        stmt = stmt.where(Ioc.threat_level == threat_level)
    if source:
        stmt = stmt.where(Ioc.source == source)
    if is_active is not None:
        stmt = stmt.where(Ioc.is_active.is_(bool(is_active)))
    if expired is True:
        stmt = stmt.where(Ioc.expires_at.is_not(None), Ioc.expires_at < now)
    elif expired is False:
        stmt = stmt.where(or_(Ioc.expires_at.is_(None), Ioc.expires_at > now))
    if start is not None:
        stmt = stmt.where(Ioc.created_at >= start)
    if end is not None:
        stmt = stmt.where(Ioc.created_at <= end)
    if q:
        pattern = f"%{q.strip()}%"
        stmt = stmt.where(
            or_(
                Ioc.value.ilike(pattern),
                Ioc.normalized_value.ilike(pattern),
                Ioc.threat_type.ilike(pattern),
                Ioc.description.ilike(pattern),
            )
        )
    return stmt


def _tag_of(ioc: Ioc, tag: str) -> bool:
    tags = ioc.tags or []
    return any(str(t).lower() == tag.lower() for t in tags)


def list_iocs(db: Session, *, page: int = 1, page_size: int = 20, sort: str = "-created_at", tag: str | None = None, **filters: Any) -> dict[str, Any]:
    stmt = _apply_filters(select(Ioc), **filters)
    sort_key = (sort or "-created_at").strip()
    descending = sort_key.startswith("-")
    field = sort_key.lstrip("+-")
    column = _SORTABLE.get(field, Ioc.created_at)
    order = column.desc() if descending else column.asc()
    stmt = stmt.order_by(order, Ioc.id.desc())
    page = max(1, int(page or 1))
    page_size = max(1, int(page_size or 20))
    if tag:
        rows = list(db.scalars(stmt).all())
        rows = [r for r in rows if _tag_of(r, tag)]
        total = len(rows)
        pages = (total + page_size - 1) // page_size if total else 0
        items = rows[(page - 1) * page_size : page * page_size]
    else:
        total = int(db.scalar(select(func.count()).select_from(stmt.subquery())) or 0)
        pages = (total + page_size - 1) // page_size if total else 0
        items = list(db.scalars(stmt.offset((page - 1) * page_size).limit(page_size)).all())
    return {
        "items": [ioc_to_dict(i) for i in items],
        "total": total,
        "page": page,
        "page_size": page_size,
        "pages": pages,
    }


# ---------------------------------------------------------------------------
# Batch
# ---------------------------------------------------------------------------
def batch_iocs(
    db: Session,
    action: str,
    ids: list[int],
    *,
    user: Any = None,
    request: Any = None,
) -> dict[str, Any]:
    if action not in ("delete", "enable", "disable"):
        raise ValidationAppError(
            "action 必须为 delete/enable/disable 之一",
            details=[{"field": "action", "message": "必须为 delete|enable|disable"}],
        )
    wanted = [int(i) for i in ids]
    if not wanted:
        raise ValidationAppError("ids 不能为空", details=[{"field": "ids", "message": "至少包含一项"}])
    found = {i.id: i for i in db.scalars(select(Ioc).where(Ioc.id.in_(wanted))).all()}
    missing = [i for i in wanted if i not in found]
    affected = 0
    for ioc in found.values():
        if action == "delete":
            db.delete(ioc)
        else:
            ioc.is_active = action == "enable"
            ioc.updated_at = utcnow()
        affected += 1
    db.flush()
    write_audit(
        db,
        request=request,
        user=user,
        action=f"intel.ioc.batch_{action}",
        resource_type="ioc",
        resource_id=None,
        detail={"ids": wanted, "affected": affected, "missing_ids": missing},
        actor_type="user" if user is not None else "system",
    )
    db.commit()
    return {"affected": affected, "missing_ids": missing}


# ---------------------------------------------------------------------------
# Import
# ---------------------------------------------------------------------------
def _row_to_dict(csv_row: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in csv_row.items():
        if key is None:
            continue
        k = str(key).strip().lower()
        if value is None:
            continue
        if isinstance(value, str):
            v = value.strip()
            if v == "" and k not in ("description", "source_ref", "expires_at", "first_seen", "last_seen"):
                continue
            out[k] = v
        else:
            out[k] = value
    return out


def _parse_txt_lines(content: str) -> list[tuple[int, dict[str, Any]]]:
    rows: list[tuple[int, dict[str, Any]]] = []
    for lineno, line in enumerate(content.splitlines(), start=1):
        text = line.strip()
        if not text or text.startswith("#"):
            continue
        parts = text.split(None, 1)
        ioc_type: str | None = None
        value = text
        if len(parts) == 2 and parts[0].lower() in IOC_TYPES:
            ioc_type, value = parts[0].lower(), parts[1].strip()
        else:
            ioc_type = infer_ioc_type(text)
        row = {"value": value, "threat_type": "unknown", "threat_level": "malicious"}
        if ioc_type:
            row["ioc_type"] = ioc_type
        rows.append((lineno, row))
    return rows


def _parse_import_rows(fmt: str, content: str) -> list[tuple[int, dict[str, Any]]]:
    if fmt == "csv":
        reader = csv.DictReader(io.StringIO(content))
        if reader.fieldnames is None:
            raise ValidationAppError(
                "CSV 内容为空或缺少表头",
                details=[{"field": "content", "message": "需要表头 ioc_type,value,..."}],
            )
        headers = [str(h).strip().lower() for h in reader.fieldnames if h is not None]
        if "ioc_type" not in headers or "value" not in headers:
            raise ValidationAppError(
                "CSV 表头缺少必需列 ioc_type/value",
                details=[{"field": "content", "message": f"现有表头: {headers}; 至少需要 ioc_type,value"}],
            )
        rows: list[tuple[int, dict[str, Any]]] = []
        for idx, raw in enumerate(reader, start=2):
            if raw is None:
                continue
            mapped = {str(k).strip().lower(): v for k, v in raw.items() if k is not None}
            if not any(str(v or "").strip() for v in mapped.values()):
                continue
            # tolerate extra/unknown columns (e.g. source column in exports)
            rows.append((idx, _row_to_dict(raw)))
        return rows
    if fmt == "json":
        try:
            data = json.loads(content)
        except (ValueError, TypeError) as exc:
            raise ValidationAppError(
                "JSON 解析失败",
                details=[{"field": "content", "message": f"无效的 JSON: {exc}"}],
            )
        if isinstance(data, dict):
            data = data.get("items")
        if not isinstance(data, list):
            raise ValidationAppError(
                "JSON 内容必须为数组或 {\"items\": [...]}",
                details=[{"field": "content", "message": "格式应为数组或 {\"items\": [...]}"}],
            )
        rows = []
        for idx, item in enumerate(data, start=1):
            if not isinstance(item, dict):
                rows.append((idx, {"__invalid__": "条目必须为对象"}))
                continue
            rows.append((idx, {str(k).strip().lower(): v for k, v in item.items()}))
        return rows
    if fmt == "txt":
        return _parse_txt_lines(content)
    raise ValidationAppError(
        "不支持的导入格式",
        details=[{"field": "format", "message": "支持 csv|json|txt"}],
    )


def import_iocs(
    db: Session,
    *,
    fmt: str,
    content: str,
    mode: str = "skip",
    source: str | None = None,
    source_ref: str | None = None,
    dry_run: bool = False,
    user: Any = None,
    request: Any = None,
) -> dict[str, Any]:
    fmt = (fmt or "").strip().lower()
    mode = (mode or "skip").strip().lower()
    if mode not in ("skip", "upsert"):
        raise ValidationAppError("mode 必须为 skip 或 upsert", details=[{"field": "mode", "message": "支持 skip|upsert"}])
    if not isinstance(content, str):
        raise ValidationAppError("content 必须为字符串", details=[{"field": "content", "message": "必须为字符串"}])
    if len(content.encode("utf-8")) > MAX_IMPORT_BYTES:
        raise AppError(413, "PAYLOAD_TOO_LARGE", "导入内容超过 2MB 限制", details={"limit": "2MB"})
    default_source = (source or "import").strip()[:32] or "import"
    rows = _parse_import_rows(fmt, content)
    if len(rows) > MAX_IMPORT_ITEMS:
        raise ValidationAppError(
            f"单次最多导入 {MAX_IMPORT_ITEMS} 条",
            details=[{"field": "content", "message": f"共 {len(rows)} 条，超过上限 {MAX_IMPORT_ITEMS}"}],
        )
    total = len(rows)
    created = updated = skipped = failed = 0
    errors: list[dict[str, Any]] = []
    nested = db.begin_nested()
    try:
        for lineno, raw in rows:
            if "__invalid__" in raw:
                failed += 1
                errors.append({"line": lineno, "message": raw["__invalid__"]})
                continue
            try:
                ioc_type = str(raw.get("ioc_type") or "").strip().lower()
                value = raw.get("value")
                if not ioc_type:
                    if fmt == "txt":
                        raise IocValidationError("无法推断 IOC 类型")
                    raise IocValidationError("缺少 ioc_type")
                if not ioc_type in IOC_TYPES:
                    raise IocValidationError(f"不支持的 IOC 类型: {ioc_type}")
                normalized = normalize_ioc(ioc_type, value)
                # validate all optional fields eagerly so errors are attributed to this row
                _clean_threat_level(raw.get("threat_level"))
                _clean_confidence(raw.get("confidence"))
                _clean_tags(raw.get("tags"))
                _clean_tlp(raw.get("tlp"))
                _clean_source(raw.get("source"), default=default_source)
                _clean_time(raw.get("expires_at"), "expires_at")
                _clean_time(raw.get("first_seen"), "first_seen")
                _clean_time(raw.get("last_seen"), "last_seen")
                if raw.get("is_active") not in (None, ""):
                    if not isinstance(raw["is_active"], bool) and str(raw["is_active"]).strip().lower() not in ("true", "false", "1", "0", "yes", "no"):
                        raise IocValidationError("is_active 必须为布尔值")
            except IocValidationError as exc:
                failed += 1
                errors.append({"line": lineno, "message": str(exc)})
                continue
            existing = _find_existing(db, ioc_type, normalized)
            if existing is not None:
                if mode == "skip":
                    skipped += 1
                    continue
                try:
                    if raw.get("source") in (None, ""):
                        raw = {**raw, "source": existing.source or default_source}
                    _apply_row(
                        existing,
                        raw,
                        default_source=default_source,
                        normalized=normalized,
                        ioc_type=ioc_type,
                    )
                    existing.updated_at = utcnow()
                    db.flush()
                    updated += 1
                except IocValidationError as exc:
                    failed += 1
                    errors.append({"line": lineno, "message": str(exc)})
                continue
            try:
                ioc = Ioc()
                _apply_row(
                    ioc,
                    raw,
                    default_source=default_source,
                    normalized=normalized,
                    ioc_type=ioc_type,
                )
                ioc.value = str(value).strip()
                if source_ref and not ioc.source_ref:
                    ioc.source_ref = source_ref[:512]
                ioc.created_by = getattr(user, "id", None)
                db.add(ioc)
                db.flush()
                created += 1
            except IocValidationError as exc:
                failed += 1
                errors.append({"line": lineno, "message": str(exc)})
        result = {
            "total": total,
            "created": created,
            "updated": updated,
            "skipped": skipped,
            "failed": failed,
            "errors": errors,
            "dry_run": bool(dry_run),
            "format": fmt,
            "mode": mode,
        }
        if dry_run:
            nested.rollback()
            return result
        write_audit(
            db,
            request=request,
            user=user,
            action="intel.ioc.import",
            resource_type="ioc",
            resource_id=None,
            detail={
                "format": fmt,
                "mode": mode,
                "total": total,
                "created": created,
                "updated": updated,
                "skipped": skipped,
                "failed": failed,
            },
            actor_type="user" if user is not None else "system",
        )
        nested.commit()
        db.commit()
        return result
    except Exception:
        if nested.is_active:
            nested.rollback()
        raise


# ---------------------------------------------------------------------------
# Export
# ---------------------------------------------------------------------------
def export_iocs(
    db: Session,
    *,
    fmt: str = "csv",
    user: Any = None,
    request: Any = None,
    **filters: Any,
) -> tuple[str, str, str]:
    fmt = (fmt or "csv").strip().lower()
    if fmt not in ("csv", "json"):
        raise ValidationAppError("format 必须为 csv 或 json", details=[{"field": "format", "message": "支持 csv|json"}])
    tag = filters.pop("tag", None)
    stmt = _apply_filters(select(Ioc), **filters).order_by(Ioc.id.asc())
    rows = list(db.scalars(stmt).all())
    if tag:
        rows = [r for r in rows if _tag_of(r, tag)]
    if len(rows) > MAX_EXPORT_ROWS:
        raise ValidationAppError(
            f"导出条数超过上限 {MAX_EXPORT_ROWS}，请缩小筛选范围",
            details=[{"field": "filters", "message": f"共 {len(rows)} 条，超过上限 {MAX_EXPORT_ROWS}"}],
        )
    stamp = utcnow().strftime("%Y%m%d-%H%M%S")
    if fmt == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf, lineterminator="\n")
        writer.writerow(CSV_COLUMNS)
        for ioc in rows:
            writer.writerow(
                [
                    safe_csv_cell(v)
                    for v in (
                        ioc.ioc_type,
                        ioc.value,
                        ioc.threat_type or "",
                        ioc.threat_level or "",
                        "" if ioc.confidence is None else ("%g" % round(float(ioc.confidence), 2)),
                        ioc.description or "",
                        "|".join(str(t) for t in (ioc.tags or [])),
                        to_iso(ioc.expires_at) if ioc.expires_at else "",
                        ioc.source or "",
                    )
                ]
            )
        content = buf.getvalue()
        filename = f"iocs-{stamp}.csv"
        media_type = "text/csv; charset=utf-8"
    else:
        items: list[dict[str, Any]] = []
        for ioc in rows:
            full = ioc_to_dict(ioc)
            items.append({k: full.get(k) for k in JSON_EXPORT_FIELDS})
        content = json.dumps(items, ensure_ascii=False, indent=2)
        filename = f"iocs-{stamp}.json"
        media_type = "application/json; charset=utf-8"
    write_audit(
        db,
        request=request,
        user=user,
        action="intel.ioc.export",
        resource_type="ioc",
        resource_id=None,
        detail={"format": fmt, "count": len(rows)},
        actor_type="user" if user is not None else "system",
    )
    db.commit()
    return content, filename, media_type


# ---------------------------------------------------------------------------
# Stats
# ---------------------------------------------------------------------------
def ioc_stats(db: Session) -> dict[str, Any]:
    now = utcnow()
    total = int(db.scalar(select(func.count()).select_from(Ioc)) or 0)
    # Aggregate in SQL.  The previous implementation loaded every IOC ORM row
    # into Python (tens of thousands on production) on each 30s poll.
    by_type = {
        str(k): int(v or 0)
        for k, v in db.execute(select(Ioc.ioc_type, func.count()).group_by(Ioc.ioc_type)).all()
    }
    by_level = {
        str(k): int(v or 0)
        for k, v in db.execute(select(Ioc.threat_level, func.count()).group_by(Ioc.threat_level)).all()
    }
    by_threat = {
        (k or "unknown"): int(v or 0)
        for k, v in db.execute(select(Ioc.threat_type, func.count()).group_by(Ioc.threat_type)).all()
    }
    hits_total = int(db.scalar(select(func.coalesce(func.sum(Ioc.hit_count), 0))) or 0)
    expired = int(
        db.scalar(
            select(func.count())
            .select_from(Ioc)
            .where(Ioc.expires_at.is_not(None), Ioc.expires_at < now)
        )
        or 0
    )
    active = int(
        db.scalar(
            select(func.count())
            .select_from(Ioc)
            .where(
                Ioc.is_active.is_(True),
                or_(Ioc.expires_at.is_(None), Ioc.expires_at >= now),
            )
        )
        or 0
    )
    top = list(
        db.scalars(
            select(Ioc).order_by(Ioc.hit_count.desc(), Ioc.id.asc()).limit(10)
        ).all()
    )
    by_threat_list = [
        {"threat_type": k, "count": v}
        for k, v in sorted(by_threat.items(), key=lambda kv: (-kv[1], kv[0]))
    ]
    return {
        "total": total,
        "active": active,
        "expired": expired,
        "by_type": by_type,
        "by_level": by_level,
        "by_threat_type": by_threat_list,
        "hits_total": hits_total,
        "top_hit": [
            {
                "id": i.id,
                "ioc_type": i.ioc_type,
                "value": i.value,
                "threat_type": i.threat_type,
                "hit_count": int(i.hit_count or 0),
                "last_hit_at": to_iso(i.last_hit_at) if i.last_hit_at else None,
            }
            for i in top
        ],
        "updated_at": to_iso(now),
    }
