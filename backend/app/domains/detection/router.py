"""Detection domain REST API: engines, IDS rules, AV signatures, app signatures, scanning."""
from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any, Optional

from fastapi import APIRouter, Body, Depends, Query, Request, Response
from sqlalchemy import String, cast, func, or_, select

from app.core import (
    AppError,
    ConflictError,
    NotFoundError,
    PageParams,
    ValidationAppError,
    get_db,
    paginate,
    parse_datetime,
    require_role,
    utcnow,
    write_audit,
    to_iso,
)
from app.domains.signatures.validation import (
    APP_SIGNATURE_FIELDS,
    AV_SIGNATURE_FIELDS,
    IDS_RULE_FIELDS,
    SEVERITIES,
    normalize_app_signature,
    normalize_av_signature,
    normalize_ids_rule,
)
from app.core.schemas import BatchDeleteIn
from app.models.signature import AppSignature, AvSignature, IdsRule

from . import orchestrator, service
from .schemas import EnginePatch, RescanRequest, RuleImportRequest

logger = logging.getLogger("ndr.detection.api")

router = APIRouter(prefix="/detection", tags=["detection"])

MAX_IMPORT_RULES = 2000
_BUILTIN_PATCHABLE = {"enabled", "severity", "confidence"}
_PROTECTED_IDS_KEYS = {"id", "sid", "is_builtin", "source", "version", "created_by", "created_at", "updated_at"}
_PROTECTED_AV_KEYS = {"id", "signature_id", "is_builtin", "source", "version", "created_by", "created_at", "updated_at"}
_PROTECTED_APP_KEYS = {"id", "app_id", "is_builtin", "source", "version", "created_by", "created_at", "updated_at"}
_IDS_SORTABLE = {
    "sid", "name", "category", "severity", "enabled", "action", "protocol", "pattern_type",
    "confidence", "version", "created_at", "updated_at", "cve",
}
_AV_SORTABLE = {
    "signature_id", "name", "malware_family", "severity", "enabled", "match_type",
    "confidence", "version", "created_at", "updated_at",
}
_APP_SORTABLE = {
    "app_id", "name", "category", "protocol", "severity", "enabled",
    "confidence", "version", "created_at", "updated_at",
}


def on_startup(app) -> None:
    """Install built-in signature packages (if needed) and subscribe to capture events."""
    from app.core import SessionLocal
    from app.domains.signatures import package_service

    try:
        with SessionLocal() as db:
            package_service.ensure_builtin_packages(db)
    except Exception:  # noqa: BLE001
        logger.exception("failed to ensure builtin signature packages at startup")
    orchestrator.subscribe_events()


# ---------------------------------------------------------------------------
# serialization helpers
# ---------------------------------------------------------------------------
def _iso(dt: Any) -> Any:
    if dt is None:
        return None
    try:
        return to_iso(dt)
    except Exception:  # noqa: BLE001
        return str(dt)


def rule_to_dict(row: IdsRule) -> dict:
    return {
        "id": row.id,
        "sid": row.sid,
        "name": row.name,
        "description": row.description,
        "category": row.category,
        "severity": row.severity,
        "enabled": bool(row.enabled),
        "action": row.action,
        "protocol": row.protocol,
        "pattern_type": row.pattern_type,
        "pattern": row.pattern,
        "match": row.match if isinstance(row.match, dict) else {},
        "cve": row.cve,
        "mitre_tactic": row.mitre_tactic,
        "mitre_technique": row.mitre_technique,
        "kill_chain_phase": row.kill_chain_phase,
        "alert_type": row.alert_type,
        "confidence": row.confidence,
        "tags": row.tags if isinstance(row.tags, list) else [],
        "references": row.references if isinstance(row.references, list) else [],
        "is_builtin": bool(row.is_builtin),
        "source": row.source,
        "version": row.version,
        "created_by": row.created_by,
        "created_at": _iso(row.created_at),
        "updated_at": _iso(row.updated_at),
    }


def av_to_dict(row: AvSignature) -> dict:
    return {
        "id": row.id,
        "signature_id": row.signature_id,
        "name": row.name,
        "description": row.description,
        "malware_family": row.malware_family,
        "severity": row.severity,
        "enabled": bool(row.enabled),
        "match_type": row.match_type,
        "pattern": row.pattern,
        "pattern_encoding": row.pattern_encoding,
        "offset": row.offset,
        "case_sensitive": bool(row.case_sensitive),
        "min_file_size": row.min_file_size,
        "max_file_size": row.max_file_size,
        "file_types": row.file_types if isinstance(row.file_types, list) else [],
        "alert_type": row.alert_type,
        "confidence": row.confidence,
        "tags": row.tags if isinstance(row.tags, list) else [],
        "is_builtin": bool(row.is_builtin),
        "source": row.source,
        "version": row.version,
        "created_by": row.created_by,
        "created_at": _iso(row.created_at),
        "updated_at": _iso(row.updated_at),
    }


def app_to_dict(row: AppSignature) -> dict:
    return {
        "id": row.id,
        "app_id": row.app_id,
        "name": row.name,
        "description": row.description,
        "category": row.category,
        "protocol": row.protocol,
        "severity": row.severity,
        "enabled": bool(row.enabled),
        "confidence": row.confidence,
        "match": row.match if isinstance(row.match, dict) else {},
        "tags": row.tags if isinstance(row.tags, list) else [],
        "is_builtin": bool(row.is_builtin),
        "source": row.source,
        "version": row.version,
        "created_by": row.created_by,
        "created_at": _iso(row.created_at),
        "updated_at": _iso(row.updated_at),
    }


# ---------------------------------------------------------------------------
# SID / signature_id allocation (persistent, never reused)
# ---------------------------------------------------------------------------
def _state_path() -> Path:
    from app.core import settings

    return Path(settings.data_dir) / "detection_state.json"


def _load_state() -> dict:
    p = _state_path()
    try:
        if p.is_file():
            data = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
    except Exception:  # noqa: BLE001
        logger.warning("failed to read detection state file", exc_info=True)
    return {}


def _save_state(state: dict) -> None:
    p = _state_path()
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")
    except Exception:  # noqa: BLE001
        logger.warning("failed to persist detection state file", exc_info=True)


def _alloc_numeric(db, model, column_name: str, state_key: str) -> str:
    floor = 100000
    column = getattr(model, column_name)
    existing_nums: set[int] = set()
    for val in db.scalars(select(column)).all():
        try:
            n = int(str(val))
        except Exception:  # noqa: BLE001
            continue
        if n >= floor:
            existing_nums.add(n)
    state = _load_state()
    try:
        counter = int(state.get(state_key, floor))
    except Exception:  # noqa: BLE001
        counter = floor
    nxt = max([floor, counter, max(existing_nums) if existing_nums else floor]) + 1
    while nxt in existing_nums:
        nxt += 1
    state[state_key] = nxt
    _save_state(state)
    return str(nxt)


def _note_explicit_sid(sid: str, state_key: str) -> None:
    try:
        n = int(str(sid))
    except Exception:  # noqa: BLE001
        return
    if n < 100000:
        return
    state = _load_state()
    try:
        counter = int(state.get(state_key, 100000))
    except Exception:  # noqa: BLE001
        counter = 100000
    if n > counter:
        state[state_key] = n
        _save_state(state)


# ---------------------------------------------------------------------------
# engines
# ---------------------------------------------------------------------------
@router.get("/engines")
def list_engines(db=Depends(get_db), _user=Depends(require_role("viewer"))) -> dict:
    return {"items": service.list_engines(db)}


@router.get("/engines/{name}")
def get_engine(name: str, db=Depends(get_db), _user=Depends(require_role("viewer"))) -> dict:
    return service.get_engine(db, name)


@router.patch("/engines/{name}")
def patch_engine(
    name: str,
    payload: EnginePatch,
    request: Request,
    db=Depends(get_db),
    user=Depends(require_role("analyst")),
) -> dict:
    item = service.set_engine_enabled(db, name, payload.enabled, user=user)
    write_audit(
        db,
        request=request,
        user=user,
        action="detection.engine.update",
        resource_type="detection_engine",
        resource_id=name,
        detail={"enabled": bool(payload.enabled)},
    )
    db.commit()
    return item


# ---------------------------------------------------------------------------
# summary
# ---------------------------------------------------------------------------
@router.get("/summary")
def get_summary(db=Depends(get_db), _user=Depends(require_role("viewer"))) -> dict:
    return service.summary(db)


# ---------------------------------------------------------------------------
# IDS rules
# ---------------------------------------------------------------------------
def _ids_conditions(
    *,
    enabled: Optional[bool],
    category: Optional[str],
    severity: Optional[str],
    protocol: Optional[str],
    pattern_type: Optional[str],
    is_builtin: Optional[bool],
    source: Optional[str],
    action: Optional[str],
    q: Optional[str],
) -> list:
    conds = []
    if enabled is not None:
        conds.append(IdsRule.enabled == bool(enabled))
    if category:
        conds.append(IdsRule.category == category.strip().lower())
    if severity:
        conds.append(IdsRule.severity == severity.strip().lower())
    if protocol:
        conds.append(IdsRule.protocol == protocol.strip().lower())
    if pattern_type:
        conds.append(IdsRule.pattern_type == pattern_type.strip().lower())
    if is_builtin is not None:
        conds.append(IdsRule.is_builtin == bool(is_builtin))
    if source:
        conds.append(IdsRule.source == source.strip().lower())
    if action:
        conds.append(IdsRule.action == action.strip().lower())
    if q and q.strip():
        pat = "%" + q.strip() + "%"
        conds.append(
            or_(
                IdsRule.sid.ilike(pat),
                IdsRule.name.ilike(pat),
                IdsRule.pattern.ilike(pat),
                IdsRule.cve.ilike(pat),
            )
        )
    return conds


def _apply_sort(stmt, model, sort: Optional[str], allowed: set, default: list):
    raw = (sort or "").strip()
    if raw:
        desc = raw.startswith("-")
        field = raw[1:] if raw.startswith(("-", "+")) else raw
        if field in allowed:
            col = getattr(model, field)
            return stmt.order_by(col.desc() if desc else col.asc(), model.id.asc())
    return stmt.order_by(*[getattr(model, f).asc() for f in default], model.id.asc())


@router.get("/ids-rules")
def list_ids_rules(
    enabled: Optional[bool] = Query(None),
    category: Optional[str] = Query(None),
    severity: Optional[str] = Query(None),
    protocol: Optional[str] = Query(None),
    pattern_type: Optional[str] = Query(None),
    is_builtin: Optional[bool] = Query(None),
    source: Optional[str] = Query(None),
    action: Optional[str] = Query(None),
    q: Optional[str] = Query(None),
    sort: str = Query("sid"),
    params: PageParams = Depends(),
    db=Depends(get_db),
    _user=Depends(require_role("viewer")),
) -> dict:
    conds = _ids_conditions(
        enabled=enabled, category=category, severity=severity, protocol=protocol,
        pattern_type=pattern_type, is_builtin=is_builtin, source=source, action=action, q=q,
    )
    stmt = select(IdsRule)
    if conds:
        stmt = stmt.where(*conds)
    stmt = _apply_sort(stmt, IdsRule, sort, _IDS_SORTABLE, ["sid"])
    return paginate(db, stmt, params, schema=rule_to_dict)


@router.post("/ids-rules", status_code=201)
def create_ids_rule(
    request: Request,
    payload: dict = Body(...),
    db=Depends(get_db),
    user=Depends(require_role("analyst")),
) -> dict:
    if not isinstance(payload, dict):
        raise ValidationAppError("请求体必须是 JSON 对象")
    if payload.get("sid") not in (None, ""):
        raise ValidationAppError("sid 由系统自动分配", details=[{"field": "sid", "message": "创建规则时不允许指定 sid"}])
    data = {k: v for k, v in payload.items() if k != "sid"}
    norm = normalize_ids_rule(data)
    sid = _alloc_numeric(db, IdsRule, "sid", "ids_sid")
    row = IdsRule(sid=sid, **norm, is_builtin=False, source="custom", version=1, created_by=user.id)
    db.add(row)
    db.flush()
    write_audit(
        db, request=request, user=user, action="detection.ids_rule.create",
        resource_type="ids_rule", resource_id=sid, detail={"sid": sid, "name": row.name},
    )
    db.commit()
    db.refresh(row)
    return rule_to_dict(row)


@router.post("/ids-rules/import")
def import_ids_rules(
    request: Request,
    payload: RuleImportRequest,
    db=Depends(get_db),
    user=Depends(require_role("analyst")),
) -> dict:
    rules = payload.rules
    total = len(rules)
    if total > MAX_IMPORT_RULES:
        raise ValidationAppError(
            "单次导入规则数量不能超过 " + str(MAX_IMPORT_RULES),
            details=[{"field": "rules", "message": "最多 " + str(MAX_IMPORT_RULES) + " 条"}],
        )
    created = updated = skipped = failed = 0
    errors: list[dict] = []
    dry_run = bool(payload.dry_run)
    mode = payload.mode or "skip"
    for index, raw in enumerate(rules):
        try:
            if not isinstance(raw, dict):
                raise ValidationAppError("规则必须是 JSON 对象", details=[{"field": "rule", "message": "必须为对象"}])
            has_sid = raw.get("sid") not in (None, "")
            norm = normalize_ids_rule(raw)
            sid = norm.pop("sid", None)
            existing = None
            if has_sid and sid:
                existing = db.scalar(select(IdsRule).where(IdsRule.sid == sid))
                if existing is None:
                    _note_explicit_sid(sid, "ids_sid")
            if existing is not None:
                if existing.is_builtin:
                    raise ValidationAppError(
                        "内置规则不允许通过导入覆盖",
                        details=[{"field": "sid", "message": "内置规则不可覆盖"}],
                    )
                if mode == "skip":
                    skipped += 1
                    continue
                changed = any(norm[f] != getattr(existing, f) for f in IDS_RULE_FIELDS)
                if not dry_run:
                    for f in IDS_RULE_FIELDS:
                        setattr(existing, f, norm[f])
                    if changed:
                        existing.version = int(existing.version or 1) + 1
                updated += 1
            else:
                if not dry_run:
                    if not sid:
                        sid = _alloc_numeric(db, IdsRule, "sid", "ids_sid")
                    row = IdsRule(sid=sid, **norm, is_builtin=False, source="custom", version=1, created_by=user.id)
                    db.add(row)
                    db.flush()
                created += 1
        except AppError as exc:
            failed += 1
            err: dict[str, Any] = {"index": index, "message": exc.message}
            if exc.details and isinstance(exc.details, list) and exc.details and isinstance(exc.details[0], dict):
                d0 = exc.details[0]
                if d0.get("field"):
                    err["field"] = d0.get("field")
                if d0.get("message"):
                    err["message"] = d0.get("message")
            errors.append(err)
        except Exception as exc:  # noqa: BLE001
            failed += 1
            errors.append({"index": index, "message": str(exc)[:300]})
    if not dry_run:
        write_audit(
            db, request=request, user=user, action="detection.ids_rule.import",
            resource_type="ids_rule", resource_id=None,
            detail={"total": total, "created": created, "updated": updated, "skipped": skipped, "failed": failed, "mode": mode},
        )
        db.commit()
    return {
        "total": total,
        "created": created,
        "updated": updated,
        "skipped": skipped,
        "failed": failed,
        "errors": errors,
        "dry_run": dry_run,
    }


@router.get("/ids-rules/export")
def export_ids_rules(
    enabled: Optional[bool] = Query(None),
    category: Optional[str] = Query(None),
    severity: Optional[str] = Query(None),
    protocol: Optional[str] = Query(None),
    pattern_type: Optional[str] = Query(None),
    is_builtin: Optional[bool] = Query(None),
    source: Optional[str] = Query(None),
    action: Optional[str] = Query(None),
    q: Optional[str] = Query(None),
    sort: str = Query("sid"),
    fmt: str = Query("json", alias="format"),
    db=Depends(get_db),
    _user=Depends(require_role("viewer")),
) -> dict:
    if (fmt or "json").lower() != "json":
        raise ValidationAppError("仅支持 json 格式导出", details=[{"field": "format", "message": "仅支持 json"}])
    conds = _ids_conditions(
        enabled=enabled, category=category, severity=severity, protocol=protocol,
        pattern_type=pattern_type, is_builtin=is_builtin, source=source, action=action, q=q,
    )
    stmt = select(IdsRule)
    if conds:
        stmt = stmt.where(*conds)
    stmt = _apply_sort(stmt, IdsRule, sort, _IDS_SORTABLE, ["sid"])
    rows = db.scalars(stmt).all()
    return {"items": [rule_to_dict(r) for r in rows], "total": len(rows)}


@router.get("/ids-rules/{rule_id}")
def get_ids_rule(rule_id: int, db=Depends(get_db), _user=Depends(require_role("viewer"))) -> dict:
    row = db.get(IdsRule, rule_id)
    if row is None:
        raise NotFoundError("规则不存在", details={"rule_id": rule_id})
    return rule_to_dict(row)


def _validate_builtin_patch(body: dict) -> dict:
    out: dict[str, Any] = {}
    if "enabled" in body:
        if not isinstance(body["enabled"], bool):
            raise ValidationAppError("enabled 必须是布尔值", details=[{"field": "enabled", "message": "必须为布尔值"}])
        out["enabled"] = body["enabled"]
    if "severity" in body:
        sev = body["severity"]
        if not isinstance(sev, str) or sev.strip().lower() not in SEVERITIES:
            raise ValidationAppError("severity 不合法", details=[{"field": "severity", "message": "必须是 " + "/".join(SEVERITIES) + " 之一"}])
        out["severity"] = sev.strip().lower()
    if "confidence" in body:
        conf = body["confidence"]
        if isinstance(conf, bool) or not isinstance(conf, (int, float)):
            raise ValidationAppError("confidence 必须是数值", details=[{"field": "confidence", "message": "必须为 0-100 的数值"}])
        if conf < 0 or conf > 100:
            raise ValidationAppError("confidence 必须在 0-100 之间", details=[{"field": "confidence", "message": "范围 0-100"}])
        out["confidence"] = float(conf)
    return out


def _builtin_immutable_error(extra: list[str], kind: str) -> ConflictError:
    return ConflictError(
        "内置" + kind + "仅允许修改 enabled/severity/confidence，请克隆为自定义" + kind + "后再修改",
        details={"reason": "builtin_immutable", "fields": sorted(extra)},
    )


@router.patch("/ids-rules/{rule_id}")
def update_ids_rule(
    rule_id: int,
    request: Request,
    payload: dict = Body(...),
    db=Depends(get_db),
    user=Depends(require_role("analyst")),
) -> dict:
    if not isinstance(payload, dict):
        raise ValidationAppError("请求体必须是 JSON 对象")
    row = db.get(IdsRule, rule_id)
    if row is None:
        raise NotFoundError("规则不存在", details={"rule_id": rule_id})
    body = dict(payload)
    changed_fields: list[str] = []
    if row.is_builtin:
        extra = set(body.keys()) - _BUILTIN_PATCHABLE
        if extra:
            raise _builtin_immutable_error(sorted(extra), "规则")
        vals = _validate_builtin_patch(body)
        for k, v in vals.items():
            if getattr(row, k) != v:
                setattr(row, k, v)
                changed_fields.append(k)
    else:
        protected = set(body.keys()) & _PROTECTED_IDS_KEYS
        if protected:
            raise ValidationAppError(
                "以下字段不允许修改: " + ", ".join(sorted(protected)),
                details=[{"field": k, "message": "字段不允许修改"} for k in sorted(protected)],
            )
        unknown = set(body.keys()) - set(IDS_RULE_FIELDS)
        if unknown:
            raise ValidationAppError(
                "未知字段: " + ", ".join(sorted(unknown)),
                details=[{"field": k, "message": "未知字段"} for k in sorted(unknown)],
            )
        merged = {f: getattr(row, f) for f in IDS_RULE_FIELDS}
        merged.update({k: v for k, v in body.items() if k in IDS_RULE_FIELDS})
        norm = normalize_ids_rule(merged)
        content_changed = False
        for f in IDS_RULE_FIELDS:
            if norm[f] != getattr(row, f):
                setattr(row, f, norm[f])
                changed_fields.append(f)
                if f not in ("enabled", "severity", "confidence"):
                    content_changed = True
        if content_changed:
            row.version = int(row.version or 1) + 1
    write_audit(
        db, request=request, user=user, action="detection.ids_rule.update",
        resource_type="ids_rule", resource_id=row.sid,
        detail={"sid": row.sid, "changed": changed_fields},
    )
    db.commit()
    db.refresh(row)
    return rule_to_dict(row)


@router.delete("/ids-rules/{rule_id}", status_code=204)
def delete_ids_rule(
    rule_id: int,
    request: Request,
    db=Depends(get_db),
    user=Depends(require_role("analyst")),
) -> Response:
    row = db.get(IdsRule, rule_id)
    if row is None:
        raise NotFoundError("规则不存在", details={"rule_id": rule_id})
    if row.is_builtin:
        raise ConflictError("内置规则不允许删除", details={"reason": "builtin_immutable"})
    sid = row.sid
    db.delete(row)
    write_audit(
        db, request=request, user=user, action="detection.ids_rule.delete",
        resource_type="ids_rule", resource_id=sid, detail={"sid": sid},
    )
    db.commit()
    return Response(status_code=204)


@router.post("/ids-rules/batch-delete", summary="批量删除 IDS 规则（内置规则跳过）")
def batch_delete_ids_rules(
    payload: BatchDeleteIn,
    request: Request,
    db=Depends(get_db),
    user=Depends(require_role("analyst")),
) -> dict[str, Any]:
    ids = list(payload.ids)
    found = {r.id: r for r in db.scalars(select(IdsRule).where(IdsRule.id.in_(ids))).all()}
    deleted_ids: list[int] = []
    missing_ids: list[int] = []
    skipped: list[dict[str, Any]] = []
    for rule_id in ids:
        row = found.get(rule_id)
        if row is None:
            missing_ids.append(rule_id)
            continue
        if row.is_builtin:
            skipped.append({"id": rule_id, "reason": "builtin_immutable"})
            continue
        sid = row.sid
        db.delete(row)
        write_audit(
            db, request=request, user=user, action="detection.ids_rule.delete",
            resource_type="ids_rule", resource_id=sid, detail={"sid": sid, "batch": True},
        )
        deleted_ids.append(rule_id)
    write_audit(
        db, request=request, user=user, action="detection.ids_rule.batch_delete",
        resource_type="ids_rule", resource_id=None,
        detail={"deleted": len(deleted_ids), "deleted_ids": deleted_ids[:100], "missing_ids": missing_ids[:100], "skipped": len(skipped)},
    )
    db.commit()
    return {"deleted": len(deleted_ids), "deleted_ids": deleted_ids, "missing_ids": missing_ids, "skipped": skipped}


# ---------------------------------------------------------------------------
# AV signatures
# ---------------------------------------------------------------------------
def _av_conditions(
    *,
    enabled: Optional[bool],
    match_type: Optional[str],
    malware_family: Optional[str],
    is_builtin: Optional[bool],
    source: Optional[str],
    q: Optional[str],
) -> list:
    conds = []
    if enabled is not None:
        conds.append(AvSignature.enabled == bool(enabled))
    if match_type:
        conds.append(AvSignature.match_type == match_type.strip().lower())
    if malware_family:
        conds.append(AvSignature.malware_family == malware_family.strip())
    if is_builtin is not None:
        conds.append(AvSignature.is_builtin == bool(is_builtin))
    if source:
        conds.append(AvSignature.source == source.strip().lower())
    if q and q.strip():
        pat = "%" + q.strip() + "%"
        conds.append(
            or_(
                AvSignature.signature_id.ilike(pat),
                AvSignature.name.ilike(pat),
                AvSignature.pattern.ilike(pat),
                AvSignature.malware_family.ilike(pat),
            )
        )
    return conds


@router.get("/av-signatures")
def list_av_signatures(
    enabled: Optional[bool] = Query(None),
    match_type: Optional[str] = Query(None),
    malware_family: Optional[str] = Query(None),
    is_builtin: Optional[bool] = Query(None),
    source: Optional[str] = Query(None),
    q: Optional[str] = Query(None),
    sort: str = Query("signature_id"),
    params: PageParams = Depends(),
    db=Depends(get_db),
    _user=Depends(require_role("viewer")),
) -> dict:
    conds = _av_conditions(
        enabled=enabled, match_type=match_type, malware_family=malware_family,
        is_builtin=is_builtin, source=source, q=q,
    )
    stmt = select(AvSignature)
    if conds:
        stmt = stmt.where(*conds)
    stmt = _apply_sort(stmt, AvSignature, sort, _AV_SORTABLE, ["signature_id"])
    return paginate(db, stmt, params, schema=av_to_dict)


@router.post("/av-signatures", status_code=201)
def create_av_signature(
    request: Request,
    payload: dict = Body(...),
    db=Depends(get_db),
    user=Depends(require_role("analyst")),
) -> dict:
    if not isinstance(payload, dict):
        raise ValidationAppError("请求体必须是 JSON 对象")
    if payload.get("signature_id") not in (None, ""):
        raise ValidationAppError(
            "signature_id 由系统自动分配",
            details=[{"field": "signature_id", "message": "创建特征时不允许指定 signature_id"}],
        )
    data = {k: v for k, v in payload.items() if k != "signature_id"}
    norm = normalize_av_signature(data)
    sid = _alloc_numeric(db, AvSignature, "signature_id", "av_signature_id")
    row = AvSignature(signature_id=sid, **norm, is_builtin=False, source="custom", version=1, created_by=user.id)
    db.add(row)
    db.flush()
    write_audit(
        db, request=request, user=user, action="detection.av_signature.create",
        resource_type="av_signature", resource_id=sid, detail={"signature_id": sid, "name": row.name},
    )
    db.commit()
    db.refresh(row)
    return av_to_dict(row)


@router.post("/av-signatures/import")
def import_av_signatures(
    request: Request,
    payload: RuleImportRequest,
    db=Depends(get_db),
    user=Depends(require_role("analyst")),
) -> dict:
    rules = payload.rules
    total = len(rules)
    if total > MAX_IMPORT_RULES:
        raise ValidationAppError(
            "单次导入特征数量不能超过 " + str(MAX_IMPORT_RULES),
            details=[{"field": "rules", "message": "最多 " + str(MAX_IMPORT_RULES) + " 条"}],
        )
    created = updated = skipped = failed = 0
    errors: list[dict] = []
    dry_run = bool(payload.dry_run)
    mode = payload.mode or "skip"
    for index, raw in enumerate(rules):
        try:
            if not isinstance(raw, dict):
                raise ValidationAppError("特征必须是 JSON 对象", details=[{"field": "rule", "message": "必须为对象"}])
            has_sid = raw.get("signature_id") not in (None, "")
            norm = normalize_av_signature(raw)
            sid = norm.pop("signature_id", None)
            existing = None
            if has_sid and sid:
                existing = db.scalar(select(AvSignature).where(AvSignature.signature_id == sid))
                if existing is None:
                    _note_explicit_sid(sid, "av_signature_id")
            if existing is not None:
                if existing.is_builtin:
                    raise ValidationAppError(
                        "内置特征不允许通过导入覆盖",
                        details=[{"field": "signature_id", "message": "内置特征不可覆盖"}],
                    )
                if mode == "skip":
                    skipped += 1
                    continue
                changed = any(norm[f] != getattr(existing, f) for f in AV_SIGNATURE_FIELDS)
                if not dry_run:
                    for f in AV_SIGNATURE_FIELDS:
                        setattr(existing, f, norm[f])
                    if changed:
                        existing.version = int(existing.version or 1) + 1
                updated += 1
            else:
                if not dry_run:
                    if not sid:
                        sid = _alloc_numeric(db, AvSignature, "signature_id", "av_signature_id")
                    row = AvSignature(signature_id=sid, **norm, is_builtin=False, source="custom", version=1, created_by=user.id)
                    db.add(row)
                    db.flush()
                created += 1
        except AppError as exc:
            failed += 1
            err: dict[str, Any] = {"index": index, "message": exc.message}
            if exc.details and isinstance(exc.details, list) and exc.details and isinstance(exc.details[0], dict):
                d0 = exc.details[0]
                if d0.get("field"):
                    err["field"] = d0.get("field")
                if d0.get("message"):
                    err["message"] = d0.get("message")
            errors.append(err)
        except Exception as exc:  # noqa: BLE001
            failed += 1
            errors.append({"index": index, "message": str(exc)[:300]})
    if not dry_run:
        write_audit(
            db, request=request, user=user, action="detection.av_signature.import",
            resource_type="av_signature", resource_id=None,
            detail={"total": total, "created": created, "updated": updated, "skipped": skipped, "failed": failed, "mode": mode},
        )
        db.commit()
    return {
        "total": total,
        "created": created,
        "updated": updated,
        "skipped": skipped,
        "failed": failed,
        "errors": errors,
        "dry_run": dry_run,
    }


@router.get("/av-signatures/export")
def export_av_signatures(
    enabled: Optional[bool] = Query(None),
    match_type: Optional[str] = Query(None),
    malware_family: Optional[str] = Query(None),
    is_builtin: Optional[bool] = Query(None),
    source: Optional[str] = Query(None),
    q: Optional[str] = Query(None),
    sort: str = Query("signature_id"),
    fmt: str = Query("json", alias="format"),
    db=Depends(get_db),
    _user=Depends(require_role("viewer")),
) -> dict:
    if (fmt or "json").lower() != "json":
        raise ValidationAppError("仅支持 json 格式导出", details=[{"field": "format", "message": "仅支持 json"}])
    conds = _av_conditions(
        enabled=enabled, match_type=match_type, malware_family=malware_family,
        is_builtin=is_builtin, source=source, q=q,
    )
    stmt = select(AvSignature)
    if conds:
        stmt = stmt.where(*conds)
    stmt = _apply_sort(stmt, AvSignature, sort, _AV_SORTABLE, ["signature_id"])
    rows = db.scalars(stmt).all()
    return {"items": [av_to_dict(r) for r in rows], "total": len(rows)}


@router.get("/av-signatures/{sig_id}")
def get_av_signature(sig_id: int, db=Depends(get_db), _user=Depends(require_role("viewer"))) -> dict:
    row = db.get(AvSignature, sig_id)
    if row is None:
        raise NotFoundError("特征不存在", details={"signature_pk": sig_id})
    return av_to_dict(row)


@router.patch("/av-signatures/{sig_id}")
def update_av_signature(
    sig_id: int,
    request: Request,
    payload: dict = Body(...),
    db=Depends(get_db),
    user=Depends(require_role("analyst")),
) -> dict:
    if not isinstance(payload, dict):
        raise ValidationAppError("请求体必须是 JSON 对象")
    row = db.get(AvSignature, sig_id)
    if row is None:
        raise NotFoundError("特征不存在", details={"signature_pk": sig_id})
    body = dict(payload)
    changed_fields: list[str] = []
    if row.is_builtin:
        extra = set(body.keys()) - _BUILTIN_PATCHABLE
        if extra:
            raise _builtin_immutable_error(sorted(extra), "特征")
        vals = _validate_builtin_patch(body)
        for k, v in vals.items():
            if getattr(row, k) != v:
                setattr(row, k, v)
                changed_fields.append(k)
    else:
        protected = set(body.keys()) & _PROTECTED_AV_KEYS
        if protected:
            raise ValidationAppError(
                "以下字段不允许修改: " + ", ".join(sorted(protected)),
                details=[{"field": k, "message": "字段不允许修改"} for k in sorted(protected)],
            )
        unknown = set(body.keys()) - set(AV_SIGNATURE_FIELDS)
        if unknown:
            raise ValidationAppError(
                "未知字段: " + ", ".join(sorted(unknown)),
                details=[{"field": k, "message": "未知字段"} for k in sorted(unknown)],
            )
        merged = {f: getattr(row, f) for f in AV_SIGNATURE_FIELDS}
        merged.update({k: v for k, v in body.items() if k in AV_SIGNATURE_FIELDS})
        norm = normalize_av_signature(merged)
        content_changed = False
        for f in AV_SIGNATURE_FIELDS:
            if norm[f] != getattr(row, f):
                setattr(row, f, norm[f])
                changed_fields.append(f)
                if f not in ("enabled", "severity", "confidence"):
                    content_changed = True
        if content_changed:
            row.version = int(row.version or 1) + 1
    write_audit(
        db, request=request, user=user, action="detection.av_signature.update",
        resource_type="av_signature", resource_id=row.signature_id,
        detail={"signature_id": row.signature_id, "changed": changed_fields},
    )
    db.commit()
    db.refresh(row)
    return av_to_dict(row)


@router.delete("/av-signatures/{sig_id}", status_code=204)
def delete_av_signature(
    sig_id: int,
    request: Request,
    db=Depends(get_db),
    user=Depends(require_role("analyst")),
) -> Response:
    row = db.get(AvSignature, sig_id)
    if row is None:
        raise NotFoundError("特征不存在", details={"signature_pk": sig_id})
    if row.is_builtin:
        raise ConflictError("内置特征不允许删除", details={"reason": "builtin_immutable"})
    sid = row.signature_id
    db.delete(row)
    write_audit(
        db, request=request, user=user, action="detection.av_signature.delete",
        resource_type="av_signature", resource_id=sid, detail={"signature_id": sid},
    )
    db.commit()
    return Response(status_code=204)


@router.post("/av-signatures/batch-delete", summary="批量删除 AV 特征（内置特征跳过）")
def batch_delete_av_signatures(
    payload: BatchDeleteIn,
    request: Request,
    db=Depends(get_db),
    user=Depends(require_role("analyst")),
) -> dict[str, Any]:
    ids = list(payload.ids)
    found = {r.id: r for r in db.scalars(select(AvSignature).where(AvSignature.id.in_(ids))).all()}
    deleted_ids: list[int] = []
    missing_ids: list[int] = []
    skipped: list[dict[str, Any]] = []
    for sig_id in ids:
        row = found.get(sig_id)
        if row is None:
            missing_ids.append(sig_id)
            continue
        if row.is_builtin:
            skipped.append({"id": sig_id, "reason": "builtin_immutable"})
            continue
        sid = row.signature_id
        db.delete(row)
        write_audit(
            db, request=request, user=user, action="detection.av_signature.delete",
            resource_type="av_signature", resource_id=sid, detail={"signature_id": sid, "batch": True},
        )
        deleted_ids.append(sig_id)
    write_audit(
        db, request=request, user=user, action="detection.av_signature.batch_delete",
        resource_type="av_signature", resource_id=None,
        detail={"deleted": len(deleted_ids), "deleted_ids": deleted_ids[:100], "missing_ids": missing_ids[:100], "skipped": len(skipped)},
    )
    db.commit()
    return {"deleted": len(deleted_ids), "deleted_ids": deleted_ids, "missing_ids": missing_ids, "skipped": skipped}


# ---------------------------------------------------------------------------
# App signatures (application fingerprints)
# ---------------------------------------------------------------------------
def _app_conditions(
    *,
    enabled: Optional[bool],
    protocol: Optional[str],
    category: Optional[str],
    severity: Optional[str],
    is_builtin: Optional[bool],
    source: Optional[str],
    q: Optional[str],
) -> list:
    conds = []
    if enabled is not None:
        conds.append(AppSignature.enabled == bool(enabled))
    if protocol:
        conds.append(AppSignature.protocol == protocol.strip().lower())
    if category:
        conds.append(AppSignature.category == category.strip().lower())
    if severity:
        conds.append(AppSignature.severity == severity.strip().lower())
    if is_builtin is not None:
        conds.append(AppSignature.is_builtin == bool(is_builtin))
    if source:
        conds.append(AppSignature.source == source.strip().lower())
    if q and q.strip():
        pat = "%" + q.strip() + "%"
        conds.append(
            or_(
                AppSignature.app_id.ilike(pat),
                AppSignature.name.ilike(pat),
                AppSignature.description.ilike(pat),
                AppSignature.category.ilike(pat),
                AppSignature.protocol.ilike(pat),
                cast(AppSignature.match, String).ilike(pat),
            )
        )
    return conds


@router.get("/app-signatures")
def list_app_signatures(
    enabled: Optional[bool] = Query(None),
    protocol: Optional[str] = Query(None),
    category: Optional[str] = Query(None),
    severity: Optional[str] = Query(None),
    is_builtin: Optional[bool] = Query(None),
    source: Optional[str] = Query(None),
    q: Optional[str] = Query(None),
    sort: str = Query("app_id"),
    params: PageParams = Depends(),
    db=Depends(get_db),
    _user=Depends(require_role("viewer")),
) -> dict:
    conds = _app_conditions(
        enabled=enabled, protocol=protocol, category=category, severity=severity,
        is_builtin=is_builtin, source=source, q=q,
    )
    stmt = select(AppSignature)
    if conds:
        stmt = stmt.where(*conds)
    stmt = _apply_sort(stmt, AppSignature, sort, _APP_SORTABLE, ["app_id"])
    return paginate(db, stmt, params, schema=app_to_dict)


@router.post("/app-signatures", status_code=201)
def create_app_signature(
    request: Request,
    payload: dict = Body(...),
    db=Depends(get_db),
    user=Depends(require_role("analyst")),
) -> dict:
    if not isinstance(payload, dict):
        raise ValidationAppError("请求体必须是 JSON 对象")
    blocked = sorted(set(payload.keys()) & (_PROTECTED_APP_KEYS - {"app_id"}))
    if blocked:
        raise ValidationAppError(
            "以下系统字段不允许指定: " + ", ".join(blocked),
            details=[{"field": k, "message": "系统字段由服务端管理"} for k in blocked],
        )
    unknown = sorted(set(payload.keys()) - set(APP_SIGNATURE_FIELDS) - {"app_id"})
    if unknown:
        raise ValidationAppError(
            "未知字段: " + ", ".join(unknown),
            details=[{"field": k, "message": "未知字段"} for k in unknown],
        )
    norm = normalize_app_signature(payload)
    app_id = norm.pop("app_id", None)
    if app_id:
        exists = db.scalar(select(AppSignature.id).where(AppSignature.app_id == app_id))
        if exists is not None:
            raise ConflictError(
                "应用特征 ID 已存在: " + app_id,
                details={"reason": "app_id_exists", "app_id": app_id},
            )
    else:
        app_id = "app-" + _alloc_numeric(db, AppSignature, "app_id", "app_signature_id")
    row = AppSignature(app_id=app_id, **norm, is_builtin=False, source="custom", version=1, created_by=user.id)
    db.add(row)
    db.flush()
    write_audit(
        db, request=request, user=user, action="detection.app_signature.create",
        resource_type="app_signature", resource_id=app_id, detail={"app_id": app_id, "name": row.name},
    )
    db.commit()
    db.refresh(row)
    return app_to_dict(row)


@router.post("/app-signatures/import")
def import_app_signatures(
    request: Request,
    payload: RuleImportRequest,
    db=Depends(get_db),
    user=Depends(require_role("analyst")),
) -> dict:
    rules = payload.rules
    total = len(rules)
    if total > MAX_IMPORT_RULES:
        raise ValidationAppError(
            "单次导入特征数量不能超过 " + str(MAX_IMPORT_RULES),
            details=[{"field": "rules", "message": "最多 " + str(MAX_IMPORT_RULES) + " 条"}],
        )
    created = updated = skipped = failed = 0
    errors: list[dict] = []
    dry_run = bool(payload.dry_run)
    mode = payload.mode or "skip"
    for index, raw in enumerate(rules):
        try:
            if not isinstance(raw, dict):
                raise ValidationAppError("特征必须是 JSON 对象", details=[{"field": "rule", "message": "必须为对象"}])
            norm = normalize_app_signature(raw)
            app_id = norm.pop("app_id", None)
            existing = None
            if app_id:
                existing = db.scalar(select(AppSignature).where(AppSignature.app_id == app_id))
            if existing is not None:
                if existing.is_builtin:
                    raise ValidationAppError(
                        "内置特征不允许通过导入覆盖",
                        details=[{"field": "app_id", "message": "内置特征不可覆盖"}],
                    )
                if mode == "skip":
                    skipped += 1
                    continue
                changed = any(norm[f] != getattr(existing, f) for f in APP_SIGNATURE_FIELDS)
                if not dry_run:
                    for f in APP_SIGNATURE_FIELDS:
                        setattr(existing, f, norm[f])
                    if changed:
                        existing.version = int(existing.version or 1) + 1
                updated += 1
            else:
                if not dry_run:
                    if not app_id:
                        app_id = "app-" + _alloc_numeric(db, AppSignature, "app_id", "app_signature_id")
                    row = AppSignature(app_id=app_id, **norm, is_builtin=False, source="custom", version=1, created_by=user.id)
                    db.add(row)
                    db.flush()
                created += 1
        except AppError as exc:
            failed += 1
            err: dict[str, Any] = {"index": index, "message": exc.message}
            if exc.details and isinstance(exc.details, list) and exc.details and isinstance(exc.details[0], dict):
                d0 = exc.details[0]
                if d0.get("field"):
                    err["field"] = d0.get("field")
                if d0.get("message"):
                    err["message"] = d0.get("message")
            errors.append(err)
        except Exception as exc:  # noqa: BLE001
            failed += 1
            errors.append({"index": index, "message": str(exc)[:300]})
    if not dry_run:
        write_audit(
            db, request=request, user=user, action="detection.app_signature.import",
            resource_type="app_signature", resource_id=None,
            detail={"total": total, "created": created, "updated": updated, "skipped": skipped, "failed": failed, "mode": mode},
        )
        db.commit()
    return {
        "total": total,
        "created": created,
        "updated": updated,
        "skipped": skipped,
        "failed": failed,
        "errors": errors,
        "dry_run": dry_run,
    }


@router.get("/app-signatures/export")
def export_app_signatures(
    enabled: Optional[bool] = Query(None),
    protocol: Optional[str] = Query(None),
    category: Optional[str] = Query(None),
    severity: Optional[str] = Query(None),
    is_builtin: Optional[bool] = Query(None),
    source: Optional[str] = Query(None),
    q: Optional[str] = Query(None),
    sort: str = Query("app_id"),
    fmt: str = Query("json", alias="format"),
    db=Depends(get_db),
    _user=Depends(require_role("viewer")),
) -> dict:
    if (fmt or "json").lower() != "json":
        raise ValidationAppError("仅支持 json 格式导出", details=[{"field": "format", "message": "仅支持 json"}])
    conds = _app_conditions(
        enabled=enabled, protocol=protocol, category=category, severity=severity,
        is_builtin=is_builtin, source=source, q=q,
    )
    stmt = select(AppSignature)
    if conds:
        stmt = stmt.where(*conds)
    stmt = _apply_sort(stmt, AppSignature, sort, _APP_SORTABLE, ["app_id"])
    rows = db.scalars(stmt).all()
    return {"items": [app_to_dict(r) for r in rows], "total": len(rows)}


@router.get("/app-signatures/{sig_id}")
def get_app_signature(sig_id: int, db=Depends(get_db), _user=Depends(require_role("viewer"))) -> dict:
    row = db.get(AppSignature, sig_id)
    if row is None:
        raise NotFoundError("应用特征不存在", details={"app_signature_pk": sig_id})
    return app_to_dict(row)


@router.patch("/app-signatures/{sig_id}")
def update_app_signature(
    sig_id: int,
    request: Request,
    payload: dict = Body(...),
    db=Depends(get_db),
    user=Depends(require_role("analyst")),
) -> dict:
    if not isinstance(payload, dict):
        raise ValidationAppError("请求体必须是 JSON 对象")
    row = db.get(AppSignature, sig_id)
    if row is None:
        raise NotFoundError("应用特征不存在", details={"app_signature_pk": sig_id})
    body = dict(payload)
    changed_fields: list[str] = []
    if row.is_builtin:
        extra = set(body.keys()) - _BUILTIN_PATCHABLE
        if extra:
            raise _builtin_immutable_error(sorted(extra), "特征")
        vals = _validate_builtin_patch(body)
        for k, v in vals.items():
            if getattr(row, k) != v:
                setattr(row, k, v)
                changed_fields.append(k)
    else:
        protected = set(body.keys()) & _PROTECTED_APP_KEYS
        if protected:
            raise ValidationAppError(
                "以下字段不允许修改: " + ", ".join(sorted(protected)),
                details=[{"field": k, "message": "字段不允许修改"} for k in sorted(protected)],
            )
        unknown = set(body.keys()) - set(APP_SIGNATURE_FIELDS)
        if unknown:
            raise ValidationAppError(
                "未知字段: " + ", ".join(sorted(unknown)),
                details=[{"field": k, "message": "未知字段"} for k in sorted(unknown)],
            )
        merged = {f: getattr(row, f) for f in APP_SIGNATURE_FIELDS}
        merged.update({k: v for k, v in body.items() if k in APP_SIGNATURE_FIELDS})
        norm = normalize_app_signature(merged)
        content_changed = False
        for f in APP_SIGNATURE_FIELDS:
            if norm[f] != getattr(row, f):
                setattr(row, f, norm[f])
                changed_fields.append(f)
                if f not in ("enabled", "severity", "confidence"):
                    content_changed = True
        if content_changed:
            row.version = int(row.version or 1) + 1
    write_audit(
        db, request=request, user=user, action="detection.app_signature.update",
        resource_type="app_signature", resource_id=row.app_id,
        detail={"app_id": row.app_id, "changed": changed_fields},
    )
    db.commit()
    db.refresh(row)
    return app_to_dict(row)


@router.delete("/app-signatures/{sig_id}", status_code=204)
def delete_app_signature(
    sig_id: int,
    request: Request,
    db=Depends(get_db),
    user=Depends(require_role("analyst")),
) -> Response:
    row = db.get(AppSignature, sig_id)
    if row is None:
        raise NotFoundError("应用特征不存在", details={"app_signature_pk": sig_id})
    if row.is_builtin:
        raise ConflictError("内置特征不允许删除", details={"reason": "builtin_immutable"})
    app_id = row.app_id
    db.delete(row)
    write_audit(
        db, request=request, user=user, action="detection.app_signature.delete",
        resource_type="app_signature", resource_id=app_id, detail={"app_id": app_id},
    )
    db.commit()
    return Response(status_code=204)


@router.post("/app-signatures/batch-delete", summary="批量删除应用特征（内置特征跳过）")
def batch_delete_app_signatures(
    payload: BatchDeleteIn,
    request: Request,
    db=Depends(get_db),
    user=Depends(require_role("analyst")),
) -> dict[str, Any]:
    ids = list(payload.ids)
    found = {r.id: r for r in db.scalars(select(AppSignature).where(AppSignature.id.in_(ids))).all()}
    deleted_ids: list[int] = []
    missing_ids: list[int] = []
    skipped: list[dict[str, Any]] = []
    for sig_id in ids:
        row = found.get(sig_id)
        if row is None:
            missing_ids.append(sig_id)
            continue
        if row.is_builtin:
            skipped.append({"id": sig_id, "reason": "builtin_immutable"})
            continue
        app_id = row.app_id
        db.delete(row)
        write_audit(
            db, request=request, user=user, action="detection.app_signature.delete",
            resource_type="app_signature", resource_id=app_id, detail={"app_id": app_id, "batch": True},
        )
        deleted_ids.append(sig_id)
    write_audit(
        db, request=request, user=user, action="detection.app_signature.batch_delete",
        resource_type="app_signature", resource_id=None,
        detail={"deleted": len(deleted_ids), "deleted_ids": deleted_ids[:100], "missing_ids": missing_ids[:100], "skipped": len(skipped)},
    )
    db.commit()
    return {"deleted": len(deleted_ids), "deleted_ids": deleted_ids, "missing_ids": missing_ids, "skipped": skipped}


# ---------------------------------------------------------------------------
# file scanning
# ---------------------------------------------------------------------------
def _public_scan_result(result: dict) -> dict:
    return {k: v for k, v in result.items() if not str(k).startswith("_")}


@router.post("/files/{file_id}/scan")
def scan_file(
    file_id: int,
    request: Request,
    db=Depends(get_db),
    user=Depends(require_role("analyst")),
) -> dict:
    record = service.resolve_active_file(db, file_id)
    result = service.scan_record(db, record)
    write_audit(
        db, request=request, user=user, action="detection.file.scan",
        resource_type="recovered_file", resource_id=str(file_id),
        detail={"file_id": file_id, "verdict": result.get("av_verdict"), "matched": len(result.get("matched", []))},
    )
    db.commit()
    return _public_scan_result(result)


@router.post("/rescan")
def rescan_files(
    request: Request,
    payload: RescanRequest = Body(...),
    db=Depends(get_db),
    user=Depends(require_role("analyst")),
) -> dict:
    since = None
    if payload.scope == "since":
        if not payload.since:
            raise ValidationAppError(
                "scope=since 时必须提供 since",
                details=[{"field": "since", "message": "必须是带时区的 ISO-8601 时间"}],
            )
        since = parse_datetime(payload.since, "since")
    result = service.rescan(
        db, scope=payload.scope, since=since, limit=payload.limit, file_ids=payload.file_ids,
    )
    write_audit(
        db, request=request, user=user, action="detection.rescan",
        resource_type="recovered_file", resource_id=None,
        detail={"scope": payload.scope, "limit": payload.limit, "file_ids": payload.file_ids, **{k: v for k, v in result.items() if k != "duration_ms"}},
    )
    db.commit()
    return result
