"""REST API for signature lifecycle: builtin/offline packages, activation, rollback, upgrades."""
from __future__ import annotations

import logging
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, File, Form, Query, Request, Response, UploadFile
from sqlalchemy import select

from app.core import (
    AppError,
    ConflictError,
    NotFoundError,
    PageParams,
    ValidationAppError,
    apply_time_filters,
    get_db,
    get_setting,
    paginate,
    require_admin,
    require_role,
    scheduler,
    settings,
    to_iso,
    utcnow,
    write_audit,
)
from app.models.signature import SignaturePackage, UpgradeHistory, UpgradeSource
from app.models.auth import User
from . import adapters, upgrade_service
from .package_service import (
    activate_package,
    active_package,
    builtin_status,
    delete_package,
    get_version_setting,
    import_package_bytes,
    package_file_exists,
    package_to_dict,
    read_package_bytes,
    read_upload_bytes,
    restore_builtin_package,
    rollback_package,
)
from .schemas import UpgradeCheckIn, UpgradeRunIn, UpgradeSourceCreate, UpgradeSourceUpdate

logger = logging.getLogger("ndr.signatures.api")

router = APIRouter(prefix="/signatures", tags=["signatures"])

_KINDS = ("ips", "av", "app")
_AUTH_TYPES = ("none", "bearer", "basic", "header")

# Templates only: no default URL is shipped. Every template requires an explicit
# URL and is disabled by default so nothing points at an unreachable/placeholder host.
_SOURCE_TEMPLATES = [
    {
        "key": "https_package_feed",
        "name": "自定义 HTTPS 特征包/升级清单源",
        "kind": "all",
        "url": None,
        "mirror_url": None,
        "requires_url": True,
        "default_enabled": False,
        "description": "填写自建或第三方提供的 HTTPS 升级清单或特征包地址；不会预置任何默认 URL，创建后默认启用由管理员手动触发或按间隔自动检查。",
    },
    {
        "key": "https_mirror_feed",
        "name": "自定义 HTTPS 主备镜像源",
        "kind": "all",
        "url": None,
        "mirror_url": None,
        "requires_url": True,
        "default_enabled": False,
        "description": "主地址与镜像地址均需显式填写（必须为 HTTPS，除非显式开启 upgrade.allow_http 或演示模式），主地址失败时回退镜像。",
    },
]


# ---------------------------------------------------------------------------
# serializers
# ---------------------------------------------------------------------------
def _history_to_dict(row: UpgradeHistory, *, include_detail: bool = False) -> dict:
    data = {
        "id": row.id,
        "source_id": row.source_id,
        "kind": row.kind,
        "action": row.action,
        "status": row.status,
        "from_version": row.from_version,
        "to_version": row.to_version,
        "package_id": row.package_id,
        "checksum": row.checksum,
        "message": row.message,
        "triggered_by": row.triggered_by,
        "started_at": to_iso(row.started_at),
        "finished_at": to_iso(row.finished_at),
        "created_at": to_iso(row.created_at),
    }
    if include_detail:
        data["detail"] = row.detail or {}
    return data


def _source_to_dict(src: UpgradeSource) -> dict:
    data = {
        "id": src.id,
        "name": src.name,
        "kind": src.kind,
        "url": src.url,
        "mirror_url": src.mirror_url,
        "enabled": src.enabled,
        "auto_update": src.auto_update,
        "interval_minutes": src.interval_minutes,
        "auth_type": src.auth_type,
        "has_auth_token": bool(src.auth_token),
        "proxy": src.proxy,
        "verify_tls": src.verify_tls,
        "last_checked_at": to_iso(src.last_checked_at),
        "last_status": src.last_status,
        "last_error": src.last_error,
        "created_at": to_iso(src.created_at),
        "updated_at": to_iso(src.updated_at),
    }
    data.update(adapters.source_meta(src))
    return data


def _kind_status(db, kind: str) -> dict:
    pkg = active_package(db, kind)
    return {
        "version": get_version_setting(db, kind),
        "package_id": pkg.id if pkg is not None else None,
        "rule_count": pkg.rule_count if pkg is not None else 0,
        "activated_at": to_iso(pkg.activated_at) if pkg is not None else None,
    }


def _versions(db) -> tuple[str, str, str]:
    return (
        get_version_setting(db, "ips"),
        get_version_setting(db, "av"),
        get_version_setting(db, "app"),
    )


# ---------------------------------------------------------------------------
# status
# ---------------------------------------------------------------------------
@router.get("/status")
def signature_status(db=Depends(get_db), _user: User = Depends(require_role("viewer"))):
    active_packages = db.scalars(select(SignaturePackage).where(SignaturePackage.status == "active").order_by(SignaturePackage.kind)).all()
    sources = db.scalars(select(UpgradeSource).order_by(UpgradeSource.id)).all()
    summary = upgrade_service.upgrade_summary(db)
    builtin = summary.get("builtin", {})
    schedule_by_id = {item["source_id"]: item for item in summary.get("sources", [])}
    source_items = []
    for s in sources:
        item = {
            "id": s.id,
            "name": s.name,
            "kind": s.kind,
            "enabled": s.enabled,
            "auto_update": s.auto_update,
            "interval_minutes": s.interval_minutes,
            "last_status": s.last_status,
            "last_checked_at": to_iso(s.last_checked_at),
            "last_error": s.last_error,
        }
        item.update(adapters.source_meta(s))
        sched = schedule_by_id.get(s.id)
        if sched:
            item["next_check"] = sched.get("next_check")
            item["due"] = sched.get("due")
        source_items.append(item)
    auto_block = {
        "auto_enabled": summary["auto_enabled"],
        "interval_minutes": summary["interval_minutes"],
        "next_check": summary["next_check"],
        "next_check_source_id": summary["next_check_source_id"],
        "last_check": summary["last_check"],
        "last_source_check": summary["last_source_check"],
        "running_upgrade": summary["running_upgrade"],
        "source_count": summary["source_count"],
        "enabled_source_count": summary["enabled_source_count"],
        "auto_source_count": summary["auto_source_count"],
        "builtin_source_count": summary.get("builtin_source_count", 0),
        "custom_source_count": summary.get("custom_source_count", 0),
        "sources": summary["sources"],
    }
    return {
        "ids": _kind_status(db, "ips"),
        "av": _kind_status(db, "av"),
        "app": _kind_status(db, "app"),
        "active_packages": [package_to_dict(p) for p in active_packages],
        "sources": source_items,
        "builtin": builtin,
        "auto_enabled": summary["auto_enabled"],
        "interval_minutes": summary["interval_minutes"],
        "next_check": summary["next_check"],
        "next_check_source_id": summary["next_check_source_id"],
        "last_check": summary["last_check"],
        "last_source_check": summary["last_source_check"],
        "running_upgrade": summary["running_upgrade"],
        "source_count": summary["source_count"],
        "enabled_source_count": summary["enabled_source_count"],
        "auto_source_count": summary["auto_source_count"],
        "builtin_source_count": summary.get("builtin_source_count", 0),
        "custom_source_count": summary.get("custom_source_count", 0),
        "auto_upgrade": auto_block,
        "source_templates": _SOURCE_TEMPLATES,
    }


# ---------------------------------------------------------------------------
# packages
# ---------------------------------------------------------------------------
@router.get("/packages")
def list_packages(
    params: PageParams = Depends(),
    kind: str | None = Query(None),
    status: str | None = Query(None),
    source: str | None = Query(None),
    db=Depends(get_db),
    _user: User = Depends(require_role("viewer")),
):
    stmt = select(SignaturePackage)
    if kind:
        stmt = stmt.where(SignaturePackage.kind == kind.strip().lower())
    if status:
        stmt = stmt.where(SignaturePackage.status == status.strip().lower())
    if source:
        stmt = stmt.where(SignaturePackage.source == source.strip().lower())
    stmt = stmt.order_by(SignaturePackage.created_at.desc(), SignaturePackage.id.desc())
    return paginate(db, stmt, params, schema=lambda row: package_to_dict(row))


@router.post("/packages/import", status_code=201)
async def import_package(
    request: Request,
    file: UploadFile = File(...),
    kind: str | None = Form(None),
    db=Depends(get_db),
    user: User = Depends(require_admin),
):
    if kind is not None:
        kind = kind.strip().lower() or None
        if kind not in _KINDS:
            raise ValidationAppError("kind 必须是 ips、av 或 app 之一", details=[{"field": "kind", "message": "kind 必须是 ips、av 或 app 之一"}])
    max_mb = int(get_setting(db, "upgrade.max_package_mb", 50) or 50)
    raw = await read_upload_bytes(file, max(1, max_mb) * 1024 * 1024)
    if not raw:
        raise AppError(422, "SIGNATURE_INVALID", "上传的特征包内容为空")
    pkg, _info = import_package_bytes(db, raw, kind=kind, source="offline_import", imported_by=user.id)
    now = utcnow()
    hist = UpgradeHistory(
        source_id=None,
        kind=pkg.kind,
        action="offline_import",
        status="success",
        from_version=_kind_status(db, pkg.kind)["version"],
        to_version=pkg.version,
        package_id=pkg.id,
        checksum=pkg.checksum_sha256,
        message="离线导入特征包 " + pkg.kind + " v" + pkg.version,
        detail={"rules": pkg.rule_count, "filename": file.filename},
        triggered_by=user.username,
        started_at=now,
        finished_at=now,
    )
    db.add(hist)
    write_audit(
        db,
        request=request,
        user=user,
        action="signatures.package.import",
        resource_type="signature_package",
        resource_id=str(pkg.id),
        detail={"kind": pkg.kind, "version": pkg.version, "checksum_sha256": pkg.checksum_sha256, "rule_count": pkg.rule_count},
    )
    db.commit()
    db.refresh(pkg)
    return package_to_dict(pkg, include_manifest=True)


@router.get("/packages/{package_id}")
def get_package(package_id: int, db=Depends(get_db), _user: User = Depends(require_role("viewer"))):
    pkg = db.get(SignaturePackage, package_id)
    if pkg is None:
        raise NotFoundError("特征包不存在", details={"package_id": package_id})
    return package_to_dict(pkg, include_manifest=True)


@router.get("/packages/{package_id}/export")
def export_package(package_id: int, request: Request, db=Depends(get_db), user: User = Depends(require_role("viewer"))):
    pkg = db.get(SignaturePackage, package_id)
    if pkg is None:
        raise NotFoundError("特征包不存在", details={"package_id": package_id})
    raw = read_package_bytes(pkg)
    now = utcnow()
    hist = UpgradeHistory(
        source_id=None,
        kind=pkg.kind,
        action="offline_export",
        status="success",
        from_version=_kind_status(db, pkg.kind)["version"],
        to_version=pkg.version,
        package_id=pkg.id,
        checksum=pkg.checksum_sha256,
        message="导出特征包 " + pkg.kind + " v" + pkg.version,
        detail={"rules": pkg.rule_count},
        triggered_by=user.username,
        started_at=now,
        finished_at=now,
    )
    db.add(hist)
    write_audit(
        db,
        request=request,
        user=user,
        action="signatures.package.export",
        resource_type="signature_package",
        resource_id=str(pkg.id),
        detail={"kind": pkg.kind, "version": pkg.version, "checksum_sha256": pkg.checksum_sha256},
    )
    db.commit()
    filename = pkg.kind + "-" + pkg.version + ".json"
    return Response(
        content=raw,
        media_type="application/json",
        headers={"Content-Disposition": 'attachment; filename="' + filename + '"'},
    )


@router.post("/packages/{package_id}/activate")
def activate(package_id: int, request: Request, db=Depends(get_db), user: User = Depends(require_admin)):
    pkg = db.get(SignaturePackage, package_id)
    if pkg is None:
        raise NotFoundError("特征包不存在", details={"package_id": package_id})
    result = activate_package(db, pkg, actor_id=user.id, actor_label=user.username, record_history=True)
    write_audit(
        db,
        request=request,
        user=user,
        action="signatures.package.activate",
        resource_type="signature_package",
        resource_id=str(pkg.id),
        detail={"kind": pkg.kind, "version": pkg.version, "from_version": result["old_version"], "rules": result["counts"]},
    )
    db.commit()
    db.refresh(pkg)
    ids_version, av_version, app_version = _versions(db)
    return {
        "package": package_to_dict(pkg),
        "ids_version": ids_version,
        "av_version": av_version,
        "app_version": app_version,
    }


@router.post("/packages/{package_id}/rollback")
def rollback(package_id: int, request: Request, db=Depends(get_db), user: User = Depends(require_admin)):
    pkg = db.get(SignaturePackage, package_id)
    if pkg is None:
        raise NotFoundError("特征包不存在", details={"package_id": package_id})
    result = rollback_package(db, pkg, actor_label=user.username, record_history=True)
    target = result["package"]
    write_audit(
        db,
        request=request,
        user=user,
        action="signatures.package.rollback",
        resource_type="signature_package",
        resource_id=str(target.id),
        detail={"kind": target.kind, "rolled_back_package_id": pkg.id, "version": target.version, "from_version": pkg.version},
    )
    db.commit()
    db.refresh(target)
    ids_version, av_version, app_version = _versions(db)
    return {
        "package": package_to_dict(target),
        "ids_version": ids_version,
        "av_version": av_version,
        "app_version": app_version,
        "rolled_back_package_id": pkg.id,
    }


@router.delete("/packages/{package_id}", status_code=204)
def remove_package(package_id: int, request: Request, db=Depends(get_db), user: User = Depends(require_admin)):
    pkg = db.get(SignaturePackage, package_id)
    if pkg is None:
        raise NotFoundError("特征包不存在", details={"package_id": package_id})
    info = {"kind": pkg.kind, "version": pkg.version}
    delete_package(db, pkg)
    write_audit(
        db,
        request=request,
        user=user,
        action="signatures.package.delete",
        resource_type="signature_package",
        resource_id=str(package_id),
        detail=info,
    )
    db.commit()
    return Response(status_code=204)


# ---------------------------------------------------------------------------
# upgrade sources
# ---------------------------------------------------------------------------
def _validate_url(db, raw: str | None, field: str) -> tuple[str | None, bool]:
    if raw is None:
        return None, False
    url = raw.strip()
    if not url:
        return None, False
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValidationAppError(field + " 必须是合法的 URL", details=[{"field": field, "message": "URL 格式不正确"}])
    http_allowed = bool(settings.demo_mode) or bool(get_setting(db, "upgrade.allow_http", False))
    if parsed.scheme == "http" and not http_allowed:
        raise ValidationAppError(field + " 必须使用 https", details=[{"field": field, "message": "仅允许 https URL（如需 http 请开启 upgrade.allow_http 或演示模式）"}])
    from app.core.outbound import validate_outbound_url as _core_validate

    try:
        # Local mirrors are only permitted under the explicit demo / upgrade.allow_http
        # insecure opt-in; cloud metadata / link-local are always rejected.
        _core_validate(
            url, allow_local=http_allowed, allow_private=http_allowed, field=field,
            max_length=2048, message_prefix=field,
        )
    except ValidationAppError as exc:
        raise ValidationAppError(exc.message, details=[{"field": field, "message": exc.message}]) from None
    return url, parsed.scheme == "http"


@router.get("/upgrade-sources")
def list_sources(
    params: PageParams = Depends(),
    kind: str | None = Query(None),
    enabled: bool | None = Query(None),
    db=Depends(get_db),
    _user: User = Depends(require_role("viewer")),
):
    stmt = select(UpgradeSource)
    if kind:
        stmt = stmt.where(UpgradeSource.kind == kind.strip().lower())
    if enabled is not None:
        stmt = stmt.where(UpgradeSource.enabled == enabled)
    stmt = stmt.order_by(UpgradeSource.id.asc())
    return paginate(db, stmt, params, schema=_source_to_dict)


@router.post("/upgrade-sources", status_code=201)
def create_source(payload: UpgradeSourceCreate, request: Request, db=Depends(get_db), user: User = Depends(require_admin)):
    name = payload.name.strip()
    if not name:
        raise ValidationAppError("name 不能为空", details=[{"field": "name", "message": "name 不能为空"}])
    if len(name) > 128:
        raise ValidationAppError("name 长度不能超过 128", details=[{"field": "name", "message": "name 过长"}])
    if db.scalar(select(UpgradeSource.id).where(UpgradeSource.name == name)) is not None:
        raise ConflictError("升级源名称已存在", details={"reason": "name_exists", "field": "name"})
    kind = (payload.kind or "all").strip().lower()
    if kind not in (*_KINDS, "all"):
        raise ValidationAppError("kind 必须是 ips/av/app/all 之一", details=[{"field": "kind", "message": "kind 必须是 ips/av/app/all 之一"}])
    url, http_used = _validate_url(db, payload.url, "url")
    if not url:
        raise ValidationAppError("url 不能为空", details=[{"field": "url", "message": "url 不能为空"}])
    mirror_url, mirror_http = _validate_url(db, payload.mirror_url, "mirror_url")
    for _field, _url in (("url", url), ("mirror_url", mirror_url)):
        _spec = adapters.builtin_spec_by_url(_url)
        if _spec is not None:
            raise ConflictError(
                "该 URL 为内置升级源地址，不能被自定义升级源占用",
                details={"reason": "builtin_url_reserved", "field": _field, "builtin_key": _spec.get("key")},
            )
    if payload.interval_minutes is None:
        try:
            interval = int(get_setting(db, "upgrade.interval_minutes", 360) or 360)
        except Exception:  # noqa: BLE001
            interval = 360
        interval = max(60, min(10080, interval))
    else:
        interval = int(payload.interval_minutes)
    if not (60 <= interval <= 10080):
        raise ValidationAppError("interval_minutes 必须在 60 到 10080 之间", details=[{"field": "interval_minutes", "message": "interval_minutes 必须在 60 到 10080 之间"}])
    auth_type = (payload.auth_type or "none").strip().lower()
    if auth_type not in _AUTH_TYPES:
        raise ValidationAppError("auth_type 必须是 none/bearer/basic/header 之一", details=[{"field": "auth_type", "message": "auth_type 不合法"}])
    proxy = (payload.proxy or "").strip() or None
    if proxy is not None:
        pp = urlparse(proxy)
        if pp.scheme not in ("http", "https") or not pp.netloc:
            raise ValidationAppError("proxy 必须是合法的 http(s) 代理 URL", details=[{"field": "proxy", "message": "proxy 格式不正确"}])
    token = payload.auth_token.strip() if isinstance(payload.auth_token, str) else payload.auth_token
    src = UpgradeSource(
        name=name,
        kind=kind,
        url=url,
        mirror_url=mirror_url,
        enabled=bool(payload.enabled),
        auto_update=bool(payload.auto_update),
        interval_minutes=interval,
        auth_type=auth_type,
        auth_token=token or None,
        proxy=proxy,
        verify_tls=bool(payload.verify_tls),
    )
    db.add(src)
    db.flush()
    write_audit(
        db,
        request=request,
        user=user,
        action="signatures.source.create",
        resource_type="upgrade_source",
        resource_id=str(src.id),
        detail={"name": src.name, "kind": src.kind, "url": src.url, "mirror_url": src.mirror_url, "auth_type": src.auth_type},
    )
    db.commit()
    db.refresh(src)
    out = _source_to_dict(src)
    if http_used or mirror_http:
        out["warning"] = "升级源使用了非加密的 http 地址（已因演示模式或 upgrade.allow_http 放行）"
    return out


@router.post("/upgrade-sources/builtin/restore")
def restore_builtin_sources(request: Request, db=Depends(get_db), user: User = Depends(require_admin)):
    result = upgrade_service.seed_builtin_sources(db, force=True)
    write_audit(
        db,
        request=request,
        user=user,
        action="signatures.source.seed_builtin",
        resource_type="upgrade_source",
        detail={"seeded": result.get("seeded"), "existing": result.get("existing"), "sources": result.get("sources")},
    )
    db.commit()
    return result


@router.get("/upgrade-sources/{source_id}")
def get_source(source_id: int, db=Depends(get_db), _user: User = Depends(require_role("viewer"))):
    src = db.get(UpgradeSource, source_id)
    if src is None:
        raise NotFoundError("升级源不存在", details={"source_id": source_id})
    return _source_to_dict(src)


@router.patch("/upgrade-sources/{source_id}")
def update_source(source_id: int, payload: UpgradeSourceUpdate, request: Request, db=Depends(get_db), user: User = Depends(require_admin)):
    src = db.get(UpgradeSource, source_id)
    if src is None:
        raise NotFoundError("升级源不存在", details={"source_id": source_id})
    data = payload.model_dump(exclude_unset=True)
    builtin_spec = adapters.builtin_spec_by_url(src.url)
    if builtin_spec is not None:
        immutable_fields = ("name", "kind", "url", "mirror_url", "auth_type", "auth_token", "proxy", "verify_tls")
        changed_immutable: list[str] = []
        for field in immutable_fields:
            if field not in data:
                continue
            incoming = data[field]
            if field == "name":
                differ = str(incoming or "").strip() != (src.name or "")
            elif field == "kind":
                differ = str(incoming or "").strip().lower() != (src.kind or "")
            elif field == "url":
                differ = str(incoming or "").strip() != (src.url or "")
            elif field == "mirror_url":
                differ = (str(incoming or "").strip() or None) != src.mirror_url
            elif field == "auth_type":
                differ = str(incoming or "").strip().lower() != (src.auth_type or "none")
            elif field == "auth_token":
                new_token = incoming.strip() if isinstance(incoming, str) else incoming
                differ = (new_token or None) != (src.auth_token or None)
            elif field == "proxy":
                differ = (str(incoming or "").strip() or None) != src.proxy
            elif field == "verify_tls":
                differ = incoming is not None and bool(incoming) != bool(src.verify_tls)
            else:
                differ = False
            if differ:
                changed_immutable.append(field)
        if changed_immutable:
            raise ConflictError(
                "内置升级源不可修改名称、类型、URL 或认证配置，仅可调整启用状态、自动更新与间隔",
                details={"reason": "builtin_source_immutable", "fields": changed_immutable, "builtin_key": builtin_spec.get("key")},
            )
        for field in immutable_fields:
            data.pop(field, None)
    changed: list[str] = []
    if "name" in data:
        name = (data["name"] or "").strip()
        if not name:
            raise ValidationAppError("name 不能为空", details=[{"field": "name", "message": "name 不能为空"}])
        if name != src.name:
            dup = db.scalar(select(UpgradeSource.id).where(UpgradeSource.name == name, UpgradeSource.id != src.id))
            if dup is not None:
                raise ConflictError("升级源名称已存在", details={"reason": "name_exists", "field": "name"})
            src.name = name
            changed.append("name")
    if "kind" in data:
        kind = (data["kind"] or "").strip().lower()
        if kind not in (*_KINDS, "all"):
            raise ValidationAppError("kind 必须是 ips/av/app/all 之一", details=[{"field": "kind", "message": "kind 必须是 ips/av/app/all 之一"}])
        src.kind = kind
        changed.append("kind")
    if "url" in data:
        if not data["url"]:
            raise ValidationAppError("url 不能为空", details=[{"field": "url", "message": "url 不能为空"}])
        url, http_used = _validate_url(db, data["url"], "url")
        if adapters.builtin_spec_by_url(url) is not None:
            raise ConflictError(
                "该 URL 为内置升级源地址，不能被自定义升级源占用",
                details={"reason": "builtin_url_reserved", "field": "url"},
            )
        src.url = url
        changed.append("url")
        if http_used:
            changed.append("url_http")
    if "mirror_url" in data:
        mirror_url, mirror_http = _validate_url(db, data["mirror_url"], "mirror_url")
        if adapters.builtin_spec_by_url(mirror_url) is not None:
            raise ConflictError(
                "该 URL 为内置升级源地址，不能被自定义升级源占用",
                details={"reason": "builtin_url_reserved", "field": "mirror_url"},
            )
        src.mirror_url = mirror_url
        changed.append("mirror_url")
        if mirror_http:
            changed.append("mirror_url_http")
    if "enabled" in data and data["enabled"] is not None:
        src.enabled = bool(data["enabled"])
        changed.append("enabled")
    if "auto_update" in data and data["auto_update"] is not None:
        src.auto_update = bool(data["auto_update"])
        changed.append("auto_update")
    if "interval_minutes" in data and data["interval_minutes"] is not None:
        val = int(data["interval_minutes"])
        if val < 60 or val > 10080:
            raise ValidationAppError("interval_minutes 必须在 60 到 10080 之间", details=[{"field": "interval_minutes", "message": "interval_minutes 必须在 60 到 10080 之间"}])
        src.interval_minutes = val
        changed.append("interval_minutes")
    if "auth_type" in data and data["auth_type"] is not None:
        auth_type = str(data["auth_type"]).strip().lower()
        if auth_type not in _AUTH_TYPES:
            raise ValidationAppError("auth_type 必须是 none/bearer/basic/header 之一", details=[{"field": "auth_type", "message": "auth_type 不合法"}])
        src.auth_type = auth_type
        changed.append("auth_type")
    if "auth_token" in data:
        token = data["auth_token"]
        if token is None or (isinstance(token, str) and token.strip() == ""):
            src.auth_token = None
            changed.append("auth_token_cleared")
        else:
            src.auth_token = str(token).strip()
            changed.append("auth_token_set")
    if "proxy" in data:
        proxy = (data["proxy"] or "").strip() or None
        if proxy is not None:
            pp = urlparse(proxy)
            if pp.scheme not in ("http", "https") or not pp.netloc:
                raise ValidationAppError("proxy 必须是合法的 http(s) 代理 URL", details=[{"field": "proxy", "message": "proxy 格式不正确"}])
        src.proxy = proxy
        changed.append("proxy")
    if "verify_tls" in data and data["verify_tls"] is not None:
        src.verify_tls = bool(data["verify_tls"])
        changed.append("verify_tls")
    write_audit(
        db,
        request=request,
        user=user,
        action="signatures.source.update",
        resource_type="upgrade_source",
        resource_id=str(src.id),
        detail={"changed": changed},
    )
    db.commit()
    db.refresh(src)
    out = _source_to_dict(src)
    if "url_http" in changed or "mirror_url_http" in changed:
        out["warning"] = "升级源使用了非加密的 http 地址（已因演示模式或 upgrade.allow_http 放行）"
    return out


@router.delete("/upgrade-sources/{source_id}", status_code=204)
def remove_source(source_id: int, request: Request, db=Depends(get_db), user: User = Depends(require_admin)):
    src = db.get(UpgradeSource, source_id)
    if src is None:
        raise NotFoundError("升级源不存在", details={"source_id": source_id})
    builtin_spec = adapters.builtin_spec_by_url(src.url)
    if builtin_spec is not None:
        raise ConflictError(
            "内置升级源不可删除，服务启动时会自动补建",
            details={"reason": "builtin_source_immutable", "builtin_key": builtin_spec.get("key")},
        )
    running = db.scalar(
        select(UpgradeHistory.id)
        .where(UpgradeHistory.source_id == source_id, UpgradeHistory.status.in_(("pending", "running")))
        .limit(1)
    )
    if running is not None:
        raise ConflictError("该升级源存在正在运行的升级任务，不能删除", details={"reason": "upgrade_in_progress", "history_id": int(running)})
    info = {"name": src.name, "kind": src.kind}
    db.delete(src)
    write_audit(
        db,
        request=request,
        user=user,
        action="signatures.source.delete",
        resource_type="upgrade_source",
        resource_id=str(source_id),
        detail=info,
    )
    db.commit()
    return Response(status_code=204)


@router.post("/upgrade-sources/{source_id}/test")
def test_source(source_id: int, request: Request, db=Depends(get_db), user: User = Depends(require_admin)):
    src = db.get(UpgradeSource, source_id)
    if src is None:
        raise NotFoundError("升级源不存在", details={"source_id": source_id})
    result = upgrade_service.probe_source(db, src)
    write_audit(
        db,
        request=request,
        user=user,
        action="signatures.source.test",
        resource_type="upgrade_source",
        resource_id=str(src.id),
        outcome="success" if result["ok"] else "failure",
        detail={"ok": result["ok"], "http_status": result.get("http_status"), "latency_ms": result.get("latency_ms")},
    )
    db.commit()
    return result


# ---------------------------------------------------------------------------
# upgrades
# ---------------------------------------------------------------------------
@router.get("/upgrade/summary")
def upgrade_summary_view(db=Depends(get_db), _user: User = Depends(require_role("viewer"))):
    return upgrade_service.upgrade_summary(db)


@router.post("/upgrade/check")
def check_upgrade_sources(
    request: Request,
    payload: UpgradeCheckIn | None = None,
    db=Depends(get_db),
    user: User = Depends(require_admin),
):
    source_id = payload.source_id if payload is not None else None
    result = upgrade_service.check_sources(db, source_id=source_id)
    write_audit(
        db,
        request=request,
        user=user,
        action="signatures.upgrade.check",
        resource_type="upgrade_source",
        resource_id=str(source_id) if source_id is not None else None,
        outcome="success" if result.get("ok") else "failure",
        detail={
            "ok": bool(result.get("ok")),
            "status": result.get("status"),
            "reason": result.get("reason"),
            "source_count": result.get("source_count"),
        },
    )
    db.commit()
    return result


@router.post("/builtin/{kind}/restore")
def restore_builtin(
    kind: str,
    request: Request,
    db=Depends(get_db),
    user: User = Depends(require_admin),
):
    normalized = (kind or "").strip().lower()
    if normalized not in _KINDS:
        raise ValidationAppError("kind 必须是 ips、av 或 app 之一", details=[{"field": "kind", "message": "kind 必须是 ips、av 或 app 之一"}])
    result = restore_builtin_package(db, normalized, actor_label=user.username)
    pkg = result["package"]
    write_audit(
        db,
        request=request,
        user=user,
        action="signatures.builtin.restore",
        resource_type="signature_package",
        resource_id=str(pkg.id),
        detail={
            "kind": normalized,
            "version": pkg.version,
            "already_active": bool(result["already_active"]),
            "from_version": result.get("old_version"),
        },
    )
    db.commit()
    db.refresh(pkg)
    ids_version, av_version, app_version = _versions(db)
    return {
        "kind": normalized,
        "package": package_to_dict(pkg),
        "ids_version": ids_version,
        "av_version": av_version,
        "app_version": app_version,
        "already_active": bool(result["already_active"]),
        "builtin": builtin_status(db, normalized),
    }


@router.post("/upgrade/run", status_code=202)
def run_upgrade(payload: UpgradeRunIn, request: Request, db=Depends(get_db), user: User = Depends(require_admin)):
    hist = upgrade_service.start_upgrade(db, kind=payload.kind, source_id=payload.source_id, actor=user.username)
    write_audit(
        db,
        request=request,
        user=user,
        action="signatures.upgrade.run",
        resource_type="upgrade_history",
        resource_id=str(hist.id),
        detail={"kind": hist.kind, "source_id": hist.source_id},
    )
    db.commit()
    return {
        "history_id": hist.id,
        "status": "running",
        "kind": hist.kind,
        "source_id": hist.source_id,
        "started_at": to_iso(hist.started_at),
    }


@router.get("/upgrade-history")
def list_history(
    params: PageParams = Depends(),
    kind: str | None = Query(None),
    status: str | None = Query(None),
    source_id: int | None = Query(None),
    action: str | None = Query(None),
    start: str | None = Query(None),
    end: str | None = Query(None),
    db=Depends(get_db),
    _user: User = Depends(require_role("viewer")),
):
    stmt = select(UpgradeHistory)
    if kind:
        stmt = stmt.where(UpgradeHistory.kind == kind.strip().lower())
    if status:
        stmt = stmt.where(UpgradeHistory.status == status.strip().lower())
    if source_id is not None:
        stmt = stmt.where(UpgradeHistory.source_id == source_id)
    if action:
        stmt = stmt.where(UpgradeHistory.action == action.strip().lower())
    stmt = apply_time_filters(stmt, UpgradeHistory.started_at, start, end)
    stmt = stmt.order_by(UpgradeHistory.started_at.desc(), UpgradeHistory.id.desc())
    return paginate(db, stmt, params, schema=lambda row: _history_to_dict(row))


@router.get("/upgrade-history/{history_id}")
def get_history(history_id: int, db=Depends(get_db), _user: User = Depends(require_role("viewer"))):
    row = db.get(UpgradeHistory, history_id)
    if row is None:
        raise NotFoundError("升级历史不存在", details={"history_id": history_id})
    return _history_to_dict(row, include_detail=True)


# ---------------------------------------------------------------------------
# startup hook
# ---------------------------------------------------------------------------
def on_startup(app) -> None:
    from app.core import SessionLocal
    from .package_service import ensure_builtin_packages

    db = SessionLocal()
    try:
        try:
            ensure_builtin_packages(db)
        except Exception:  # noqa: BLE001
            logger.exception("signature builtin bootstrap failed")
            db.rollback()
        try:
            seeded = upgrade_service.seed_builtin_sources(db)
            logger.info(
                "signature builtin sources seed result: seeded=%s existing=%s skipped=%s",
                seeded.get("seeded"), seeded.get("existing"), seeded.get("skipped"),
            )
        except Exception:  # noqa: BLE001
            logger.exception("signature builtin upgrade source seeding failed")
            db.rollback()
        try:
            recovered = upgrade_service.recover_stale_upgrade_jobs(db, max_age_seconds=0)
            if recovered:
                logger.info("signature upgrade history recovered stale rows: %s", recovered)
        except Exception:  # noqa: BLE001
            logger.exception("signature upgrade stale job recovery failed")
            db.rollback()
        try:
            migrated = upgrade_service.migrate_et_converter_state(db)
            if migrated.get("changed"):
                logger.info(
                    "signature et converter state upgraded: forced_sources=%s",
                    migrated.get("forced_sources"),
                )
        except Exception:  # noqa: BLE001
            logger.exception("signature et converter migration failed")
            db.rollback()
    finally:
        db.close()
    try:
        scheduler.register("signatures.auto_upgrade_tick", upgrade_service.auto_upgrade_tick, 30, initial_delay=20)
    except Exception:  # noqa: BLE001
        logger.exception("failed to register signature auto upgrade tick")