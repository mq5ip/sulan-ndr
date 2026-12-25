"""System domain routes: /system/version, /settings, /info, /geoip, /services,
/system/host/reboot and /system/confirmations.

Core (t2) provides /version and /settings; this router keeps those routes and
adds the grid/ops endpoints owned by the system domain.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, File, Form, Query, Request, Response, UploadFile
from fastapi import status as http_status
from pydantic import BaseModel, Field
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.core.audit import write_audit
from app.core.confirm import issue_confirm_token
from app.core.db import get_db
from app.core.deps import require_admin, require_role
from app.core.errors import AppError, NotFoundError, ValidationAppError
from app.core.pagination import PageParams, paginate
from app.core.schemas import BatchDeleteIn
from app.core.settings_service import get_setting, get_settings_items, update_settings
from app.core.time import ensure_utc, to_iso, utcnow
from app.core.version import get_version_info
from app.models.auth import User
from app.models.system import ConfirmationToken, GeoIpRecord

from . import geoip, geoip_data, host, hostmetrics, https_certificate, info, offline_upgrade, online_upgrade, services
from .schemas import (
    ConfirmationCreateIn,
    GeoIpCreateIn,
    GeoIpConfigIn,
    GeoIpImportIn,
    GeoIpSourceCreateIn,
    GeoIpSourceUpdateIn,
    GeoIpUpdateIn,
    GeoIpUpgradeIn,
    HostRebootIn,
    ServiceRestartIn,
)

router = APIRouter(prefix="/system", tags=["system"])


@router.get("/host/metrics", summary="主机实时运行状态与性能指标")
def host_metrics(
    window_seconds: int = Query(
        hostmetrics.DEFAULT_WINDOW_SECONDS,
        ge=hostmetrics.WINDOW_MIN_SECONDS,
        le=hostmetrics.WINDOW_MAX_SECONDS,
    ),
    top_n: int = Query(
        hostmetrics.DEFAULT_TOP_N,
        ge=hostmetrics.TOP_N_MIN,
        le=hostmetrics.TOP_N_MAX,
    ),
    include_processes: bool = Query(True),
    _user: User = Depends(require_role("viewer")),
) -> dict[str, Any]:
    """Read-only host snapshot + in-memory history window (viewer+)."""
    return hostmetrics.get_metrics(
        window_seconds=window_seconds,
        top_n=top_n,
        include_processes=include_processes,
    )

_GEO_SORT_COLUMNS = {
    "cidr": GeoIpRecord.cidr,
    "country_code": GeoIpRecord.country_code,
    "country_name": GeoIpRecord.country_name,
    "region": GeoIpRecord.region,
    "city": GeoIpRecord.city,
    "asn": GeoIpRecord.asn,
    "created_at": GeoIpRecord.created_at,
    "id": GeoIpRecord.id,
}


class SettingItemIn(BaseModel):
    key: str = Field(min_length=1, max_length=128)
    value: Any = None


class SettingsUpdateIn(BaseModel):
    items: list[SettingItemIn] = Field(min_length=1, max_length=300)


# ---------------------------------------------------------------------------
# Version / settings (kept from the core-provided base routes)
# ---------------------------------------------------------------------------
@router.get("/version", summary="版本信息（/version 的别名）")
def system_version() -> dict[str, Any]:
    return get_version_info()


@router.get("/settings", summary="系统设置列表")
def system_settings_list(
    category: str | None = Query(default=None),
    db: Session = Depends(get_db),
    _user: User = Depends(require_role("viewer")),
) -> dict[str, Any]:
    return get_settings_items(db, category)


@router.put("/settings", summary="批量更新系统设置")
def system_settings_update(
    body: SettingsUpdateIn,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_admin),
) -> dict[str, Any]:
    items = [{"key": item.key, "value": item.value} for item in body.items]
    updated = update_settings(db, items, user=user)
    write_audit(
        db,
        request=request,
        user=user,
        action="system.settings.update",
        resource_type="system_setting",
        outcome="success",
        status_code=200,
        detail={"items": updated},
    )
    db.commit()
    return {"updated": updated}


# ---------------------------------------------------------------------------
# System info
# ---------------------------------------------------------------------------
@router.get("/info", summary="系统信息与能力开关")
def system_info(
    db: Session = Depends(get_db),
    _user: User = Depends(require_role("viewer")),
) -> dict[str, Any]:
    return info.get_system_info(db)


# ---------------------------------------------------------------------------
# GeoIP records
# ---------------------------------------------------------------------------
def _geo_sort(sort: str | None):
    key = (sort or "cidr").strip() or "cidr"
    descending = key.startswith("-")
    name = key[1:] if descending else key
    column = _GEO_SORT_COLUMNS.get(name)
    if column is None:
        raise ValidationAppError(
            "sort 参数非法",
            details=[{"field": "sort", "message": f"可选值: {', '.join(sorted(_GEO_SORT_COLUMNS))}（可加 - 前缀）"}],
        )
    return column.desc() if descending else column.asc(), column, descending


@router.get("/geoip/records", summary="GeoIP 记录列表")
def geoip_records_list(
    q: str | None = Query(default=None, max_length=128),
    country_code: str | None = Query(default=None, max_length=8),
    is_demo: bool | None = Query(default=None),
    source: str | None = Query(default=None, max_length=32),
    sort: str = Query(default="cidr", max_length=32),
    params: PageParams = Depends(),
    db: Session = Depends(get_db),
    _user: User = Depends(require_role("viewer")),
) -> dict[str, Any]:
    order_expr, column, descending = _geo_sort(sort)
    stmt = select(GeoIpRecord)
    if q and q.strip():
        needle = q.strip().lower()
        stmt = stmt.where(
            or_(
                func.lower(GeoIpRecord.cidr).contains(needle, autoescape=True),
                func.lower(func.coalesce(GeoIpRecord.country_name, "")).contains(needle, autoescape=True),
                func.lower(func.coalesce(GeoIpRecord.city, "")).contains(needle, autoescape=True),
                func.lower(func.coalesce(GeoIpRecord.as_org, "")).contains(needle, autoescape=True),
            )
        )
    if country_code and country_code.strip():
        stmt = stmt.where(GeoIpRecord.country_code == country_code.strip().upper())
    if is_demo is not None:
        stmt = stmt.where(GeoIpRecord.is_demo.is_(bool(is_demo)))
    if source and source.strip():
        stmt = stmt.where(GeoIpRecord.source == source.strip())
    stmt = stmt.order_by(order_expr, column if not descending else GeoIpRecord.id.asc())
    return paginate(db, stmt, params, geoip.record_to_dict)


@router.post("/geoip/records", status_code=http_status.HTTP_201_CREATED, summary="新增 GeoIP 记录")
def geoip_record_create(
    body: GeoIpCreateIn,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_admin),
) -> dict[str, Any]:
    row = geoip.create_record(db, body.model_dump())
    write_audit(
        db,
        request=request,
        user=user,
        action="system.geoip.create",
        resource_type="geoip_record",
        resource_id=row.id,
        outcome="success",
        status_code=201,
        detail={"cidr": row.cidr, "country_code": row.country_code},
    )
    db.commit()
    db.refresh(row)
    return geoip.record_to_dict(row)


@router.patch("/geoip/records/{record_id}", summary="更新 GeoIP 记录")
def geoip_record_update(
    record_id: int,
    body: GeoIpUpdateIn,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_admin),
) -> dict[str, Any]:
    changes = body.model_dump(exclude_unset=True)
    if not changes:
        raise ValidationAppError("没有可更新的字段")
    row = geoip.get_record_or_404(db, record_id)
    geoip.update_record(db, row, changes)
    write_audit(
        db,
        request=request,
        user=user,
        action="system.geoip.update",
        resource_type="geoip_record",
        resource_id=row.id,
        outcome="success",
        status_code=200,
        detail={"cidr": row.cidr, "fields": sorted(changes.keys())},
    )
    db.commit()
    db.refresh(row)
    return geoip.record_to_dict(row)


@router.delete("/geoip/records/{record_id}", status_code=http_status.HTTP_204_NO_CONTENT, summary="删除 GeoIP 记录")
def geoip_record_delete(
    record_id: int,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_admin),
) -> Response:
    row = geoip.get_record_or_404(db, record_id)
    cidr = row.cidr
    geoip.delete_record(db, row)
    write_audit(
        db,
        request=request,
        user=user,
        action="system.geoip.delete",
        resource_type="geoip_record",
        resource_id=record_id,
        outcome="success",
        status_code=204,
        detail={"cidr": cidr},
    )
    db.commit()
    return Response(status_code=http_status.HTTP_204_NO_CONTENT)


@router.post("/geoip/records/batch-delete", summary="批量删除 GeoIP 记录")
def geoip_records_batch_delete(
    body: BatchDeleteIn,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_admin),
) -> dict[str, Any]:
    result = geoip.batch_delete_records(db, list(body.ids))
    write_audit(
        db,
        request=request,
        user=user,
        action="system.geoip.batch_delete",
        resource_type="geoip_record",
        resource_id=None,
        outcome="success",
        status_code=200,
        detail={"deleted": result["deleted"], "deleted_ids": result["deleted_ids"][:100], "missing_ids": result["missing_ids"]},
    )
    db.commit()
    return result


@router.post("/geoip/import", summary="导入 GeoIP 记录（CSV/JSON）")
def geoip_import(
    body: GeoIpImportIn,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_admin),
) -> dict[str, Any]:
    result = geoip.import_records(db, fmt=body.format, content=body.content, mode=body.mode)
    write_audit(
        db,
        request=request,
        user=user,
        action="system.geoip.import",
        resource_type="geoip",
        outcome="success",
        status_code=200,
        detail={
            "format": body.format,
            "mode": body.mode,
            "total": result["total"],
            "created": result["created"],
            "updated": result["updated"],
            "skipped": result["skipped"],
            "failed": result["failed"],
        },
    )
    db.commit()
    return result


@router.get("/geoip/export", summary="导出 GeoIP 记录（CSV/JSON 附件）")
def geoip_export(
    request: Request,
    format: str = Query(default="csv"),
    db: Session = Depends(get_db),
    user: User = Depends(require_admin),
) -> Response:
    result = geoip.export_records(db, format)
    write_audit(
        db,
        request=request,
        user=user,
        action="system.geoip.export",
        resource_type="geoip",
        outcome="success",
        status_code=200,
        detail={"format": format, "rows": result["rows"]},
    )
    db.commit()
    return Response(
        content=result["content"],
        media_type=result["media_type"],
        headers={
            "Content-Disposition": f'attachment; filename="{result["filename"]}"',
            "X-Content-Type-Options": "nosniff",
            "X-Export-Rows": str(result["rows"]),
        },
    )


@router.get("/geoip/lookup", summary="查询 IP 归属地")
def geoip_lookup(
    ip: str = Query(min_length=1, max_length=64),
    db: Session = Depends(get_db),
    _user: User = Depends(require_role("viewer")),
) -> dict[str, Any]:
    return geoip.lookup_ip(db, ip)


@router.post("/geoip/reload", summary="重建 GeoIP 内存索引")
def geoip_reload(
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_admin),
) -> dict[str, Any]:
    result = geoip.reload_geoip(db)
    write_audit(
        db,
        request=request,
        user=user,
        action="system.geoip.reload",
        resource_type="geoip",
        outcome="success",
        status_code=200,
        detail={"records": result["records"], "demo_records": result["demo_records"]},
    )
    db.commit()
    return result


# ---------------------------------------------------------------------------
# GeoIP offline built-in dataset and online upgrade sources (t34)
# ---------------------------------------------------------------------------
@router.get("/geoip/countries", summary="GeoIP 国家/地区与主要城市参考数据")
def geoip_reference_catalog(
    _user: User = Depends(require_role("viewer")),
) -> dict[str, Any]:
    """静态国家/地区与主要城市参考坐标；不是 IP 查询的城市级归属结果。"""
    return geoip_data.get_reference_catalog()


@router.get("/geoip/status", summary="GeoIP 数据集与升级状态")
def geoip_status(
    _user: User = Depends(require_role("viewer")),
) -> dict[str, Any]:
    return geoip_data.get_status()


@router.put("/geoip/config", summary="更新 GeoIP 自动升级配置")
def geoip_config_update(
    body: GeoIpConfigIn,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_admin),
) -> dict[str, Any]:
    changes = body.model_dump(exclude_unset=True)
    if not changes:
        raise ValidationAppError("没有可更新的字段")
    result = geoip_data.update_config(changes)
    write_audit(
        db,
        request=request,
        user=user,
        action="system.geoip.config.update",
        resource_type="geoip_config",
        outcome="success",
        status_code=200,
        detail={"changes": changes},
    )
    db.commit()
    return result


@router.get("/geoip/sources", summary="GeoIP 升级源列表")
def geoip_sources_list(
    _user: User = Depends(require_role("viewer")),
) -> dict[str, Any]:
    items = geoip_data.list_sources()
    return {"items": items, "total": len(items)}


@router.post(
    "/geoip/sources",
    status_code=http_status.HTTP_201_CREATED,
    summary="新增 GeoIP 升级源",
)
def geoip_source_create(
    body: GeoIpSourceCreateIn,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_admin),
) -> dict[str, Any]:
    created = geoip_data.create_source(body.model_dump())
    write_audit(
        db,
        request=request,
        user=user,
        action="system.geoip.source.create",
        resource_type="geoip_source",
        resource_id=created["id"],
        outcome="success",
        status_code=201,
        detail={
            "name": created["name"],
            "format": created["format"],
            "enabled": created["enabled"],
            "is_default": created["is_default"],
        },
    )
    db.commit()
    return created


@router.patch("/geoip/sources/{source_id}", summary="更新 GeoIP 升级源")
def geoip_source_update(
    source_id: int,
    body: GeoIpSourceUpdateIn,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_admin),
) -> dict[str, Any]:
    changes = body.model_dump(exclude_unset=True)
    if not changes:
        raise ValidationAppError("没有可更新的字段")
    updated = geoip_data.update_source(source_id, changes)
    write_audit(
        db,
        request=request,
        user=user,
        action="system.geoip.source.update",
        resource_type="geoip_source",
        resource_id=source_id,
        outcome="success",
        status_code=200,
        detail={"fields": sorted(changes.keys()), "name": updated["name"]},
    )
    db.commit()
    return updated


@router.delete(
    "/geoip/sources/{source_id}",
    status_code=http_status.HTTP_204_NO_CONTENT,
    summary="删除 GeoIP 升级源（默认源不可删除）",
)
def geoip_source_delete(
    source_id: int,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_admin),
) -> Response:
    removed = geoip_data.delete_source(source_id)
    write_audit(
        db,
        request=request,
        user=user,
        action="system.geoip.source.delete",
        resource_type="geoip_source",
        resource_id=source_id,
        outcome="success",
        status_code=204,
        detail={"name": removed["name"], "is_default": removed["is_default"]},
    )
    db.commit()
    return Response(status_code=http_status.HTTP_204_NO_CONTENT)


@router.post("/geoip/sources/{source_id}/test", summary="测试 GeoIP 升级源（下载并校验，不激活）")
def geoip_source_test(
    source_id: int,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_admin),
) -> dict[str, Any]:
    result = geoip_data.test_source(source_id)
    write_audit(
        db,
        request=request,
        user=user,
        action="system.geoip.source.test",
        resource_type="geoip_source",
        resource_id=source_id,
        outcome="success" if result.get("ok") else "failed",
        status_code=200,
        detail={"ok": result.get("ok"), "record_count": result.get("record_count")},
    )
    db.commit()
    return result


@router.post("/geoip/upgrade", summary="立即从 GeoIP 升级源更新数据集")
def geoip_upgrade(
    request: Request,
    body: GeoIpUpgradeIn | None = None,
    db: Session = Depends(get_db),
    user: User = Depends(require_admin),
) -> dict[str, Any]:
    source_id = body.source_id if body is not None else None
    return geoip_data.run_upgrade(
        source_id=source_id,
        trigger="manual",
        db=db,
        request=request,
        user=user,
    )


@router.post("/geoip/rollback", summary="回滚到上一版 GeoIP 升级数据集")
def geoip_rollback(
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_admin),
) -> dict[str, Any]:
    return geoip_data.rollback(db=db, request=request, user=user)


# ---------------------------------------------------------------------------
# Services
# ---------------------------------------------------------------------------
@router.get("/services", summary="服务状态列表")
def system_services(
    _user: User = Depends(require_role("viewer")),
) -> dict[str, Any]:
    return services.list_services()


@router.post("/services/{name}/restart", summary="重启服务（Linux 托管单元需确认令牌）")
def system_service_restart(
    name: str,
    request: Request,
    response: Response,
    body: ServiceRestartIn | None = None,
    db: Session = Depends(get_db),
    user: User = Depends(require_admin),
) -> dict[str, Any]:
    token_source: Any = request
    if not request.headers.get("x-confirm-token") and body is not None and body.confirm_token:
        token_source = body.confirm_token
    return services.restart_service(
        db, name, request=request, user=user, response=response, token_source=token_source
    )


# ---------------------------------------------------------------------------
# Host reboot
# ---------------------------------------------------------------------------
@router.post("/host/reboot", summary="主机重启（需功能开关与确认令牌）")
def system_host_reboot(
    body: HostRebootIn,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    user: User = Depends(require_admin),
) -> dict[str, Any]:
    token_source: Any = request
    if not request.headers.get("x-confirm-token") and body.confirm_token:
        token_source = body.confirm_token
    return host.reboot_host(
        db,
        delay_seconds=int(body.delay_seconds),
        token_source=token_source,
        request=request,
        user=user,
        response=response,
    )


# ---------------------------------------------------------------------------
# Confirmation tokens
# ---------------------------------------------------------------------------
def _confirmation_dict(row: ConfirmationToken) -> dict[str, Any]:
    now = utcnow()
    expires = ensure_utc(row.expires_at)
    is_active = row.used_at is None and expires is not None and expires > now
    return {
        "id": row.id,
        "action": row.action,
        "target": row.target,
        "purpose": row.purpose,
        "issued_to": row.issued_to,
        "expires_at": to_iso(row.expires_at),
        "used_at": to_iso(row.used_at),
        "created_at": to_iso(row.created_at),
        "is_active": bool(is_active),
    }


@router.post(
    "/confirmations",
    status_code=http_status.HTTP_201_CREATED,
    summary="签发二次确认令牌（明文仅返回一次）",
)
def confirmation_create(
    body: ConfirmationCreateIn,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_admin),
) -> dict[str, Any]:
    try:
        ttl_seconds = int(get_setting(db, "security.confirm_token_ttl_seconds", 120))
    except Exception:
        ttl_seconds = 120
    ttl_seconds = max(1, ttl_seconds)
    purpose = (body.purpose or "host_action").strip()[:32] or "host_action"
    plain, row = issue_confirm_token(
        db,
        user,
        body.action,
        body.target,
        purpose=purpose,
        ttl_seconds=ttl_seconds,
    )
    expires_at = to_iso(row.expires_at)
    write_audit(
        db,
        request=request,
        user=user,
        action="system.confirmation.issue",
        resource_type="confirmation_token",
        resource_id=row.id,
        outcome="success",
        status_code=201,
        detail={
            "action": row.action,
            "target": row.target,
            "purpose": row.purpose,
            "expires_at": expires_at,
        },
    )
    db.commit()
    return {
        "token": plain,
        "token_type": "X-Confirm-Token",
        "action": row.action,
        "target": row.target,
        "purpose": row.purpose,
        "expires_at": expires_at,
        "expires_in_seconds": ttl_seconds,
    }


@router.get("/confirmations", summary="确认令牌签发记录（不含明文）")
def confirmations_list(
    params: PageParams = Depends(),
    db: Session = Depends(get_db),
    _user: User = Depends(require_admin),
) -> dict[str, Any]:
    stmt = select(ConfirmationToken).order_by(
        ConfirmationToken.created_at.desc(), ConfirmationToken.id.desc()
    )
    return paginate(db, stmt, params, _confirmation_dict)


# ---------------------------------------------------------------------------
# Offline full-machine upgrade (t74): backend queue + root helper
# ---------------------------------------------------------------------------
@router.get("/upgrade/offline/status", summary="系统内离线升级能力与状态（只读）")
def offline_upgrade_status(
    _user: User = Depends(require_role("viewer")),
) -> dict[str, Any]:
    return offline_upgrade.get_status()


@router.post(
    "/upgrade/offline",
    status_code=http_status.HTTP_202_ACCEPTED,
    summary="上传离线升级包并排队执行系统内离线升级",
)
def offline_upgrade_submit(
    request: Request,
    file: UploadFile = File(..., description="离线升级 ZIP 包"),
    sha256: str | None = Form(None, description="期望 SHA256（64 位十六进制）或 SHA256SUMS 文本"),
    sha256_file: UploadFile | None = File(None, description="SHA256 摘要或 SHA256SUMS 文本文件"),
    db: Session = Depends(get_db),
    user: User = Depends(require_admin),
) -> dict[str, Any]:
    return offline_upgrade.submit_upgrade(db, request, user, file, sha256, sha256_file)


@router.get("/upgrade/offline/jobs", summary="离线升级作业列表")
def offline_upgrade_jobs(
    params: PageParams = Depends(),
    _user: User = Depends(require_admin),
) -> dict[str, Any]:
    return offline_upgrade.list_jobs(params.page, params.page_size)


@router.get("/upgrade/offline/jobs/{job_id}", summary="离线升级作业详情")
def offline_upgrade_job_detail(
    job_id: str,
    _user: User = Depends(require_admin),
) -> dict[str, Any]:
    return offline_upgrade.get_job(job_id)


@router.get("/upgrade/online/status")
def online_upgrade_status(_user: User = Depends(require_role("viewer"))) -> dict[str, Any]:
    return online_upgrade.get_status()


@router.post("/upgrade/online/check")
def online_upgrade_check(
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_admin),
) -> dict[str, Any]:
    return online_upgrade.check_update(db, request, user)


@router.post("/upgrade/online/upgrade", status_code=http_status.HTTP_202_ACCEPTED)
def online_upgrade_submit(
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_admin),
) -> dict[str, Any]:
    return online_upgrade.submit_upgrade(db, request, user)


# ---------------------------------------------------------------------------
# Managed HTTPS server certificate (validation, atomic import, rollback)
# ---------------------------------------------------------------------------
async def _read_certificate_upload(upload: UploadFile | None, field: str, limit: int) -> bytes | None:
    if upload is None:
        return None
    data = await upload.read(limit + 1)
    if len(data) > limit:
        raise AppError(
            413,
            "PAYLOAD_TOO_LARGE",
            "上传内容超过大小限制",
            {"field": field, "max_bytes": limit},
        )
    return data


def _https_certificate_audit_detail(result: dict[str, Any]) -> dict[str, Any]:
    metadata = result.get("metadata") or {}
    return {
        "mode": result.get("mode"),
        "fingerprint_sha256": metadata.get("fingerprint_sha256"),
        "serial_number": metadata.get("serial_number"),
        "chain_length": metadata.get("chain_length"),
        "key_type": metadata.get("key_type"),
        "key_bits": metadata.get("key_bits"),
        "warnings": [item.get("code") for item in result.get("warnings") or []],
        "restart_required": bool(result.get("restart_required")),
        "backup_available": bool(result.get("backup_available")),
    }


@router.get("/https-certificate", summary="HTTPS 服务证书状态（不返回私钥）")
def https_certificate_get(_user: User = Depends(require_role("viewer"))) -> dict[str, Any]:
    return https_certificate.get_status()


@router.post("/https-certificate/validate", summary="校验 HTTPS 证书与私钥（仅校验，不写入）")
async def https_certificate_validate(
    certificate: UploadFile = File(...),
    private_key: UploadFile | None = File(None),
    password: str | None = Form(None),
    _user: User = Depends(require_admin),
) -> dict[str, Any]:
    cert_raw = await _read_certificate_upload(certificate, "certificate", https_certificate.MAX_PFX_BYTES)
    key_raw = await _read_certificate_upload(private_key, "private_key", https_certificate.MAX_KEY_BYTES)
    bundle = https_certificate.validate_material(cert_raw or b"", key_raw, password)
    return {
        "valid": True,
        "mode": bundle.metadata["mode"],
        "metadata": bundle.metadata,
        "warnings": bundle.metadata["warnings"],
    }


@router.post("/https-certificate/import", summary="导入 HTTPS 服务证书与私钥（原子写入，重启后生效）")
async def https_certificate_import(
    request: Request,
    certificate: UploadFile = File(...),
    private_key: UploadFile | None = File(None),
    password: str | None = Form(None),
    db: Session = Depends(get_db),
    user: User = Depends(require_admin),
) -> dict[str, Any]:
    cert_raw = await _read_certificate_upload(certificate, "certificate", https_certificate.MAX_PFX_BYTES)
    key_raw = await _read_certificate_upload(private_key, "private_key", https_certificate.MAX_KEY_BYTES)
    result = https_certificate.import_bundle(cert_raw or b"", key_raw, password)
    metadata = result["metadata"]
    write_audit(
        db,
        request=request,
        user=user,
        action="system.https_certificate.import",
        resource_type="https_certificate",
        resource_id=metadata.get("fingerprint_sha256"),
        outcome="success",
        status_code=200,
        detail=_https_certificate_audit_detail(result),
    )
    db.commit()
    return result


@router.post("/https-certificate/rollback", summary="回滚上一版 HTTPS 服务证书与私钥（重启后生效）")
def https_certificate_rollback(
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_admin),
) -> dict[str, Any]:
    result = https_certificate.rollback()
    metadata = result["metadata"]
    write_audit(
        db,
        request=request,
        user=user,
        action="system.https_certificate.rollback",
        resource_type="https_certificate",
        resource_id=metadata.get("fingerprint_sha256"),
        outcome="success",
        status_code=200,
        detail=_https_certificate_audit_detail(result),
    )
    db.commit()
    return result


# ---------------------------------------------------------------------------
# Startup hook: seed demo GeoIP data and rebuild the in-memory index.
# ---------------------------------------------------------------------------
def on_startup(app: Any = None) -> None:
    https_certificate.on_startup(app)
    geoip.on_startup(app)
    geoip_data.on_startup(app)
    hostmetrics.on_startup(app)
    from app.core.scheduler import scheduler

    scheduler.register(
        offline_upgrade.OBSERVER_JOB_NAME,
        offline_upgrade.observer_tick,
        offline_upgrade.OBSERVER_INTERVAL_SECONDS,
        initial_delay=offline_upgrade.OBSERVER_INTERVAL_SECONDS,
    )
    # Timely update prompt: periodically refresh the signed online-upgrade
    # status cache (check only; never downloads or installs automatically).
    if online_upgrade.auto_check_enabled():
        scheduler.register(
            online_upgrade.AUTO_CHECK_JOB_NAME,
            online_upgrade.auto_check_tick,
            online_upgrade.auto_check_interval_seconds(),
            initial_delay=online_upgrade.auto_check_initial_delay_seconds(),
        )
