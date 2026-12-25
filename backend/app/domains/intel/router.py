"""Intel domain routes (prefix /intel): IOC library, lookup, providers, sandbox."""
from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from fastapi import APIRouter, Depends, Query, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core import (
    AppError,
    PageParams,
    ValidationAppError,
    get_db,
    parse_datetime,
    require_admin,
    require_analyst,
    require_role,
)
from app.core.schemas import BatchDeleteIn
from app.models.auth import User

from . import feed, ioc_service, lookup, matcher, providers as provider_service, sandbox
from .normalize import IOC_TYPES, THREAT_LEVELS

router = APIRouter(prefix="/intel", tags=["intel"])


# ---------------------------------------------------------------------------
# Request bodies
# ---------------------------------------------------------------------------
class IocCreateIn(BaseModel):
    ioc_type: str
    value: str
    threat_type: str | None = None
    threat_level: str | None = None
    confidence: float | None = None
    source: str | None = None
    source_ref: str | None = None
    description: str | None = None
    tags: list[str] | None = None
    tlp: str | None = None
    first_seen: str | None = None
    last_seen: str | None = None
    expires_at: str | None = None


class IocPatchIn(BaseModel):
    threat_type: str | None = None
    threat_level: str | None = None
    confidence: float | None = None
    description: str | None = None
    tags: list[str] | None = None
    tlp: str | None = None
    expires_at: str | None = None
    is_active: bool | None = None
    source_ref: str | None = None


class IocImportIn(BaseModel):
    format: Literal["csv", "json", "txt"]
    content: str
    mode: Literal["skip", "upsert"] = "skip"
    source: str | None = None
    source_ref: str | None = None
    dry_run: bool = False


class IocBatchIn(BaseModel):
    action: Literal["delete", "enable", "disable"]
    ids: list[int] = Field(default_factory=list)


class LookupIn(BaseModel):
    indicator: str
    indicator_type: str | None = None


class ProviderCreateIn(BaseModel):
    name: str
    provider: Literal["threatbook", "otx", "abuse_ch", "generic"]
    enabled: bool | None = None
    api_key: str | None = None
    base_url: str | None = None
    timeout_seconds: float | None = None
    rate_limit_per_minute: int | None = None
    cache_ttl_seconds: int | None = None
    config: dict[str, Any] | None = None


class ProviderPatchIn(BaseModel):
    name: str | None = None
    provider: str | None = None
    enabled: bool | None = None
    api_key: str | None = None
    base_url: str | None = None
    timeout_seconds: float | None = None
    rate_limit_per_minute: int | None = None
    cache_ttl_seconds: int | None = None
    config: dict[str, Any] | None = None


class SandboxSubmitIn(BaseModel):
    file_id: int
    engine: Literal["local_static", "simulated", "remote_api"] = "local_static"
    force: bool = False


class IocSourceCreateIn(BaseModel):
    name: str
    url: str
    format: str = "lines"
    enabled: bool = True
    auto_sync: bool = True
    interval_minutes: int = 360
    threat_type: str = "unknown"
    threat_level: str = "malicious"
    confidence: float = 80.0
    tlp: str = "amber"
    tags: list[str] = Field(default_factory=list)
    description: str | None = None
    homepage: str | None = None
    license: str | None = None
    attribution: str | None = None
    parser_config: dict[str, Any] | None = None


class IocSourcePatchIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str | None = None
    url: str | None = None
    format: str | None = None
    enabled: bool | None = None
    auto_sync: bool | None = None
    interval_minutes: int | None = None
    threat_type: str | None = None
    threat_level: str | None = None
    confidence: float | None = None
    tlp: str | None = None
    tags: list[str] | None = None
    description: str | None = None
    homepage: str | None = None
    license: str | None = None
    attribution: str | None = None
    parser_config: dict[str, Any] | None = None
    kind: str | None = None
    builtin_key: str | None = None


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _parse_optional(value: str | None, field: str) -> datetime | None:
    if value is None or str(value).strip() == "":
        return None
    return parse_datetime(value, field)


def _ioc_filters(
    ioc_type: str | None,
    threat_type: str | None,
    threat_level: str | None,
    source: str | None,
    is_active: bool | None,
    expired: bool | None,
    start: str | None,
    end: str | None,
    q: str | None,
) -> dict[str, Any]:
    if ioc_type and ioc_type not in IOC_TYPES:
        raise ValidationAppError(
            f"ioc_type 必须为 {', '.join(IOC_TYPES)} 之一",
            details=[{"field": "ioc_type", "message": "不支持的 IOC 类型"}],
        )
    if threat_level and threat_level not in THREAT_LEVELS:
        raise ValidationAppError(
            f"threat_level 必须为 {', '.join(THREAT_LEVELS)} 之一",
            details=[{"field": "threat_level", "message": "不支持的威胁等级"}],
        )
    return {
        "ioc_type": ioc_type,
        "threat_type": threat_type,
        "threat_level": threat_level,
        "source": source,
        "is_active": is_active,
        "expired": expired,
        "start": _parse_optional(start, "start"),
        "end": _parse_optional(end, "end"),
        "q": q,
    }


# ---------------------------------------------------------------------------
# IOC library
# ---------------------------------------------------------------------------
@router.get("/iocs", summary="IOC 列表")
def intel_iocs_list(
    ioc_type: str | None = None,
    threat_type: str | None = None,
    threat_level: str | None = None,
    source: str | None = None,
    is_active: bool | None = None,
    expired: bool | None = None,
    tag: str | None = None,
    start: str | None = None,
    end: str | None = None,
    q: str | None = None,
    sort: str = "-created_at",
    params: PageParams = Depends(),
    db: Session = Depends(get_db),
    _user: User = Depends(require_role("viewer")),
) -> dict[str, Any]:
    filters = _ioc_filters(ioc_type, threat_type, threat_level, source, is_active, expired, start, end, q)
    return ioc_service.list_iocs(
        db,
        page=params.page,
        page_size=params.page_size,
        sort=sort,
        tag=tag,
        **filters,
    )


@router.post("/iocs/import", summary="批量导入 IOC（csv/json/txt）")
def intel_iocs_import(
    body: IocImportIn,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_analyst),
) -> dict[str, Any]:
    size = len(body.content.encode("utf-8"))
    if size > ioc_service.MAX_IMPORT_BYTES:
        raise AppError(
            413,
            "PAYLOAD_TOO_LARGE",
            "导入内容超过 2MB 限制",
            details={"limit": "2MB", "size": size},
        )
    return ioc_service.import_iocs(
        db,
        fmt=body.format,
        content=body.content,
        mode=body.mode,
        source=body.source,
        source_ref=body.source_ref,
        dry_run=body.dry_run,
        user=user,
        request=request,
    )


@router.get("/iocs/export", summary="导出 IOC（csv/json）")
def intel_iocs_export(
    request: Request,
    format: str = Query("csv", pattern="^(csv|json)$"),
    ioc_type: str | None = None,
    threat_type: str | None = None,
    threat_level: str | None = None,
    source: str | None = None,
    is_active: bool | None = None,
    expired: bool | None = None,
    tag: str | None = None,
    start: str | None = None,
    end: str | None = None,
    q: str | None = None,
    db: Session = Depends(get_db),
    user: User = Depends(require_role("viewer")),
) -> Response:
    filters = _ioc_filters(ioc_type, threat_type, threat_level, source, is_active, expired, start, end, q)
    content, filename, media_type = ioc_service.export_iocs(
        db, fmt=format, tag=tag, user=user, request=request, **filters
    )
    headers = {
        "Content-Disposition": f'attachment; filename="{filename}"',
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "no-store",
    }
    return Response(content=content, media_type=media_type, headers=headers)


@router.post("/iocs/batch", summary="批量操作 IOC（delete/enable/disable）")
def intel_iocs_batch(
    body: IocBatchIn,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_analyst),
) -> dict[str, Any]:
    return ioc_service.batch_iocs(db, body.action, body.ids, user=user, request=request)


@router.post("/iocs", status_code=201, summary="新增 IOC")
def intel_iocs_create(
    body: IocCreateIn,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_analyst),
) -> dict[str, Any]:
    payload = body.model_dump(exclude_unset=True)
    ioc = ioc_service.create_ioc(db, payload, user=user, request=request)
    return ioc_service.ioc_to_dict(ioc)


@router.get("/iocs/{ioc_id}", summary="IOC 详情")
def intel_iocs_detail(
    ioc_id: int,
    db: Session = Depends(get_db),
    _user: User = Depends(require_role("viewer")),
) -> dict[str, Any]:
    return ioc_service.ioc_to_dict(ioc_service.get_ioc(db, ioc_id))


@router.patch("/iocs/{ioc_id}", summary="更新 IOC")
def intel_iocs_patch(
    ioc_id: int,
    body: IocPatchIn,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_analyst),
) -> dict[str, Any]:
    ioc = ioc_service.get_ioc(db, ioc_id)
    payload = body.model_dump(exclude_unset=True)
    if not payload:
        return ioc_service.ioc_to_dict(ioc)
    ioc = ioc_service.patch_ioc(db, ioc, payload, user=user, request=request)
    return ioc_service.ioc_to_dict(ioc)


@router.delete("/iocs/{ioc_id}", status_code=204, summary="删除 IOC")
def intel_iocs_delete(
    ioc_id: int,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_analyst),
) -> Response:
    ioc = ioc_service.get_ioc(db, ioc_id)
    ioc_service.delete_ioc(db, ioc, user=user, request=request)
    return Response(status_code=204)


@router.get("/stats", summary="IOC 库统计")
def intel_stats(
    db: Session = Depends(get_db),
    _user: User = Depends(require_role("viewer")),
) -> dict[str, Any]:
    return ioc_service.ioc_stats(db)


# ---------------------------------------------------------------------------
# Lookup + query log
# ---------------------------------------------------------------------------
@router.post("/lookup", summary="威胁情报查询（本地 IOC + 外部情报源）")
def intel_lookup(
    body: LookupIn,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_analyst),
) -> dict[str, Any]:
    return lookup.lookup_indicator(
        db,
        indicator=body.indicator,
        indicator_type=body.indicator_type,
        user=user,
        request=request,
    )


@router.get("/queries", summary="情报查询记录")
def intel_queries(
    provider: str | None = None,
    status: str | None = None,
    indicator: str | None = None,
    start: str | None = None,
    end: str | None = None,
    sort: str = "-created_at",
    params: PageParams = Depends(),
    db: Session = Depends(get_db),
    _user: User = Depends(require_role("viewer")),
) -> dict[str, Any]:
    return lookup.list_queries(
        db,
        provider=provider,
        status=status,
        indicator=indicator,
        start=_parse_optional(start, "start"),
        end=_parse_optional(end, "end"),
        page=params.page,
        page_size=params.page_size,
        sort=sort,
    )


# ---------------------------------------------------------------------------
# Providers
# ---------------------------------------------------------------------------
@router.get("/providers", summary="情报提供方列表")
def intel_providers_list(
    db: Session = Depends(get_db),
    _user: User = Depends(require_role("viewer")),
) -> dict[str, Any]:
    return provider_service.list_providers(db)


@router.post("/providers", status_code=201, summary="新增情报提供方")
def intel_providers_create(
    body: ProviderCreateIn,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_admin),
) -> dict[str, Any]:
    payload = body.model_dump(exclude_unset=True)
    provider = provider_service.create_provider(db, payload, user=user, request=request)
    return provider_service.provider_to_dict(provider)


@router.post("/providers/batch-delete", summary="批量删除情报提供方")
def intel_providers_batch_delete(
    payload: BatchDeleteIn,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_admin),
) -> dict[str, Any]:
    from sqlalchemy import delete as sa_delete
    from app.core import write_audit
    from app.models.intel import IntelCache, IntelProvider

    ids = list(payload.ids)
    found = {p.id: p for p in db.scalars(select(IntelProvider).where(IntelProvider.id.in_(ids))).all()}
    deleted_ids: list[int] = []
    missing_ids: list[int] = []
    for pid in ids:
        row = found.get(pid)
        if row is None:
            missing_ids.append(pid)
            continue
        db.execute(sa_delete(IntelCache).where(IntelCache.provider == row.name))
        db.delete(row)
        db.flush()
        deleted_ids.append(pid)
    write_audit(
        db, request=request, user=user, action="intel.provider.batch_delete",
        resource_type="intel_provider", resource_id=None,
        detail={"deleted": len(deleted_ids), "deleted_ids": deleted_ids[:100], "missing_ids": missing_ids[:100]},
    )
    db.commit()
    return {"deleted": len(deleted_ids), "deleted_ids": deleted_ids, "missing_ids": missing_ids}


@router.get("/providers/{provider_id}", summary="情报提供方详情")
def intel_providers_detail(
    provider_id: int,
    db: Session = Depends(get_db),
    _user: User = Depends(require_role("viewer")),
) -> dict[str, Any]:
    return provider_service.provider_to_dict(provider_service.get_provider(db, provider_id))


@router.patch("/providers/{provider_id}", summary="更新情报提供方")
def intel_providers_patch(
    provider_id: int,
    body: ProviderPatchIn,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_admin),
) -> dict[str, Any]:
    provider = provider_service.get_provider(db, provider_id)
    payload = body.model_dump(exclude_unset=True)
    if not payload:
        return provider_service.provider_to_dict(provider)
    provider = provider_service.patch_provider(db, provider, payload, user=user, request=request)
    return provider_service.provider_to_dict(provider)


@router.delete("/providers/{provider_id}", status_code=204, summary="删除情报提供方")
def intel_providers_delete(
    provider_id: int,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_admin),
) -> Response:
    provider = provider_service.get_provider(db, provider_id)
    provider_service.delete_provider(db, provider, user=user, request=request)
    return Response(status_code=204)


@router.post("/providers/{provider_id}/test", summary="测试情报提供方连通性")
def intel_providers_test(
    provider_id: int,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_admin),
) -> dict[str, Any]:
    provider = provider_service.get_provider(db, provider_id)
    return provider_service.test_provider(db, provider, user=user, request=request)


# ---------------------------------------------------------------------------
# Sandbox
# ---------------------------------------------------------------------------
@router.get("/sandbox/submissions", summary="沙箱提交记录列表")
def intel_sandbox_list(
    file_id: int | None = None,
    status: str | None = None,
    verdict: str | None = None,
    engine: str | None = None,
    is_simulated: bool | None = None,
    start: str | None = None,
    end: str | None = None,
    include: str | None = None,
    sort: str = "-created_at",
    params: PageParams = Depends(),
    db: Session = Depends(get_db),
    _user: User = Depends(require_role("viewer")),
) -> dict[str, Any]:
    include_report = False
    if include:
        include_report = "report" in {part.strip().lower() for part in include.split(",")}
    return sandbox.list_submissions(
        db,
        file_id=file_id,
        status=status,
        verdict=verdict,
        engine=engine,
        is_simulated=is_simulated,
        start=_parse_optional(start, "start"),
        end=_parse_optional(end, "end"),
        include_report=include_report,
        page=params.page,
        page_size=params.page_size,
        sort=sort,
    )


@router.post("/sandbox/submissions", summary="提交样本到沙箱（静态分析，不执行样本）")
def intel_sandbox_submit(
    body: SandboxSubmitIn,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_analyst),
) -> JSONResponse:
    data, created = sandbox.submit(
        db,
        body.file_id,
        engine=body.engine,
        force=bool(body.force),
        user=user,
        request=request,
    )
    return JSONResponse(status_code=201 if created else 200, content=data)


@router.get("/sandbox/submissions/{submission_id}", summary="沙箱提交详情")
def intel_sandbox_detail(
    submission_id: int,
    db: Session = Depends(get_db),
    _user: User = Depends(require_role("viewer")),
) -> dict[str, Any]:
    sub = sandbox.get_submission(db, submission_id)
    return sandbox.submission_to_dict(sub, include_report=True)


# ---------------------------------------------------------------------------
# IOC feed sources (bulk subscriptions, distinct from IntelProvider lookups)
# ---------------------------------------------------------------------------
@router.get("/ioc-sources", summary="IOC 订阅源列表")
def intel_ioc_sources_list(
    kind: str | None = None,
    enabled: bool | None = None,
    auto_sync: bool | None = None,
    q: str | None = None,
    sort: str = "-created_at",
    params: PageParams = Depends(),
    db: Session = Depends(get_db),
    _user: User = Depends(require_role("viewer")),
) -> dict[str, Any]:
    return feed.list_sources(
        db,
        kind=kind,
        enabled=enabled,
        auto_sync=auto_sync,
        q=q,
        page=params.page,
        page_size=params.page_size,
        sort=sort,
    )


@router.post("/ioc-sources", status_code=201, summary="创建 IOC 订阅源")
def intel_ioc_sources_create(
    body: IocSourceCreateIn,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_admin),
) -> dict[str, Any]:
    source = feed.create_source(db, body.model_dump(exclude_unset=True), user=user, request=request)
    return feed.source_to_dict(source)


@router.post("/ioc-sources/sync-all", summary="同步全部启用的 IOC 订阅源")
def intel_ioc_sources_sync_all(
    request: Request,
    due_only: bool = False,
    db: Session = Depends(get_db),
    user: User = Depends(require_admin),
) -> dict[str, Any]:
    return feed.sync_all_sources(db, due_only=due_only, user=user, request=request)


@router.post("/ioc-sources/batch-delete", summary="批量删除 IOC 订阅源（内置源跳过）")
def intel_ioc_sources_batch_delete(
    payload: BatchDeleteIn,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_admin),
) -> dict[str, Any]:
    from app.core import write_audit
    from app.models.intel import IocSource

    ids = list(payload.ids)
    found = {s.id: s for s in db.scalars(select(IocSource).where(IocSource.id.in_(ids))).all()}
    deleted_ids: list[int] = []
    missing_ids: list[int] = []
    skipped: list[dict[str, Any]] = []
    for sid in ids:
        row = found.get(sid)
        if row is None:
            missing_ids.append(sid)
            continue
        if row.kind == "builtin":
            skipped.append({"id": sid, "reason": "builtin_source"})
            continue
        db.delete(row)
        db.flush()
        deleted_ids.append(sid)
    write_audit(
        db, request=request, user=user, action="intel.ioc_source.batch_delete",
        resource_type="ioc_source", resource_id=None,
        detail={"deleted": len(deleted_ids), "deleted_ids": deleted_ids[:100], "missing_ids": missing_ids[:100], "skipped": len(skipped)},
    )
    db.commit()
    return {"deleted": len(deleted_ids), "deleted_ids": deleted_ids, "missing_ids": missing_ids, "skipped": skipped}


@router.get("/ioc-sources/{source_id}", summary="IOC 订阅源详情")
def intel_ioc_sources_detail(
    source_id: int,
    db: Session = Depends(get_db),
    _user: User = Depends(require_role("viewer")),
) -> dict[str, Any]:
    return feed.source_to_dict(feed.get_source(db, source_id))


@router.patch("/ioc-sources/{source_id}", summary="更新 IOC 订阅源")
def intel_ioc_sources_patch(
    source_id: int,
    body: IocSourcePatchIn,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_admin),
) -> dict[str, Any]:
    source = feed.get_source(db, source_id)
    payload = body.model_dump(exclude_unset=True)
    if not payload:
        return feed.source_to_dict(source)
    source = feed.patch_source(db, source, payload, user=user, request=request)
    return feed.source_to_dict(source)


@router.delete("/ioc-sources/{source_id}", status_code=204, summary="删除 IOC 订阅源")
def intel_ioc_sources_delete(
    source_id: int,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_admin),
) -> Response:
    source = feed.get_source(db, source_id)
    feed.delete_source(db, source, user=user, request=request)
    return Response(status_code=204)


@router.post("/ioc-sources/{source_id}/test", summary="只读探测 IOC 订阅源")
def intel_ioc_sources_test(
    source_id: int,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_admin),
) -> dict[str, Any]:
    source = feed.get_source(db, source_id)
    return feed.probe_source(db, source, user=user, request=request)


@router.post("/ioc-sources/{source_id}/sync", summary="同步指定 IOC 订阅源")
def intel_ioc_sources_sync(
    source_id: int,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_admin),
) -> dict[str, Any]:
    return feed.sync_source(db, source_id, user=user, request=request)


# ---------------------------------------------------------------------------
# Startup hook
# ---------------------------------------------------------------------------
def on_startup(app: Any = None) -> None:
    """Subscribe IOC matchers to capture events and register cleanup job."""
    matcher.install_hooks(app)
    feed.install_feed_hooks(app)


__all__ = ["router", "on_startup", "matcher", "feed"]
