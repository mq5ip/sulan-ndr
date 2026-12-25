"""Network domain routes: /network (interfaces, static routes, DNS)."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Query, Request, Response
from fastapi import status as http_status
from sqlalchemy.orm import Session

from app.core.db import get_db
from app.core.deps import require_admin, require_role
from app.core.pagination import PageParams
from app.core.schemas import BatchDeleteIn
from app.models.auth import User

from . import service
from .schemas import (
    DnsUpdateIn,
    InterfaceUpdateIn,
    RouteCreateIn,
    RouteUpdateIn,
    RoutesApplyIn,
)

router = APIRouter(prefix="/network", tags=["network"])


def _token_source(request: Request, body_token: str | None) -> Any:
    if request.headers.get("x-confirm-token"):
        return request
    if body_token:
        return body_token
    return request


# ---------------------------------------------------------------------------
# Interfaces
# ---------------------------------------------------------------------------
@router.get("/interfaces", summary="网卡列表（系统实际 + 数据库合并视图）")
def interfaces_list(
    db: Session = Depends(get_db),
    _user: User = Depends(require_role("viewer")),
) -> dict[str, Any]:
    return service.list_network_interfaces(db)


@router.post("/interfaces/{name}/preview", summary="网卡配置预览（dry-run，无副作用）")
def interface_preview(
    name: str,
    body: InterfaceUpdateIn,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_admin),
) -> dict[str, Any]:
    payload = body.model_dump(exclude_unset=True)
    for key in ("dry_run", "allow_reconnect", "confirm_token"):
        payload.pop(key, None)
    return service.preview_interface(db, name, payload, request=request, user=user)


def _interface_update(
    name: str,
    body: InterfaceUpdateIn,
    request: Request,
    db: Session,
    user: User,
) -> dict[str, Any]:
    payload = body.model_dump(exclude_unset=True)
    dry_run = bool(payload.pop("dry_run", False))
    allow_reconnect = bool(payload.pop("allow_reconnect", False))
    token_from_body = payload.pop("confirm_token", None)
    token_source = _token_source(request, token_from_body)
    return service.update_interface(
        db,
        name,
        payload,
        request=request,
        user=user,
        token_source=token_source,
        dry_run=dry_run,
        allow_reconnect=allow_reconnect,
    )


@router.patch("/interfaces/{name}", summary="更新网卡配置（元数据即时保存；L3 在 Linux 需确认令牌）")
def interface_update(
    name: str,
    body: InterfaceUpdateIn,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_admin),
) -> dict[str, Any]:
    return _interface_update(name, body, request, db, user)


@router.put("/interfaces/{name}", include_in_schema=False, summary="更新网卡配置（PATCH 别名）")
def interface_update_alias(
    name: str,
    body: InterfaceUpdateIn,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_admin),
) -> dict[str, Any]:
    return _interface_update(name, body, request, db, user)


# ---------------------------------------------------------------------------
# Static routes
# ---------------------------------------------------------------------------
@router.get("/routes", summary="静态路由列表（可附带系统路由表）")
def routes_list(
    enabled: bool | None = Query(default=None),
    interface: str | None = Query(default=None, max_length=64),
    include_system: bool = Query(default=False),
    params: PageParams = Depends(),
    db: Session = Depends(get_db),
    _user: User = Depends(require_role("viewer")),
) -> dict[str, Any]:
    return service.list_routes(
        db, params, enabled=enabled, interface=interface, include_system=include_system
    )


@router.post(
    "/routes",
    status_code=http_status.HTTP_201_CREATED,
    summary="新增静态路由（仅保存，不自动应用）",
)
def route_create(
    body: RouteCreateIn,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_admin),
) -> dict[str, Any]:
    return service.create_route(db, body.model_dump(), request=request, user=user)


@router.post("/routes/preview", summary="静态路由应用预览（dry-run，无副作用）")
def routes_preview(
    body: RoutesApplyIn,
    db: Session = Depends(get_db),
    _user: User = Depends(require_admin),
) -> dict[str, Any]:
    return service.preview_routes(db, body.route_ids)


@router.post("/routes/apply", summary="应用静态路由（非 Linux 模拟；Linux 需确认令牌）")
def routes_apply(
    body: RoutesApplyIn,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_admin),
) -> dict[str, Any]:
    token_source = _token_source(request, body.confirm_token)
    return service.apply_routes(
        db,
        body.route_ids,
        dry_run=bool(body.dry_run),
        token_source=token_source,
        request=request,
        user=user,
    )


@router.patch("/routes/{route_id}", summary="更新静态路由（不自动应用）")
def route_update(
    route_id: int,
    body: RouteUpdateIn,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_admin),
) -> dict[str, Any]:
    changes = body.model_dump(exclude_unset=True)
    return service.update_route(db, route_id, changes, request=request, user=user)


@router.delete(
    "/routes/{route_id}",
    status_code=http_status.HTTP_204_NO_CONTENT,
    summary="删除静态路由（不自动应用）",
)
def route_delete(
    route_id: int,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_admin),
) -> Response:
    service.delete_route(db, route_id, request=request, user=user)
    return Response(status_code=http_status.HTTP_204_NO_CONTENT)


@router.post("/routes/batch-delete", summary="批量删除静态路由（不自动应用）")
def routes_batch_delete(
    body: BatchDeleteIn,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_admin),
) -> dict[str, Any]:
    return service.batch_delete_routes(db, list(body.ids), request=request, user=user)


# ---------------------------------------------------------------------------
# DNS
# ---------------------------------------------------------------------------
@router.get("/dns", summary="DNS 配置")
def dns_get(
    db: Session = Depends(get_db),
    _user: User = Depends(require_role("viewer")),
) -> dict[str, Any]:
    return service.get_dns(db)


@router.put("/dns", summary="更新 DNS 配置（非 Linux 保存设置模拟；Linux 写 resolv.conf 需确认令牌）")
def dns_put(
    body: DnsUpdateIn,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_admin),
) -> dict[str, Any]:
    payload = body.model_dump()
    token_from_body = payload.pop("confirm_token", None)
    dry_run = bool(payload.pop("dry_run", False))
    if dry_run:
        return service.preview_dns(payload)
    token_source = _token_source(request, token_from_body)
    return service.update_dns(db, payload, token_source=token_source, request=request, user=user)


@router.post("/dns/preview", summary="DNS 配置预览（dry-run，无副作用）")
def dns_preview(
    body: DnsUpdateIn,
    db: Session = Depends(get_db),
    _user: User = Depends(require_admin),
) -> dict[str, Any]:
    payload = body.model_dump()
    for key in ("confirm_token", "dry_run"):
        payload.pop(key, None)
    return service.preview_dns(payload)
