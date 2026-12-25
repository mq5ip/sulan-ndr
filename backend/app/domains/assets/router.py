"""Assets domain routes: /assets (inventory, stats, import/export, discovery, merge, network settings)."""
from __future__ import annotations

import json
from typing import Any, Literal

from fastapi import APIRouter, Depends, Query, Request, Response
from sqlalchemy.orm import Session

from app.core import get_db
from app.core.deps import require_role
from app.core.errors import ValidationAppError
from app.core.pagination import PageParams
from app.core.schemas import BatchDeleteIn
from app.models.auth import User

from . import network, service
from .schemas import (
    AssetCreate,
    AssetUpdate,
    ConfirmRequest,
    DiscoveryRunRequest,
    IgnoreRequest,
    ImportRequest,
    MergeRequest,
    NetworkSettingsUpdate,
    SubnetBatchCreate,
    asset_to_dict,
    candidate_to_dict,
)

router = APIRouter(prefix="/assets", tags=["assets"])

_ASSET_FILTER_NAMES = (
    "q",
    "status",
    "is_internal",
    "device_type",
    "importance",
    "risk_level",
    "group_name",
    "tag",
    "department",
    "owner",
    "include_merged",
    "sort",
)


def _filters(**values: Any) -> dict[str, Any]:
    return {key: value for key, value in values.items() if value is not None and value != ""}


# ---------------------------------------------------------------------------
# Static routes (declared before /{asset_id})
# ---------------------------------------------------------------------------


@router.get("/stats")
def asset_stats(
    db: Session = Depends(get_db),
    actor: User = Depends(require_role("viewer")),
) -> dict:
    return service.get_stats(db)


@router.get("/export")
def export_assets(
    request: Request,
    format: Literal["csv", "json"] = Query(default="csv"),
    q: str | None = Query(default=None, max_length=256),
    status: str | None = Query(default=None, max_length=32),
    is_internal: bool | None = Query(default=None),
    device_type: str | None = Query(default=None, max_length=32),
    importance: str | None = Query(default=None, max_length=32),
    risk_level: str | None = Query(default=None, max_length=32),
    group_name: str | None = Query(default=None, max_length=128),
    tag: str | None = Query(default=None, max_length=64),
    department: str | None = Query(default=None, max_length=128),
    owner: str | None = Query(default=None, max_length=128),
    include_merged: bool = Query(default=False),
    sort: str = Query(default="-risk_score", max_length=32),
    db: Session = Depends(get_db),
    actor: User = Depends(require_role("viewer")),
) -> Response:
    filters = _filters(
        q=q,
        status=status,
        is_internal=is_internal,
        device_type=device_type,
        importance=importance,
        risk_level=risk_level,
        group_name=group_name,
        tag=tag,
        department=department,
        owner=owner,
        include_merged=include_merged,
        sort=sort,
    )
    result = service.export_assets(db, filters=filters, fmt=format, request=request, user=actor)
    headers = {
        "Content-Disposition": f'attachment; filename="{result["filename"]}"',
        "X-Export-Rows": str(result["rows"]),
    }
    return Response(content=result["content"], media_type=result["media_type"], headers=headers)


@router.post("/import")
def import_assets(
    request: Request,
    payload: ImportRequest,
    db: Session = Depends(get_db),
    actor: User = Depends(require_role("analyst")),
) -> dict:
    return service.import_assets(db, payload, request=request, user=actor)


@router.get("/import/template")
def import_template(
    format: Literal["csv"] = Query(default="csv"),
    actor: User = Depends(require_role("viewer")),
) -> Response:
    csv_text = service.import_template_csv()
    return Response(
        content=csv_text.encode("utf-8"),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="assets_import_template.csv"'},
    )


@router.get("/network-settings")
def get_network_settings(
    db: Session = Depends(get_db),
    actor: User = Depends(require_role("viewer")),
) -> dict:
    return network.get_network_settings(db)


@router.put("/network-settings")
def put_network_settings(
    request: Request,
    payload: NetworkSettingsUpdate,
    db: Session = Depends(get_db),
    actor: User = Depends(require_role("admin")),
) -> dict:
    data = payload.model_dump(exclude_unset=True)
    return network.update_network_settings(
        db,
        internal_cidrs=data.get("internal_cidrs"),
        exclude_cidrs=data.get("exclude_cidrs"),
        user_id=getattr(actor, "id", None),
        request=request,
        user=actor,
    )


@router.get("/discovery-candidates")
def list_discovery_candidates(
    status: str | None = Query(default="pending", max_length=16),
    source: str | None = Query(default=None, max_length=16),
    q: str | None = Query(default=None, max_length=256),
    params: PageParams = Depends(),
    db: Session = Depends(get_db),
    actor: User = Depends(require_role("viewer")),
) -> dict:
    if status == "":
        status = None
    return service.list_candidates(db, params, status=status, source=source, q=q)


@router.post("/discovery/run")
def run_discovery(
    request: Request,
    payload: DiscoveryRunRequest | None = None,
    db: Session = Depends(get_db),
    actor: User = Depends(require_role("analyst")),
) -> dict:
    body = payload or DiscoveryRunRequest()
    return service.run_discovery(
        db,
        lookback_hours=body.lookback_hours,
        sources=list(body.sources) if body.sources else None,
        request=request,
        user=actor,
    )


@router.post("/discovery-candidates/{candidate_id}/confirm")
def confirm_discovery_candidate(
    candidate_id: int,
    request: Request,
    payload: ConfirmRequest | None = None,
    db: Session = Depends(get_db),
    actor: User = Depends(require_role("analyst")),
) -> dict:
    return service.confirm_candidate(
        db, candidate_id, payload or ConfirmRequest(), request=request, user=actor
    )


@router.post("/discovery-candidates/{candidate_id}/ignore")
def ignore_discovery_candidate(
    candidate_id: int,
    request: Request,
    payload: IgnoreRequest | None = None,
    db: Session = Depends(get_db),
    actor: User = Depends(require_role("analyst")),
) -> dict:
    return service.ignore_candidate(
        db, candidate_id, payload or IgnoreRequest(), request=request, user=actor
    )


# ---------------------------------------------------------------------------
# Collection routes
# ---------------------------------------------------------------------------


@router.get("")
def list_assets(
    q: str | None = Query(default=None, max_length=256),
    status: str | None = Query(default=None, max_length=32),
    is_internal: bool | None = Query(default=None),
    device_type: str | None = Query(default=None, max_length=32),
    importance: str | None = Query(default=None, max_length=32),
    risk_level: str | None = Query(default=None, max_length=32),
    group_name: str | None = Query(default=None, max_length=128),
    tag: str | None = Query(default=None, max_length=64),
    department: str | None = Query(default=None, max_length=128),
    owner: str | None = Query(default=None, max_length=128),
    include_merged: bool = Query(default=False),
    sort: str = Query(default="-risk_score", max_length=32),
    params: PageParams = Depends(),
    db: Session = Depends(get_db),
    actor: User = Depends(require_role("viewer")),
) -> dict:
    filters = _filters(
        q=q,
        status=status,
        is_internal=is_internal,
        device_type=device_type,
        importance=importance,
        risk_level=risk_level,
        group_name=group_name,
        tag=tag,
        department=department,
        owner=owner,
        include_merged=include_merged,
        sort=sort,
    )
    return service.list_assets(db, params, filters=filters)


@router.post("", status_code=201)
def create_asset(
    request: Request,
    payload: AssetCreate,
    db: Session = Depends(get_db),
    actor: User = Depends(require_role("analyst")),
) -> dict:
    asset = service.create_asset(db, payload, request=request, user=actor)
    return asset_to_dict(asset)


@router.post("/batch-delete", summary="批量删除资产（管理员）")
def batch_delete_assets(
    request: Request,
    payload: BatchDeleteIn,
    db: Session = Depends(get_db),
    actor: User = Depends(require_role("admin")),
) -> dict:
    """Delete multiple assets by id; returns deleted/missing ids (single transaction)."""
    return service.batch_delete_assets(db, list(payload.ids), request=request, user=actor)


@router.post("/batch-subnet", status_code=201)
def batch_create_subnet(
    request: Request,
    payload: SubnetBatchCreate,
    db: Session = Depends(get_db),
    actor: User = Depends(require_role("analyst")),
) -> dict:
    """Create one asset per host address of a CIDR; existing IPs are skipped."""
    return service.batch_create_subnet(db, payload, request=request, user=actor)


# ---------------------------------------------------------------------------
# Per-asset routes
# ---------------------------------------------------------------------------


@router.get("/{asset_id}")
def get_asset(
    asset_id: int,
    db: Session = Depends(get_db),
    actor: User = Depends(require_role("viewer")),
) -> dict:
    asset = service.get_asset_or_404(db, asset_id)
    return asset_to_dict(asset)


@router.patch("/{asset_id}")
def update_asset(
    asset_id: int,
    request: Request,
    payload: AssetUpdate,
    db: Session = Depends(get_db),
    actor: User = Depends(require_role("analyst")),
) -> dict:
    asset = service.update_asset(db, asset_id, payload, request=request, user=actor)
    return asset_to_dict(asset)


@router.delete("/{asset_id}", status_code=204)
def delete_asset(
    asset_id: int,
    request: Request,
    db: Session = Depends(get_db),
    actor: User = Depends(require_role("admin")),
) -> Response:
    service.delete_asset(db, asset_id, request=request, user=actor)
    return Response(status_code=204)


@router.get("/{asset_id}/profile")
def asset_profile(
    asset_id: int,
    db: Session = Depends(get_db),
    actor: User = Depends(require_role("viewer")),
) -> dict:
    return service.get_profile(db, asset_id)


@router.post("/{asset_id}/merge")
def merge_asset(
    asset_id: int,
    request: Request,
    payload: MergeRequest,
    db: Session = Depends(get_db),
    actor: User = Depends(require_role("analyst")),
) -> dict:
    return service.merge_assets(db, asset_id, list(payload.merge_asset_ids), request=request, user=actor)
