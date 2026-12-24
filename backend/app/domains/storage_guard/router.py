"""Storage guard routes: /system/storage/* (overview, watermark guard, manual purge)."""
from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from app.core.audit import write_audit
from app.core.confirm import require_confirm_token
from app.core.db import get_db
from app.core.deps import require_admin, require_role
from app.models.auth import User

from . import service

router = APIRouter(prefix="/system/storage", tags=["system"])

PurgeTarget = Literal["flows", "dns", "tls", "logs", "alerts", "audit", "pcap", "files"]


class DiskGuardIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    force: bool = False
    confirm_token: str | None = Field(default=None, max_length=256)


class PurgePreviewIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    targets: list[PurgeTarget] = Field(min_length=1, max_length=8)
    older_than_days: int = Field(default=30, ge=1, le=3650)


class PurgeIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    targets: list[PurgeTarget] = Field(min_length=1, max_length=8)
    older_than_days: int = Field(default=30, ge=1, le=3650)
    confirm_token: str | None = Field(default=None, max_length=256)


@router.get("/overview", summary="存储与磁盘水位概览")
def storage_overview(
    db: Session = Depends(get_db),
    _user: User = Depends(require_role("viewer")),
) -> dict[str, Any]:
    return service.storage_overview(db)


@router.post("/disk-guard", summary="立即执行磁盘水位清理（force=true 需确认令牌）")
def storage_disk_guard(
    body: DiskGuardIn,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_admin),
) -> dict[str, Any]:
    token_source: Any = request
    if not request.headers.get("x-confirm-token") and body.confirm_token:
        token_source = body.confirm_token
    if body.force:
        require_confirm_token(db, token_source, "storage.purge", "system", user=user)
        db.commit()
    result = service.enforce_disk_guard(force=bool(body.force))
    write_audit(
        db,
        request=request,
        user=user,
        action="system.storage.disk_guard",
        resource_type="storage",
        outcome="success",
        status_code=200,
        detail={
            "forced": bool(body.force),
            "triggered": bool(result.get("triggered")),
            "removed": result.get("removed"),
            "usage_before": (result.get("usage_before") or {}).get("percent"),
            "usage_after": (result.get("usage_after") or {}).get("percent"),
        },
    )
    db.commit()
    return result


@router.post("/purge/preview", summary="预览手动清理将删除的数据量（不落库）")
def storage_purge_preview(
    body: PurgePreviewIn,
    db: Session = Depends(get_db),
    _user: User = Depends(require_admin),
) -> dict[str, Any]:
    return service.purge_preview(db, targets=body.targets, older_than_days=body.older_than_days)


@router.post("/purge", summary="手动清理指定类型的历史数据（需确认令牌）")
def storage_purge(
    body: PurgeIn,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_admin),
) -> dict[str, Any]:
    token_source: Any = request
    if not request.headers.get("x-confirm-token") and body.confirm_token:
        token_source = body.confirm_token
    require_confirm_token(db, token_source, "storage.purge", "system", user=user)
    db.commit()
    result = service.execute_purge(db, targets=body.targets, older_than_days=body.older_than_days)
    write_audit(
        db,
        request=request,
        user=user,
        action="system.storage.purge",
        resource_type="storage",
        outcome="success",
        status_code=200,
        detail={
            "targets": body.targets,
            "older_than_days": body.older_than_days,
            "total_removed": result.get("total_removed"),
            "removed": result.get("removed"),
        },
    )
    db.commit()
    return result


def on_startup(app: Any = None) -> None:
    service.ensure_scheduler_jobs()
