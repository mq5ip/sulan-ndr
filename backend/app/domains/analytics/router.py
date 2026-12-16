"""Analytics domain routes (prefix /analytics)."""
from __future__ import annotations

from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core import (
    PageParams,
    get_db,
    parse_datetime,
    require_analyst,
    require_role,
    scheduler,
)
from app.models.auth import User

from . import baselines as baseline_impl
from . import service
from .registry import BUILTIN_DETECTOR_NAMES

router = APIRouter(prefix="/analytics", tags=["analytics"])

JOB_NAME = "analytics.detectors"
JOB_INTERVAL_SECONDS = 60.0
JOB_INITIAL_DELAY_SECONDS = 45.0


class DetectorPatchIn(BaseModel):
    enabled: bool | None = None
    config: dict[str, Any] | None = None


class DetectorRunIn(BaseModel):
    start: str | None = None
    end: str | None = None
    limit: int = Field(default=5000, ge=1, le=50000)


class RunAllIn(BaseModel):
    start: str | None = None
    end: str | None = None
    names: list[str] | None = None
    limit: int = Field(default=5000, ge=1, le=50000)


def _parse_optional(value: str | None, field: str) -> datetime | None:
    if value is None or str(value).strip() == "":
        return None
    return parse_datetime(value, field)


@router.get("/detectors", summary="内置检测器列表")
def analytics_detectors_list(
    db: Session = Depends(get_db),
    _user: User = Depends(require_role("viewer")),
) -> dict[str, Any]:
    return service.list_detectors(db)


@router.get("/detectors/{name}", summary="检测器详情")
def analytics_detector_detail(
    name: str,
    db: Session = Depends(get_db),
    _user: User = Depends(require_role("viewer")),
) -> dict[str, Any]:
    return service.get_detector_detail(db, name)


@router.patch("/detectors/{name}", summary="更新检测器配置/开关")
def analytics_detector_patch(
    name: str,
    body: DetectorPatchIn,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_analyst),
) -> dict[str, Any]:
    return service.patch_detector(
        db,
        name,
        enabled=body.enabled,
        config=body.config,
        user=user,
        request=request,
    )


@router.post("/detectors/{name}/run", summary="运行单个检测器")
def analytics_detector_run(
    name: str,
    body: DetectorRunIn,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_analyst),
) -> dict[str, Any]:
    start = _parse_optional(body.start, "start")
    end = _parse_optional(body.end, "end")
    return service.run_one(
        db,
        name,
        start=start,
        end=end,
        limit=body.limit,
        user=user,
        request=request,
    )


@router.post("/run", summary="批量运行检测器")
def analytics_run(
    body: RunAllIn,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_analyst),
) -> dict[str, Any]:
    start = _parse_optional(body.start, "start")
    end = _parse_optional(body.end, "end")
    return service.run_all(
        db,
        start=start,
        end=end,
        names=body.names,
        limit=body.limit,
        user=user,
        request=request,
        respect_enabled=bool(body.names) is False,
    )


@router.get("/behavior/baselines", summary="行为基线（按小时/星期的均值、标准差、P95）")
def analytics_baselines(
    asset_id: int | None = Query(default=None),
    metric: str | None = Query(default=None, pattern="^(bytes|packets|flows|connections)$"),
    window_days: int = Query(default=7, ge=1, le=30),
    params: PageParams = Depends(),
    db: Session = Depends(get_db),
    _user: User = Depends(require_role("viewer")),
) -> dict[str, Any]:
    return baseline_impl.compute_baselines(
        db,
        metric=metric,
        asset_id=asset_id,
        window_days=window_days,
        page=params.page,
        page_size=params.page_size,
    )


@router.get("/stats", summary="行为分析概览")
def analytics_stats(
    db: Session = Depends(get_db),
    _user: User = Depends(require_role("viewer")),
) -> dict[str, Any]:
    return service.analytics_stats(db)


def on_startup(app: Any = None) -> None:
    """Register the periodic detector job with the core scheduler."""
    # Process-level runtime counters start clean for each application instance.
    service.reset_runtime_state()
    scheduler.register(
        JOB_NAME,
        service.run_enabled_detectors_job,
        JOB_INTERVAL_SECONDS,
        initial_delay=JOB_INITIAL_DELAY_SECONDS,
        jitter=2.0,
    )


__all__ = ["router", "on_startup", "BUILTIN_DETECTOR_NAMES"]
