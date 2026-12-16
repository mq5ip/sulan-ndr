"""SOC dashboard HTTP routes (all read-only, viewer+)."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.core import get_db, require_role
from app.models.enums import Role

from . import service

router = APIRouter(prefix="/dashboards", tags=["dashboards"])


def _window_params(
    window: str | None = Query(None, max_length=16),
    start: str | None = Query(None, max_length=64),
    end: str | None = Query(None, max_length=64),
) -> dict[str, Any]:
    return {"window": window, "start": start, "end": end}


@router.get("/realtime-status", summary="大屏实时状态聚合（只读）")
def realtime_status(
    db: Session = Depends(get_db),
    user: Any = Depends(require_role(Role.VIEWER)),
) -> dict[str, Any]:
    return service.realtime_status(db)


@router.get("/overview", summary="态势总览 KPI")
def overview(
    params: dict[str, Any] = Depends(_window_params),
    db: Session = Depends(get_db),
    user: Any = Depends(require_role(Role.VIEWER)),
) -> dict[str, Any]:
    return service.overview(db, **params)


@router.get("/traffic", summary="流量态势")
def traffic(
    params: dict[str, Any] = Depends(_window_params),
    db: Session = Depends(get_db),
    user: Any = Depends(require_role(Role.VIEWER)),
) -> dict[str, Any]:
    return service.traffic(db, **params)


@router.get("/threats", summary="威胁态势")
def threats(
    params: dict[str, Any] = Depends(_window_params),
    db: Session = Depends(get_db),
    user: Any = Depends(require_role(Role.VIEWER)),
) -> dict[str, Any]:
    return service.threats(db, **params)


@router.get("/topology", summary="资产访问关系拓扑")
def topology(
    params: dict[str, Any] = Depends(_window_params),
    limit: int = Query(80, ge=1, le=200),
    include_probes: bool = Query(True),
    db: Session = Depends(get_db),
    user: Any = Depends(require_role(Role.VIEWER)),
) -> dict[str, Any]:
    return service.topology(db, limit=limit, include_probes=include_probes, **params)


@router.get("/geo", summary="国家地区威胁聚合")
def geo(
    params: dict[str, Any] = Depends(_window_params),
    db: Session = Depends(get_db),
    user: Any = Depends(require_role(Role.VIEWER)),
) -> dict[str, Any]:
    return service.geo(db, **params)


@router.get("/attack-chains", summary="大屏攻击链聚合")
def attack_chains(
    params: dict[str, Any] = Depends(_window_params),
    limit: int = Query(5, ge=1, le=20),
    incident_id: int | None = Query(None, ge=1),
    incident_uid: str | None = Query(None, max_length=64),
    min_confidence: float | None = Query(None, ge=0.0, le=1.0),
    db: Session = Depends(get_db),
    user: Any = Depends(require_role(Role.VIEWER)),
) -> dict[str, Any]:
    return service.attack_chains(
        db,
        limit=limit,
        incident_id=incident_id,
        incident_uid=incident_uid,
        min_confidence=min_confidence,
        **params,
    )
