"""Voice-broadcast TTS configuration API (all routes live under /api/v1/tts)."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from app.core import get_db, require_admin, require_analyst, require_role
from app.models.enums import Role

from . import service
from .schemas import TtsConfigIn, TtsSynthesizeIn, TtsTestIn

router = APIRouter(prefix="/tts", tags=["tts"])
routers = [router]


def _viewer():
    return require_role(Role.VIEWER)


@router.get("/config")
def get_tts_config(db: Session = Depends(get_db), user: Any = Depends(_viewer())):
    return service.config_view(service.get_config_row(db))


@router.put("/config")
def put_tts_config(
    body: TtsConfigIn, request: Request, db: Session = Depends(get_db), user: Any = Depends(require_admin),
):
    service.update_config(db, body.model_dump(exclude_unset=True), request=request, user=user)
    db.commit()
    return service.config_view(service.get_config_row(db))


@router.patch("/config")
def patch_tts_config(
    body: TtsConfigIn, request: Request, db: Session = Depends(get_db), user: Any = Depends(require_admin),
):
    service.update_config(db, body.model_dump(exclude_unset=True), request=request, user=user)
    db.commit()
    return service.config_view(service.get_config_row(db))


@router.delete("/config")
def delete_tts_config(
    request: Request, db: Session = Depends(get_db), user: Any = Depends(require_admin),
):
    result = service.reset_config(db, request=request, user=user)
    db.commit()
    return result


@router.get("/availability")
def get_tts_availability(db: Session = Depends(get_db), user: Any = Depends(_viewer())):
    return service.availability_view(service.get_config_row(db))


@router.post("/synthesize")
def synthesize_tts(
    body: TtsSynthesizeIn, db: Session = Depends(get_db), user: Any = Depends(require_analyst),
):
    return service.synthesize_request(db, body.model_dump(exclude_unset=True))


@router.post("/test")
def test_tts(
    request: Request, body: TtsTestIn | None = None,
    db: Session = Depends(get_db), user: Any = Depends(require_admin),
):
    payload = body.model_dump(exclude_unset=True) if body is not None else {}
    result = service.test_broadcast(db, payload, request=request, user=user)
    db.commit()
    return result


@router.post("/probe")
def probe_tts(
    request: Request, db: Session = Depends(get_db), user: Any = Depends(require_admin),
):
    result = service.probe(db, request=request, user=user)
    db.commit()
    return result
