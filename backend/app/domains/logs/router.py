"""Logs domain routes: /logs (sources, ingest, import, entries, stats, export, parse preview)."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, File, Form, Query, Request, Response, UploadFile
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.core import AppError, ValidationAppError, get_db
from app.core.deps import require_admin, require_analyst, require_role
from app.core.pagination import PageParams
from app.core.schemas import BatchDeleteIn
from app.models.auth import User
from app.models.log import LogSource

from . import service
from .schemas import ImportDirRequest, ParsePreviewRequest, SourceCreate, SourceUpdate

router = APIRouter(prefix="/logs", tags=["logs"])

_STATUS_VALUES = ("running", "stopped", "error")

_ENTRY_FILTER_NAMES = (
    "source_id",
    "severity",
    "level",
    "src_ip",
    "dst_ip",
    "user_name",
    "action",
    "log_type",
    "host",
    "device",
    "vendor",
    "start",
    "end",
    "q",
    "parse_status",
)


def _compact(values: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in values.items() if value is not None and value != ""}


# ---------------------------------------------------------------------------
# Sources
# ---------------------------------------------------------------------------


@router.get("/sources")
def list_sources(
    source_type: str | None = Query(default=None, max_length=32),
    enabled: bool | None = Query(default=None),
    status: str | None = Query(default=None, max_length=16),
    q: str | None = Query(default=None, max_length=128),
    params: PageParams = Depends(),
    db: Session = Depends(get_db),
    actor: User = Depends(require_role("viewer")),
) -> dict:
    stmt = select(LogSource)
    if source_type:
        if source_type not in service.SOURCE_TYPES:
            raise ValidationAppError(
                f"非法的 source_type: {source_type}",
                details=[{"field": "source_type", "message": "可选值: " + ", ".join(service.SOURCE_TYPES)}],
            )
        stmt = stmt.where(LogSource.source_type == source_type)
    if enabled is not None:
        stmt = stmt.where(LogSource.enabled == enabled)
    if status:
        if status not in _STATUS_VALUES:
            raise ValidationAppError(
                f"非法的 status: {status}",
                details=[{"field": "status", "message": "可选值: running, stopped, error"}],
            )
        stmt = stmt.where(LogSource.status == status)
    if q and q.strip():
        keyword = q.strip()
        stmt = stmt.where(
            or_(
                service._ci_contains(LogSource.name, keyword),
                service._ci_contains(LogSource.description, keyword),
            )
        )
    stmt = stmt.order_by(LogSource.id.asc())
    return service.paginate(db, stmt, params, service.source_to_dict)


@router.post("/sources", status_code=201)
def create_source(
    body: SourceCreate,
    request: Request,
    db: Session = Depends(get_db),
    actor: User = Depends(require_admin),
) -> dict:
    source = service.create_source(db, body.model_dump(), request=request, user=actor)
    return service.source_to_dict(source)


@router.get("/sources/{source_id}")
def get_source(
    source_id: int,
    db: Session = Depends(get_db),
    actor: User = Depends(require_role("viewer")),
) -> dict:
    source = service.get_source_or_404(db, source_id)
    data = service.source_to_dict(source)
    data["recent_failures"] = service.recent_failures(db, source.id)
    return data


@router.patch("/sources/{source_id}")
def update_source(
    source_id: int,
    body: SourceUpdate,
    request: Request,
    db: Session = Depends(get_db),
    actor: User = Depends(require_admin),
) -> dict:
    source = service.get_source_or_404(db, source_id)
    changes = body.model_dump(exclude_unset=True)
    source = service.update_source(db, source, changes, request=request, user=actor)
    return service.source_to_dict(source)


@router.delete("/sources/{source_id}", status_code=204)
def delete_source(
    source_id: int,
    request: Request,
    db: Session = Depends(get_db),
    actor: User = Depends(require_admin),
) -> Response:
    source = service.get_source_or_404(db, source_id)
    service.delete_source(db, source, request=request, user=actor)
    return Response(status_code=204)


@router.post("/sources/batch-delete", summary="批量删除日志源")
def batch_delete_sources(
    body: BatchDeleteIn,
    request: Request,
    db: Session = Depends(get_db),
    actor: User = Depends(require_admin),
) -> dict:
    return service.batch_delete_sources(db, list(body.ids), request=request, user=actor)


@router.post("/sources/{source_id}/start")
def start_source(
    source_id: int,
    request: Request,
    db: Session = Depends(get_db),
    actor: User = Depends(require_admin),
) -> dict:
    source = service.get_source_or_404(db, source_id)
    return service.start_source(db, source, request=request, user=actor)


@router.post("/sources/{source_id}/stop")
def stop_source(
    source_id: int,
    request: Request,
    db: Session = Depends(get_db),
    actor: User = Depends(require_admin),
) -> dict:
    source = service.get_source_or_404(db, source_id)
    return service.stop_source(db, source, request=request, user=actor)


@router.post("/sources/{source_id}/ingest")
async def ingest_source(
    source_id: int,
    request: Request,
    db: Session = Depends(get_db),
    actor: User = Depends(require_analyst),
) -> dict:
    source = service.get_source_or_404(db, source_id)
    too_large = AppError(
        413,
        "PAYLOAD_TOO_LARGE",
        "日志内容超过 5MB 上限",
        details={"max_bytes": service.MAX_INGEST_BYTES},
    )
    declared = request.headers.get("content-length")
    if declared:
        try:
            if int(declared) > service.MAX_INGEST_BYTES:
                raise too_large
        except ValueError:
            pass
    body = await request.body()
    if len(body) > service.MAX_INGEST_BYTES:
        raise too_large
    text = body.decode("utf-8", errors="replace")
    content_type = request.headers.get("content-type")
    return service.ingest_http(db, source, text, content_type=content_type, request=request, user=actor)


# ---------------------------------------------------------------------------
# Import
# ---------------------------------------------------------------------------


@router.post("/import")
async def import_logs(
    request: Request,
    file: UploadFile = File(...),
    format: str | None = Form(default=None),
    source_id: int | None = Form(default=None),
    db: Session = Depends(get_db),
    actor: User = Depends(require_analyst),
) -> dict:
    content = await file.read(service.MAX_IMPORT_BYTES + 1)
    if len(content) > service.MAX_IMPORT_BYTES:
        raise AppError(
            413,
            "PAYLOAD_TOO_LARGE",
            "上传文件超过 50MB 上限",
            details={"max_bytes": service.MAX_IMPORT_BYTES},
        )
    filename = file.filename or "upload.log"
    return service.import_upload(
        db,
        filename=filename,
        content=content,
        fmt=format or None,
        source_id=source_id,
        request=request,
        user=actor,
    )


@router.post("/import/dir")
def import_dir(
    body: ImportDirRequest,
    request: Request,
    db: Session = Depends(get_db),
    actor: User = Depends(require_analyst),
) -> dict:
    return service.import_directory(
        db,
        path=body.path,
        fmt=body.format,
        source_id=body.source_id,
        request=request,
        user=actor,
    )


# ---------------------------------------------------------------------------
# Entries / stats / export / parse preview
# ---------------------------------------------------------------------------


@router.get("/entries")
def list_entries(
    source_id: int | None = Query(default=None, ge=1),
    severity: str | None = Query(default=None, max_length=16),
    level: str | None = Query(default=None, max_length=32),
    src_ip: str | None = Query(default=None, max_length=64),
    dst_ip: str | None = Query(default=None, max_length=64),
    user_name: str | None = Query(default=None, max_length=128),
    action: str | None = Query(default=None, max_length=128),
    log_type: str | None = Query(default=None, max_length=32),
    host: str | None = Query(default=None, max_length=255),
    device: str | None = Query(default=None, max_length=128),
    vendor: str | None = Query(default=None, max_length=128),
    start: str | None = Query(default=None, max_length=64),
    end: str | None = Query(default=None, max_length=64),
    q: str | None = Query(default=None, max_length=256),
    parse_status: str | None = Query(default=None, max_length=16),
    sort: str | None = Query(default=None, max_length=32),
    params: PageParams = Depends(),
    db: Session = Depends(get_db),
    actor: User = Depends(require_role("viewer")),
) -> dict:
    filters = _compact(
        {
            "source_id": source_id,
            "severity": severity,
            "level": level,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "user_name": user_name,
            "action": action,
            "log_type": log_type,
            "host": host,
            "device": device,
            "vendor": vendor,
            "start": start,
            "end": end,
            "q": q,
            "parse_status": parse_status,
        }
    )
    return service.query_entries_page(db, params, filters, sort=sort)


@router.get("/entries/{entry_id}")
def get_entry(
    entry_id: int,
    db: Session = Depends(get_db),
    actor: User = Depends(require_role("viewer")),
) -> dict:
    entry = service.get_entry_or_404(db, entry_id)
    return service._entry_detail_dict(entry)


@router.get("/stats")
def get_stats(
    source_id: int | None = Query(default=None, ge=1),
    start: str | None = Query(default=None, max_length=64),
    end: str | None = Query(default=None, max_length=64),
    db: Session = Depends(get_db),
    actor: User = Depends(require_role("viewer")),
) -> dict:
    return service.compute_stats(db, source_id=source_id, start=start, end=end)


@router.get("/export")
def export_logs(
    request: Request,
    format: str = Query(default="csv", max_length=8),
    source_id: int | None = Query(default=None, ge=1),
    severity: str | None = Query(default=None, max_length=16),
    level: str | None = Query(default=None, max_length=32),
    src_ip: str | None = Query(default=None, max_length=64),
    dst_ip: str | None = Query(default=None, max_length=64),
    user_name: str | None = Query(default=None, max_length=128),
    action: str | None = Query(default=None, max_length=128),
    log_type: str | None = Query(default=None, max_length=32),
    host: str | None = Query(default=None, max_length=255),
    device: str | None = Query(default=None, max_length=128),
    vendor: str | None = Query(default=None, max_length=128),
    start: str | None = Query(default=None, max_length=64),
    end: str | None = Query(default=None, max_length=64),
    q: str | None = Query(default=None, max_length=256),
    parse_status: str | None = Query(default=None, max_length=16),
    db: Session = Depends(get_db),
    actor: User = Depends(require_role("viewer")),
) -> Response:
    filters = _compact(
        {
            "source_id": source_id,
            "severity": severity,
            "level": level,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "user_name": user_name,
            "action": action,
            "log_type": log_type,
            "host": host,
            "device": device,
            "vendor": vendor,
            "start": start,
            "end": end,
            "q": q,
            "parse_status": parse_status,
        }
    )
    data = service.export_entries(db, fmt=format, filters=filters, request=request, user=actor)
    return Response(
        content=data["content"],
        media_type=data["media_type"],
        headers={
            "Content-Disposition": 'attachment; filename="' + data["filename"] + '"',
            "X-Content-Type-Options": "nosniff",
            "X-Export-Rows": str(data["rows"]),
        },
    )


@router.post("/parse/preview")
def parse_preview(
    body: ParsePreviewRequest,
    actor: User = Depends(require_analyst),
) -> dict:
    return service.preview_parse(raw=body.raw, lines=body.lines, fmt=body.format)
