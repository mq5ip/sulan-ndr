"""Search domain routes: /search (unified full-traffic retro-search, facets, CSV export, PCAP extraction, saved searches)."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Query, Request, Response
from sqlalchemy.orm import Session

from app.core import get_db
from app.core.deps import require_role
from app.core.pagination import PageParams
from app.models.auth import User

from . import extract, service
from .schemas import PcapExtractRequest, SavedSearchCreate, SavedSearchUpdate
from .service import (
    DEFAULT_PER_GROUP,
    MAX_PER_GROUP,
    MAX_Q_LENGTH,
    SCOPES,
    SearchFilters,
)

router = APIRouter(prefix="/search", tags=["search"])

_SCOPE_REQUIRED_NOTE = "scope 必填且为单组: flows|dns|tls|files|logs|alerts|iocs"


class SearchFilterParams:
    """Shared structured filter query parameters for every search endpoint."""

    def __init__(
        self,
        q: str | None = Query(default=None, max_length=MAX_Q_LENGTH),
        src_ip: str | None = Query(default=None, max_length=64),
        dst_ip: str | None = Query(default=None, max_length=64),
        ip: str | None = Query(default=None, max_length=64),
        src_port: int | None = Query(default=None, ge=0, le=65535),
        dst_port: int | None = Query(default=None, ge=0, le=65535),
        port: int | None = Query(default=None, ge=0, le=65535),
        protocol: str | None = Query(default=None, max_length=16),
        app_protocol: str | None = Query(default=None, max_length=32),
        direction: str | None = Query(default=None, max_length=20),
        asset_id: int | None = Query(default=None, ge=1),
        severity: str | None = Query(default=None, max_length=16),
        status: str | None = Query(default=None, max_length=32),
        alert_type: str | None = Query(default=None, max_length=64),
        source: str | None = Query(default=None, max_length=128),
        ioc_type: str | None = Query(default=None, max_length=16),
        threat_type: str | None = Query(default=None, max_length=64),
        file_type: str | None = Query(default=None, max_length=64),
        mime_type: str | None = Query(default=None, max_length=128),
        sni: str | None = Query(default=None, max_length=255),
        query_type: str | None = Query(default=None, max_length=16),
        dns_rcode: str | None = Query(default=None, max_length=16),
        ja3: str | None = Query(default=None, max_length=64),
        user_name: str | None = Query(default=None, max_length=128),
        host: str | None = Query(default=None, max_length=255),
        log_type: str | None = Query(default=None, max_length=32),
        filename: str | None = Query(default=None, max_length=255),
        has_file: bool | None = Query(default=None),
        min_bytes: int | None = Query(default=None, ge=0),
        max_bytes: int | None = Query(default=None, ge=0),
        start: str | None = Query(default=None),
        end: str | None = Query(default=None),
    ) -> None:
        self.q = q
        self.src_ip = src_ip
        self.dst_ip = dst_ip
        self.ip = ip
        self.src_port = src_port
        self.dst_port = dst_port
        self.port = port
        self.protocol = protocol
        self.app_protocol = app_protocol
        self.direction = direction
        self.asset_id = asset_id
        self.severity = severity
        self.status = status
        self.alert_type = alert_type
        self.source = source
        self.ioc_type = ioc_type
        self.threat_type = threat_type
        self.file_type = file_type
        self.mime_type = mime_type
        self.sni = sni
        self.query_type = query_type
        self.dns_rcode = dns_rcode
        self.ja3 = ja3
        self.user_name = user_name
        self.host = host
        self.log_type = log_type
        self.filename = filename
        self.has_file = has_file
        self.min_bytes = min_bytes
        self.max_bytes = max_bytes
        self.start = start
        self.end = end

    def to_filters(self) -> SearchFilters:
        return SearchFilters(
            q=self.q,
            src_ip=self.src_ip,
            dst_ip=self.dst_ip,
            ip=self.ip,
            src_port=self.src_port,
            dst_port=self.dst_port,
            port=self.port,
            protocol=self.protocol,
            app_protocol=self.app_protocol,
            direction=self.direction,
            asset_id=self.asset_id,
            severity=self.severity,
            status=self.status,
            alert_type=self.alert_type,
            source=self.source,
            ioc_type=self.ioc_type,
            threat_type=self.threat_type,
            file_type=self.file_type,
            mime_type=self.mime_type,
            sni=self.sni,
            query_type=self.query_type,
            dns_rcode=self.dns_rcode,
            ja3=self.ja3,
            user_name=self.user_name,
            host=self.host,
            log_type=self.log_type,
            filename=self.filename,
            has_file=self.has_file,
            min_bytes=self.min_bytes,
            max_bytes=self.max_bytes,
        )


def _single_from_scope(scope: str | None, scopes: list[str]) -> str | None:
    """Return the single scope name only when the caller explicitly asked for one group."""
    raw = (scope or "").strip().lower()
    if raw in ("", "all") or "," in raw:
        return None
    if len(scopes) != 1:
        return None
    return scopes[0]


def _facet_label(scope: str | None, scopes: list[str]) -> str:
    raw = (scope or "").strip().lower()
    if raw == "all" or tuple(scopes) == SCOPES:
        return "all"
    return ",".join(scopes)


# ---------------------------------------------------------------------------
# Saved searches (declared before any catch-all paths)
# ---------------------------------------------------------------------------


@router.get("/saved")
def list_saved_searches(
    q: str | None = Query(default=None, max_length=MAX_Q_LENGTH),
    is_shared: bool | None = Query(default=None),
    mine: bool | None = Query(default=None),
    params: PageParams = Depends(),
    db: Session = Depends(get_db),
    actor: User = Depends(require_role("viewer")),
) -> dict:
    return service.list_saved(
        db,
        actor,
        q=q,
        is_shared=is_shared,
        mine=mine,
        page=params.page,
        page_size=params.page_size,
    )


@router.post("/saved", status_code=201)
def create_saved_search(
    payload: SavedSearchCreate,
    request: Request,
    db: Session = Depends(get_db),
    actor: User = Depends(require_role("viewer")),
) -> dict:
    return service.create_saved(db, payload, request=request, user=actor)


@router.get("/saved/{saved_id}")
def get_saved_search(
    saved_id: int,
    db: Session = Depends(get_db),
    actor: User = Depends(require_role("viewer")),
) -> dict:
    return service.get_saved(db, saved_id, actor)


@router.patch("/saved/{saved_id}")
def update_saved_search(
    saved_id: int,
    payload: SavedSearchUpdate,
    request: Request,
    db: Session = Depends(get_db),
    actor: User = Depends(require_role("viewer")),
) -> dict:
    return service.update_saved(db, saved_id, payload, request=request, user=actor)


@router.delete("/saved/{saved_id}", status_code=204)
def delete_saved_search(
    saved_id: int,
    request: Request,
    db: Session = Depends(get_db),
    actor: User = Depends(require_role("viewer")),
) -> Response:
    service.delete_saved(db, saved_id, request=request, user=actor)
    return Response(status_code=204)


# ---------------------------------------------------------------------------
# Facets / export / PCAP extraction
# ---------------------------------------------------------------------------


@router.get("/facets")
def search_facets(
    scope: str = Query(default="all", max_length=128),
    flt: SearchFilterParams = Depends(),
    db: Session = Depends(get_db),
    actor: User = Depends(require_role("viewer")),
) -> dict:
    scopes = service.resolve_scope(scope)
    filters = flt.to_filters()
    start, end = service.resolve_time_range(flt.start, flt.end)
    tokens = service.parse_query(filters.q)
    return service.search_facets(
        db,
        scopes,
        filters,
        start,
        end,
        tokens,
        scope_label=_facet_label(scope, scopes),
    )


@router.get("/export")
def export_search_results(
    request: Request,
    scope: str = Query(..., max_length=32, description=_SCOPE_REQUIRED_NOTE),
    sort: str | None = Query(default=None, max_length=32),
    flt: SearchFilterParams = Depends(),
    db: Session = Depends(get_db),
    actor: User = Depends(require_role("viewer")),
) -> Response:
    single = service.resolve_single_scope(scope)
    filters = flt.to_filters()
    start, end = service.resolve_time_range(flt.start, flt.end)
    tokens = service.parse_query(filters.q)
    result = service.export_search(
        db,
        scope=single,
        filters=filters,
        tokens=tokens,
        start=start,
        end=end,
        sort=sort,
        request=request,
        user=actor,
    )
    return Response(
        content=result["content"],
        media_type=result["media_type"],
        headers={
            "Content-Disposition": f'attachment; filename="{result["filename"]}"',
            "X-Export-Rows": str(result["rows"]),
        },
    )


@router.post("/pcap/extract", status_code=201)
def extract_pcap(
    payload: PcapExtractRequest,
    request: Request,
    db: Session = Depends(get_db),
    actor: User = Depends(require_role("analyst")),
) -> dict:
    return extract.extract_pcap(db, payload, request=request, user=actor)


# ---------------------------------------------------------------------------
# Unified search (all groups or a single scope)
# ---------------------------------------------------------------------------


@router.get("")
def unified_search(
    scope: str = Query(default="all", max_length=128),
    per_group: int = Query(default=DEFAULT_PER_GROUP, ge=1, le=MAX_PER_GROUP),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=200),
    sort: str | None = Query(default=None, max_length=32),
    cursor: str | None = Query(default=None, max_length=512),
    flt: SearchFilterParams = Depends(),
    db: Session = Depends(get_db),
    actor: User = Depends(require_role("viewer")),
) -> dict:
    scopes = service.resolve_scope(scope)
    filters = flt.to_filters()
    start, end = service.resolve_time_range(flt.start, flt.end)
    tokens = service.parse_query(filters.q)
    single = _single_from_scope(scope, scopes)
    if single is not None:
        return service.search_single(
            db,
            single,
            filters,
            start,
            end,
            tokens,
            page=page,
            page_size=page_size,
            sort=sort,
            cursor=cursor,
        )
    return service.search_all(
        db, scopes, filters, start, end, tokens, per_group=per_group
    )
