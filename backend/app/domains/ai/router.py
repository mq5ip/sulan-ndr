"""AI domain REST API (/api/v1/ai): status, providers, conversations, insights, reports, usage."""
from __future__ import annotations

from datetime import timedelta
from typing import Any

from fastapi import APIRouter, Depends, Query, Request, Response
from fastapi.encoders import jsonable_encoder
from fastapi.responses import JSONResponse, StreamingResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core import (
    PageParams,
    ValidationAppError,
    get_db,
    page_response,
    parse_datetime,
    require_admin,
    require_analyst,
    require_role,
    utcnow,
)
from app.core.schemas import BatchDeleteIn
from app.models.ai import AiMessage
from app.models.enums import Role

from . import chat_service, insight_service, provider_service, report_service, usage_service
from .schemas import (
    ConversationCreateIn,
    ConversationUpdateIn,
    InsightCreateIn,
    MessageCreateIn,
    ProviderIn,
    ReportCreateIn,
)

router = APIRouter(prefix="/ai", tags=["ai"])

_viewer = require_role(Role.VIEWER)


def _bad(field: str, message: str):
    raise ValidationAppError(message, details=[{"field": field, "message": message}])


def _opt_dt(value: Any, field: str):
    if value is None or value == "":
        return None
    try:
        return parse_datetime(value, field)
    except ValidationAppError:
        raise
    except Exception as exc:  # noqa: BLE001
        _bad(field, str(exc))


def _opt_bool(value: Any, field: str):
    if value is None or value == "":
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        low = value.strip().lower()
        if low in ("true", "1", "yes"):
            return True
        if low in ("false", "0", "no"):
            return False
    _bad(field, field + " 必须为布尔值 true/false")


# ---------------------------------------------------------------------------
# Status & providers
# ---------------------------------------------------------------------------
@router.get("/status")
def ai_status(db: Session = Depends(get_db), user: Any = Depends(_viewer)) -> dict[str, Any]:
    return provider_service.provider_status(db)


@router.get("/providers")
def list_providers(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=200),
    db: Session = Depends(get_db),
    user: Any = Depends(require_admin),
) -> dict[str, Any]:
    rows = provider_service.list_providers(db)
    total = len(rows)
    offset = (page - 1) * page_size
    items = [provider_service.serialize_provider(p) for p in rows[offset : offset + page_size]]
    return page_response(items, total, page, page_size)


@router.post("/providers", status_code=201)
def create_provider(
    payload: ProviderIn,
    request: Request,
    db: Session = Depends(get_db),
    user: Any = Depends(require_admin),
) -> dict[str, Any]:
    data = payload.model_dump(exclude_unset=True)
    p = provider_service.create_provider(db, data, user=user, request=request)
    db.commit()
    db.refresh(p)
    return provider_service.serialize_provider(p)


@router.post("/providers/batch-delete", summary="批量删除 AI 服务商")
def batch_delete_providers(
    payload: BatchDeleteIn,
    request: Request,
    db: Session = Depends(get_db),
    user: Any = Depends(require_admin),
) -> dict[str, Any]:
    ids = list(payload.ids)
    found = {p.id: p for p in db.scalars(select(provider_service.AiProvider).where(provider_service.AiProvider.id.in_(ids))).all()}
    deleted_ids: list[int] = []
    missing_ids: list[int] = []
    for pid in ids:
        row = found.get(pid)
        if row is None:
            missing_ids.append(pid)
            continue
        provider_service.delete_provider(db, row, user=user, request=request)
        db.flush()
        deleted_ids.append(pid)
    from app.core import write_audit

    write_audit(
        db, request=request, user=user, action="ai.provider.batch_delete",
        resource_type="ai_provider", resource_id=None,
        detail={"deleted": len(deleted_ids), "deleted_ids": deleted_ids[:100], "missing_ids": missing_ids[:100]},
    )
    db.commit()
    return {"deleted": len(deleted_ids), "deleted_ids": deleted_ids, "missing_ids": missing_ids}


@router.get("/providers/{provider_id}")
def get_provider(
    provider_id: int,
    db: Session = Depends(get_db),
    user: Any = Depends(require_admin),
) -> dict[str, Any]:
    p = provider_service.get_provider_or_404(db, provider_id)
    return provider_service.serialize_provider(p)


@router.patch("/providers/{provider_id}")
def update_provider(
    provider_id: int,
    payload: ProviderIn,
    request: Request,
    db: Session = Depends(get_db),
    user: Any = Depends(require_admin),
) -> dict[str, Any]:
    p = provider_service.get_provider_or_404(db, provider_id)
    data = payload.model_dump(exclude_unset=True)
    provider_service.update_provider(db, p, data, user=user, request=request)
    db.commit()
    db.refresh(p)
    return provider_service.serialize_provider(p)


@router.delete("/providers/{provider_id}", status_code=204)
def delete_provider(
    provider_id: int,
    request: Request,
    db: Session = Depends(get_db),
    user: Any = Depends(require_admin),
) -> Response:
    p = provider_service.get_provider_or_404(db, provider_id)
    provider_service.delete_provider(db, p, user=user, request=request)
    db.commit()
    return Response(status_code=204)


@router.post("/providers/{provider_id}/test")
def test_provider(
    provider_id: int,
    request: Request,
    db: Session = Depends(get_db),
    user: Any = Depends(require_admin),
) -> dict[str, Any]:
    p = provider_service.get_provider_or_404(db, provider_id)
    result = provider_service.test_provider(db, p, user=user, request=request)
    db.commit()
    return result


@router.post("/providers/{provider_id}/set-default")
def set_default_provider(
    provider_id: int,
    request: Request,
    db: Session = Depends(get_db),
    user: Any = Depends(require_admin),
) -> dict[str, Any]:
    p = provider_service.get_provider_or_404(db, provider_id)
    provider_service.set_default_provider(db, p, user=user, request=request)
    db.commit()
    db.refresh(p)
    return provider_service.serialize_provider(p)


# ---------------------------------------------------------------------------
# Conversations
# ---------------------------------------------------------------------------
def _messages_for(db: Session, conversation_id: int) -> list[AiMessage]:
    return list(
        db.execute(
            select(AiMessage).where(AiMessage.conversation_id == conversation_id).order_by(AiMessage.id.asc())
        ).scalars().all()
    )


@router.get("/conversations")
def list_conversations(
    kind: str | None = Query(None),
    is_archived: str | None = Query(None),
    context_type: str | None = Query(None),
    context_id: str | None = Query(None),
    q: str | None = Query(None),
    sort: str = Query("-updated_at"),
    params: PageParams = Depends(),
    db: Session = Depends(get_db),
    user: Any = Depends(_viewer),
) -> dict[str, Any]:
    archived = _opt_bool(is_archived, "is_archived")
    rows, total = chat_service.list_user_conversations(
        db,
        user_id=user.id,
        kind=kind or None,
        is_archived=archived,
        context_type=context_type or None,
        context_id=context_id,
        q=q or None,
        sort=sort,
        limit=params.page_size,
        offset=(params.page - 1) * params.page_size,
    )
    items = [chat_service.serialize_conversation(c) for c in rows]
    return page_response(items, total, params.page, params.page_size)


@router.post("/conversations", status_code=201)
def create_conversation(
    payload: ConversationCreateIn,
    request: Request,
    db: Session = Depends(get_db),
    user: Any = Depends(_viewer),
) -> dict[str, Any]:
    data = payload.model_dump(exclude_unset=True)
    conv = chat_service.create_conversation(db, data, user=user, request=request)
    db.commit()
    db.refresh(conv)
    return chat_service.serialize_conversation(conv, [])


@router.get("/conversations/{conversation_id}")
def get_conversation(
    conversation_id: int,
    messages: str | None = Query(None),
    db: Session = Depends(get_db),
    user: Any = Depends(_viewer),
) -> dict[str, Any]:
    conv = chat_service.get_conversation(db, conversation_id, user, allow_admin=False)
    include_messages = True
    val = _opt_bool(messages, "messages")
    if val is not None:
        include_messages = val
    msg_rows = _messages_for(db, conv.id) if include_messages else None
    return chat_service.serialize_conversation(conv, msg_rows)


@router.patch("/conversations/{conversation_id}")
def update_conversation(
    conversation_id: int,
    payload: ConversationUpdateIn,
    request: Request,
    db: Session = Depends(get_db),
    user: Any = Depends(_viewer),
) -> dict[str, Any]:
    conv = chat_service.get_conversation(db, conversation_id, user, allow_admin=False)
    data = payload.model_dump(exclude_unset=True)
    chat_service.update_conversation(db, conv, data, user=user, request=request)
    db.commit()
    db.refresh(conv)
    return chat_service.serialize_conversation(conv)


@router.delete("/conversations/{conversation_id}", status_code=204)
def delete_conversation(
    conversation_id: int,
    request: Request,
    db: Session = Depends(get_db),
    user: Any = Depends(_viewer),
) -> Response:
    conv = chat_service.get_conversation(db, conversation_id, user, allow_admin=True)
    chat_service.delete_conversation(db, conv, user=user, request=request)
    db.commit()
    return Response(status_code=204)


@router.post("/conversations/{conversation_id}/messages")
def post_message(
    conversation_id: int,
    payload: MessageCreateIn,
    request: Request,
    db: Session = Depends(get_db),
    user: Any = Depends(_viewer),
) -> Any:
    conv = chat_service.get_conversation(db, conversation_id, user, allow_admin=False)
    data = payload.model_dump(exclude_unset=True)
    if "content" not in data:
        data["content"] = None
    stream_val = data.get("stream")
    if stream_val is not None and not isinstance(stream_val, bool):
        _bad("stream", "stream 必须为布尔值")
    stream = bool(stream_val)
    if stream:
        sc = chat_service.prepare_stream_turn(db, conv, data, user=user)
        db.commit()
        headers = {
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
        }
        return StreamingResponse(chat_service.stream_chat(sc), media_type="text/event-stream", headers=headers)
    result = chat_service.send_message(db, conv, data, user=user, request=request)
    db.commit()
    return result


# ---------------------------------------------------------------------------
# Insights
# ---------------------------------------------------------------------------
@router.post("/insights")
def create_insight(
    payload: InsightCreateIn,
    request: Request,
    db: Session = Depends(get_db),
    user: Any = Depends(require_analyst),
) -> JSONResponse:
    data = payload.model_dump(exclude_unset=True)
    if "ref_id" not in data:
        data["ref_id"] = None
    ins, cached = insight_service.create_insight(db, data, user=user, request=request)
    if cached:
        body = insight_service.serialize_insight(ins, include_raw=True)
        body["cached"] = True
        return JSONResponse(status_code=200, content=jsonable_encoder(body))
    db.commit()
    db.refresh(ins)
    body = insight_service.serialize_insight(ins, include_raw=True)
    return JSONResponse(status_code=201, content=jsonable_encoder(body))


@router.get("/insights")
def list_insights(
    kind: str | None = Query(None),
    ref_type: str | None = Query(None),
    ref_id: str | None = Query(None),
    is_fallback: str | None = Query(None),
    provider: str | None = Query(None),
    start: str | None = Query(None),
    end: str | None = Query(None),
    sort: str = Query("-created_at"),
    params: PageParams = Depends(),
    db: Session = Depends(get_db),
    user: Any = Depends(_viewer),
) -> dict[str, Any]:
    fb = _opt_bool(is_fallback, "is_fallback")
    start_dt = _opt_dt(start, "start")
    end_dt = _opt_dt(end, "end")
    rows, total = insight_service.list_insights(
        db,
        kind=kind or None,
        ref_type=ref_type or None,
        ref_id=ref_id,
        is_fallback=fb,
        provider=provider or None,
        start=start_dt,
        end=end_dt,
        sort=sort,
        limit=params.page_size,
        offset=(params.page - 1) * params.page_size,
    )
    items = [insight_service.serialize_insight(i, include_raw=False) for i in rows]
    return page_response(items, total, params.page, params.page_size)


@router.get("/insights/{insight_id}")
def get_insight(
    insight_id: int,
    db: Session = Depends(get_db),
    user: Any = Depends(_viewer),
) -> dict[str, Any]:
    ins = insight_service.get_insight_or_404(db, insight_id)
    return insight_service.serialize_insight(ins, include_raw=True)


@router.delete("/insights/{insight_id}", status_code=204)
def delete_insight(
    insight_id: int,
    request: Request,
    db: Session = Depends(get_db),
    user: Any = Depends(require_analyst),
) -> Response:
    ins = insight_service.get_insight_or_404(db, insight_id)
    insight_service.delete_insight(db, ins, user=user, request=request)
    db.commit()
    return Response(status_code=204)


# ---------------------------------------------------------------------------
# Reports
# ---------------------------------------------------------------------------
@router.post("/reports", status_code=201)
def create_report(
    payload: ReportCreateIn,
    request: Request,
    db: Session = Depends(get_db),
    user: Any = Depends(require_analyst),
) -> dict[str, Any]:
    data = payload.model_dump(exclude_unset=True)
    rep = report_service.create_report(db, data, user=user, request=request)
    db.commit()
    db.refresh(rep)
    return report_service.serialize_report(rep, include_content=True)


@router.get("/reports")
def list_reports(
    report_type: str | None = Query(None),
    status: str | None = Query(None),
    ref_type: str | None = Query(None),
    ref_id: str | None = Query(None),
    start: str | None = Query(None),
    end: str | None = Query(None),
    sort: str = Query("-created_at"),
    params: PageParams = Depends(),
    db: Session = Depends(get_db),
    user: Any = Depends(_viewer),
) -> dict[str, Any]:
    start_dt = _opt_dt(start, "start")
    end_dt = _opt_dt(end, "end")
    rows, total = report_service.list_reports(
        db,
        report_type=report_type or None,
        status=status or None,
        ref_type=ref_type or None,
        ref_id=ref_id,
        start=start_dt,
        end=end_dt,
        sort=sort,
        limit=params.page_size,
        offset=(params.page - 1) * params.page_size,
    )
    items = [report_service.serialize_report(r, include_content=False) for r in rows]
    return page_response(items, total, params.page, params.page_size)


@router.get("/reports/{report_id}")
def get_report(
    report_id: int,
    db: Session = Depends(get_db),
    user: Any = Depends(_viewer),
) -> dict[str, Any]:
    rep = report_service.get_report_or_404(db, report_id)
    return report_service.serialize_report(rep, include_content=True)


@router.get("/reports/{report_id}/download")
def download_report(
    report_id: int,
    request: Request,
    format: str = Query("md"),
    db: Session = Depends(get_db),
    user: Any = Depends(_viewer),
) -> Response:
    rep = report_service.get_report_or_404(db, report_id)
    content, media_type, filename = report_service.download_content(db, rep, format, user=user, request=request)
    db.commit()
    return Response(
        content=content,
        media_type=media_type,
        headers={"Content-Disposition": 'attachment; filename="' + filename + '"'},
    )


@router.delete("/reports/{report_id}", status_code=204)
def delete_report(
    report_id: int,
    request: Request,
    db: Session = Depends(get_db),
    user: Any = Depends(require_analyst),
) -> Response:
    rep = report_service.get_report_or_404(db, report_id)
    report_service.delete_report(db, rep, user=user, request=request)
    db.commit()
    return Response(status_code=204)


@router.post("/insights/batch-delete", summary="批量删除 AI 洞察")
def batch_delete_insights(
    payload: BatchDeleteIn,
    request: Request,
    db: Session = Depends(get_db),
    user: Any = Depends(require_analyst),
) -> dict[str, Any]:
    return insight_service.batch_delete_insights(db, list(payload.ids), user=user, request=request)


@router.post("/reports/batch-delete", summary="批量删除 AI 报告")
def batch_delete_reports(
    payload: BatchDeleteIn,
    request: Request,
    db: Session = Depends(get_db),
    user: Any = Depends(require_analyst),
) -> dict[str, Any]:
    return report_service.batch_delete_reports(db, list(payload.ids), user=user, request=request)


# ---------------------------------------------------------------------------
# Usage
# ---------------------------------------------------------------------------
@router.get("/usage")
def get_usage(
    start: str | None = Query(None),
    end: str | None = Query(None),
    group_by: str = Query("day"),
    user_id: int | None = Query(None),
    provider: str | None = Query(None),
    db: Session = Depends(get_db),
    user: Any = Depends(_viewer),
) -> dict[str, Any]:
    now = utcnow()
    end_dt = _opt_dt(end, "end") or now
    start_dt = _opt_dt(start, "start") or (end_dt - timedelta(days=30))
    if start_dt >= end_dt:
        _bad("start", "start 必须早于 end")
    if (end_dt - start_dt).total_seconds() > 366 * 86400:
        _bad("start", "统计周期不能超过 366 天")
    return usage_service.get_usage(
        db,
        user=user,
        start=start_dt,
        end=end_dt,
        group_by=group_by,
        user_id=user_id,
        provider=provider or None,
    )
