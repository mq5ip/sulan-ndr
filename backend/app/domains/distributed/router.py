"""Distributed probe center (/distributed) and probe protocol (/probe) routers."""
from __future__ import annotations

from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, Header, Query, Request, Response
from fastapi.responses import JSONResponse
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.core import (
    PageParams,
    ValidationAppError,
    get_db,
    paginate,
    parse_time_range,
    require_admin,
    require_role,
    scheduler,
    utcnow,
    write_audit,
)

from . import service
from .schemas import (
    CommandAckIn,
    CommandCreateIn,
    EnrollIn,
    EnrollmentTokenCreateIn,
    HeartbeatIn,
    NodeUpdateIn,
)

center_router = APIRouter(prefix="/distributed", tags=["distributed"])
probe_router = APIRouter(prefix="/probe", tags=["probe"])
routers = [center_router, probe_router]


def on_startup(app) -> None:  # noqa: ARG001
    service.ensure_scheduler_jobs()


_VIEWER = require_role("viewer")
_ADMIN = require_admin
_COMMAND_STATUSES = ("pending", "delivered", "success", "failed", "expired", "cancelled")


def _validate_command_filters(status: str | None, command: str | None) -> None:
    if status and status.strip() not in _COMMAND_STATUSES:
        raise ValidationAppError(
            "非法命令状态过滤条件",
            details=[{"field": "status", "message": f"必须为 {', '.join(_COMMAND_STATUSES)} 之一"}],
        )
    if command and command.strip() not in service.COMMANDS:
        raise ValidationAppError(
            "非法命令过滤条件",
            details=[{"field": "command", "message": f"必须为 {', '.join(service.COMMANDS)} 之一"}],
        )


def _audit(db: Session, request: Request, user: Any, action: str, resource_id: Any = None,
           detail: dict[str, Any] | None = None, outcome: str = "success") -> None:
    try:
        write_audit(
            db,
            request=request,
            user=user,
            action=action,
            resource_type="probe",
            resource_id=resource_id,
            outcome=outcome,
            detail=detail or {},
        )
    except Exception:  # noqa: BLE001 - auditing must not break the request
        pass


def _apply_sort(stmt, model, sort: str | None, allowed: dict[str, Any], default: list):
    if sort is None or sort == "":
        return stmt.order_by(*default)
    column = allowed.get(sort)
    if column is None:
        raise ValidationAppError(
            "非法的排序字段",
            details=[{"field": "sort", "message": f"必须为 {', '.join(sorted(allowed))} 之一"}],
        )
    desc = sort.startswith("-")
    return stmt.order_by(column.desc() if desc else column.asc(), model.id.desc() if hasattr(model, "id") else model.node_id.asc())


# ===========================================================================
# Center management API (/distributed)
# ===========================================================================
@center_router.get("/nodes")
def list_nodes(
    status: str | None = Query(None),
    enabled: bool | None = Query(None),
    group_name: str | None = Query(None),
    platform: str | None = Query(None),
    is_demo: bool | None = Query(None),
    q: str | None = Query(None),
    sort: str | None = Query(None),
    params: PageParams = Depends(),
    db: Session = Depends(get_db),
    _user=Depends(_VIEWER),
):
    from app.models.distributed import ProbeNode

    stmt = select(ProbeNode)
    if status:
        stmt = stmt.where(ProbeNode.status == status.strip())
    if enabled is not None:
        stmt = stmt.where(ProbeNode.enabled.is_(bool(enabled)))
    if group_name:
        stmt = stmt.where(ProbeNode.group_name == group_name.strip())
    if platform:
        stmt = stmt.where(ProbeNode.platform == platform.strip())
    if is_demo is not None:
        stmt = stmt.where(ProbeNode.is_demo.is_(bool(is_demo)))
    if q and q.strip():
        like = f"%{q.strip()}%"
        stmt = stmt.where(or_(
            ProbeNode.name.ilike(like),
            ProbeNode.node_id.ilike(like),
            ProbeNode.hostname.ilike(like),
            ProbeNode.ip_address.ilike(like),
        ))
    allowed = {
        "name": ProbeNode.name, "-name": ProbeNode.name,
        "status": ProbeNode.status, "-status": ProbeNode.status,
        "last_heartbeat_at": ProbeNode.last_heartbeat_at, "-last_heartbeat_at": ProbeNode.last_heartbeat_at,
        "created_at": ProbeNode.created_at, "-created_at": ProbeNode.created_at,
        "config_version": ProbeNode.config_version, "-config_version": ProbeNode.config_version,
    }
    stmt = _apply_sort(stmt, ProbeNode, sort, allowed, [ProbeNode.name.asc()])
    return paginate(db, stmt, params, service.node_to_dict)


@center_router.get("/nodes/{node_id}")
def get_node(node_id: str, db: Session = Depends(get_db), _user=Depends(_VIEWER)):
    from app.models.distributed import IngestBatch, ProbeCommand

    node = service.get_node_or_404(db, node_id)
    data = service.node_to_dict(node)
    data["sync_states"] = [service.sync_state_to_dict(s) for s in service.list_node_sync_states(db, node_id)]
    recent_commands = db.scalars(
        select(ProbeCommand).where(ProbeCommand.node_id == node_id)
        .order_by(ProbeCommand.issued_at.desc(), ProbeCommand.id.desc()).limit(10)
    ).all()
    recent_batches = db.scalars(
        select(IngestBatch).where(IngestBatch.node_id == node_id)
        .order_by(IngestBatch.received_at.desc(), IngestBatch.id.desc()).limit(10)
    ).all()
    data["recent_commands"] = [service.command_to_dict(c) for c in recent_commands]
    data["recent_batches"] = [service.batch_to_dict(b) for b in recent_batches]
    return data


@center_router.patch("/nodes/{node_id}")
def patch_node(
    node_id: str,
    payload: NodeUpdateIn,
    request: Request,
    db: Session = Depends(get_db),
    user=Depends(_ADMIN),
):
    node = service.get_node_or_404(db, node_id)
    changes = payload.model_dump(exclude_unset=True)
    service.update_node(db, node, changes, admin_id=getattr(user, "id", None))
    _audit(db, request, user, "probe.update", node_id, {"fields": sorted(changes.keys())})
    db.commit()
    db.refresh(node)
    return service.node_to_dict(node)


@center_router.delete("/nodes/{node_id}", status_code=204)
def delete_node(
    node_id: str,
    request: Request,
    db: Session = Depends(get_db),
    user=Depends(_ADMIN),
):
    node = service.get_node_or_404(db, node_id)
    name = node.name
    service.delete_node(db, node)
    _audit(db, request, user, "probe.delete", node_id, {"name": name})
    db.commit()
    return Response(status_code=204)


# --- enrollment tokens -----------------------------------------------------
@center_router.get("/enrollment-tokens")
def list_enrollment_tokens(
    params: PageParams = Depends(),
    db: Session = Depends(get_db),
    _user=Depends(_ADMIN),
):
    from app.models.distributed import ProbeEnrollmentToken

    stmt = select(ProbeEnrollmentToken).order_by(ProbeEnrollmentToken.created_at.desc(), ProbeEnrollmentToken.id.desc())
    return paginate(db, stmt, params, service.token_to_dict)


@center_router.post("/enrollment-tokens", status_code=201)
def create_enrollment_token(
    payload: EnrollmentTokenCreateIn,
    request: Request,
    db: Session = Depends(get_db),
    user=Depends(_ADMIN),
):
    token, plain = service.create_enrollment_token(
        db,
        description=payload.description,
        group_name=payload.group_name,
        max_uses=payload.max_uses,
        expires_in_hours=payload.expires_in_hours,
        user_id=getattr(user, "id", None),
    )
    _audit(db, request, user, "probe.enrollment_token.create", token.id,
           {"group_name": token.group_name, "max_uses": token.max_uses})
    db.commit()
    db.refresh(token)
    data = service.token_to_dict(token)
    data["token"] = plain
    return data


@center_router.delete("/enrollment-tokens/{token_id}", status_code=204)
def revoke_enrollment_token(
    token_id: int,
    request: Request,
    db: Session = Depends(get_db),
    user=Depends(_ADMIN),
):
    token = service.revoke_enrollment_token(db, token_id)
    _audit(db, request, user, "probe.enrollment_token.revoke", token_id)
    db.commit()
    return Response(status_code=204)


# --- commands --------------------------------------------------------------
@center_router.post("/nodes/{node_id}/commands", status_code=201)
def issue_command(
    node_id: str,
    payload: CommandCreateIn,
    request: Request,
    db: Session = Depends(get_db),
    user=Depends(_ADMIN),
):
    node = service.get_node_or_404(db, node_id)
    cmd = service.create_command(
        db, node,
        command=payload.command,
        payload=payload.payload or {},
        expires_in_seconds=payload.expires_in_seconds,
        issued_by=getattr(user, "id", None),
    )
    _audit(db, request, user, "probe.command.create", node_id, {"command": payload.command, "command_id": cmd.id})
    db.commit()
    db.refresh(cmd)
    return service.command_to_dict(cmd)


@center_router.get("/nodes/{node_id}/commands")
def list_node_commands(
    node_id: str,
    status: str | None = Query(None),
    command: str | None = Query(None),
    sort: str | None = Query(None),
    params: PageParams = Depends(),
    db: Session = Depends(get_db),
    _user=Depends(_VIEWER),
):
    from app.models.distributed import ProbeCommand

    service.get_node_or_404(db, node_id)
    _validate_command_filters(status, command)
    stmt = select(ProbeCommand).where(ProbeCommand.node_id == node_id)
    if status:
        stmt = stmt.where(ProbeCommand.status == status.strip())
    if command:
        stmt = stmt.where(ProbeCommand.command == command.strip())
    allowed = {
        "issued_at": ProbeCommand.issued_at, "-issued_at": ProbeCommand.issued_at,
        "expires_at": ProbeCommand.expires_at, "-expires_at": ProbeCommand.expires_at,
        "id": ProbeCommand.id, "-id": ProbeCommand.id,
    }
    stmt = _apply_sort(stmt, ProbeCommand, sort, allowed, [ProbeCommand.issued_at.desc(), ProbeCommand.id.desc()])
    return paginate(db, stmt, params, service.command_to_dict)


@center_router.get("/commands")
def list_commands(
    node_id: str | None = Query(None),
    status: str | None = Query(None),
    command: str | None = Query(None),
    sort: str | None = Query(None),
    params: PageParams = Depends(),
    db: Session = Depends(get_db),
    _user=Depends(_VIEWER),
):
    from app.models.distributed import ProbeCommand

    _validate_command_filters(status, command)
    stmt = select(ProbeCommand)
    if node_id:
        stmt = stmt.where(ProbeCommand.node_id == node_id.strip())
    if status:
        stmt = stmt.where(ProbeCommand.status == status.strip())
    if command:
        stmt = stmt.where(ProbeCommand.command == command.strip())
    allowed = {
        "issued_at": ProbeCommand.issued_at, "-issued_at": ProbeCommand.issued_at,
        "expires_at": ProbeCommand.expires_at, "-expires_at": ProbeCommand.expires_at,
        "id": ProbeCommand.id, "-id": ProbeCommand.id,
    }
    stmt = _apply_sort(stmt, ProbeCommand, sort, allowed, [ProbeCommand.issued_at.desc(), ProbeCommand.id.desc()])
    return paginate(db, stmt, params, service.command_to_dict)


@center_router.get("/commands/{command_id}")
def get_command(command_id: int, db: Session = Depends(get_db), _user=Depends(_VIEWER)):
    from app.models.distributed import ProbeCommand

    cmd = db.get(ProbeCommand, command_id)
    if cmd is None:
        raise ValidationAppError("命令不存在") if False else service.NotFoundError("命令不存在")
    return service.command_to_dict(cmd)


# --- batches ---------------------------------------------------------------
def _range_or_none(start: str | None, end: str | None) -> tuple[datetime | None, datetime | None]:
    if start is None and end is None:
        return None, None
    return parse_time_range(start, end)


@center_router.get("/batches")
def list_batches(
    node_id: str | None = Query(None),
    data_type: str | None = Query(None),
    status: str | None = Query(None),
    start: str | None = Query(None),
    end: str | None = Query(None),
    params: PageParams = Depends(),
    db: Session = Depends(get_db),
    _user=Depends(_VIEWER),
):
    from app.models.distributed import IngestBatch

    stmt = select(IngestBatch)
    if node_id:
        stmt = stmt.where(IngestBatch.node_id == node_id.strip())
    if data_type:
        stmt = stmt.where(IngestBatch.data_type == data_type.strip())
    if status:
        stmt = stmt.where(IngestBatch.status == status.strip())
    lo, hi = _range_or_none(start, end)
    if lo is not None:
        stmt = stmt.where(IngestBatch.received_at >= lo)
    if hi is not None:
        stmt = stmt.where(IngestBatch.received_at < hi)
    stmt = stmt.order_by(IngestBatch.received_at.desc(), IngestBatch.id.desc())
    return paginate(db, stmt, params, service.batch_to_dict)


@center_router.get("/batches/{batch_pk}")
def get_batch(batch_pk: int, db: Session = Depends(get_db), _user=Depends(_VIEWER)):
    from app.models.distributed import IngestBatch

    row = db.get(IngestBatch, batch_pk)
    if row is None:
        raise service.NotFoundError("批次不存在")
    data = service.batch_to_dict(row)
    return data


@center_router.get("/stats")
def distributed_stats(db: Session = Depends(get_db), _user=Depends(_VIEWER)):
    return service.distributed_stats(db)


@center_router.get("/probe-deploy-info")
def probe_deploy_info(_user=Depends(_VIEWER)):
    """Read-only probe deployment info (packages, install command, TLS notes).

    Additive endpoint used by the console to render deployment steps; contains no
    credentials or secrets.
    """
    return service.probe_deploy_info()


# ===========================================================================
# Probe-facing API (/probe) — node credentials, no user JWT
# ===========================================================================
def get_probe(
    db: Session = Depends(get_db),
    x_probe_id: str | None = Header(default=None, alias="X-Probe-Id"),
    x_probe_secret: str | None = Header(default=None, alias="X-Probe-Secret"),
):
    return service.authenticate_probe(db, x_probe_id, x_probe_secret)


@probe_router.post("/enroll", status_code=201)
def probe_enroll(
    payload: EnrollIn,
    request: Request,
    x_enrollment_token: str | None = Header(default=None, alias="X-Enrollment-Token"),
    db: Session = Depends(get_db),
):
    center_url = str(request.base_url).rstrip("/")
    data = service.enroll_probe(
        db,
        enrollment_token=x_enrollment_token,
        data=payload.model_dump(),
        center_url=center_url,
    )
    db.commit()
    return JSONResponse(data, status_code=201)


@probe_router.post("/heartbeat")
def probe_heartbeat(
    payload: HeartbeatIn,
    db: Session = Depends(get_db),
    node=Depends(get_probe),
):
    data = payload.model_dump(exclude_unset=True)
    result = service.heartbeat(db, node, data)
    db.commit()
    return result


@probe_router.get("/config")
def probe_config(db: Session = Depends(get_db), node=Depends(get_probe)):
    return service.node_config_payload(db, node)


@probe_router.get("/commands")
def probe_commands(db: Session = Depends(get_db), node=Depends(get_probe)):
    items = service.list_commands_for_probe(db, node)
    db.commit()
    return {"items": items}


@probe_router.post("/commands/{command_id}/ack")
def probe_command_ack(
    command_id: int,
    payload: CommandAckIn,
    db: Session = Depends(get_db),
    node=Depends(get_probe),
):
    result = service.ack_command(
        db, node, command_id,
        status=payload.status,
        result=payload.result,
        error=payload.error,
    )
    db.commit()
    return result


@probe_router.post("/ingest/pcap")
async def probe_ingest_pcap(
    request: Request,
    db: Session = Depends(get_db),
    node=Depends(get_probe),
):
    import urllib.parse

    raw = await request.body()
    filename = request.headers.get("x-file-name")
    if filename:
        try:
            filename = urllib.parse.unquote(filename)
        except Exception:  # noqa: BLE001
            pass
    payload, code = service.ingest_pcap(
        db,
        node,
        raw=raw,
        filename=filename,
        batch_id=request.headers.get("x-batch-id"),
        sha256_header=request.headers.get("x-file-sha256"),
    )
    db.commit()
    return JSONResponse(payload, status_code=code)


@probe_router.post("/ingest/{data_type}")
async def probe_ingest(
    data_type: str,
    request: Request,
    db: Session = Depends(get_db),
    node=Depends(get_probe),
):
    raw = await request.body()
    limits = service.probe_limits(db)
    max_bytes = limits["batch_max_mb"] * 1024 * 1024
    data = service.decompress_body(raw, request.headers.get("content-encoding"), max_bytes)
    payload = service.ingest_batch(db, node, data_type, data)
    db.commit()
    return JSONResponse(payload, status_code=200)
