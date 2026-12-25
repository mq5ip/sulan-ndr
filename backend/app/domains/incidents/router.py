"""Routes for alerts, incidents, attack chains and correlation rules."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Query, Request, Response
from sqlalchemy.orm import Session

from app.core import PageParams, get_db, require_role
from app.core.schemas import BatchDeleteIn
from app.models.enums import Role

from . import service
from .schemas import (
    AlertCreate,
    AlertUpdate,
    BulkUpdateRequest,
    ChainRebuildRequest,
    CommentCreate,
    EscalateRequest,
    IncidentAlertsRequest,
    IncidentCreate,
    IncidentUpdate,
    RuleCreate,
    RuleRunRequest,
    RuleUpdate,
    TimelineNoteRequest,
)


def on_startup(app: Any) -> None:
    service.on_startup(app)


# ---------------------------------------------------------------------------
# Query dependencies
# ---------------------------------------------------------------------------
class AlertFilterParams:
    def __init__(
        self,
        q: str | None = Query(None, max_length=200),
        severity: str | None = Query(None, max_length=128),
        status: str | None = Query(None, max_length=128),
        source: str | None = Query(None, max_length=64),
        engine: str | None = Query(None, max_length=64),
        alert_type: str | None = Query(None, max_length=64),
        asset_id: int | None = Query(None, ge=1),
        src_ip: str | None = Query(None, max_length=64),
        dst_ip: str | None = Query(None, max_length=64),
        incident_id: int | None = Query(None, ge=1),
        probe_id: str | None = Query(None, max_length=64),
        rule_sid: str | None = Query(None, max_length=64),
        mitre_tactic: str | None = Query(None, max_length=64),
        kill_chain_phase: str | None = Query(None, max_length=32),
        false_positive: bool | None = Query(None),
        assignee_id: int | None = Query(None, ge=1),
        has_incident: bool | None = Query(None),
        start: str | None = Query(None, max_length=64),
        end: str | None = Query(None, max_length=64),
        sort: str | None = Query(None, max_length=32),
        include: str | None = Query(None, max_length=64),
    ) -> None:
        self.q = q
        self.severity = severity
        self.status = status
        self.source = source
        self.engine = engine
        self.alert_type = alert_type
        self.asset_id = asset_id
        self.src_ip = src_ip
        self.dst_ip = dst_ip
        self.incident_id = incident_id
        self.probe_id = probe_id
        self.rule_sid = rule_sid
        self.mitre_tactic = mitre_tactic
        self.kill_chain_phase = kill_chain_phase
        self.false_positive = false_positive
        self.assignee_id = assignee_id
        self.has_incident = has_incident
        self.start = start
        self.end = end
        self.sort = sort
        self.include = include

    def to_filters(self) -> dict[str, Any]:
        includes = [x.strip().lower() for x in (self.include or "").split(",") if x.strip()]
        return {
            "q": self.q,
            "severity": self.severity,
            "status": self.status,
            "source": self.source,
            "engine": self.engine,
            "alert_type": self.alert_type,
            "asset_id": self.asset_id,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "incident_id": self.incident_id,
            "probe_id": self.probe_id,
            "rule_sid": self.rule_sid,
            "mitre_tactic": self.mitre_tactic,
            "kill_chain_phase": self.kill_chain_phase,
            "false_positive": self.false_positive,
            "assignee_id": self.assignee_id,
            "has_incident": self.has_incident,
            "start": self.start,
            "end": self.end,
            "sort": self.sort,
            "include_evidence": "evidence" in includes,
        }


class IncidentFilterParams:
    def __init__(
        self,
        q: str | None = Query(None, max_length=200),
        severity: str | None = Query(None, max_length=128),
        status: str | None = Query(None, max_length=128),
        priority: str | None = Query(None, max_length=32),
        attack_type: str | None = Query(None, max_length=64),
        attack_stage: str | None = Query(None, max_length=32),
        src_ip: str | None = Query(None, max_length=64),
        dst_ip: str | None = Query(None, max_length=64),
        asset_id: int | None = Query(None, ge=1),
        assignee_id: int | None = Query(None, ge=1),
        tag: str | None = Query(None, max_length=64),
        start: str | None = Query(None, max_length=64),
        end: str | None = Query(None, max_length=64),
        sort: str | None = Query(None, max_length=32),
    ) -> None:
        self.q = q
        self.severity = severity
        self.status = status
        self.priority = priority
        self.attack_type = attack_type
        self.attack_stage = attack_stage
        self.src_ip = src_ip
        self.dst_ip = dst_ip
        self.asset_id = asset_id
        self.assignee_id = assignee_id
        self.tag = tag
        self.start = start
        self.end = end
        self.sort = sort

    def to_filters(self) -> dict[str, Any]:
        return {
            "q": self.q,
            "severity": self.severity,
            "status": self.status,
            "priority": self.priority,
            "attack_type": self.attack_type,
            "attack_stage": self.attack_stage,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "asset_id": self.asset_id,
            "assignee_id": self.assignee_id,
            "tag": self.tag,
            "start": self.start,
            "end": self.end,
            "sort": self.sort,
        }


# ---------------------------------------------------------------------------
# /alerts
# ---------------------------------------------------------------------------
alerts_router = APIRouter(prefix="/alerts", tags=["alerts"])


@alerts_router.get("/stats", summary="告警统计")
def alert_stats(
    start: str | None = Query(None, max_length=64),
    end: str | None = Query(None, max_length=64),
    db: Session = Depends(get_db),
    user: Any = Depends(require_role(Role.VIEWER)),
) -> dict[str, Any]:
    return service.alert_stats(db, start=start, end=end)


@alerts_router.get("/export", summary="导出告警明细（csv/json）")
def export_alerts(
    request: Request,
    format: str = Query(default="csv", max_length=8),
    flt: AlertFilterParams = Depends(),
    db: Session = Depends(get_db),
    user: Any = Depends(require_role(Role.VIEWER)),
) -> Response:
    result = service.export_alerts(db, filters=flt.to_filters(), fmt=format, request=request, user=user)
    headers = {
        "Content-Disposition": f'attachment; filename="{result["filename"]}"',
        "X-Export-Rows": str(result["rows"]),
    }
    return Response(content=result["content"], media_type=result["media_type"], headers=headers)


@alerts_router.post("/bulk-update", summary="批量更新告警")
def bulk_update_alerts(
    payload: BulkUpdateRequest,
    request: Request,
    db: Session = Depends(get_db),
    user: Any = Depends(require_role(Role.ANALYST)),
) -> dict[str, Any]:
    return service.bulk_update_alerts(db, payload, request=request, user=user)


@alerts_router.post("/batch-delete", summary="批量删除告警")
def batch_delete_alerts(
    payload: BatchDeleteIn,
    request: Request,
    db: Session = Depends(get_db),
    user: Any = Depends(require_role(Role.ADMIN)),
) -> dict[str, Any]:
    return service.batch_delete_alerts(db, list(payload.ids), request=request, user=user)


@alerts_router.get("", summary="告警列表")
def list_alerts(
    params: PageParams = Depends(),
    flt: AlertFilterParams = Depends(),
    db: Session = Depends(get_db),
    user: Any = Depends(require_role(Role.VIEWER)),
) -> dict[str, Any]:
    return service.list_alerts(db, params, flt.to_filters())


@alerts_router.post("", status_code=201, summary="手工创建告警")
def create_alert(
    payload: AlertCreate,
    request: Request,
    db: Session = Depends(get_db),
    user: Any = Depends(require_role(Role.ANALYST)),
) -> dict[str, Any]:
    return service.create_alert(db, payload, request=request, user=user)


@alerts_router.post("/{alert_id}/escalate", summary="升级为事件")
def escalate_alert(
    alert_id: int,
    payload: EscalateRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    user: Any = Depends(require_role(Role.ANALYST)),
) -> dict[str, Any]:
    result = service.escalate_alert(db, alert_id, payload, request=request, user=user)
    response.status_code = 201 if result.get("incident_created") else 200
    return result


@alerts_router.get("/{alert_id}", summary="告警详情")
def get_alert(
    alert_id: int,
    db: Session = Depends(get_db),
    user: Any = Depends(require_role(Role.VIEWER)),
) -> dict[str, Any]:
    return service.get_alert(db, alert_id)


@alerts_router.patch("/{alert_id}", summary="更新告警")
def update_alert(
    alert_id: int,
    payload: AlertUpdate,
    request: Request,
    db: Session = Depends(get_db),
    user: Any = Depends(require_role(Role.ANALYST)),
) -> dict[str, Any]:
    return service.update_alert(db, alert_id, payload, request=request, user=user)


@alerts_router.delete("/{alert_id}", status_code=204, summary="删除告警")
def delete_alert(
    alert_id: int,
    request: Request,
    db: Session = Depends(get_db),
    user: Any = Depends(require_role(Role.ADMIN)),
) -> Response:
    service.delete_alert(db, alert_id, request=request, user=user)
    return Response(status_code=204)


# ---------------------------------------------------------------------------
# /incidents
# ---------------------------------------------------------------------------
incidents_router = APIRouter(prefix="/incidents", tags=["incidents"])


@incidents_router.get("", summary="事件列表")
def list_incidents(
    params: PageParams = Depends(),
    flt: IncidentFilterParams = Depends(),
    db: Session = Depends(get_db),
    user: Any = Depends(require_role(Role.VIEWER)),
) -> dict[str, Any]:
    return service.list_incidents(db, params, flt.to_filters())


@incidents_router.post("", status_code=201, summary="创建事件")
def create_incident(
    payload: IncidentCreate,
    request: Request,
    db: Session = Depends(get_db),
    user: Any = Depends(require_role(Role.ANALYST)),
) -> dict[str, Any]:
    return service.create_incident(db, payload, request=request, user=user)


@incidents_router.post("/batch-delete", summary="批量删除事件")
def batch_delete_incidents(
    payload: BatchDeleteIn,
    request: Request,
    db: Session = Depends(get_db),
    user: Any = Depends(require_role(Role.ADMIN)),
) -> dict[str, Any]:
    return service.batch_delete_incidents(db, list(payload.ids), request=request, user=user)


@incidents_router.get("/{incident_id}", summary="事件详情")
def get_incident(
    incident_id: int,
    db: Session = Depends(get_db),
    user: Any = Depends(require_role(Role.VIEWER)),
) -> dict[str, Any]:
    return service.get_incident(db, incident_id)


@incidents_router.patch("/{incident_id}", summary="更新事件")
def update_incident(
    incident_id: int,
    payload: IncidentUpdate,
    request: Request,
    db: Session = Depends(get_db),
    user: Any = Depends(require_role(Role.ANALYST)),
) -> dict[str, Any]:
    return service.update_incident(db, incident_id, payload, request=request, user=user)


@incidents_router.delete("/{incident_id}", status_code=204, summary="删除事件")
def delete_incident(
    incident_id: int,
    request: Request,
    db: Session = Depends(get_db),
    user: Any = Depends(require_role(Role.ADMIN)),
) -> Response:
    service.delete_incident(db, incident_id, request=request, user=user)
    return Response(status_code=204)


@incidents_router.get("/{incident_id}/timeline", summary="事件时间线")
def get_timeline(
    incident_id: int,
    event_type: str | None = Query(None, max_length=24),
    db: Session = Depends(get_db),
    user: Any = Depends(require_role(Role.VIEWER)),
) -> dict[str, Any]:
    return service.get_timeline(db, incident_id, event_type)


@incidents_router.post("/{incident_id}/timeline", status_code=201, summary="添加时间线备注")
def add_timeline_note(
    incident_id: int,
    payload: TimelineNoteRequest,
    request: Request,
    db: Session = Depends(get_db),
    user: Any = Depends(require_role(Role.ANALYST)),
) -> dict[str, Any]:
    return service.add_timeline_note(db, incident_id, payload, request=request, user=user)


@incidents_router.get("/{incident_id}/comments", summary="事件评论列表")
def list_comments(
    incident_id: int,
    db: Session = Depends(get_db),
    user: Any = Depends(require_role(Role.VIEWER)),
) -> dict[str, Any]:
    return service.list_comments(db, incident_id)


@incidents_router.post("/{incident_id}/comments", status_code=201, summary="添加事件评论")
def add_comment(
    incident_id: int,
    payload: CommentCreate,
    request: Request,
    db: Session = Depends(get_db),
    user: Any = Depends(require_role(Role.ANALYST)),
) -> dict[str, Any]:
    return service.add_comment(db, incident_id, payload, request=request, user=user)


@incidents_router.delete("/{incident_id}/comments/{comment_id}", status_code=204, summary="删除事件评论")
def delete_comment(
    incident_id: int,
    comment_id: int,
    request: Request,
    db: Session = Depends(get_db),
    user: Any = Depends(require_role(Role.ANALYST)),
) -> Response:
    service.delete_comment(db, incident_id, comment_id, request=request, user=user)
    return Response(status_code=204)


@incidents_router.get("/{incident_id}/alerts", summary="事件关联告警")
def list_incident_alerts(
    incident_id: int,
    db: Session = Depends(get_db),
    user: Any = Depends(require_role(Role.VIEWER)),
) -> dict[str, Any]:
    return service.list_incident_alerts(db, incident_id)


@incidents_router.post("/{incident_id}/alerts", summary="关联告警到事件")
def link_incident_alerts(
    incident_id: int,
    payload: IncidentAlertsRequest,
    request: Request,
    db: Session = Depends(get_db),
    user: Any = Depends(require_role(Role.ANALYST)),
) -> dict[str, Any]:
    return service.link_incident_alerts(db, incident_id, payload, request=request, user=user)


@incidents_router.delete("/{incident_id}/alerts/{alert_id}", status_code=204, summary="从事件解除告警")
def unlink_incident_alert(
    incident_id: int,
    alert_id: int,
    request: Request,
    db: Session = Depends(get_db),
    user: Any = Depends(require_role(Role.ANALYST)),
) -> Response:
    service.unlink_incident_alert(db, incident_id, alert_id, request=request, user=user)
    return Response(status_code=204)


@incidents_router.get("/{incident_id}/attack-chain", summary="事件攻击链")
def get_attack_chain(
    incident_id: int,
    db: Session = Depends(get_db),
    user: Any = Depends(require_role(Role.VIEWER)),
) -> dict[str, Any]:
    return service.get_incident_attack_chain(db, incident_id)


@incidents_router.post("/{incident_id}/attack-chain/rebuild", summary="重建事件攻击链")
def rebuild_attack_chain(
    incident_id: int,
    request: Request,
    payload: ChainRebuildRequest | None = None,
    db: Session = Depends(get_db),
    user: Any = Depends(require_role(Role.ANALYST)),
) -> dict[str, Any]:
    return service.rebuild_incident_chain(
        db, incident_id, payload or ChainRebuildRequest(), request=request, user=user
    )


# ---------------------------------------------------------------------------
# /attack-chains
# ---------------------------------------------------------------------------
chains_router = APIRouter(prefix="/attack-chains", tags=["attack-chains"])


@chains_router.get("", summary="攻击链列表")
def list_chains(
    params: PageParams = Depends(),
    incident_id: int | None = Query(None, ge=1),
    algorithm: str | None = Query(None, max_length=64),
    start: str | None = Query(None, max_length=64),
    end: str | None = Query(None, max_length=64),
    db: Session = Depends(get_db),
    user: Any = Depends(require_role(Role.VIEWER)),
) -> dict[str, Any]:
    return service.list_chains(
        db, params, {"incident_id": incident_id, "algorithm": algorithm, "start": start, "end": end}
    )


@chains_router.get("/{chain_id}", summary="攻击链详情")
def get_chain(
    chain_id: int,
    db: Session = Depends(get_db),
    user: Any = Depends(require_role(Role.VIEWER)),
) -> dict[str, Any]:
    return service.get_chain(db, chain_id)


# ---------------------------------------------------------------------------
# /correlation-rules
# ---------------------------------------------------------------------------
rules_router = APIRouter(prefix="/correlation-rules", tags=["correlation-rules"])


@rules_router.get("", summary="关联规则列表")
def list_rules(
    params: PageParams = Depends(),
    enabled: bool | None = Query(None),
    is_builtin: bool | None = Query(None),
    q: str | None = Query(None, max_length=128),
    db: Session = Depends(get_db),
    user: Any = Depends(require_role(Role.VIEWER)),
) -> dict[str, Any]:
    return service.list_rules(db, params, enabled=enabled, is_builtin=is_builtin, q=q)


@rules_router.post("", status_code=201, summary="创建关联规则")
def create_rule(
    payload: RuleCreate,
    request: Request,
    db: Session = Depends(get_db),
    user: Any = Depends(require_role(Role.ADMIN)),
) -> dict[str, Any]:
    return service.create_rule(db, payload, request=request, user=user)


@rules_router.get("/{rule_id}", summary="关联规则详情")
def get_rule(
    rule_id: int,
    db: Session = Depends(get_db),
    user: Any = Depends(require_role(Role.VIEWER)),
) -> dict[str, Any]:
    return service.get_rule(db, rule_id)


@rules_router.patch("/{rule_id}", summary="更新关联规则")
def update_rule(
    rule_id: int,
    payload: RuleUpdate,
    request: Request,
    db: Session = Depends(get_db),
    user: Any = Depends(require_role(Role.ADMIN)),
) -> dict[str, Any]:
    return service.update_rule(db, rule_id, payload, request=request, user=user)


@rules_router.delete("/{rule_id}", status_code=204, summary="删除关联规则")
def delete_rule(
    rule_id: int,
    request: Request,
    db: Session = Depends(get_db),
    user: Any = Depends(require_role(Role.ADMIN)),
) -> Response:
    service.delete_rule(db, rule_id, request=request, user=user)
    return Response(status_code=204)


@rules_router.post("/{rule_id}/run", summary="立即执行关联规则")
def run_rule(
    rule_id: int,
    request: Request,
    payload: RuleRunRequest | None = None,
    db: Session = Depends(get_db),
    user: Any = Depends(require_role(Role.ANALYST)),
) -> dict[str, Any]:
    return service.run_rule(db, rule_id, payload or RuleRunRequest(), request=request, user=user)


routers = [alerts_router, incidents_router, chains_router, rules_router]
router = routers[0]
