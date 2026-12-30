"""Alert / incident / attack-chain / correlation-rule service logic."""
from __future__ import annotations

import copy
import csv
import io
import json
import logging
import os
import threading
import time
from datetime import datetime, timedelta
from types import SimpleNamespace
from typing import Any

from sqlalchemy import Integer, Numeric, String, case, cast, func, or_, select, text
from sqlalchemy.orm import Session

from app.core.alerts import (
    SEVERITY_RANK,
    alert_event_payload,
    generate_alert_uid,
)
from app.core.audit import write_audit
from app.core.db import session_scope
from app.core.errors import (
    AppError,
    ConflictError,
    ForbiddenError,
    NotFoundError,
    ValidationAppError,
)
from app.core.events import event_bus, publish_after_commit
from app.core.outbound import safe_csv_cell
from app.core.pagination import PageParams, page_response
from app.core.scheduler import scheduler
from app.core.time import ensure_utc, parse_datetime, to_iso, utcnow
from app.models.alert import Alert
from app.models.asset import Asset
from app.models.auth import User
from app.models.incident import (
    AttackChain,
    AttackChainEdge,
    AttackChainNode,
    CorrelationRule,
    Incident,
    IncidentComment,
    IncidentTimeline,
)
from app.models.intel import Ioc
from app.models.log import LogEntry
from app.models.system import SavedSearch
from app.models.traffic import DnsRecord, Flow, RecoveredFile, TlsSession

from . import rules as rules_mod
from .chain import build_attack_chain, get_chain_for_incident, KILL_CHAIN_ORDER
from .mitre import (
    complete_mitre,
    infer_incident_tactics,
    infer_mitre,
    merge_mitre_tactics,
    resolve_alert_mitre,
)
from .schemas import (
    AlertCreate,
    alert_rule_name,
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
    alert_summary,
    alert_to_dict,
    chain_to_dict,
    comment_to_dict,
    edge_to_dict,
    incident_summary,
    incident_to_dict,
    node_to_dict,
    rule_to_dict,
    timeline_to_dict,
)

logger = logging.getLogger(__name__)

SEVERITIES = ("critical", "high", "medium", "low", "info")
ALERT_STATUSES = ("new", "acknowledged", "investigating", "resolved", "closed", "false_positive")
INCIDENT_STATUSES = ("open", "investigating", "contained", "resolved", "closed")
OPEN_ALERT_STATUSES = ("new", "acknowledged", "investigating")
ACTIVE_INCIDENT_STATUSES = ("open", "investigating", "contained")

_RISK_BASE = {"critical": 90, "high": 80, "medium": 60, "low": 40, "info": 30}
_PRIORITY_BY_SEVERITY = {"critical": "critical", "high": "high", "medium": "medium", "low": "low", "info": "low"}
_PHASE_RANK = {p: i for i, p in enumerate(KILL_CHAIN_ORDER)}

_ALERT_NEXT: dict[str, set[str]] = {
    "new": {"acknowledged", "investigating", "resolved", "false_positive"},
    "acknowledged": {"investigating", "resolved", "false_positive"},
    "investigating": {"resolved", "false_positive"},
    "resolved": {"closed", "investigating", "false_positive"},
    "closed": set(),
    "false_positive": {"new", "acknowledged", "investigating", "resolved", "closed"},
}

_INCIDENT_NEXT: dict[str, set[str]] = {
    "open": {"investigating", "contained", "resolved"},
    "investigating": {"contained", "resolved"},
    "contained": {"resolved", "closed"},
    "resolved": {"closed", "investigating"},
    "closed": set(),
}

_ALERT_REF_MODELS = (
    ("asset_id", Asset, "资产"),
    ("flow_id", Flow, "流"),
    ("dns_record_id", DnsRecord, "DNS 记录"),
    ("tls_session_id", TlsSession, "TLS 会话"),
    ("file_id", RecoveredFile, "文件"),
    ("ioc_id", Ioc, "IOC"),
)


# ---------------------------------------------------------------------------
# Generic helpers
# ---------------------------------------------------------------------------
def _username(user: Any) -> str:
    return getattr(user, "username", None) or "system"


def _user_id(user: Any) -> int | None:
    uid = getattr(user, "id", None)
    return int(uid) if isinstance(uid, int) else None


def _iso(value: Any) -> str | None:
    return to_iso(value) if value is not None else None


def _opt_dt(value: Any, field: str) -> datetime | None:
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        return ensure_utc(value)
    return parse_datetime(value, field)


def _split_csv(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        raw = [str(v) for v in value]
    else:
        raw = str(value).split(",")
    out: list[str] = []
    for item in raw:
        text = item.strip()
        if text and text not in out:
            out.append(text)
    return out


def _validate_enum_values(values: list[str], allowed: tuple[str, ...], field: str) -> list[str]:
    bad = [v for v in values if v.lower() not in allowed]
    if bad:
        raise ValidationAppError(
            "过滤条件取值非法", {"field": field, "invalid": bad, "allowed": list(allowed)}
        )
    return [v.lower() for v in values]


def _audit(db: Session, *, request: Any, user: Any, action: str, resource_type: str, resource_id: Any, detail: dict[str, Any] | None = None, system: bool = False) -> None:
    if system or user is None:
        write_audit(
            db, request=request, user=None, action=action, resource_type=resource_type,
            resource_id=str(resource_id) if resource_id is not None else None,
            actor_type="system", username=_username(user) if user is not None else "system",
            detail=detail or {},
        )
    else:
        write_audit(
            db, request=request, user=user, action=action, resource_type=resource_type,
            resource_id=str(resource_id) if resource_id is not None else None,
            detail=detail or {},
        )


def _incident_event_payload(inc: Incident) -> dict[str, Any]:
    return {
        "id": inc.id,
        "incident_uid": inc.incident_uid,
        "title": inc.title,
        "severity": inc.severity,
        "status": inc.status,
        "alert_count": inc.alert_count,
        "created_at": _iso(inc.created_at),
    }


def _timeline_payload(inc: Incident, entry: IncidentTimeline) -> dict[str, Any]:
    return {
        "incident_id": inc.id,
        "incident_uid": inc.incident_uid,
        "event_type": entry.event_type,
        "title": entry.title,
        "event_time": _iso(entry.event_time),
    }


def _add_timeline(
    db: Session,
    incident: Incident,
    *,
    event_type: str,
    title: str,
    description: str | None = None,
    actor: str | None = None,
    ref_type: str | None = None,
    ref_id: str | None = None,
    detail: dict[str, Any] | None = None,
    event_time: datetime | None = None,
    flush: bool = True,
) -> IncidentTimeline:
    now = utcnow()
    entry = IncidentTimeline(
        incident_id=incident.id,
        event_time=event_time or now,
        event_type=event_type,
        title=(title or "")[:255],
        description=description,
        actor=actor or "system",
        ref_type=ref_type,
        ref_id=str(ref_id) if ref_id is not None else None,
        detail=detail or {},
        created_at=now,
    )
    db.add(entry)
    # r22: multi-entry writers stage one timeline group and flush once.
    if flush:
        db.flush()
    return entry


def _recompute_risk(severity: str, alert_count: int) -> float:
    base = _RISK_BASE.get((severity or "medium").lower(), 60)
    bonus = min(10, max(0, int(alert_count) - 1) * 2)
    return float(min(100, base + bonus))


# ===========================================================================
# ALERTS
# ===========================================================================
def _get_alert_or_404(db: Session, alert_id: int) -> Alert:
    alert = db.get(Alert, alert_id)
    if alert is None:
        raise NotFoundError(f"告警 {alert_id} 不存在")
    return alert


def _alert_conditions(filters: dict[str, Any]) -> list[Any]:
    conds: list[Any] = []
    q = (filters.get("q") or "").strip()
    if q:
        like = f"%{q}%"
        conds.append(
            or_(
                Alert.title.ilike(like),
                Alert.description.ilike(like),
                Alert.src_ip.ilike(like),
                Alert.dst_ip.ilike(like),
                Alert.rule_id.ilike(like),
                Alert.alert_type.ilike(like),
            )
        )
    for field_name in ("severity", "status"):
        raw = filters.get(field_name)
        if raw not in (None, ""):
            values = _validate_enum_values(_split_csv(raw), SEVERITIES if field_name == "severity" else ALERT_STATUSES, field_name)
            if values:
                conds.append(Alert.severity.in_(values) if field_name == "severity" else Alert.status.in_(values))
    for field_name in ("source", "engine", "alert_type", "rule_sid", "mitre_tactic", "kill_chain_phase", "src_ip", "dst_ip"):
        value = filters.get(field_name)
        if value not in (None, ""):
            col = getattr(Alert, field_name)
            conds.append(col == str(value))
    for field_name in ("asset_id", "incident_id", "assignee_id"):
        value = filters.get(field_name)
        if value is not None and value != "":
            conds.append(getattr(Alert, field_name) == int(value))
    if filters.get("probe_id") not in (None, ""):
        conds.append(Alert.probe_id == str(filters["probe_id"]))
    fp = filters.get("false_positive")
    if fp is not None and fp != "":
        conds.append(Alert.false_positive.is_(bool(fp)))
    has_incident = filters.get("has_incident")
    if has_incident is not None and has_incident != "":
        conds.append(Alert.incident_id.is_not(None) if bool(has_incident) else Alert.incident_id.is_(None))
    start = _opt_dt(filters.get("start"), "start")
    end = _opt_dt(filters.get("end"), "end")
    if start is not None:
        conds.append(Alert.last_seen >= start)
    if end is not None:
        conds.append(Alert.last_seen < end)
    return conds


def _alert_order(sort: str | None) -> list[Any]:
    sort = (sort or "-last_seen").strip()
    if sort == "-first_seen":
        return [Alert.first_seen.desc(), Alert.id.desc()]
    if sort == "-severity":
        rank = case(SEVERITY_RANK, value=func.lower(Alert.severity), else_=-1)
        return [rank.desc(), Alert.last_seen.desc(), Alert.id.desc()]
    if sort == "-confidence":
        return [Alert.confidence.desc(), Alert.id.desc()]
    if sort in ("hit_count", "-hit_count"):
        return [Alert.hit_count.desc() if sort.startswith("-") else Alert.hit_count.asc(), Alert.id.desc()]
    return [Alert.last_seen.desc(), Alert.id.desc()]


_ALERT_LIST_EXACT_CAP = 20000


def _alert_list_total(db: Session, conds: list[Any], *, unfiltered: bool) -> tuple[int, bool]:
    """Total row count for the alert list without an unbounded COUNT(*) scan.

    The alert list is refetched on every alert.* WebSocket event (topbar
    alert center).  A COUNT(*) over the 800k+ alerts table ran on every poll
    and was the slowest part of /alerts.  Small tables stay exact; large
    tables count at most cap+1 rows and use the catalog estimate on overflow.
    """
    try:
        bounded = int(
            db.scalar(
                select(func.count()).select_from(
                    select(Alert.id).where(*conds).limit(_ALERT_LIST_EXACT_CAP + 1).subquery()
                )
            )
            or 0
        )
        if bounded <= _ALERT_LIST_EXACT_CAP:
            return bounded, False
    except Exception:
        try:
            db.rollback()
        except Exception:
            pass
    if unfiltered:
        try:
            bind = db.get_bind()
            if bind is not None and bind.dialect.name == "postgresql":
                est = db.scalar(text("SELECT approximate_row_count(CAST('alerts' AS regclass))"))
                if est is not None and int(est) > 0:
                    return int(est), True
        except Exception:
            try:
                db.rollback()
            except Exception:
                pass
    # Filtered query over a huge table: report the bounded lower bound rather
    # than a table-wide estimate that ignores the filters.
    return _ALERT_LIST_EXACT_CAP, True


def list_alerts(db: Session, params: PageParams, filters: dict[str, Any]) -> dict[str, Any]:
    conds = _alert_conditions(filters)
    total, estimated = _alert_list_total(db, conds, unfiltered=not conds)
    rows = (
        db.execute(
            select(Alert).where(*conds).order_by(*_alert_order(filters.get("sort")))
            .offset(params.offset).limit(params.page_size)
        )
        .scalars().all()
    )
    include_evidence = bool(filters.get("include_evidence"))
    items = [alert_to_dict(a, include_evidence=include_evidence) for a in rows]
    page = page_response(items, total, params.page, params.page_size)
    if estimated:
        page["total_estimated"] = True
    return page


ALERT_EXPORT_LIMIT = 50000
SEVERITY_LABELS = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危", "info": "信息"}
ALERT_STATUS_LABELS = {
    "new": "新建", "acknowledged": "已确认", "investigating": "调查中",
    "resolved": "已解决", "closed": "已关闭", "false_positive": "误报",
}
ALERT_EXPORT_COLUMNS = [
    "告警编号", "标题", "描述", "告警类型", "严重等级", "告警置信度(%)", "状态",
    "触发规则", "规则SID", "规则ID", "AV特征ID", "来源", "引擎",
    "源地址", "源端口", "目的地址", "目的端口", "协议", "应用协议",
    "MITRE战术", "MITRE技术", "杀伤链阶段", "命中次数", "关联事件ID", "关联资产ID",
    "探针ID", "首次发生", "最近发生", "是否误报", "备注", "标签", "证据摘要",
]


def _alert_trigger_rule(alert: Any) -> str:
    parts: list[str] = []
    name = alert_rule_name(alert)
    if name:
        parts.append(name)
    if alert.rule_sid:
        parts.append(f"SID {alert.rule_sid}")
    elif alert.rule_id:
        parts.append(f"规则 #{alert.rule_id}")
    if alert.av_signature_id:
        parts.append(f"特征 {alert.av_signature_id}")
    return " · ".join(parts)


def _alert_evidence_summary(alert: Any) -> str:
    raw = alert.evidence if isinstance(alert.evidence, dict) else {}
    if not raw:
        return ""
    try:
        text = json.dumps(raw, ensure_ascii=False, default=str)
    except Exception:
        text = str(raw)
    return text[:2000]


def export_alerts(
    db: Session,
    *,
    filters: dict[str, Any],
    fmt: str = "csv",
    request: Any = None,
    user: Any = None,
) -> dict[str, Any]:
    """Export alerts matching the list filters with the full detail columns."""
    fmt_norm = (fmt or "csv").strip().lower()
    if fmt_norm not in ("csv", "json"):
        raise ValidationAppError("导出格式仅支持 csv 或 json", details=[{"field": "format", "message": "可选值: csv, json"}])
    conds = _alert_conditions(filters)
    stmt = (
        select(Alert).where(*conds).order_by(*_alert_order(filters.get("sort")))
        .limit(ALERT_EXPORT_LIMIT + 1)
    )
    rows = list(db.scalars(stmt).all())
    if len(rows) > ALERT_EXPORT_LIMIT:
        raise ValidationAppError(
            f"导出数据量超过上限 {ALERT_EXPORT_LIMIT} 行，请缩小筛选范围",
            details={"limit": ALERT_EXPORT_LIMIT, "reason": "export_too_large"},
        )
    now = utcnow()
    stamp = now.strftime("%Y%m%dT%H%M%SZ")
    if fmt_norm == "json":
        items = []
        for a in rows:
            item = alert_to_dict(a, include_evidence=True)
            item["severity_label"] = SEVERITY_LABELS.get(str(a.severity or "").lower(), a.severity)
            item["status_label"] = ALERT_STATUS_LABELS.get(str(a.status or "").lower(), a.status)
            item["trigger_rule"] = _alert_trigger_rule(a)
            items.append(item)
        content_bytes = json.dumps(items, ensure_ascii=False, indent=2).encode("utf-8")
        media_type = "application/json; charset=utf-8"
        ext = "json"
    else:
        out = io.StringIO()
        writer = csv.writer(out, lineterminator="\n")
        writer.writerow(ALERT_EXPORT_COLUMNS)
        for a in rows:
            severity = str(a.severity or "").lower()
            status = str(a.status or "").lower()
            writer.writerow([
                safe_csv_cell(v)
                for v in (
                    a.alert_uid or "",
                    a.title or "",
                    a.description or "",
                    a.alert_type or "",
                    SEVERITY_LABELS.get(severity, a.severity or ""),
                    "" if a.confidence is None else a.confidence,
                    ALERT_STATUS_LABELS.get(status, a.status or ""),
                    _alert_trigger_rule(a),
                    a.rule_sid or "",
                    a.rule_id or "",
                    a.av_signature_id or "",
                    a.source or "",
                    a.engine or "",
                    a.src_ip or "",
                    "" if a.src_port is None else a.src_port,
                    a.dst_ip or "",
                    "" if a.dst_port is None else a.dst_port,
                    a.protocol or "",
                    a.app_protocol or "",
                    a.mitre_tactic or "",
                    a.mitre_technique or "",
                    a.kill_chain_phase or "",
                    "" if a.hit_count is None else a.hit_count,
                    "" if a.incident_id is None else a.incident_id,
                    "" if a.asset_id is None else a.asset_id,
                    a.probe_id or "",
                    to_iso(a.first_seen) if a.first_seen is not None else "",
                    to_iso(a.last_seen) if a.last_seen is not None else "",
                    "是" if a.false_positive else "否",
                    a.note or "",
                    "|".join(str(x) for x in (a.tags or [])),
                    _alert_evidence_summary(a),
                )
            ])
        content_bytes = ("\ufeff" + out.getvalue()).encode("utf-8")
        media_type = "text/csv; charset=utf-8"
        ext = "csv"
    write_audit(
        db,
        request=request,
        user=user,
        action="alert.export",
        resource_type="alert",
        resource_id=None,
        detail={"format": fmt_norm, "rows": len(rows), "filters": {k: v for k, v in filters.items() if v not in (None, "", False)}},
    )
    db.commit()
    return {
        "content": content_bytes,
        "media_type": media_type,
        "filename": f"alerts_{stamp}.{ext}",
        "rows": len(rows),
    }


def get_alert(db: Session, alert_id: int) -> dict[str, Any]:
    alert = _get_alert_or_404(db, alert_id)
    return alert_to_dict(alert, include_evidence=True)


def _check_alert_refs(db: Session, payload: AlertCreate) -> None:
    for field_name, model, label in _ALERT_REF_MODELS:
        value = getattr(payload, field_name, None)
        if value is not None and db.get(model, value) is None:
            raise ValidationAppError(
                f"{label}不存在", {"field": field_name, "message": f"{label} {value} 不存在", "value": value}
            )
    if payload.assignee_id is not None and db.get(User, payload.assignee_id) is None:
        raise ValidationAppError(
            "指派人不存在", {"field": "assignee_id", "message": "用户不存在", "value": payload.assignee_id}
        )


def create_alert(db: Session, payload: AlertCreate, *, request: Any = None, user: Any = None) -> dict[str, Any]:
    _check_alert_refs(db, payload)
    now = utcnow()
    mitre_tactic, mitre_technique = complete_mitre(
        payload.mitre_tactic, payload.mitre_technique,
        alert_type=payload.alert_type or "manual",
        kill_chain_phase=payload.kill_chain_phase,
        title=payload.title,
        description=payload.description,
        tags=payload.tags,
        evidence=payload.evidence,
    )
    alert = Alert(
        alert_uid=generate_alert_uid(),
        title=payload.title,
        description=payload.description,
        severity=payload.severity,
        confidence=float(payload.confidence),
        status="new",
        source="manual",
        engine="manual",
        alert_type=payload.alert_type or "manual",
        src_ip=payload.src_ip,
        src_port=payload.src_port,
        dst_ip=payload.dst_ip,
        dst_port=payload.dst_port,
        protocol=payload.protocol,
        app_protocol=payload.app_protocol,
        asset_id=payload.asset_id,
        flow_id=payload.flow_id,
        dns_record_id=payload.dns_record_id,
        tls_session_id=payload.tls_session_id,
        file_id=payload.file_id,
        ioc_id=payload.ioc_id,
        mitre_tactic=mitre_tactic,
        mitre_technique=mitre_technique,
        kill_chain_phase=payload.kill_chain_phase,
        dedup_key=None,
        hit_count=1,
        first_seen=now,
        last_seen=now,
        evidence=payload.evidence or {},
        tags=list(payload.tags or []),
        false_positive=False,
        assignee_id=payload.assignee_id,
        note=payload.note,
        created_at=now,
        updated_at=now,
    )
    db.add(alert)
    db.flush()
    _audit(
        db, request=request, user=user, action="alert.create", resource_type="alert",
        resource_id=alert.id,
        detail={"alert_uid": alert.alert_uid, "title": alert.title, "severity": alert.severity, "alert_type": alert.alert_type},
    )
    publish_after_commit(db, "alert.created", alert_event_payload(alert))
    db.commit()
    db.refresh(alert)
    return alert_to_dict(alert, include_evidence=True)


def _apply_alert_update(
    db: Session,
    alert: Alert,
    payload: AlertUpdate,
    *,
    request: Any = None,
    user: Any = None,
    audit: bool = True,
    actor_label: str | None = None,
) -> dict[str, Any]:
    now = utcnow()
    actor = actor_label or _username(user)
    fields = payload.model_fields_set
    changes: dict[str, Any] = {}
    old_status = alert.status
    target_status = old_status
    if "status" in fields and payload.status is not None:
        target_status = payload.status
    if payload.false_positive is True:
        target_status = "false_positive"
    elif payload.false_positive is False and target_status == "false_positive":
        target_status = "new"

    if target_status != old_status:
        allowed = _ALERT_NEXT.get(old_status, set())
        if target_status not in allowed:
            raise ValidationAppError(
                "告警状态流转非法",
                {"field": "status", "from": old_status, "to": target_status, "allowed": sorted(allowed)},
            )
        alert.status = target_status
        changes["status"] = {"from": old_status, "to": target_status}
        if target_status == "acknowledged":
            if alert.acknowledged_by is None:
                alert.acknowledged_by = _user_id(user)
                alert.acknowledged_at = now
        elif target_status == "resolved":
            alert.resolved_by = _user_id(user)
            alert.resolved_at = now
        elif target_status in ("new", "acknowledged", "investigating"):
            alert.resolved_by = None
            alert.resolved_at = None
            if target_status == "new":
                alert.acknowledged_by = None
                alert.acknowledged_at = None

    # false_positive flag consistency
    if target_status == "false_positive":
        new_fp = True
    elif "false_positive" in fields and payload.false_positive is not None:
        new_fp = bool(payload.false_positive)
    elif "status" in fields and payload.status is not None and payload.status != "false_positive":
        new_fp = False
    else:
        new_fp = bool(alert.false_positive)
    if new_fp != bool(alert.false_positive):
        alert.false_positive = new_fp
        changes["false_positive"] = new_fp

    if "assignee_id" in fields and payload.assignee_id is not None:
        if db.get(User, payload.assignee_id) is None:
            raise ValidationAppError(
                "指派人不存在", {"field": "assignee_id", "message": "用户不存在", "value": payload.assignee_id}
            )
        if alert.assignee_id != payload.assignee_id:
            changes["assignee_id"] = {"from": alert.assignee_id, "to": payload.assignee_id}
            alert.assignee_id = payload.assignee_id
    if "severity" in fields and payload.severity is not None and payload.severity != alert.severity:
        changes["severity"] = {"from": alert.severity, "to": payload.severity}
        alert.severity = payload.severity
    if "note" in fields and payload.note is not None:
        alert.note = payload.note
        changes["note"] = "updated"
    if "tags" in fields and payload.tags is not None:
        alert.tags = list(payload.tags)
        changes["tags"] = list(payload.tags)
    if changes:
        alert.updated_at = now

    if alert.incident_id and ("status" in changes or "false_positive" in changes):
        incident = db.get(Incident, alert.incident_id)
        if incident is not None:
            _add_timeline(
                db, incident,
                event_type="status_change",
                title=f"告警状态变更：{old_status} → {alert.status}",
                description=f"告警 {alert.alert_uid} {alert.title}",
                actor=actor,
                ref_type="alert",
                ref_id=str(alert.id),
                detail={"alert_id": alert.id, "from": old_status, "to": alert.status, "false_positive": bool(alert.false_positive)},
                event_time=now,
            )

    if audit:
        _audit(
            db, request=request, user=user, action="alert.update", resource_type="alert",
            resource_id=alert.id, detail={"alert_uid": alert.alert_uid, "changes": changes},
        )
    db.flush()
    publish_after_commit(db, "alert.updated", alert_event_payload(alert))
    return changes


def update_alert(db: Session, alert_id: int, payload: AlertUpdate, *, request: Any = None, user: Any = None) -> dict[str, Any]:
    alert = _get_alert_or_404(db, alert_id)
    _apply_alert_update(db, alert, payload, request=request, user=user)
    db.commit()
    db.refresh(alert)
    return alert_to_dict(alert, include_evidence=True)


def bulk_update_alerts(db: Session, payload: BulkUpdateRequest, *, request: Any = None, user: Any = None) -> dict[str, Any]:
    updated = 0
    errors: list[dict[str, Any]] = []
    updated_ids: list[int] = []
    for alert_id in payload.ids:
        alert = db.get(Alert, alert_id)
        if alert is None:
            errors.append({"id": alert_id, "message": f"告警 {alert_id} 不存在"})
            continue
        sub = AlertUpdate(
            status=payload.status,
            assignee_id=payload.assignee_id,
            false_positive=payload.false_positive,
            note=payload.note,
        )
        # only include fields that were explicitly supplied
        sub = sub.model_copy(update={k: v for k, v in sub.model_dump().items() if k in payload.model_fields_set})
        try:
            sp = db.begin_nested()
            _apply_alert_update(db, alert, sub, request=request, user=user, audit=False)
            sp.commit()
            updated += 1
            updated_ids.append(alert_id)
        except AppError as exc:
            sp.rollback()
            try:
                db.expire(alert)
            except Exception:  # pragma: no cover
                pass
            errors.append({"id": alert_id, "message": exc.message})
        except Exception as exc:  # pragma: no cover - defensive
            sp.rollback()
            try:
                db.expire(alert)
            except Exception:
                pass
            logger.exception("bulk alert update failed for %s", alert_id)
            errors.append({"id": alert_id, "message": str(exc)})
    _audit(
        db, request=request, user=user, action="alert.bulk_update", resource_type="alert",
        resource_id=None, detail={"updated": updated, "errors": len(errors), "ids": updated_ids},
    )
    db.commit()
    return {"updated": updated, "errors": errors}


def delete_alert(db: Session, alert_id: int, *, request: Any = None, user: Any = None) -> None:
    alert = _get_alert_or_404(db, alert_id)
    incident_id = alert.incident_id
    title = alert.title
    uid = alert.alert_uid
    if incident_id:
        incident = db.get(Incident, incident_id)
        alert.incident_id = None
        db.flush()
        if incident is not None:
            _recompute_incident(db, incident)
            _add_timeline(
                db, incident, event_type="note", title=f"告警已删除：{title}",
                description=f"告警 {uid} 已被删除并从事件中解除", actor=_username(user),
                ref_type="alert", ref_id=str(alert_id), detail={"alert_id": alert_id, "alert_uid": uid},
            )
            publish_after_commit(db, "incident.updated", _incident_event_payload(incident))
    _audit(
        db, request=request, user=user, action="alert.delete", resource_type="alert",
        resource_id=alert_id, detail={"alert_uid": uid, "title": title, "incident_id": incident_id},
    )
    db.delete(alert)
    db.flush()
    publish_after_commit(db, "alert.updated", {"id": alert_id, "alert_uid": uid, "deleted": True})
    db.commit()


def batch_delete_alerts(db: Session, alert_ids: list[int], *, request: Any = None, user: Any = None) -> dict[str, Any]:
    """Delete multiple alerts (admin) in one transaction; missing ids are reported."""
    ids: list[int] = []
    for raw in alert_ids:
        try:
            value = int(raw)
        except (TypeError, ValueError):
            continue
        if value > 0 and value not in ids:
            ids.append(value)
    if not ids:
        raise ValidationAppError("ids 不能为空", details=[{"field": "ids", "message": "至少包含一项"}])
    found = {a.id: a for a in db.scalars(select(Alert).where(Alert.id.in_(ids))).all()}
    deleted_ids: list[int] = []
    missing_ids: list[int] = []
    for alert_id in ids:
        alert = found.get(alert_id)
        if alert is None:
            missing_ids.append(alert_id)
            continue
        incident_id = alert.incident_id
        title = alert.title
        uid = alert.alert_uid
        if incident_id:
            incident = db.get(Incident, incident_id)
            alert.incident_id = None
            db.flush()
            if incident is not None:
                _recompute_incident(db, incident)
                _add_timeline(
                    db, incident, event_type="note", title=f"告警已删除：{title}",
                    description=f"告警 {uid} 已被删除并从事件中解除", actor=_username(user),
                    ref_type="alert", ref_id=str(alert_id), detail={"alert_id": alert_id, "alert_uid": uid},
                )
                publish_after_commit(db, "incident.updated", _incident_event_payload(incident))
        db.delete(alert)
        db.flush()
        publish_after_commit(db, "alert.updated", {"id": alert_id, "alert_uid": uid, "deleted": True})
        deleted_ids.append(alert_id)
    _audit(
        db, request=request, user=user, action="alert.batch_delete", resource_type="alert",
        resource_id=None, detail={"deleted": len(deleted_ids), "deleted_ids": deleted_ids[:100], "missing_ids": missing_ids[:100]},
    )
    db.commit()
    return {"deleted": len(deleted_ids), "deleted_ids": deleted_ids, "missing_ids": missing_ids}


def escalate_alert(db: Session, alert_id: int, payload: EscalateRequest, *, request: Any = None, user: Any = None) -> dict[str, Any]:
    alert = _get_alert_or_404(db, alert_id)
    if alert.incident_id and payload.incident_id is None:
        raise ConflictError(
            "告警已升级为事件",
            {"reason": "already_escalated", "existing_incident_id": alert.incident_id},
        )
    now = utcnow()
    actor = _username(user)
    created = False
    old_incident_id: int | None = None
    if payload.incident_id is not None:
        incident = db.get(Incident, payload.incident_id)
        if incident is None:
            raise NotFoundError(f"事件 {payload.incident_id} 不存在")
        if alert.incident_id and alert.incident_id != incident.id:
            old_incident_id = alert.incident_id
        if incident.status == "closed":
            raise ValidationAppError("已关闭的事件不能关联告警", {"field": "incident_id", "reason": "incident_closed"})
    else:
        severity = payload.severity or alert.severity or "medium"
        phases = [alert.kill_chain_phase] if alert.kill_chain_phase and alert.kill_chain_phase in _PHASE_RANK else []
        effective_tactic, _ = _sync_alert_mitre(alert)
        tactics = [effective_tactic] if effective_tactic else []
        incident = Incident(
            incident_uid=_next_incident_uid(db, now),
            title=((payload.title or alert.title or "安全事件")[:255]),
            summary=(payload.summary if payload.summary is not None else alert.description),
            severity=severity,
            status="open",
            priority=_PRIORITY_BY_SEVERITY.get(severity, "medium"),
            risk_score=_recompute_risk(severity, 1),
            confidence=0.5,
            attack_type=alert.alert_type,
            attack_stage=alert.kill_chain_phase,
            kill_chain_phases=phases,
            mitre_tactics=tactics,
            src_ip=alert.src_ip,
            dst_ip=alert.dst_ip,
            affected_asset_ids=[alert.asset_id] if alert.asset_id else [],
            alert_count=0,
            first_seen=ensure_utc(alert.last_seen) or now,
            last_seen=ensure_utc(alert.last_seen) or now,
            tags=list(alert.tags or []),
            extra={},
            created_by=_user_id(user),
            created_at=now,
            updated_at=now,
        )
        db.add(incident)
        db.flush()
        created = True
        _add_timeline(
            db, incident, event_type="note", title="事件创建",
            description=(payload.note or f"由告警 {alert.alert_uid} 升级创建"),
            actor=actor, event_time=now,
        )
        _audit(
            db, request=request, user=user, action="incident.create", resource_type="incident",
            resource_id=incident.id, detail={"incident_uid": incident.incident_uid, "from_alert": alert.id},
        )

    alert.incident_id = incident.id
    alert.updated_at = now
    db.flush()
    if old_incident_id:
        old = db.get(Incident, old_incident_id)
        if old is not None:
            _recompute_incident(db, old)
            _add_timeline(
                db, old, event_type="note", title=f"告警转出：{alert.title}",
                description=f"告警 {alert.alert_uid} 已关联至事件 {incident.incident_uid}", actor=actor,
                ref_type="alert", ref_id=str(alert.id), detail={"alert_id": alert.id, "to_incident_id": incident.id},
            )
            publish_after_commit(db, "incident.updated", _incident_event_payload(old))

    _recompute_incident(db, incident)
    _add_timeline(
        db, incident, event_type="alert", title=f"关联告警：{alert.title}",
        description=payload.note or alert.description,
        actor=actor, ref_type="alert", ref_id=str(alert.id),
        detail={"alert_id": alert.id, "alert_uid": alert.alert_uid, "severity": alert.severity},
        event_time=now,
    )
    if payload.note and created:
        _add_timeline(db, incident, event_type="note", title="升级备注", description=payload.note, actor=actor, event_time=now)
    _audit(
        db, request=request, user=user, action="alert.escalate", resource_type="alert",
        resource_id=alert.id,
        detail={"alert_uid": alert.alert_uid, "incident_id": incident.id, "incident_created": created},
    )
    publish_after_commit(db, "alert.updated", alert_event_payload(alert))
    publish_after_commit(
        db, "incident.created" if created else "incident.updated", _incident_event_payload(incident)
    )
    db.commit()
    db.refresh(alert)
    db.refresh(incident)
    alert_ids = _incident_alert_ids(db, incident.id)
    return {
        "alert": alert_to_dict(alert, include_evidence=True),
        "incident": incident_to_dict(incident, alert_ids=alert_ids, comments_count=0),
        "incident_created": created,
    }


def _bucket_seconds(span_seconds: float) -> int:
    if span_seconds <= 2 * 3600:
        return 300
    if span_seconds <= 48 * 3600:
        return 3600
    if span_seconds <= 8 * 86400:
        return 6 * 3600
    return 86400


def _bucket_start(dt: datetime, seconds: int) -> datetime:
    aware = ensure_utc(dt)
    ts = int(aware.timestamp())
    return ensure_utc(datetime.fromtimestamp(ts - (ts % seconds), tz=aware.tzinfo))


_ALERT_STATS_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}
_ALERT_STATS_LOCK = threading.Lock()
_ALERT_STATS_TTL_SECONDS = 15.0
_ALERT_STATS_MAX = 32


def _alert_stats_stamp(db: Session) -> str:
    # COUNT(*) over 800k+ alerts is a full scan executed on every default
    # /alerts/stats request (and again when storing the result).  MAX(id) and
    # MAX(updated_at) are index-backed; deleting a row without bumping either
    # is rare, and the TTL still bounds staleness to NDR_ALERT_STATS_CACHE_TTL.
    row = db.execute(
        select(func.max(Alert.id), func.max(Alert.updated_at))
    ).one()
    return f"{row[0]}:{row[1]}"


def alert_stats(db: Session, *, start: Any = None, end: Any = None) -> dict[str, Any]:
    now = utcnow()
    start_dt = _opt_dt(start, "start")
    end_dt = _opt_dt(end, "end")
    if start_dt is None and end_dt is None:
        end_dt = now
        start_dt = now - timedelta(hours=24)
    else:
        if end_dt is None:
            end_dt = now
        if start_dt is None:
            start_dt = end_dt - timedelta(hours=24)
    if start_dt >= end_dt:
        raise ValidationAppError("时间范围非法", {"field": "start", "reason": "invalid_time_range"})
    cache_key = ""
    if not (start or end):
        # Default last-24h view (the alert center's primary stats request): reuse
        # the last aggregate for 15s. It is invalidated as soon as any alert row
        # changes because the key includes MAX(Alert.id) and MAX(updated_at).
        try:
            cache_key = f"default|{_alert_stats_stamp(db)}"
        except Exception:
            cache_key = ""
        if cache_key:
            ttl = float(os.environ.get("NDR_ALERT_STATS_CACHE_TTL", _ALERT_STATS_TTL_SECONDS) or 0)
            if ttl > 0:
                now_mono = time.monotonic()
                with _ALERT_STATS_LOCK:
                    hit = _ALERT_STATS_CACHE.get(cache_key)
                    if hit is not None and hit[0] > now_mono:
                        cached = copy.deepcopy(hit[1])
                        cached["start"] = to_iso(start_dt)
                        cached["end"] = to_iso(end_dt)
                        return cached

    # Project only the scalar columns needed for the aggregates. Loading full
    # ORM Alert rows pulled the large evidence/tags JSON blobs for every alert,
    # making /alerts/stats take ~20s on real hosts with a few thousand alerts.
    span = (end_dt - start_dt).total_seconds()
    step = _bucket_seconds(span)
    buckets: dict[datetime, dict[str, Any]] = {}
    cursor = _bucket_start(start_dt, step)
    guard = 0
    while cursor < end_dt and guard < 600:
        buckets[cursor] = {"bucket": to_iso(cursor), "count": 0, "by_severity": {}}
        cursor = cursor + timedelta(seconds=step)
        guard += 1

    # Aggregate inside PostgreSQL instead of streaming ~220k alert rows into
    # Python on every poll.  The grouped result is bounded by dimension
    # tuples; the timeline uses the same epoch-bucket expression as the
    # dashboards service and falls back to a Python pass only if the SQL
    # bucket expression is unavailable.
    win = (Alert.last_seen >= start_dt, Alert.last_seen < end_dt)
    total = int(db.scalar(select(func.count()).select_from(Alert).where(*win)) or 0)
    by_severity = {s: 0 for s in SEVERITIES}
    for sev, count in db.execute(
        select(Alert.severity, func.count()).where(*win).group_by(Alert.severity)
    ).all():
        by_severity[sev] = int(count or 0)
    by_status = {s: 0 for s in ALERT_STATUSES}
    for st, count in db.execute(
        select(Alert.status, func.count()).where(*win).group_by(Alert.status)
    ).all():
        by_status[st] = int(count or 0)
    sources = {
        (source or "unknown"): int(count or 0)
        for source, count in db.execute(
            select(Alert.source, func.count()).where(*win).group_by(Alert.source)
        ).all()
    }
    engines = {
        (engine or "unknown"): int(count or 0)
        for engine, count in db.execute(
            select(Alert.engine, func.count()).where(*win).group_by(Alert.engine)
        ).all()
    }
    day_ago = now - timedelta(hours=24)
    open_count = int(db.scalar(
        select(func.count()).select_from(Alert).where(*win, Alert.status.in_(OPEN_ALERT_STATUSES))
    ) or 0)
    unassigned = int(db.scalar(
        select(func.count()).select_from(Alert).where(*win, Alert.assignee_id.is_(None))
    ) or 0)
    escalated = int(db.scalar(
        select(func.count()).select_from(Alert).where(*win, Alert.incident_id.is_not(None))
    ) or 0)
    fp_count = int(db.scalar(
        select(func.count()).select_from(Alert).where(*win, or_(Alert.status == "false_positive", Alert.false_positive.is_(True)))
    ) or 0)
    new_24h = int(db.scalar(
        select(func.count()).select_from(Alert).where(
            *win,
            func.coalesce(Alert.first_seen, Alert.created_at) >= day_ago,
        )
    ) or 0)
    resolved_win = (Alert.status == "resolved", Alert.resolved_at.is_not(None), Alert.resolved_at >= day_ago)
    resolved_24h = int(db.scalar(select(func.count()).select_from(Alert).where(*win, *resolved_win)) or 0)
    mttr_row = db.execute(
        select(
            func.avg(
                func.extract("epoch", Alert.resolved_at)
                - func.extract("epoch", func.coalesce(Alert.first_seen, Alert.created_at))
            ),
            func.count(),
        ).where(
            *win,
            *resolved_win,
            Alert.resolved_at >= func.coalesce(Alert.first_seen, Alert.created_at),
        )
    ).one()
    mttr_seconds = round(float(mttr_row[0]), 1) if mttr_row and mttr_row[0] is not None else None

    timeline: list[dict[str, Any]] = []
    step_sql = int(step)
    aligned0 = _bucket_start(start_dt, step_sql)
    start_epoch = int(aligned0.timestamp())
    try:
        bucket_expr = func.cast(
            func.floor(
                (func.extract("epoch", Alert.last_seen) - start_epoch) / float(step_sql)
            ),
            Integer,
        )
        rows = db.execute(
            select(bucket_expr, Alert.severity, func.count())
            .where(*win)
            .group_by(bucket_expr, Alert.severity)
        ).all()
        for idx, sev, count in rows:
            i = int(idx)
            if i < 0 or i >= guard:
                continue
            key = _bucket_start(aligned0 + timedelta(seconds=i * step_sql), step_sql)
            bucket = buckets.get(key)
            if bucket is None:
                bucket = {"bucket": to_iso(key), "count": 0, "by_severity": {}}
                buckets[key] = bucket
            c = int(count or 0)
            bucket["count"] += c
            bucket["by_severity"][sev] = bucket["by_severity"].get(sev, 0) + c
        timeline = [buckets[k] for k in sorted(buckets.keys())]
    except Exception:
        db.rollback()
        timeline = [buckets[k] for k in sorted(buckets.keys())]

    result = {
        "total": total,
        "by_severity": by_severity,
        "by_status": by_status,
        "by_source": [{"source": k, "count": v} for k, v in sorted(sources.items(), key=lambda kv: (-kv[1], kv[0]))],
        "by_engine": [{"engine": k, "count": v} for k, v in sorted(engines.items(), key=lambda kv: (-kv[1], kv[0]))],
        "open": open_count,
        "unassigned": unassigned,
        "escalated": escalated,
        "false_positive": fp_count,
        "new_24h": new_24h,
        "resolved_24h": resolved_24h,
        "mttr_seconds": mttr_seconds,
        "timeline": timeline,
        "start": to_iso(start_dt),
        "end": to_iso(end_dt),
    }
    if cache_key:
        ttl = float(os.environ.get("NDR_ALERT_STATS_CACHE_TTL", _ALERT_STATS_TTL_SECONDS) or 0)
        if ttl > 0:
            with _ALERT_STATS_LOCK:
                if len(_ALERT_STATS_CACHE) >= _ALERT_STATS_MAX:
                    for key in [k for k, v in _ALERT_STATS_CACHE.items() if v[0] <= time.monotonic()]:
                        _ALERT_STATS_CACHE.pop(key, None)
                    if len(_ALERT_STATS_CACHE) >= _ALERT_STATS_MAX:
                        oldest = sorted(_ALERT_STATS_CACHE.items(), key=lambda kv: kv[1][0])[: len(_ALERT_STATS_CACHE) - _ALERT_STATS_MAX + 1]
                        for key, _ in oldest:
                            _ALERT_STATS_CACHE.pop(key, None)
                _ALERT_STATS_CACHE[cache_key] = (time.monotonic() + ttl, copy.deepcopy(result))
    return result


# ===========================================================================
# INCIDENTS
# ===========================================================================
def _incident_alert_ids(db: Session, incident_id: int) -> list[int]:
    return [int(x) for x in db.execute(select(Alert.id).where(Alert.incident_id == incident_id).order_by(Alert.id.asc())).scalars().all()]


def _get_incident_or_404(db: Session, incident_id: int) -> Incident:
    inc = db.get(Incident, incident_id)
    if inc is None:
        raise NotFoundError(f"事件 {incident_id} 不存在")
    return inc


def _next_incident_uid(db: Session, now: datetime) -> str:
    """Allocate the next INC-YYYYMMDD-NNNN uid safely under concurrency.

    Concurrent correlation rules (alert events + the scheduled sweep) used to
    read the same MAX tail and then both insert, raising UniqueViolation on
    ix_incidents_incident_uid.  On PostgreSQL a transaction-scoped advisory
    lock serialises only the allocation→commit window for the same date
    prefix; other writers are unaffected.  Non-PostgreSQL dialects (tests)
    keep the plain MAX scan.
    """
    now = ensure_utc(now) or utcnow()
    prefix = "INC-" + now.strftime("%Y%m%d") + "-"
    try:
        dialect = db.get_bind().dialect.name
    except Exception:
        dialect = ""
    if dialect in ("postgresql", "postgres"):
        # Do NOT swallow errors here: a failed statement aborts the surrounding
        # PostgreSQL transaction, and continuing would surface a misleading
        # InFailedSqlTransaction at the next query.  Let session_scope roll the
        # rule transaction back cleanly instead.
        db.execute(text("SELECT pg_advisory_xact_lock(hashtext(:key))"), {"key": "incident_uid:" + prefix})
    rows = db.execute(
        select(Incident.incident_uid).where(Incident.incident_uid.like(prefix + "%"))
    ).scalars().all()
    max_n = 0
    for uid in rows:
        tail = str(uid)[len(prefix):]
        if tail.isdigit():
            max_n = max(max_n, int(tail))
    return f"{prefix}{max_n + 1:04d}"


def _incident_alerts(db: Session, incident_id: int) -> list[Alert]:
    return list(
        db.execute(
            select(Alert).where(Alert.incident_id == incident_id)
            .order_by(Alert.last_seen.desc(), Alert.id.desc())
        ).scalars().all()
    )


def _sync_alert_mitre(alert: Alert) -> tuple[str | None, str | None]:
    """Resolve an alert's effective MITRE fields and backfill missing columns."""
    tactic, technique = resolve_alert_mitre(alert)
    if tactic and not alert.mitre_tactic:
        alert.mitre_tactic = tactic
    if technique and not alert.mitre_technique:
        alert.mitre_technique = technique
    return tactic, technique


def _recompute_incident(
    db: Session,
    incident: Incident,
    *,
    keep_risk: bool = False,
    keep_assets: bool = True,
) -> None:
    db.flush()
    alerts = list(db.execute(select(Alert).where(Alert.incident_id == incident.id)).scalars().all())
    now = utcnow()
    incident.alert_count = len(alerts)
    if alerts:
        firsts = [ensure_utc(a.first_seen) or ensure_utc(a.created_at) or now for a in alerts]
        lasts = [ensure_utc(a.last_seen) or ensure_utc(a.first_seen) or ensure_utc(a.created_at) or now for a in alerts]
        incident.first_seen = min(firsts)
        incident.last_seen = max(lasts)
        if not incident.src_ip:
            incident.src_ip = next((a.src_ip for a in alerts if a.src_ip), None)
        if not incident.dst_ip:
            incident.dst_ip = next((a.dst_ip for a in alerts if a.dst_ip), None)
        asset_ids: list[int] = [int(x) for x in (incident.affected_asset_ids or [])] if keep_assets else []
        for a in alerts:
            if a.asset_id and int(a.asset_id) not in asset_ids:
                asset_ids.append(int(a.asset_id))
        incident.affected_asset_ids = asset_ids
        phases: list[str] = []
        for a in alerts:
            phase = (a.kill_chain_phase or "").strip().lower()
            if phase in _PHASE_RANK and phase not in phases:
                phases.append(phase)
        phases.sort(key=lambda p: _PHASE_RANK[p])
        if phases:
            incident.kill_chain_phases = phases
        tactics: list[str] = []
        for a in alerts:
            tactic, _ = _sync_alert_mitre(a)
            if tactic:
                tactics.append(tactic)
        merged_tactics = merge_mitre_tactics(list(incident.mitre_tactics or []), tactics)
        if not merged_tactics:
            merged_tactics = infer_incident_tactics(incident)
        incident.mitre_tactics = merged_tactics
        if not keep_risk:
            incident.risk_score = _recompute_risk(incident.severity, len(alerts))
    if not alerts and not (incident.mitre_tactics or []):
        inferred_tactics = infer_incident_tactics(incident)
        if inferred_tactics:
            incident.mitre_tactics = inferred_tactics
    incident.updated_at = now
    db.flush()


def _incident_conditions(filters: dict[str, Any]) -> list[Any]:
    conds: list[Any] = []
    q = (filters.get("q") or "").strip()
    if q:
        like = f"%{q}%"
        conds.append(
            or_(
                Incident.title.ilike(like),
                Incident.summary.ilike(like),
                Incident.incident_uid.ilike(like),
                Incident.src_ip.ilike(like),
                Incident.dst_ip.ilike(like),
                Incident.attack_type.ilike(like),
            )
        )
    for field_name, allowed in (("severity", SEVERITIES), ("status", INCIDENT_STATUSES)):
        raw = filters.get(field_name)
        if raw not in (None, ""):
            values = _validate_enum_values(_split_csv(raw), allowed, field_name)
            if values:
                conds.append(getattr(Incident, field_name).in_(values))
    for field_name in ("priority", "attack_type", "attack_stage", "src_ip", "dst_ip"):
        value = filters.get(field_name)
        if value not in (None, ""):
            conds.append(getattr(Incident, field_name) == str(value))
    if filters.get("assignee_id") not in (None, ""):
        conds.append(Incident.assignee_id == int(filters["assignee_id"]))
    start = _opt_dt(filters.get("start"), "start")
    end = _opt_dt(filters.get("end"), "end")
    if start is not None:
        conds.append(Incident.last_seen >= start)
    if end is not None:
        conds.append(Incident.last_seen < end)
    return conds


def _incident_sort_key(sort: str | None):
    sort = (sort or "-last_seen").strip()
    if sort == "-risk_score":
        return lambda i: (-(i.risk_score or 0), -_ts(i.last_seen), -i.id)
    if sort == "-severity":
        return lambda i: (-SEVERITY_RANK.get((i.severity or "").lower(), -1), -_ts(i.last_seen), -i.id)
    if sort == "-first_seen":
        return lambda i: (-_ts(i.first_seen), -i.id)
    return lambda i: (-_ts(i.last_seen), -i.id)


def _ts(dt: Any) -> float:
    d = ensure_utc(dt)
    return d.timestamp() if d is not None else 0.0


def _incident_order_by(sort: str | None) -> tuple[Any, ...]:
    """SQL ORDER BY equivalent of ``_incident_sort_key``.

    Every ordering ends with ``id DESC`` so it is deterministic and can be
    served by composite indexes such as ix_incidents_last_seen_id.
    """
    sort = (sort or "-last_seen").strip()
    if sort == "-risk_score":
        return (Incident.risk_score.desc(), Incident.last_seen.desc(), Incident.id.desc())
    if sort == "-severity":
        rank = case(SEVERITY_RANK, value=func.lower(Incident.severity), else_=-1)
        return (rank.desc(), Incident.last_seen.desc(), Incident.id.desc())
    if sort == "-first_seen":
        return (Incident.first_seen.desc(), Incident.id.desc())
    return (Incident.last_seen.desc(), Incident.id.desc())


def list_incidents(db: Session, params: PageParams, filters: dict[str, Any]) -> dict[str, Any]:
    conds = _incident_conditions(filters)
    asset_id = filters.get("asset_id")
    tag = filters.get("tag")
    order_by = _incident_order_by(filters.get("sort"))
    if asset_id in (None, "") and tag in (None, ""):
        # SQL path: indexed ORDER BY + LIMIT/OFFSET and a COUNT, instead of
        # loading every Incident row into the ORM and sorting in Python.
        total = int(
            db.scalar(select(func.count()).select_from(Incident).where(*conds)) or 0
        )
        page_rows = list(
            db.execute(
                select(Incident)
                .where(*conds)
                .order_by(*order_by)
                .offset(params.offset)
                .limit(params.page_size)
            ).scalars().all()
        )
    else:
        # JSON-list filters (affected_asset_ids / tags) are still evaluated in
        # Python; ordering is done in SQL so the resulting order is unchanged.
        rows = list(
            db.execute(select(Incident).where(*conds).order_by(*order_by)).scalars().all()
        )
        if asset_id not in (None, ""):
            target = int(asset_id)
            rows = [r for r in rows if target in [int(x) for x in (r.affected_asset_ids or []) if str(x).isdigit()]]
        if tag not in (None, ""):
            rows = [r for r in rows if str(tag) in [str(t) for t in (r.tags or [])]]
        total = len(rows)
        page_rows = rows[params.offset:params.offset + params.page_size]
    items = [incident_summary(r) for r in page_rows]
    return page_response(items, total, params.page, params.page_size)


def _latest_chain_summary(db: Session, incident_id: int) -> dict[str, Any] | None:
    chain = db.execute(
        select(AttackChain).where(AttackChain.incident_id == incident_id)
        .order_by(AttackChain.generated_at.desc(), AttackChain.id.desc()).limit(1)
    ).scalar_one_or_none()
    if chain is None:
        return None
    node_count = int(db.scalar(select(func.count()).select_from(AttackChainNode).where(AttackChainNode.chain_id == chain.id)) or 0)
    edge_count = int(db.scalar(select(func.count()).select_from(AttackChainEdge).where(AttackChainEdge.chain_id == chain.id)) or 0)
    return {
        "id": chain.id,
        "chain_uid": chain.chain_uid,
        "algorithm": chain.algorithm,
        "confidence": chain.confidence,
        "phases": list(chain.phases or []),
        "generated_at": _iso(chain.generated_at),
        "node_count": node_count,
        "edge_count": edge_count,
    }


def get_incident(db: Session, incident_id: int) -> dict[str, Any]:
    inc = _get_incident_or_404(db, incident_id)
    alert_ids = _incident_alert_ids(db, incident_id)
    comments_count = int(db.scalar(select(func.count()).select_from(IncidentComment).where(IncidentComment.incident_id == incident_id)) or 0)
    return incident_to_dict(
        inc,
        alert_ids=alert_ids,
        comments_count=comments_count,
        latest_attack_chain=_latest_chain_summary(db, incident_id),
        alerts=_incident_alerts(db, incident_id),
    )


def _validate_affected_assets(db: Session, ids: list[int]) -> list[int]:
    out: list[int] = []
    for raw in ids:
        aid = int(raw)
        if aid not in out:
            out.append(aid)
    if out:
        existing = set(int(x) for x in db.execute(select(Asset.id).where(Asset.id.in_(out))).scalars().all())
        missing = [aid for aid in out if aid not in existing]
        if missing:
            raise ValidationAppError("关联资产不存在", {"field": "affected_asset_ids", "missing": missing})
    return out


def create_incident(db: Session, payload: IncidentCreate, *, request: Any = None, user: Any = None) -> dict[str, Any]:
    now = utcnow()
    actor = _username(user)
    alerts: list[Alert] = []
    if payload.alert_ids:
        alert_rows = {int(a.id): a for a in db.execute(select(Alert).where(Alert.id.in_(payload.alert_ids))).scalars().all()}
        missing = [aid for aid in payload.alert_ids if aid not in alert_rows]
        if missing:
            raise ValidationAppError("关联告警不存在", {"field": "alert_ids", "missing": missing})
        conflicts = [aid for aid in payload.alert_ids if alert_rows[aid].incident_id is not None]
        if conflicts:
            raise ConflictError("告警已被其他事件关联", {"alert_ids": conflicts})
        alerts = [alert_rows[aid] for aid in payload.alert_ids]
    if payload.assignee_id is not None and db.get(User, payload.assignee_id) is None:
        raise ValidationAppError("指派人不存在", {"field": "assignee_id", "value": payload.assignee_id})
    asset_ids = _validate_affected_assets(db, payload.affected_asset_ids)
    for a in alerts:
        if a.asset_id and int(a.asset_id) not in asset_ids:
            asset_ids.append(int(a.asset_id))
    severity = payload.severity
    firsts = [ensure_utc(a.first_seen) or ensure_utc(a.created_at) or now for a in alerts]
    lasts = [ensure_utc(a.last_seen) or ensure_utc(a.first_seen) or ensure_utc(a.created_at) or now for a in alerts]
    phases: list[str] = []
    for a in alerts:
        p = (a.kill_chain_phase or "").strip().lower()
        if p in _PHASE_RANK and p not in phases:
            phases.append(p)
    phases.sort(key=lambda p: _PHASE_RANK[p])
    tactics = merge_mitre_tactics(*(resolve_alert_mitre(a)[0] for a in alerts))
    src_ip = payload.src_ip or next((a.src_ip for a in alerts if a.src_ip), None)
    dst_ip = payload.dst_ip or next((a.dst_ip for a in alerts if a.dst_ip), None)
    inc = Incident(
        incident_uid=_next_incident_uid(db, now),
        title=payload.title,
        summary=payload.summary,
        severity=severity,
        status=payload.status or "open",
        priority=payload.priority or _PRIORITY_BY_SEVERITY.get(severity, "medium"),
        risk_score=_recompute_risk(severity, len(alerts)),
        confidence=0.5,
        attack_type=payload.attack_type,
        attack_stage=payload.attack_stage,
        kill_chain_phases=phases,
        mitre_tactics=tactics,
        src_ip=src_ip,
        dst_ip=dst_ip,
        affected_asset_ids=asset_ids,
        alert_count=len(alerts),
        first_seen=min(firsts) if alerts else now,
        last_seen=max(lasts) if alerts else now,
        assignee_id=payload.assignee_id,
        created_by=_user_id(user),
        tags=list(payload.tags or []),
        extra=dict(payload.extra or {}),
        created_at=now,
        updated_at=now,
    )
    if inc.status == "resolved":
        inc.resolved_at = now
    elif inc.status == "closed":
        inc.resolved_at = now
        inc.closed_at = now
    db.add(inc)
    db.flush()
    _add_timeline(
        db, inc, event_type="note", title="事件创建",
        description=payload.summary or f"事件由 {actor} 创建", actor=actor, event_time=now,
    )
    for a in alerts:
        a.incident_id = inc.id
        a.updated_at = now
        _add_timeline(
            db, inc, event_type="alert", title=f"关联告警：{a.title}",
            description=a.description, actor=actor, ref_type="alert", ref_id=str(a.id),
            detail={"alert_id": a.id, "alert_uid": a.alert_uid, "severity": a.severity},
            event_time=ensure_utc(a.last_seen) or now,
        )
    db.flush()
    if alerts:
        _recompute_incident(db, inc, keep_risk=False)
    _audit(
        db, request=request, user=user, action="incident.create", resource_type="incident",
        resource_id=inc.id, detail={"incident_uid": inc.incident_uid, "severity": inc.severity, "alert_ids": payload.alert_ids},
    )
    publish_after_commit(db, "incident.created", _incident_event_payload(inc))
    db.commit()
    db.refresh(inc)
    return incident_to_dict(inc, alert_ids=_incident_alert_ids(db, inc.id), comments_count=0, alerts=alerts)


def update_incident(db: Session, incident_id: int, payload: IncidentUpdate, *, request: Any = None, user: Any = None) -> dict[str, Any]:
    inc = _get_incident_or_404(db, incident_id)
    now = utcnow()
    actor = _username(user)
    fields = payload.model_fields_set
    changes: dict[str, Any] = {}
    old_status = inc.status
    old_assignee = inc.assignee_id
    old_severity = inc.severity
    if "title" in fields and payload.title is not None:
        inc.title = payload.title
        changes["title"] = payload.title
    if "summary" in fields and payload.summary is not None:
        inc.summary = payload.summary
        changes["summary"] = "updated"
    if "priority" in fields and payload.priority is not None:
        inc.priority = payload.priority
        changes["priority"] = payload.priority
    if "attack_type" in fields and payload.attack_type is not None:
        inc.attack_type = payload.attack_type
        changes["attack_type"] = payload.attack_type
    if "attack_stage" in fields and payload.attack_stage is not None:
        inc.attack_stage = payload.attack_stage
        changes["attack_stage"] = payload.attack_stage
    if "tags" in fields and payload.tags is not None:
        inc.tags = list(payload.tags)
        changes["tags"] = list(payload.tags)
    if "extra" in fields and payload.extra is not None:
        inc.extra = dict(payload.extra)
        changes["extra"] = "updated"
    if "affected_asset_ids" in fields and payload.affected_asset_ids is not None:
        inc.affected_asset_ids = _validate_affected_assets(db, payload.affected_asset_ids)
        changes["affected_asset_ids"] = inc.affected_asset_ids
    if "assignee_id" in fields and payload.assignee_id is not None:
        if db.get(User, payload.assignee_id) is None:
            raise ValidationAppError("指派人不存在", {"field": "assignee_id", "value": payload.assignee_id})
        inc.assignee_id = payload.assignee_id
    if "severity" in fields and payload.severity is not None:
        inc.severity = payload.severity
        changes["severity"] = payload.severity
    if "risk_score" in fields and payload.risk_score is not None:
        inc.risk_score = float(payload.risk_score)
        changes["risk_score"] = inc.risk_score

    status_changed = False
    if "status" in fields and payload.status is not None and payload.status != old_status:
        allowed = _INCIDENT_NEXT.get(old_status, set())
        if payload.status not in allowed:
            raise ValidationAppError(
                "事件状态流转非法",
                {"field": "status", "from": old_status, "to": payload.status, "allowed": sorted(allowed)},
            )
        inc.status = payload.status
        status_changed = True
        changes["status"] = {"from": old_status, "to": payload.status}
        if payload.status == "resolved":
            inc.resolved_at = now
        elif payload.status == "closed":
            inc.closed_at = now
            if inc.resolved_at is None:
                inc.resolved_at = now
        elif payload.status == "investigating" and old_status == "resolved":
            inc.resolved_at = None
            inc.closed_at = None

    # severity change recomputes risk unless explicitly supplied
    if inc.severity != old_severity and not ("risk_score" in fields and payload.risk_score is not None):
        inc.risk_score = _recompute_risk(inc.severity, inc.alert_count or 0)
    inc.updated_at = now
    db.flush()

    if status_changed:
        _add_timeline(
            db, inc, event_type="status_change", title=f"状态变更：{old_status} → {inc.status}",
            description=f"{actor} 将事件状态由 {old_status} 变更为 {inc.status}", actor=actor,
            detail={"from": old_status, "to": inc.status}, event_time=now,
        )
    if inc.assignee_id != old_assignee and "assignee_id" in fields:
        assignee = db.get(User, inc.assignee_id) if inc.assignee_id else None
        _add_timeline(
            db, inc, event_type="assignment",
            title=f"事件改派：{assignee.username if assignee else '未指派'}",
            description=f"{actor} 将事件指派给 {assignee.username if assignee else '未指派'}", actor=actor,
            detail={"from": old_assignee, "to": inc.assignee_id}, event_time=now,
        )
    _audit(
        db, request=request, user=user, action="incident.update", resource_type="incident",
        resource_id=inc.id, detail={"incident_uid": inc.incident_uid, "changes": changes},
    )
    publish_after_commit(db, "incident.updated", _incident_event_payload(inc))
    db.commit()
    db.refresh(inc)
    alert_ids = _incident_alert_ids(db, inc.id)
    comments_count = int(db.scalar(select(func.count()).select_from(IncidentComment).where(IncidentComment.incident_id == inc.id)) or 0)
    return incident_to_dict(
        inc,
        alert_ids=alert_ids,
        comments_count=comments_count,
        latest_attack_chain=_latest_chain_summary(db, inc.id),
        alerts=_incident_alerts(db, inc.id),
    )


def delete_incident(db: Session, incident_id: int, *, request: Any = None, user: Any = None) -> None:
    inc = _get_incident_or_404(db, incident_id)
    uid = inc.incident_uid
    now = utcnow()
    alerts = list(db.execute(select(Alert).where(Alert.incident_id == inc.id)).scalars().all())
    for a in alerts:
        a.incident_id = None
        a.updated_at = now
    db.flush()
    for chain in list(inc.attack_chains or []):
        db.delete(chain)
    db.flush()
    for comment in list(db.execute(select(IncidentComment).where(IncidentComment.incident_id == inc.id)).scalars().all()):
        db.delete(comment)
    for entry in list(db.execute(select(IncidentTimeline).where(IncidentTimeline.incident_id == inc.id)).scalars().all()):
        db.delete(entry)
    db.flush()
    _audit(
        db, request=request, user=user, action="incident.delete", resource_type="incident",
        resource_id=incident_id, detail={"incident_uid": uid, "released_alerts": len(alerts)},
    )
    db.delete(inc)
    db.flush()
    db.commit()


def batch_delete_incidents(db: Session, incident_ids: list[int], *, request: Any = None, user: Any = None) -> dict[str, Any]:
    """Delete multiple incidents (admin) in one transaction; missing ids are reported."""
    ids: list[int] = []
    for raw in incident_ids:
        try:
            value = int(raw)
        except (TypeError, ValueError):
            continue
        if value > 0 and value not in ids:
            ids.append(value)
    if not ids:
        raise ValidationAppError("ids 不能为空", details=[{"field": "ids", "message": "至少包含一项"}])
    found = {i.id: i for i in db.scalars(select(Incident).where(Incident.id.in_(ids))).all()}
    deleted_ids: list[int] = []
    missing_ids: list[int] = []
    released_alerts = 0
    now = utcnow()
    for incident_id in ids:
        inc = found.get(incident_id)
        if inc is None:
            missing_ids.append(incident_id)
            continue
        uid = inc.incident_uid
        alerts = list(db.execute(select(Alert).where(Alert.incident_id == inc.id)).scalars().all())
        for a in alerts:
            a.incident_id = None
            a.updated_at = now
        released_alerts += len(alerts)
        db.flush()
        for chain in list(inc.attack_chains or []):
            db.delete(chain)
        db.flush()
        for comment in list(db.execute(select(IncidentComment).where(IncidentComment.incident_id == inc.id)).scalars().all()):
            db.delete(comment)
        for entry in list(db.execute(select(IncidentTimeline).where(IncidentTimeline.incident_id == inc.id)).scalars().all()):
            db.delete(entry)
        db.flush()
        db.delete(inc)
        db.flush()
        publish_after_commit(db, "incident.updated", {"id": incident_id, "incident_uid": uid, "deleted": True})
        deleted_ids.append(incident_id)
    _audit(
        db, request=request, user=user, action="incident.batch_delete", resource_type="incident",
        resource_id=None,
        detail={
            "deleted": len(deleted_ids), "deleted_ids": deleted_ids[:100],
            "missing_ids": missing_ids[:100], "released_alerts": released_alerts,
        },
    )
    db.commit()
    return {
        "deleted": len(deleted_ids), "deleted_ids": deleted_ids, "missing_ids": missing_ids,
        "deleted_entries": released_alerts,
    }


def _timeline_entries(db: Session, incident_id: int, event_type: str | None = None) -> tuple[list[IncidentTimeline], int]:
    conds = [IncidentTimeline.incident_id == incident_id]
    if event_type:
        conds.append(IncidentTimeline.event_type == event_type)
    total = int(db.scalar(select(func.count()).select_from(IncidentTimeline).where(*conds)) or 0)
    rows = list(
        db.execute(
            select(IncidentTimeline).where(*conds)
            .order_by(IncidentTimeline.event_time.asc(), IncidentTimeline.id.asc())
            .limit(500)
        ).scalars().all()
    )
    return rows, total


def get_timeline(db: Session, incident_id: int, event_type: str | None = None) -> dict[str, Any]:
    _get_incident_or_404(db, incident_id)
    rows, total = _timeline_entries(db, incident_id, event_type)
    return {
        "items": [timeline_to_dict(r) for r in rows],
        "total": total,
        "truncated": total > len(rows),
    }


def add_timeline_note(db: Session, incident_id: int, payload: TimelineNoteRequest, *, request: Any = None, user: Any = None) -> dict[str, Any]:
    inc = _get_incident_or_404(db, incident_id)
    entry = _add_timeline(
        db, inc, event_type="note",
        title=payload.title or "人工备注",
        description=payload.description,
        actor=_username(user),
        detail=payload.detail or {},
        event_time=utcnow(),
    )
    _audit(
        db, request=request, user=user, action="incident.timeline.add", resource_type="incident",
        resource_id=inc.id, detail={"incident_uid": inc.incident_uid, "timeline_id": entry.id},
    )
    publish_after_commit(db, "incident.timeline", _timeline_payload(inc, entry))
    db.commit()
    db.refresh(entry)
    return timeline_to_dict(entry)


def list_comments(db: Session, incident_id: int) -> dict[str, Any]:
    _get_incident_or_404(db, incident_id)
    rows = list(
        db.execute(
            select(IncidentComment).where(IncidentComment.incident_id == incident_id)
            .order_by(IncidentComment.created_at.asc(), IncidentComment.id.asc())
        ).scalars().all()
    )
    return {"items": [comment_to_dict(c) for c in rows], "total": len(rows)}


def add_comment(db: Session, incident_id: int, payload: CommentCreate, *, request: Any = None, user: Any = None) -> dict[str, Any]:
    inc = _get_incident_or_404(db, incident_id)
    now = utcnow()
    actor = _username(user)
    comment = IncidentComment(
        incident_id=inc.id, user_id=_user_id(user), author=actor, content=payload.content, created_at=now,
    )
    db.add(comment)
    db.flush()
    entry = _add_timeline(
        db, inc, event_type="comment", title=f"{actor} 评论",
        description=payload.content[:500], actor=actor, ref_type="comment", ref_id=str(comment.id),
        detail={"comment_id": comment.id}, event_time=now,
    )
    _audit(
        db, request=request, user=user, action="incident.comment.add", resource_type="incident",
        resource_id=inc.id, detail={"incident_uid": inc.incident_uid, "comment_id": comment.id},
    )
    publish_after_commit(db, "incident.timeline", _timeline_payload(inc, entry))
    db.commit()
    db.refresh(comment)
    return comment_to_dict(comment)


def delete_comment(db: Session, incident_id: int, comment_id: int, *, request: Any = None, user: Any = None) -> None:
    inc = _get_incident_or_404(db, incident_id)
    comment = db.get(IncidentComment, comment_id)
    if comment is None or comment.incident_id != inc.id:
        raise NotFoundError(f"评论 {comment_id} 不存在")
    role = getattr(user, "role", None)
    if role != "admin" and comment.user_id != _user_id(user):
        raise ForbiddenError("只能删除自己的评论")
    _audit(
        db, request=request, user=user, action="incident.comment.delete", resource_type="incident",
        resource_id=inc.id, detail={"incident_uid": inc.incident_uid, "comment_id": comment_id},
    )
    db.delete(comment)
    db.flush()
    db.commit()


def list_incident_alerts(db: Session, incident_id: int) -> dict[str, Any]:
    _get_incident_or_404(db, incident_id)
    rows = list(
        db.execute(
            select(Alert).where(Alert.incident_id == incident_id).order_by(Alert.last_seen.desc(), Alert.id.desc())
        ).scalars().all()
    )
    return {"items": [alert_to_dict(a) for a in rows], "total": len(rows)}


def link_incident_alerts(db: Session, incident_id: int, payload: IncidentAlertsRequest, *, request: Any = None, user: Any = None) -> dict[str, Any]:
    inc = _get_incident_or_404(db, incident_id)
    now = utcnow()
    actor = _username(user)
    rows = {int(a.id): a for a in db.execute(select(Alert).where(Alert.id.in_(payload.alert_ids))).scalars().all()}
    missing = [aid for aid in payload.alert_ids if aid not in rows]
    if missing:
        raise ValidationAppError("关联告警不存在", {"field": "alert_ids", "missing": missing})
    conflicts = [aid for aid in payload.alert_ids if rows[aid].incident_id is not None and rows[aid].incident_id != inc.id]
    if conflicts:
        raise ConflictError("告警已被其他事件关联", {"alert_ids": conflicts})
    linked = 0
    skipped = 0
    for aid in payload.alert_ids:
        alert = rows[aid]
        if alert.incident_id == inc.id:
            skipped += 1
            continue
        alert.incident_id = inc.id
        alert.updated_at = now
        linked += 1
        _add_timeline(
            db, inc, event_type="alert", title=f"关联告警：{alert.title}", description=alert.description,
            actor=actor, ref_type="alert", ref_id=str(alert.id),
            detail={"alert_id": alert.id, "alert_uid": alert.alert_uid, "severity": alert.severity},
            event_time=ensure_utc(alert.last_seen) or now,
        )
    db.flush()
    if linked:
        _recompute_incident(db, inc)
    _audit(
        db, request=request, user=user, action="incident.alerts.link", resource_type="incident",
        resource_id=inc.id, detail={"linked": linked, "skipped": skipped, "alert_ids": payload.alert_ids},
    )
    if linked:
        publish_after_commit(db, "incident.updated", _incident_event_payload(inc))
    db.commit()
    db.refresh(inc)
    alerts = list(db.execute(select(Alert).where(Alert.incident_id == inc.id).order_by(Alert.last_seen.desc(), Alert.id.desc())).scalars().all())
    return {
        "linked": linked,
        "skipped": skipped,
        "alerts": [alert_to_dict(a) for a in alerts],
        "incident": incident_to_dict(inc, alert_ids=_incident_alert_ids(db, inc.id), alerts=alerts),
    }


def unlink_incident_alert(db: Session, incident_id: int, alert_id: int, *, request: Any = None, user: Any = None) -> None:
    inc = _get_incident_or_404(db, incident_id)
    alert = _get_alert_or_404(db, alert_id)
    if alert.incident_id != inc.id:
        raise NotFoundError(f"告警 {alert_id} 未关联到事件 {incident_id}")
    now = utcnow()
    alert.incident_id = None
    alert.updated_at = now
    db.flush()
    _recompute_incident(db, inc)
    _add_timeline(
        db, inc, event_type="note", title=f"告警解除关联：{alert.title}",
        description=f"告警 {alert.alert_uid} 已从事件中移除", actor=_username(user),
        ref_type="alert", ref_id=str(alert.id), detail={"alert_id": alert.id, "alert_uid": alert.alert_uid},
        event_time=now,
    )
    _audit(
        db, request=request, user=user, action="incident.alerts.unlink", resource_type="incident",
        resource_id=inc.id, detail={"alert_id": alert_id, "alert_uid": alert.alert_uid},
    )
    publish_after_commit(db, "incident.updated", _incident_event_payload(inc))
    db.commit()


# ===========================================================================
# ATTACK CHAINS
# ===========================================================================
def get_incident_attack_chain(db: Session, incident_id: int) -> dict[str, Any]:
    _get_incident_or_404(db, incident_id)
    chain, nodes, edges = get_chain_for_incident(db, incident_id)
    if chain is None:
        return {"chain": None, "nodes": [], "edges": []}
    inc = db.get(Incident, incident_id)
    return {
        "chain": chain_to_dict(chain, incident_uid=inc.incident_uid if inc else None, incident_title=inc.title if inc else None,
                               node_count=len(nodes), edge_count=len(edges)),
        "nodes": [node_to_dict(n) for n in nodes],
        "edges": [edge_to_dict(e) for e in edges],
    }


def rebuild_incident_chain(db: Session, incident_id: int, payload: ChainRebuildRequest, *, request: Any = None, user: Any = None) -> dict[str, Any]:
    inc = _get_incident_or_404(db, incident_id)
    chain, nodes, edges = build_attack_chain(db, inc, algorithm=payload.algorithm or "time_ip_mitre")
    _audit(
        db, request=request, user=user, action="attack_chain.rebuild", resource_type="incident",
        resource_id=inc.id,
        detail={"incident_uid": inc.incident_uid, "chain_uid": chain.chain_uid, "algorithm": chain.algorithm,
                "nodes": len(nodes), "edges": len(edges), "phases": list(chain.phases or [])},
    )
    publish_after_commit(db, "incident.updated", _incident_event_payload(inc))
    publish_after_commit(
        db, "attack_chain.updated",
        {"incident_id": inc.id, "chain_id": chain.id, "chain_uid": chain.chain_uid, "phases": list(chain.phases or [])},
    )
    db.commit()
    db.refresh(chain)
    return {
        "chain": chain_to_dict(chain, incident_uid=inc.incident_uid, incident_title=inc.title,
                               node_count=len(nodes), edge_count=len(edges)),
        "nodes": [node_to_dict(n) for n in nodes],
        "edges": [edge_to_dict(e) for e in edges],
    }


def list_chains(db: Session, params: PageParams, filters: dict[str, Any]) -> dict[str, Any]:
    conds: list[Any] = []
    if filters.get("incident_id") not in (None, ""):
        conds.append(AttackChain.incident_id == int(filters["incident_id"]))
    if filters.get("algorithm"):
        conds.append(AttackChain.algorithm == str(filters["algorithm"]))
    start = _opt_dt(filters.get("start"), "start")
    end = _opt_dt(filters.get("end"), "end")
    if start is not None:
        conds.append(AttackChain.generated_at >= start)
    if end is not None:
        conds.append(AttackChain.generated_at < end)
    total = int(db.scalar(select(func.count()).select_from(AttackChain).where(*conds)) or 0)
    rows = list(
        db.execute(
            select(AttackChain).where(*conds)
            .order_by(AttackChain.generated_at.desc(), AttackChain.id.desc())
            .offset(params.offset).limit(params.page_size)
        ).scalars().all()
    )
    inc_ids = [c.incident_id for c in rows if c.incident_id]
    incs = {i.id: i for i in db.execute(select(Incident).where(Incident.id.in_(inc_ids))).scalars().all()} if inc_ids else {}
    chain_ids = [c.id for c in rows]
    node_counts: dict[int, int] = {}
    edge_counts: dict[int, int] = {}
    if chain_ids:
        for cid, n in db.execute(
            select(AttackChainNode.chain_id, func.count()).where(AttackChainNode.chain_id.in_(chain_ids)).group_by(AttackChainNode.chain_id)
        ).all():
            node_counts[int(cid)] = int(n)
        for cid, n in db.execute(
            select(AttackChainEdge.chain_id, func.count()).where(AttackChainEdge.chain_id.in_(chain_ids)).group_by(AttackChainEdge.chain_id)
        ).all():
            edge_counts[int(cid)] = int(n)
    items = []
    for c in rows:
        inc = incs.get(c.incident_id)
        data = chain_to_dict(
            c, incident_uid=inc.incident_uid if inc else None, incident_title=inc.title if inc else None,
            node_count=node_counts.get(c.id, 0), edge_count=edge_counts.get(c.id, 0),
        )
        items.append(data)
    return page_response(items, total, params.page, params.page_size)


def get_chain(db: Session, chain_id: int) -> dict[str, Any]:
    chain = db.get(AttackChain, chain_id)
    if chain is None:
        raise NotFoundError(f"攻击链 {chain_id} 不存在")
    nodes = list(db.execute(select(AttackChainNode).where(AttackChainNode.chain_id == chain.id).order_by(AttackChainNode.order_index.asc(), AttackChainNode.id.asc())).scalars().all())
    edges = list(db.execute(select(AttackChainEdge).where(AttackChainEdge.chain_id == chain.id).order_by(AttackChainEdge.id.asc())).scalars().all())
    inc = db.get(Incident, chain.incident_id) if chain.incident_id else None
    data = chain_to_dict(chain, incident_uid=inc.incident_uid if inc else None, incident_title=inc.title if inc else None,
                         node_count=len(nodes), edge_count=len(edges))
    data["nodes"] = [node_to_dict(n) for n in nodes]
    data["edges"] = [edge_to_dict(e) for e in edges]
    return data


# ===========================================================================
# CORRELATION RULES
# ===========================================================================
def _get_rule_or_404(db: Session, rule_id: int) -> CorrelationRule:
    rule = db.get(CorrelationRule, rule_id)
    if rule is None:
        raise NotFoundError(f"关联规则 {rule_id} 不存在")
    return rule


def list_rules(db: Session, params: PageParams, *, enabled: bool | None = None, is_builtin: bool | None = None, q: str | None = None) -> dict[str, Any]:
    conds: list[Any] = []
    if enabled is not None:
        conds.append(CorrelationRule.enabled.is_(bool(enabled)))
    if is_builtin is not None:
        conds.append(CorrelationRule.is_builtin.is_(bool(is_builtin)))
    if q and q.strip():
        like = f"%{q.strip()}%"
        conds.append(or_(CorrelationRule.name.ilike(like), CorrelationRule.description.ilike(like), CorrelationRule.attack_type.ilike(like)))
    total = int(db.scalar(select(func.count()).select_from(CorrelationRule).where(*conds)) or 0)
    rows = list(
        db.execute(
            select(CorrelationRule).where(*conds)
            .order_by(CorrelationRule.priority.asc(), CorrelationRule.id.asc())
            .offset(params.offset).limit(params.page_size)
        ).scalars().all()
    )
    return page_response([rule_to_dict(r) for r in rows], total, params.page, params.page_size)


def _rule_name_taken(db: Session, name: str, exclude_id: int | None = None) -> CorrelationRule | None:
    row = db.execute(select(CorrelationRule).where(CorrelationRule.name == name)).scalar_one_or_none()
    if row is not None and row.id != exclude_id:
        return row
    return None


def create_rule(db: Session, payload: RuleCreate, *, request: Any = None, user: Any = None) -> dict[str, Any]:
    existing = _rule_name_taken(db, payload.name)
    if existing is not None:
        raise ConflictError("规则名称已存在", {"field": "name", "existing_id": existing.id})
    conditions = rules_mod.validate_conditions(payload.conditions)
    group_by = rules_mod.validate_group_by(payload.group_by)
    now = utcnow()
    rule = CorrelationRule(
        name=payload.name,
        description=payload.description,
        enabled=payload.enabled,
        priority=payload.priority,
        conditions=conditions,
        group_by=group_by,
        window_seconds=payload.window_seconds,
        min_alerts=payload.min_alerts,
        severity=payload.severity,
        attack_type=payload.attack_type or payload.name,
        mitre_stages=list(payload.mitre_stages or []),
        is_builtin=False,
        created_by=_user_id(user),
        created_at=now,
        updated_at=now,
    )
    db.add(rule)
    db.flush()
    _audit(
        db, request=request, user=user, action="correlation_rule.create", resource_type="correlation_rule",
        resource_id=rule.id, detail={"name": rule.name, "priority": rule.priority},
    )
    db.commit()
    db.refresh(rule)
    return rule_to_dict(rule)


def get_rule(db: Session, rule_id: int) -> dict[str, Any]:
    return rule_to_dict(_get_rule_or_404(db, rule_id))


_BUILTIN_EDITABLE = {"enabled", "priority"}


def update_rule(db: Session, rule_id: int, payload: RuleUpdate, *, request: Any = None, user: Any = None) -> dict[str, Any]:
    rule = _get_rule_or_404(db, rule_id)
    fields = payload.model_fields_set
    if rule.is_builtin:
        blocked = sorted(f for f in fields if f not in _BUILTIN_EDITABLE)
        if blocked:
            raise ConflictError(
                "内置规则只允许修改 enabled 与 priority",
                {"reason": "builtin_immutable", "fields": blocked, "allowed": sorted(_BUILTIN_EDITABLE)},
            )
    changes: dict[str, Any] = {}
    if "name" in fields and payload.name is not None and payload.name != rule.name:
        existing = _rule_name_taken(db, payload.name, exclude_id=rule.id)
        if existing is not None:
            raise ConflictError("规则名称已存在", {"field": "name", "existing_id": existing.id})
        rule.name = payload.name
        changes["name"] = payload.name
    if "description" in fields and payload.description is not None:
        rule.description = payload.description
        changes["description"] = "updated"
    if "enabled" in fields and payload.enabled is not None:
        rule.enabled = payload.enabled
        changes["enabled"] = payload.enabled
    if "priority" in fields and payload.priority is not None:
        rule.priority = payload.priority
        changes["priority"] = payload.priority
    if "conditions" in fields and payload.conditions is not None:
        rule.conditions = rules_mod.validate_conditions(payload.conditions)
        changes["conditions"] = "updated"
    if "group_by" in fields and payload.group_by is not None:
        rule.group_by = rules_mod.validate_group_by(payload.group_by)
        changes["group_by"] = rule.group_by
    if "window_seconds" in fields and payload.window_seconds is not None:
        rule.window_seconds = payload.window_seconds
        changes["window_seconds"] = payload.window_seconds
    if "min_alerts" in fields and payload.min_alerts is not None:
        rule.min_alerts = payload.min_alerts
        changes["min_alerts"] = payload.min_alerts
    if "severity" in fields and payload.severity is not None:
        rule.severity = payload.severity
        changes["severity"] = payload.severity
    if "attack_type" in fields and payload.attack_type is not None:
        rule.attack_type = payload.attack_type
        changes["attack_type"] = payload.attack_type
    if "mitre_stages" in fields and payload.mitre_stages is not None:
        rule.mitre_stages = list(payload.mitre_stages)
        changes["mitre_stages"] = rule.mitre_stages
    rule.updated_at = utcnow()
    db.flush()
    _audit(
        db, request=request, user=user, action="correlation_rule.update", resource_type="correlation_rule",
        resource_id=rule.id, detail={"name": rule.name, "changes": changes},
    )
    db.commit()
    db.refresh(rule)
    return rule_to_dict(rule)


def delete_rule(db: Session, rule_id: int, *, request: Any = None, user: Any = None) -> None:
    rule = _get_rule_or_404(db, rule_id)
    if rule.is_builtin:
        raise ConflictError("内置规则不可删除", {"reason": "builtin_immutable"})
    _audit(
        db, request=request, user=user, action="correlation_rule.delete", resource_type="correlation_rule",
        resource_id=rule.id, detail={"name": rule.name},
    )
    db.delete(rule)
    db.flush()
    db.commit()


def _alert_ts(alert: Alert, fallback: datetime | None = None) -> datetime:
    return ensure_utc(alert.last_seen) or ensure_utc(alert.first_seen) or ensure_utc(alert.created_at) or fallback or utcnow()


def _union_ordered(values: list[str], order: tuple[str, ...]) -> list[str]:
    rank = {v: i for i, v in enumerate(order)}
    distinct: list[str] = []
    for v in values:
        if v and v not in distinct:
            distinct.append(v)
    return sorted(distinct, key=lambda v: rank.get(v, 999))


def _create_correlated_incident(
    db: Session,
    rule: CorrelationRule,
    cluster: list[Alert],
    group_key: str,
    label: str,
    now: datetime,
) -> Incident:
    severity = rule.severity or "high"
    firsts = [ensure_utc(a.first_seen) or _alert_ts(a, now) for a in cluster]
    lasts = [_alert_ts(a, now) for a in cluster]
    phases = _union_ordered(
        [(a.kill_chain_phase or "").strip().lower() for a in cluster if a.kill_chain_phase in _PHASE_RANK],
        KILL_CHAIN_ORDER,
    )
    tactics = merge_mitre_tactics(*(resolve_alert_mitre(a)[0] for a in cluster))
    if not tactics:
        rule_tactic, _ = infer_mitre(
            alert_type=rule.attack_type or rule.name,
            title=rule.name,
            description=rule.description,
            tags=rule.mitre_stages,
        )
        stage_tactics = [
            infer_mitre(kill_chain_phase=stage)[0]
            for stage in (rule.mitre_stages or [])
        ]
        tactics = merge_mitre_tactics(rule_tactic, stage_tactics)
    asset_ids: list[int] = []
    for a in cluster:
        if a.asset_id and int(a.asset_id) not in asset_ids:
            asset_ids.append(int(a.asset_id))
    src_ip = next((a.src_ip for a in cluster if a.src_ip), None)
    dst_ip = next((a.dst_ip for a in cluster if a.dst_ip), None)
    title = f"{rule.name}：{label}" if label and label != "all" else rule.name
    inc = Incident(
        incident_uid=_next_incident_uid(db, now),
        title=title[:255],
        summary=f"关联规则「{rule.name}」在 {rule.window_seconds} 秒窗口内匹配到 {len(cluster)} 条告警（分组 {label or 'all'}）。",
        severity=severity,
        status="open",
        priority=_PRIORITY_BY_SEVERITY.get(severity, "medium"),
        risk_score=_recompute_risk(severity, len(cluster)),
        confidence=0.6,
        attack_type=rule.attack_type or rule.name,
        attack_stage=phases[0] if phases else "unknown",
        kill_chain_phases=phases,
        mitre_tactics=tactics,
        src_ip=src_ip,
        dst_ip=dst_ip,
        affected_asset_ids=asset_ids,
        alert_count=len(cluster),
        first_seen=min(firsts),
        last_seen=max(lasts),
        tags=[],
        extra={
            "correlation_rule_id": rule.id,
            "correlation_rule_name": rule.name,
            "group_key": group_key,
            "group_by": list(rule.group_by or []),
            "group_label": label or "all",
            "auto_created": True,
            "mitre_stages": list(rule.mitre_stages or []),
        },
        created_by=None,
        created_at=now,
        updated_at=now,
    )
    db.add(inc)
    db.flush()
    _add_timeline(
        db, inc, event_type="note", title="事件创建（自动关联）",
        description=f"关联规则「{rule.name}」命中 {len(cluster)} 条告警，分组 {label or 'all'}",
        actor="system", detail={"rule_id": rule.id, "rule_name": rule.name, "group_key": group_key},
        event_time=min(firsts),
        flush=False,
    )
    for a in cluster:
        a.incident_id = inc.id
        a.updated_at = now
        _add_timeline(
            db, inc, event_type="alert", title=f"关联告警：{a.title}", description=a.description,
            actor="system", ref_type="alert", ref_id=str(a.id),
            detail={"alert_id": a.id, "alert_uid": a.alert_uid, "severity": a.severity},
            event_time=_alert_ts(a, now),
            flush=False,
        )
    db.flush()
    _audit(
        db, request=None, user=None, action="incident.auto_create", resource_type="incident",
        resource_id=inc.id,
        detail={"incident_uid": inc.incident_uid, "rule_id": rule.id, "rule_name": rule.name, "alert_count": len(cluster)},
        system=True,
    )
    publish_after_commit(db, "incident.created", _incident_event_payload(inc))
    return inc


def _merge_rule_candidate_filter(db: Session, rule: CorrelationRule) -> Any:
    # Keep the same type-aware SQL prefilter as _find_merge_incident; Python
    # remains authoritative for exact JSON value types before a match is used.
    extra = Incident.extra
    rule_id_candidates = extra["correlation_rule_id"].as_string() == str(rule.id)
    dialect = db.get_bind().dialect.name
    if dialect == "postgresql":
        json_type = func.json_typeof(extra["correlation_rule_id"])
        numeric_rule_id = case(
            (json_type == "number", cast(extra["correlation_rule_id"].as_string(), Numeric)),
            else_=None,
        )
        rule_id_candidates = or_(rule_id_candidates, numeric_rule_id == rule.id)
        if rule.id == 1:
            rule_id_candidates = or_(
                rule_id_candidates, extra["correlation_rule_id"].as_string() == "true"
            )
        elif rule.id == 0:
            rule_id_candidates = or_(
                rule_id_candidates, extra["correlation_rule_id"].as_string() == "false"
            )
    elif dialect == "sqlite":
        rule_id_candidates = or_(
            rule_id_candidates,
            func.json_type(extra, "$.correlation_rule_id").in_(("real", "true", "false")),
        )
    return rule_id_candidates


def _find_merge_incident(
    db: Session,
    rule: CorrelationRule,
    group_key: str,
    cluster_first: datetime,
    cluster_last: datetime,
    window: timedelta,
) -> Incident | None:
    # SQL narrows open incidents to the rule/group key without materialising
    # their ORM columns and JSON payloads.  The text extraction is only a
    # prefilter: Python below remains the authority for exact value types.
    # JSON booleans and fractional numbers can compare equal to an int in
    # Python without rendering as its decimal text, so keep those (rare) JSON
    # types as candidates too.  Strings/arrays/objects/null never equal an int.
    extra = Incident.extra
    rule_id_candidates = extra["correlation_rule_id"].as_string() == str(rule.id)
    dialect = db.get_bind().dialect.name
    if dialect == "postgresql":
        json_type = func.json_typeof(extra["correlation_rule_id"])
        # PostgreSQL json_typeof calls JSON numbers "number" (not "numeric").
        # Compare their numeric value so 1.0 can still reach the Python
        # equality check without admitting every unrelated numeric rule id.
        numeric_rule_id = case(
            (json_type == "number", cast(extra["correlation_rule_id"].as_string(), Numeric)),
            else_=None,
        )
        rule_id_candidates = or_(
            rule_id_candidates,
            numeric_rule_id == rule.id,
        )
        # In Python only JSON true/false compare equal to an integer rule id
        # (1/0 respectively); include that exact boolean candidate too.
        if rule.id == 1:
            rule_id_candidates = or_(
                rule_id_candidates, extra["correlation_rule_id"].as_string() == "true"
            )
        elif rule.id == 0:
            rule_id_candidates = or_(
                rule_id_candidates, extra["correlation_rule_id"].as_string() == "false"
            )
    elif dialect == "sqlite":
        rule_id_candidates = or_(
            rule_id_candidates,
            func.json_type(extra, "$.correlation_rule_id").in_(("real", "true", "false")),
        )
    rows = db.execute(
        select(Incident.id, Incident.extra, Incident.first_seen, Incident.last_seen)
        .where(
            Incident.status.in_(("open", "investigating")),
            rule_id_candidates,
            extra["group_key"].as_string() == group_key,
        )
        .order_by(Incident.id.desc())
    ).all()
    for inc_id, inc_extra, inc_first_raw, inc_last_raw in rows:
        inc_extra = inc_extra if isinstance(inc_extra, dict) else {}
        if inc_extra.get("correlation_rule_id") != rule.id or inc_extra.get("group_key") != group_key:
            continue
        inc_first = ensure_utc(inc_first_raw)
        inc_last = ensure_utc(inc_last_raw)
        if inc_first is None or inc_last is None:
            continue
        if cluster_first <= inc_last + window and cluster_last >= inc_first - window:
            return db.get(Incident, inc_id)
    return None


def _prefetch_merge_incident_index(
    db: Session,
    rule: CorrelationRule,
    group_keys: Any,
    *,
    earliest: datetime | None = None,
    latest: datetime | None = None,
) -> dict[str, list[Incident]]:
    """Load all open merge targets for this run in one query, grouped in memory.

    The list for each group is newest-id first, matching the old query order.
    Entries are the live Session objects, so incidents created or retimed later
    in the same call are immediately visible to the in-memory lookup.  An
    optional time bound (the union of all candidate cluster ranges ± the rule
    window) is a conservative SQL superset: any incident that could merge with
    any cluster must overlap that union, and Python still enforces the exact
    per-cluster overlap check.
    """
    keys = [key for key in dict.fromkeys(group_keys) if isinstance(key, str)]
    if not keys:
        return {}
    stmt = select(Incident).where(
        Incident.status.in_(("open", "investigating")),
        _merge_rule_candidate_filter(db, rule),
    )
    if earliest is not None:
        stmt = stmt.where(Incident.last_seen >= earliest)
    if latest is not None:
        stmt = stmt.where(Incident.first_seen <= latest)
    # A per-group JSONB IN list is useful for a handful of targets, but with
    # hundreds of groups a literal IN list is unwieldy.  PostgreSQL can pass
    # the same key set as one text[] bind and filter server-side; otherwise
    # keep the broader SQL branch (the Python pass below still enforces the
    # exact key/type membership).  Filtering server-side avoids hydrating all
    # open incidents of a busy rule on every alert (thousands of ORM rows).
    if len(keys) <= 64:
        stmt = stmt.where(Incident.extra["group_key"].as_string().in_(keys))
    else:
        try:
            dialect = db.get_bind().dialect.name
        except Exception:  # pragma: no cover - defensive
            dialect = ""
        if dialect == "postgresql":
            from sqlalchemy import String, any_, bindparam
            from sqlalchemy.dialects.postgresql import ARRAY

            stmt = stmt.where(
                Incident.extra["group_key"].as_string()
                == any_(bindparam("merge_group_keys", keys, type_=ARRAY(String)))
            )
    rows = db.execute(stmt.order_by(Incident.id.desc())).scalars().all()
    wanted = set(keys)
    by_group: dict[str, list[Incident]] = {}
    for inc in rows:
        inc_extra = inc.extra if isinstance(inc.extra, dict) else {}
        key = inc_extra.get("group_key")
        if (
            not isinstance(key, str) or key not in wanted
            or inc_extra.get("correlation_rule_id") != rule.id
            or ensure_utc(inc.first_seen) is None
            or ensure_utc(inc.last_seen) is None
        ):
            continue
        by_group.setdefault(key, []).append(inc)
    return by_group


def _match_merge_incident(
    candidates: list[Incident],
    cluster_first: datetime,
    cluster_last: datetime,
    window: timedelta,
) -> Incident | None:
    # Read the live ORM attributes on every lookup: _recompute_incident may have
    # widened an earlier target while this same correlation run was linking.
    for inc in candidates:
        inc_first = ensure_utc(inc.first_seen)
        inc_last = ensure_utc(inc.last_seen)
        if inc_first is None or inc_last is None:
            continue
        if cluster_first <= inc_last + window and cluster_last >= inc_first - window:
            return inc
    return None


_ALERT_LITE_COLUMNS = (
    Alert.id,
    Alert.incident_id,
    Alert.false_positive,
    Alert.alert_uid,
    Alert.title,
    Alert.description,
    Alert.severity,
    Alert.source,
    Alert.engine,
    Alert.alert_type,
    Alert.status,
    Alert.src_ip,
    Alert.src_port,
    Alert.dst_ip,
    Alert.dst_port,
    Alert.protocol,
    Alert.app_protocol,
    Alert.asset_id,
    Alert.kill_chain_phase,
    Alert.mitre_tactic,
    Alert.mitre_technique,
    Alert.rule_sid,
    Alert.tags,
    Alert.probe_id,
    Alert.first_seen,
    Alert.last_seen,
    Alert.created_at,
)


def _alert_lite_select(alert_id: int | None = None):
    """Column projection used by correlation reads (r14).

    evaluate_conditions/compute_group_key/group_label only read the whitelisted
    alert fields; clustering needs id/timestamps and timeline rows need
    title/description/alert_uid/severity.  Heavy evidence/note JSON stays in the
    database until a cluster is actually written, when the ORM rows are loaded
    by primary key for that cluster only.
    """
    stmt = select(*_ALERT_LITE_COLUMNS)
    if alert_id is not None:
        stmt = stmt.where(Alert.id == int(alert_id))
    return stmt


def _load_alert_orms(db: Session, ids: list[int]) -> dict[int, Alert]:
    wanted = list(dict.fromkeys(int(i) for i in ids))
    if not wanted:
        return {}
    rows = db.execute(select(Alert).where(Alert.id.in_(wanted))).scalars().all()
    return {int(a.id): a for a in rows}


def _correlate_rule(
    db: Session,
    rule: CorrelationRule,
    *,
    now: datetime,
    lookback_seconds: int | None = None,
    use_existing: bool = True,
) -> dict[str, Any]:
    window_seconds = int(rule.window_seconds or 600)
    since = now - timedelta(seconds=int(lookback_seconds or window_seconds))
    _window = (
        _alert_lite_select()
        .where(Alert.incident_id.is_(None), Alert.false_positive.is_(False), Alert.last_seen >= since)
        .order_by(Alert.last_seen.asc(), Alert.id.asc())
        .limit(5000)
    )
    # r15: same rows and order as the original LIMIT-5000 window, but a
    # conservative SQL prefilter removes rows that provably fail a rule leaf
    # before they are fetched/evaluated in Python.  Applied *outside* the
    # limited window so the 5000-row cut-off semantics are unchanged.
    _bounded = _window.subquery()
    _sub_model = SimpleNamespace(**{c.name: _bounded.c[c.name] for c in _ALERT_LITE_COLUMNS})
    _prefilter = rules_mod.sql_prefilter(rule.conditions, _sub_model)
    if _prefilter is not None:
        # r17: ``scanned`` reports the whole bounded window (before the
        # conservative SQL prefilter), including rows that fail the rule.
        # The prefilter only narrows the candidates fetched for evaluation;
        # the count uses the same limited subquery, preserving LIMIT 5000.
        scanned = int(db.scalar(select(func.count()).select_from(_bounded)) or 0)
        alerts = list(
            db.execute(
                select(_bounded)
                .where(_prefilter)
                .order_by(_bounded.c.last_seen.asc(), _bounded.c.id.asc())
            ).all()
        ) if scanned else []
    else:
        alerts = list(db.execute(_window).all())
        scanned = len(alerts)
    # r22: compiled closures are equivalent to the default public helpers.
    # Keep the public calls when a caller/test supplies its own evaluator.
    if rules_mod.evaluate_conditions is getattr(rules_mod, "_DEFAULT_EVALUATE_CONDITIONS", None):
        _evaluate = rules_mod.compile_conditions(rule.conditions)
        matched = [a for a in alerts if _evaluate(a)]
    else:
        matched = [a for a in alerts if rules_mod.evaluate_conditions(rule.conditions, a)]
    groups: dict[str, list[Any]] = {}
    _group_key = rules_mod.compile_group_key(rule.group_by)
    for a in matched:
        groups.setdefault(_group_key(a), []).append(a)
    window = timedelta(seconds=window_seconds)
    min_alerts = max(1, int(rule.min_alerts or 1))
    created = 0
    linked = 0
    incidents_out: list[Incident] = []
    merge_index = None
    if use_existing and groups:
        all_ts = [_alert_ts(a, now) for a in matched]
        merge_index = _prefetch_merge_incident_index(
            db, rule, groups.keys(),
            earliest=(min(all_ts) - window) if all_ts else None,
            latest=(max(all_ts) + window) if all_ts else None,
        )

    for group_key, items in groups.items():
        # r20: a group below the rule threshold cannot promote anything.  If
        # the merge index has no open incident for it either, none of its
        # clusters can write; skip sorting/scanning the common noise case.
        if len(items) < min_alerts and not (merge_index or {}).get(group_key):
            continue
        items.sort(key=lambda a: (_alert_ts(a, now), a.id))
        n = len(items)
        idx = 0
        while idx < n:
            start_ts = _alert_ts(items[idx], now)
            cluster: list[Any] = []
            j = idx
            while j < n and (_alert_ts(items[j], now) - start_ts) <= window:
                cluster.append(items[j])
                j += 1
            if not cluster:
                idx = j
                continue
            end_ts = _alert_ts(cluster[-1], now)
            target = (
                _match_merge_incident(merge_index.get(group_key, []), start_ts, end_ts, window)
                if merge_index is not None else None
            )
            if len(cluster) < min_alerts:
                # Below the rule threshold, but a later alert in the same group
                # can still belong to an existing open incident within its window.
                if target is None:
                    idx = j
                    continue
            label = rules_mod.group_label(rule, cluster[0])
            # Only clusters that are actually written (linked or promoted to a
            # new incident) need full ORM rows (evidence/note for MITRE
            # resolution and mutable incident_id/updated_at).  One bulk read by
            # primary key per such cluster; the scan above never hydrates them.
            orm_by_id = _load_alert_orms(db, [int(a.id) for a in cluster])
            orm_cluster = [orm_by_id[int(a.id)] for a in cluster if int(a.id) in orm_by_id]
            if not orm_cluster:
                idx = j
                continue
            if target is not None:
                for a in orm_cluster:
                    a.incident_id = target.id
                    a.updated_at = now
                    _add_timeline(
                        db, target, event_type="alert", title=f"关联告警：{a.title}", description=a.description,
                        actor="system", ref_type="alert", ref_id=str(a.id),
                        detail={"alert_id": a.id, "alert_uid": a.alert_uid, "severity": a.severity, "rule_id": rule.id},
                        event_time=_alert_ts(a, now),
                        flush=False,
                    )
                db.flush()
                _recompute_incident(db, target)
                publish_after_commit(db, "incident.updated", _incident_event_payload(target))
                linked += len(orm_cluster)
                incidents_out.append(target)
            else:
                inc = _create_correlated_incident(db, rule, orm_cluster, group_key, label, now)
                if merge_index is not None:
                    # Flush assigned the new id. Keep the same newest-first
                    # order as the prefetch without issuing another query.
                    pending = merge_index.setdefault(group_key, [])
                    pending.append(inc)
                    pending.sort(key=lambda item: item.id or 0, reverse=True)
                created += 1
                linked += len(orm_cluster)
                incidents_out.append(inc)
            idx = j
    return {"scanned": scanned, "matched": len(matched), "created": created, "linked": linked, "incidents": incidents_out}


def run_rule(db: Session, rule_id: int, payload: RuleRunRequest, *, request: Any = None, user: Any = None) -> dict[str, Any]:
    import time as _time

    rule = _get_rule_or_404(db, rule_id)
    started = _time.perf_counter()
    now = utcnow()
    result = _correlate_rule(db, rule, now=now, lookback_seconds=payload.lookback_seconds, use_existing=True)
    duration_ms = int((_time.perf_counter() - started) * 1000)
    incidents_out = [
        {"id": i.id, "incident_uid": i.incident_uid, "title": i.title, "severity": i.severity}
        for i in result["incidents"]
    ]
    _audit(
        db, request=request, user=user, action="correlation_rule.run", resource_type="correlation_rule",
        resource_id=rule.id,
        detail={"name": rule.name, "scanned_alerts": result["scanned"], "incidents_created": result["created"],
                "alerts_linked": result["linked"], "lookback_seconds": payload.lookback_seconds},
    )
    db.commit()
    return {
        "rule_id": rule.id,
        "scanned_alerts": result["scanned"],
        "incidents_created": result["created"],
        "alerts_linked": result["linked"],
        "incidents": incidents_out,
        "duration_ms": duration_ms,
    }


# ===========================================================================
# Event-driven & scheduled correlation
# ===========================================================================
def _correlation_gate(db: Session, rule: CorrelationRule, alert: Any, now: datetime) -> bool:
    """Cheap conservative precheck before running a full correlation scan.

    Under a real-host alert storm (tens of thousands of alerts/hour) every
    alert used to re-scan the 5000-alert window for each matching rule.  A
    group that cannot reach ``min_alerts`` in the lookback window *and* has no
    existing open incident for its group key can be skipped with one bounded
    count query.  Returning True (proceed) is always safe; the full
    ``_correlate_rule`` remains the authority.
    """
    min_alerts = max(1, int(rule.min_alerts or 1))
    if min_alerts <= 1:
        return True
    group_fields = list(rule.group_by or [])
    if not group_fields:
        return True
    # Only gate when every group_by field maps to a simple scalar alert column.
    _scalar = {
        "source", "engine", "alert_type", "severity", "status", "src_ip", "dst_ip",
        "src_port", "dst_port", "protocol", "app_protocol", "kill_chain_phase",
        "mitre_tactic", "mitre_technique", "rule_sid", "asset_id", "probe_id",
    }
    if any(f not in _scalar for f in group_fields):
        return True
    lookback = max(int(rule.window_seconds or 600), 60)
    conds = [
        Alert.incident_id.is_(None),
        Alert.false_positive.is_(False),
        Alert.last_seen >= now - timedelta(seconds=lookback),
    ]
    for field in group_fields:
        value = getattr(alert, field, None)
        col = getattr(Alert, field)
        if value is None:
            conds.append(col.is_(None))
        elif isinstance(value, bool):
            conds.append(col.is_(bool(value)))
        elif isinstance(value, (int, float)):
            conds.append(col == value)
        else:
            conds.append(func.lower(func.trim(cast(col, String))) == str(value).strip().lower())
    # Existing open incident for this group key (merge path must still run).
    try:
        group_key = rules_mod.compute_group_key(rule, alert)
        merged = db.scalar(
            select(Incident.id)
            .where(
                Incident.status.in_(("open", "investigating")),
                Incident.extra["group_key"].as_string() == group_key,
            )
            .limit(1)
        )
        if merged is not None:
            return True
        enough_sq = select(Alert.id).where(*conds).limit(min_alerts).subquery()
        count = db.scalar(select(func.count()).select_from(enough_sq)) or 0
        return int(count) >= min_alerts
    except Exception:  # noqa: BLE001 - gate is an optimization only
        return True


def handle_alert_event(event: dict[str, Any]) -> None:
    try:
        if str(event.get("type") or "") != "alert.created":
            return
        data = event.get("data") or {}
        alert_id = data.get("id") or data.get("alert_id")
        if alert_id is None:
            return
        with session_scope() as db:
            alert = db.execute(_alert_lite_select(int(alert_id))).first()
            if alert is None or alert.incident_id is not None or alert.false_positive:
                return
            rule_rows = db.execute(
                select(CorrelationRule.id, CorrelationRule.conditions)
                .where(CorrelationRule.enabled.is_(True))
                .order_by(CorrelationRule.priority.asc(), CorrelationRule.id.asc())
            ).all()
            # r22: a rule whose conditions already fail on the alert snapshot
            # cannot start correlation. The selected rule is still re-read and
            # re-evaluated inside its own write session below.
            rule_ids = [
                int(rid) for rid, conditions in rule_rows
                if rules_mod.evaluate_conditions(conditions, alert)
            ]
        # t18: one short write transaction per rule.  Previously a rule that
        # linked alerts held one transaction open until every later rule had
        # finished, delaying writers behind a long transaction.
        for rule_id in rule_ids:
            try:
                with session_scope() as db:
                    alert = db.execute(_alert_lite_select(int(alert_id))).first()
                    if alert is None or alert.incident_id is not None or alert.false_positive:
                        return
                    rule = db.get(CorrelationRule, rule_id)
                    if rule is None or not rule.enabled:
                        continue
                    if not rules_mod.evaluate_conditions(rule.conditions, alert):
                        continue
                    now = utcnow()
                    if not _correlation_gate(db, rule, alert, now):
                        continue
                    lookback = max(int(rule.window_seconds or 600), 60)
                    _correlate_rule(db, rule, now=now, lookback_seconds=lookback, use_existing=True)
            except Exception:  # pragma: no cover - one bad rule must not break others
                logger.exception("correlation rule %s failed for alert %s", rule_id, alert_id)
    except Exception:  # pragma: no cover - background safety
        logger.exception("incident correlation handler failed")


def sweep_rules() -> None:
    try:
        with session_scope() as db:
            rule_ids = [
                int(rid)
                for rid in db.execute(
                    select(CorrelationRule.id)
                    .where(CorrelationRule.enabled.is_(True))
                    .order_by(CorrelationRule.priority.asc(), CorrelationRule.id.asc())
                ).scalars().all()
            ]
        now = utcnow()
        # t18: commit per rule instead of holding one write transaction across
        # the whole sweep (the old loop wrote every rule in a single session).
        for rule_id in rule_ids:
            try:
                with session_scope() as db:
                    rule = db.get(CorrelationRule, rule_id)
                    if rule is None or not rule.enabled:
                        continue
                    _correlate_rule(db, rule, now=now, lookback_seconds=3600, use_existing=True)
            except Exception:  # pragma: no cover
                logger.exception("scheduled correlation failed for rule %s", rule_id)
    except Exception:  # pragma: no cover
        logger.exception("scheduled correlation sweep failed")


def on_startup(app: Any) -> None:
    """Seed builtin rules and install the alert.created subscriber (idempotent)."""
    with session_scope() as db:
        rules_mod.ensure_builtin_rules(db)
    if getattr(app.state, "ndr_incidents_hooks_installed", False):
        return
    event_bus.subscribe("alert.created", handle_alert_event)
    try:
        if not scheduler.has_job("incidents.correlation"):
            scheduler.register("incidents.correlation", sweep_rules, 120, initial_delay=120)
    except Exception:  # pragma: no cover
        logger.exception("failed to register incidents.correlation job")
    app.state.ndr_incidents_hooks_installed = True
