"""Pydantic payloads and JSON serializers for /alerts, /incidents, /attack-chains, /correlation-rules."""
from __future__ import annotations

import json
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.core.time import to_iso
from .mitre import infer_incident_tactics, infer_mitre, merge_mitre_tactics, resolve_alert_mitre

SEVERITY = Literal["critical", "high", "medium", "low", "info"]
PRIORITY = Literal["critical", "high", "medium", "low"]
ALERT_STATUS = Literal[
    "new", "acknowledged", "investigating", "resolved", "closed", "false_positive"
]
INCIDENT_STATUS = Literal["open", "investigating", "contained", "resolved", "closed"]
KILL_PHASE = Literal[
    "recon", "initial_access", "execution", "persistence", "privilege_escalation",
    "lateral_movement", "command_and_control", "exfiltration", "impact", "unknown",
]
EVIDENCE_LIMIT = 4096


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


def _clean_tags(values: list[str]) -> list[str]:
    out: list[str] = []
    for raw in values or []:
        if not isinstance(raw, str):
            raise ValueError("tags 必须是字符串数组")
        tag = raw.strip()
        if not tag:
            continue
        if len(tag) > 64:
            raise ValueError("单个 tag 长度不能超过 64")
        if tag not in out:
            out.append(tag)
    if len(out) > 32:
        raise ValueError("tags 最多 32 个")
    return out


def _clean_text(value: str, field: str, max_len: int, *, required: bool = False) -> str:
    text = (value or "").strip()
    if required and not text:
        raise ValueError(f"{field} 不能为空")
    if len(text) > max_len:
        raise ValueError(f"{field} 长度不能超过 {max_len}")
    return text


# ---------------------------------------------------------------------------
# Alert payloads
# ---------------------------------------------------------------------------
class AlertCreate(StrictModel):
    title: str = Field(min_length=1, max_length=255)
    description: str | None = Field(default=None, max_length=8000)
    severity: SEVERITY
    confidence: float = Field(default=60.0, ge=0, le=100)
    alert_type: str = Field(default="manual", max_length=64)
    src_ip: str | None = Field(default=None, max_length=64)
    src_port: int | None = Field(default=None, ge=0, le=65535)
    dst_ip: str | None = Field(default=None, max_length=64)
    dst_port: int | None = Field(default=None, ge=0, le=65535)
    protocol: str | None = Field(default=None, max_length=16)
    app_protocol: str | None = Field(default=None, max_length=32)
    asset_id: int | None = Field(default=None, ge=1)
    flow_id: int | None = Field(default=None, ge=1)
    dns_record_id: int | None = Field(default=None, ge=1)
    tls_session_id: int | None = Field(default=None, ge=1)
    file_id: int | None = Field(default=None, ge=1)
    ioc_id: int | None = Field(default=None, ge=1)
    mitre_tactic: str | None = Field(default=None, max_length=64)
    mitre_technique: str | None = Field(default=None, max_length=64)
    kill_chain_phase: KILL_PHASE | None = None
    evidence: dict[str, Any] | None = None
    tags: list[str] = Field(default_factory=list)
    assignee_id: int | None = Field(default=None, ge=1)
    note: str | None = Field(default=None, max_length=4000)

    @field_validator("title")
    @classmethod
    def _v_title(cls, v: str) -> str:
        return _clean_text(v, "title", 255, required=True)

    @field_validator("alert_type")
    @classmethod
    def _v_type(cls, v: str) -> str:
        return _clean_text(v, "alert_type", 64, required=True) or "manual"

    @field_validator("tags")
    @classmethod
    def _v_tags(cls, v: list[str]) -> list[str]:
        return _clean_tags(v)


class AlertUpdate(StrictModel):
    status: ALERT_STATUS | None = None
    assignee_id: int | None = Field(default=None, ge=1)
    severity: SEVERITY | None = None
    note: str | None = Field(default=None, max_length=4000)
    false_positive: bool | None = None
    tags: list[str] | None = None

    @field_validator("tags")
    @classmethod
    def _v_tags(cls, v: list[str] | None) -> list[str] | None:
        return None if v is None else _clean_tags(v)


class BulkUpdateRequest(StrictModel):
    ids: list[int] = Field(min_length=1, max_length=500)
    status: ALERT_STATUS | None = None
    assignee_id: int | None = Field(default=None, ge=1)
    false_positive: bool | None = None
    note: str | None = Field(default=None, max_length=4000)

    @field_validator("ids")
    @classmethod
    def _v_ids(cls, v: list[int]) -> list[int]:
        out: list[int] = []
        for item in v:
            if item < 1:
                raise ValueError("ids 必须为正整数")
            if item not in out:
                out.append(item)
        if not out:
            raise ValueError("ids 不能为空")
        return out


class EscalateRequest(StrictModel):
    title: str | None = Field(default=None, max_length=255)
    summary: str | None = Field(default=None, max_length=8000)
    severity: SEVERITY | None = None
    incident_id: int | None = Field(default=None, ge=1)
    note: str | None = Field(default=None, max_length=4000)


# ---------------------------------------------------------------------------
# Incident payloads
# ---------------------------------------------------------------------------
class IncidentCreate(StrictModel):
    title: str = Field(min_length=1, max_length=255)
    summary: str | None = Field(default=None, max_length=8000)
    severity: SEVERITY
    priority: PRIORITY | None = None
    attack_type: str | None = Field(default=None, max_length=64)
    attack_stage: KILL_PHASE | None = None
    status: INCIDENT_STATUS = "open"
    src_ip: str | None = Field(default=None, max_length=64)
    dst_ip: str | None = Field(default=None, max_length=64)
    affected_asset_ids: list[int] = Field(default_factory=list)
    alert_ids: list[int] = Field(default_factory=list, max_length=200)
    tags: list[str] = Field(default_factory=list)
    assignee_id: int | None = Field(default=None, ge=1)
    extra: dict[str, Any] | None = None

    @field_validator("title")
    @classmethod
    def _v_title(cls, v: str) -> str:
        return _clean_text(v, "title", 255, required=True)

    @field_validator("tags")
    @classmethod
    def _v_tags(cls, v: list[str]) -> list[str]:
        return _clean_tags(v)

    @field_validator("affected_asset_ids")
    @classmethod
    def _v_assets(cls, v: list[int]) -> list[int]:
        out: list[int] = []
        for item in v:
            if item < 1:
                raise ValueError("affected_asset_ids 必须为正整数")
            if item not in out:
                out.append(item)
        return out[:200]

    @field_validator("alert_ids")
    @classmethod
    def _v_alert_ids(cls, v: list[int]) -> list[int]:
        out: list[int] = []
        for item in v:
            if item < 1:
                raise ValueError("alert_ids 必须为正整数")
            if item not in out:
                out.append(item)
        return out


class IncidentUpdate(StrictModel):
    title: str | None = Field(default=None, max_length=255)
    summary: str | None = Field(default=None, max_length=8000)
    severity: SEVERITY | None = None
    status: INCIDENT_STATUS | None = None
    priority: PRIORITY | None = None
    attack_type: str | None = Field(default=None, max_length=64)
    attack_stage: KILL_PHASE | None = None
    assignee_id: int | None = Field(default=None, ge=1)
    tags: list[str] | None = None
    affected_asset_ids: list[int] | None = None
    risk_score: float | None = Field(default=None, ge=0, le=100)
    extra: dict[str, Any] | None = None

    @field_validator("title")
    @classmethod
    def _v_title(cls, v: str | None) -> str | None:
        if v is None:
            return None
        return _clean_text(v, "title", 255, required=True)

    @field_validator("tags")
    @classmethod
    def _v_tags(cls, v: list[str] | None) -> list[str] | None:
        return None if v is None else _clean_tags(v)


class TimelineNoteRequest(StrictModel):
    title: str | None = Field(default=None, max_length=255)
    description: str | None = Field(default=None, max_length=8000)
    detail: dict[str, Any] | None = None


class CommentCreate(StrictModel):
    content: str = Field(min_length=1, max_length=4000)

    @field_validator("content")
    @classmethod
    def _v_content(cls, v: str) -> str:
        return _clean_text(v, "content", 4000, required=True)


class IncidentAlertsRequest(StrictModel):
    alert_ids: list[int] = Field(min_length=1, max_length=200)

    @field_validator("alert_ids")
    @classmethod
    def _v_alert_ids(cls, v: list[int]) -> list[int]:
        out: list[int] = []
        for item in v:
            if item < 1:
                raise ValueError("alert_ids 必须为正整数")
            if item not in out:
                out.append(item)
        return out


class ChainRebuildRequest(StrictModel):
    algorithm: str = Field(default="time_ip_mitre", max_length=64)
    force: bool = False

    @field_validator("algorithm")
    @classmethod
    def _v_algo(cls, v: str) -> str:
        return _clean_text(v, "algorithm", 64, required=True) or "time_ip_mitre"


# ---------------------------------------------------------------------------
# Correlation rule payloads
# ---------------------------------------------------------------------------
class RuleCreate(StrictModel):
    name: str = Field(min_length=1, max_length=128)
    description: str | None = Field(default=None, max_length=2000)
    enabled: bool = True
    priority: int = Field(default=100, ge=0, le=100000)
    conditions: dict[str, Any] = Field(default_factory=lambda: {"operator": "and", "items": []})
    group_by: list[str] = Field(default_factory=lambda: ["dst_ip"])
    window_seconds: int = Field(default=600, ge=30, le=86400)
    min_alerts: int = Field(default=2, ge=2, le=100)
    severity: SEVERITY = "high"
    attack_type: str | None = Field(default=None, max_length=64)
    mitre_stages: list[str] = Field(default_factory=list)

    @field_validator("name")
    @classmethod
    def _v_name(cls, v: str) -> str:
        return _clean_text(v, "name", 128, required=True)

    @field_validator("mitre_stages")
    @classmethod
    def _v_stages(cls, v: list[str]) -> list[str]:
        return _clean_tags(v)


class RuleUpdate(StrictModel):
    name: str | None = Field(default=None, max_length=128)
    description: str | None = Field(default=None, max_length=2000)
    enabled: bool | None = None
    priority: int | None = Field(default=None, ge=0, le=100000)
    conditions: dict[str, Any] | None = None
    group_by: list[str] | None = None
    window_seconds: int | None = Field(default=None, ge=30, le=86400)
    min_alerts: int | None = Field(default=None, ge=2, le=100)
    severity: SEVERITY | None = None
    attack_type: str | None = Field(default=None, max_length=64)
    mitre_stages: list[str] | None = None

    @field_validator("name")
    @classmethod
    def _v_name(cls, v: str | None) -> str | None:
        if v is None:
            return None
        return _clean_text(v, "name", 128, required=True)

    @field_validator("mitre_stages")
    @classmethod
    def _v_stages(cls, v: list[str] | None) -> list[str] | None:
        return None if v is None else _clean_tags(v)


class RuleRunRequest(StrictModel):
    lookback_seconds: int = Field(default=3600, ge=60, le=86400)


# ---------------------------------------------------------------------------
# Serializers
# ---------------------------------------------------------------------------
def _iso(value: Any) -> str | None:
    return to_iso(value) if value is not None else None


def _evidence_field(alert: Any, include: bool) -> Any:
    if not include:
        return None
    raw = alert.evidence if isinstance(getattr(alert, "evidence", None), dict) else {}
    text = json.dumps(raw, ensure_ascii=False, default=str)
    if len(text) <= EVIDENCE_LIMIT:
        return raw
    return {"_truncated": True, "text": text[:EVIDENCE_LIMIT]}


def alert_rule_name(alert: Any) -> str | None:
    """Best-effort trigger rule / signature name from the alert evidence blob."""
    raw = getattr(alert, "evidence", None) if not isinstance(alert, dict) else alert.get("evidence")
    if not isinstance(raw, dict):
        return None
    for key in ("rule_name", "signature_name", "app_name", "rule", "name", "category"):
        value = raw.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()[:160]
    return None


def alert_to_dict(alert: Any, *, include_evidence: bool = False) -> dict[str, Any]:
    mitre_tactic, mitre_technique = resolve_alert_mitre(alert)
    data: dict[str, Any] = {
        "id": alert.id,
        "alert_uid": alert.alert_uid,
        "title": alert.title,
        "description": alert.description,
        "severity": alert.severity,
        "confidence": alert.confidence,
        "status": alert.status,
        "source": alert.source,
        "engine": alert.engine,
        "alert_type": alert.alert_type,
        "rule_id": alert.rule_id,
        "rule_sid": alert.rule_sid,
        "av_signature_id": alert.av_signature_id,
        "rule_name": alert_rule_name(alert),
        "mitre_tactic": mitre_tactic,
        "mitre_technique": mitre_technique,
        "kill_chain_phase": alert.kill_chain_phase,
        "src_ip": alert.src_ip,
        "src_port": alert.src_port,
        "dst_ip": alert.dst_ip,
        "dst_port": alert.dst_port,
        "protocol": alert.protocol,
        "app_protocol": alert.app_protocol,
        "asset_id": alert.asset_id,
        "incident_id": alert.incident_id,
        "flow_id": alert.flow_id,
        "dns_record_id": alert.dns_record_id,
        "tls_session_id": alert.tls_session_id,
        "file_id": alert.file_id,
        "pcap_file_id": alert.pcap_file_id,
        "ioc_id": alert.ioc_id,
        "probe_id": alert.probe_id,
        "dedup_key": alert.dedup_key,
        "hit_count": alert.hit_count,
        "first_seen": _iso(alert.first_seen),
        "last_seen": _iso(alert.last_seen),
        "tags": list(alert.tags or []),
        "false_positive": bool(alert.false_positive),
        "acknowledged_by": alert.acknowledged_by,
        "acknowledged_at": _iso(alert.acknowledged_at),
        "resolved_by": alert.resolved_by,
        "resolved_at": _iso(alert.resolved_at),
        "assignee_id": alert.assignee_id,
        "note": alert.note,
        "created_at": _iso(alert.created_at),
        "updated_at": _iso(getattr(alert, "updated_at", alert.created_at)),
    }
    if include_evidence:
        data["evidence"] = _evidence_field(alert, True)
    return data


def alert_summary(alert: Any) -> dict[str, Any]:
    mitre_tactic, _ = resolve_alert_mitre(alert)
    return {
        "id": alert.id,
        "alert_uid": alert.alert_uid,
        "title": alert.title,
        "severity": alert.severity,
        "status": alert.status,
        "source": alert.source,
        "engine": alert.engine,
        "alert_type": alert.alert_type,
        "src_ip": alert.src_ip,
        "dst_ip": alert.dst_ip,
        "asset_id": alert.asset_id,
        "incident_id": alert.incident_id,
        "kill_chain_phase": alert.kill_chain_phase,
        "mitre_tactic": mitre_tactic,
        "first_seen": _iso(alert.first_seen),
        "last_seen": _iso(alert.last_seen),
    }


def incident_to_dict(
    inc: Any,
    *,
    alert_ids: list[int] | None = None,
    comments_count: int | None = None,
    latest_attack_chain: dict[str, Any] | None = None,
    alerts: list[Any] | None = None,
) -> dict[str, Any]:
    # Stored values win; linked alerts fill gaps and also contribute new tactics.
    # Only when both are empty do we infer from the incident's own metadata.
    effective_tactics = merge_mitre_tactics(getattr(inc, "mitre_tactics", None))
    if alerts:
        effective_tactics = merge_mitre_tactics(
            effective_tactics, [resolve_alert_mitre(alert)[0] for alert in alerts]
        )
    if not effective_tactics:
        effective_tactics = infer_incident_tactics(inc)
    data: dict[str, Any] = {
        "id": inc.id,
        "incident_uid": inc.incident_uid,
        "title": inc.title,
        "summary": inc.summary,
        "severity": inc.severity,
        "status": inc.status,
        "priority": inc.priority,
        "risk_score": inc.risk_score,
        "confidence": inc.confidence,
        "attack_type": inc.attack_type,
        "attack_stage": inc.attack_stage,
        "kill_chain_phases": list(inc.kill_chain_phases or []),
        "mitre_tactics": effective_tactics,
        "src_ip": inc.src_ip,
        "dst_ip": inc.dst_ip,
        "affected_asset_ids": list(inc.affected_asset_ids or []),
        "alert_count": inc.alert_count,
        "first_seen": _iso(inc.first_seen),
        "last_seen": _iso(inc.last_seen),
        "assignee_id": inc.assignee_id,
        "created_by": inc.created_by,
        "resolved_at": _iso(inc.resolved_at),
        "closed_at": _iso(inc.closed_at),
        "tags": list(inc.tags or []),
        "extra": dict(inc.extra or {}),
        "created_at": _iso(inc.created_at),
        "updated_at": _iso(getattr(inc, "updated_at", inc.created_at)),
    }
    if alert_ids is not None:
        data["alert_ids"] = alert_ids
    if comments_count is not None:
        data["comments_count"] = comments_count
    if alert_ids is not None:
        data["latest_attack_chain"] = latest_attack_chain
    return data


def incident_summary(inc: Any) -> dict[str, Any]:
    return {
        "id": inc.id,
        "incident_uid": inc.incident_uid,
        "title": inc.title,
        "severity": inc.severity,
        "status": inc.status,
        "priority": inc.priority,
        "risk_score": inc.risk_score,
        "attack_type": inc.attack_type,
        "attack_stage": inc.attack_stage,
        "src_ip": inc.src_ip,
        "dst_ip": inc.dst_ip,
        "alert_count": inc.alert_count,
        "first_seen": _iso(inc.first_seen),
        "last_seen": _iso(inc.last_seen),
    }


def timeline_to_dict(entry: Any) -> dict[str, Any]:
    return {
        "id": entry.id,
        "incident_id": entry.incident_id,
        "event_time": _iso(entry.event_time),
        "event_type": entry.event_type,
        "title": entry.title,
        "description": entry.description,
        "actor": entry.actor,
        "ref_type": entry.ref_type,
        "ref_id": entry.ref_id,
        "detail": dict(entry.detail or {}),
        "created_at": _iso(entry.created_at),
    }


def comment_to_dict(comment: Any) -> dict[str, Any]:
    return {
        "id": comment.id,
        "incident_id": comment.incident_id,
        "user_id": comment.user_id,
        "author": comment.author,
        "content": comment.content,
        "created_at": _iso(comment.created_at),
    }


def node_to_dict(node: Any) -> dict[str, Any]:
    tactic = node.mitre_tactic
    technique = node.mitre_technique
    if not tactic and not technique:
        # Chains persisted before the MITRE backfill keep NULL columns. Infer a
        # tactic from the already stored phase instead of returning an empty UI.
        tactic, technique = infer_mitre(kill_chain_phase=node.phase)
    return {
        "id": node.id,
        "chain_id": node.chain_id,
        "node_key": node.node_key,
        "phase": node.phase,
        "label": node.label,
        "kind": node.kind,
        "ref_type": node.ref_type,
        "ref_id": node.ref_id,
        "timestamp": _iso(node.timestamp),
        "confidence": node.confidence,
        "is_inferred": bool(node.is_inferred),
        "mitre_tactic": tactic,
        "mitre_technique": technique,
        "evidence": dict(node.evidence or {}),
        "order_index": node.order_index,
        "created_at": _iso(node.created_at),
    }


def edge_to_dict(edge: Any) -> dict[str, Any]:
    return {
        "id": edge.id,
        "chain_id": edge.chain_id,
        "src_node_key": edge.src_node_key,
        "dst_node_key": edge.dst_node_key,
        "label": edge.label,
        "relation": edge.relation,
        "confidence": edge.confidence,
        "evidence": dict(edge.evidence or {}),
        "created_at": _iso(edge.created_at),
    }


def chain_to_dict(
    chain: Any,
    *,
    incident_uid: str | None = None,
    incident_title: str | None = None,
    node_count: int | None = None,
    edge_count: int | None = None,
    nodes: list[Any] | None = None,
    edges: list[Any] | None = None,
) -> dict[str, Any]:
    data: dict[str, Any] = {
        "id": chain.id,
        "chain_uid": chain.chain_uid,
        "incident_id": chain.incident_id,
        "incident_uid": incident_uid,
        "incident_title": incident_title,
        "title": chain.title,
        "summary": chain.summary,
        "algorithm": chain.algorithm,
        "confidence": chain.confidence,
        "phases": list(chain.phases or []),
        "generated_at": _iso(chain.generated_at),
        "window_start": _iso(chain.window_start),
        "window_end": _iso(chain.window_end),
        "extra": dict(chain.extra or {}),
        "created_at": _iso(chain.created_at),
        "updated_at": _iso(getattr(chain, "updated_at", chain.created_at)),
    }
    if node_count is not None:
        data["node_count"] = node_count
    if edge_count is not None:
        data["edge_count"] = edge_count
    if nodes is not None:
        data["nodes"] = [node_to_dict(n) for n in nodes]
    if edges is not None:
        data["edges"] = [edge_to_dict(e) for e in edges]
    return data


def rule_to_dict(rule: Any) -> dict[str, Any]:
    return {
        "id": rule.id,
        "name": rule.name,
        "description": rule.description,
        "enabled": bool(rule.enabled),
        "priority": rule.priority,
        "conditions": dict(rule.conditions or {}),
        "group_by": list(rule.group_by or []),
        "window_seconds": rule.window_seconds,
        "min_alerts": rule.min_alerts,
        "severity": rule.severity,
        "attack_type": rule.attack_type,
        "mitre_stages": list(rule.mitre_stages or []),
        "is_builtin": bool(rule.is_builtin),
        "created_by": rule.created_by,
        "created_at": _iso(rule.created_at),
        "updated_at": _iso(getattr(rule, "updated_at", rule.created_at)),
    }
