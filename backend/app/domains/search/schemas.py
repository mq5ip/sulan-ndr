"""Pydantic request schemas and item serializers for the search domain (/search)."""
from __future__ import annotations

import json
import math
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.core import to_iso

MAX_QUERY_JSON_BYTES = 4096
MAX_MESSAGE_CHARS = 500


class StrictModel(BaseModel):
    """Request models reject unknown keys (422)."""

    model_config = ConfigDict(extra="forbid")


def _check_query_size(value: dict[str, Any]) -> dict[str, Any]:
    try:
        raw = json.dumps(value, ensure_ascii=False, default=str)
    except (TypeError, ValueError):
        raise ValueError("query 必须为可 JSON 序列化的对象") from None
    if len(raw.encode("utf-8")) > MAX_QUERY_JSON_BYTES:
        raise ValueError(f"query 序列化后不得超过 {MAX_QUERY_JSON_BYTES} 字节")
    return value


class SavedSearchCreate(StrictModel):
    name: str = Field(min_length=1, max_length=128)
    description: str | None = Field(default=None, max_length=1000)
    query: dict[str, Any] = Field(default_factory=dict)
    is_shared: bool = False

    @field_validator("name")
    @classmethod
    def _clean_name(cls, value: str) -> str:
        text = str(value).strip()
        if not text:
            raise ValueError("name 不能为空")
        return text

    @field_validator("query")
    @classmethod
    def _validate_query(cls, value: dict[str, Any]) -> dict[str, Any]:
        return _check_query_size(value)


class SavedSearchUpdate(StrictModel):
    name: str | None = Field(default=None, max_length=128)
    description: str | None = Field(default=None, max_length=1000)
    query: dict[str, Any] | None = None
    is_shared: bool | None = None

    @field_validator("name")
    @classmethod
    def _clean_name(cls, value: str | None) -> str | None:
        if value is None:
            return None
        text = str(value).strip()
        if not text:
            raise ValueError("name 不能为空")
        return text

    @field_validator("query")
    @classmethod
    def _validate_query(cls, value: dict[str, Any] | None) -> dict[str, Any] | None:
        if value is None:
            raise ValueError("query 必须为 JSON 对象")
        return _check_query_size(value)


class PcapExtractRequest(StrictModel):
    mode: Literal["flow", "alert", "incident", "window"]
    ref_id: int | None = Field(default=None, ge=1)
    start: str | None = None
    end: str | None = None
    bpf_filter: str | None = Field(default=None, max_length=1024)
    name: str | None = Field(default=None, max_length=128)
    max_packets: int = Field(default=200000, ge=1, le=1_000_000)


# ---------------------------------------------------------------------------
# Serializers for rows that have no existing domain serializer
# ---------------------------------------------------------------------------


def saved_search_to_dict(row: Any, owner_name: str | None = None) -> dict[str, Any]:
    return {
        "id": row.id,
        "name": row.name,
        "description": row.description,
        "query": row.query if isinstance(row.query, dict) else {},
        "user_id": row.user_id,
        "owner_name": owner_name,
        "is_shared": bool(row.is_shared),
        "created_at": to_iso(row.created_at),
        "updated_at": to_iso(row.updated_at),
    }


def _iso(value: Any) -> str | None:
    if value is None:
        return None
    try:
        return to_iso(value)
    except Exception:  # pragma: no cover - defensive
        return None


def alert_summary(alert: Any) -> dict[str, Any]:
    """Alert list item without the (potentially large) evidence blob."""
    return {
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
        "mitre_tactic": alert.mitre_tactic,
        "mitre_technique": alert.mitre_technique,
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
        "hit_count": alert.hit_count,
        "first_seen": _iso(alert.first_seen),
        "last_seen": _iso(alert.last_seen),
        "tags": alert.tags or [],
        "false_positive": bool(alert.false_positive),
        "acknowledged_by": alert.acknowledged_by,
        "acknowledged_at": _iso(alert.acknowledged_at),
        "resolved_by": alert.resolved_by,
        "resolved_at": _iso(alert.resolved_at),
        "assignee_id": alert.assignee_id,
        "note": alert.note,
        "created_at": _iso(alert.created_at),
        "updated_at": _iso(alert.updated_at),
    }


def ioc_summary(ioc: Any) -> dict[str, Any]:
    return {
        "id": ioc.id,
        "ioc_type": ioc.ioc_type,
        "value": ioc.value,
        "normalized_value": ioc.normalized_value,
        "threat_type": ioc.threat_type,
        "threat_level": ioc.threat_level,
        "confidence": ioc.confidence,
        "source": ioc.source,
        "source_ref": ioc.source_ref,
        "description": ioc.description,
        "tags": ioc.tags or [],
        "tlp": ioc.tlp,
        "first_seen": _iso(ioc.first_seen),
        "last_seen": _iso(ioc.last_seen),
        "expires_at": _iso(ioc.expires_at),
        "is_active": bool(ioc.is_active),
        "hit_count": ioc.hit_count,
        "last_hit_at": _iso(ioc.last_hit_at),
        "created_by": ioc.created_by,
        "created_at": _iso(ioc.created_at),
        "updated_at": _iso(ioc.updated_at),
    }


def log_summary(entry: Any) -> dict[str, Any]:
    message = entry.message
    if isinstance(message, str) and len(message) > MAX_MESSAGE_CHARS:
        message = message[:MAX_MESSAGE_CHARS]
    return {
        "id": entry.id,
        "source_id": entry.source_id,
        "source_name": entry.source_name,
        "received_at": _iso(entry.received_at),
        "event_time": _iso(entry.event_time),
        "host": entry.host,
        "device": entry.device,
        "vendor": entry.vendor,
        "product": entry.product,
        "severity": entry.severity,
        "level_raw": entry.level_raw,
        "src_ip": entry.src_ip,
        "dst_ip": entry.dst_ip,
        "src_port": entry.src_port,
        "dst_port": entry.dst_port,
        "user_name": entry.user_name,
        "action": entry.action,
        "log_type": entry.log_type,
        "message": message,
        "parse_status": entry.parse_status,
        "format": entry.format,
    }
