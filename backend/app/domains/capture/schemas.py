"""Pydantic request bodies and JSON serializers for the capture domain."""
from __future__ import annotations

import json
from datetime import datetime
from typing import Any, Literal

from pydantic import Field, field_validator

from app.core import to_iso
from app.core.schemas import APIModel

TRIM_LIMIT = 500


# ---------------------------------------------------------------------------
# request bodies
# ---------------------------------------------------------------------------
class TaskCreate(APIModel):
    name: str = Field(min_length=1, max_length=128)
    interface: str | None = Field(default=None, max_length=64)
    mode: Literal["live", "replay", "demo"] = "live"
    bpf_filter: str | None = Field(default=None, max_length=512)
    pcap_path: str | None = Field(default=None, max_length=1024)
    pcap_file_id: int | None = None
    replay_speed: float = Field(default=1.0, ge=0.1, le=100.0)
    packet_limit: int | None = Field(default=None, ge=1)
    duration_seconds: int | None = Field(default=None, ge=1)
    config: dict[str, Any] | None = None
    auto_start: bool = True
    # Boot recovery policy for live tasks; None → default (on_boot for live,
    # none otherwise). See docs/API.md §3.
    restart_policy: Literal["none", "on_boot"] | None = None

    @field_validator("name")
    @classmethod
    def _strip_name(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("任务名称不能为空")
        return value


class TaskUpdate(APIModel):
    """Partial update of a capture task (PATCH /capture/tasks/{id})."""

    name: str | None = Field(default=None, min_length=1, max_length=128)
    interface: str | None = Field(default=None, max_length=64)
    bpf_filter: str | None = Field(default=None, max_length=512)
    packet_limit: int | None = Field(default=None, ge=1)
    duration_seconds: int | None = Field(default=None, ge=1)
    config: dict[str, Any] | None = None
    restart_policy: Literal["none", "on_boot"] | None = None

    @field_validator("name")
    @classmethod
    def _strip_name(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip()
        if not value:
            raise ValueError("任务名称不能为空")
        return value


class ReplayCreate(APIModel):
    pcap_file_id: int | None = None
    pcap_path: str | None = Field(default=None, max_length=1024)
    speed: float = Field(default=1.0, ge=0.1, le=100.0)
    loop: bool = False
    bpf_filter: str | None = Field(default=None, max_length=512)
    packet_limit: int | None = Field(default=None, ge=1)
    duration_seconds: int | None = Field(default=None, ge=1)
    name: str | None = Field(default=None, max_length=128)
    config: dict[str, Any] | None = None


class FlowCreate(APIModel):
    """Manual flow import (marked metadata.simulated=true on persist)."""

    flow_key: str | None = Field(default=None, max_length=128)
    src_ip: str = Field(min_length=1, max_length=64)
    src_port: int = Field(default=0, ge=0, le=65535)
    dst_ip: str = Field(min_length=1, max_length=64)
    dst_port: int = Field(default=0, ge=0, le=65535)
    src_mac: str | None = Field(default=None, max_length=17)
    dst_mac: str | None = Field(default=None, max_length=17)

    @field_validator("src_mac", "dst_mac")
    @classmethod
    def _v_mac(cls, value: str | None) -> str | None:
        from app.domains.assets.schemas import clean_mac

        return clean_mac(value)
    protocol: str = Field(default="TCP", max_length=16)
    app_protocol: str = Field(default="Unknown", max_length=32)
    direction: str = Field(default="unknown", max_length=16)
    start_time: datetime | None = None
    end_time: datetime | None = None
    packets_fwd: int = Field(default=1, ge=0)
    packets_rev: int = Field(default=0, ge=0)
    bytes_fwd: int = Field(default=0, ge=0)
    bytes_rev: int = Field(default=0, ge=0)
    packets_total: int | None = Field(default=None, ge=0)
    bytes_total: int | None = Field(default=None, ge=0)
    tcp_state: str | None = Field(default=None, max_length=16)
    risk_score: float = Field(default=0.0, ge=0.0, le=100.0)
    http: dict[str, Any] | None = None
    metadata: dict[str, Any] | None = None


# ---------------------------------------------------------------------------
# serializer helpers
# ---------------------------------------------------------------------------
def _trim_json(value: Any, limit: int = TRIM_LIMIT) -> Any:
    """Keep JSON values small for list responses."""
    if value is None:
        return None
    try:
        encoded = json.dumps(value, ensure_ascii=False, default=str)
    except Exception:
        encoded = str(value)
    if len(encoded) <= limit:
        return value
    return {"_truncated": True, "preview": encoded[: max(0, limit - 60)]}


def task_to_dict(task: Any) -> dict[str, Any]:
    return {
        "id": task.id,
        "name": task.name,
        "interface": task.interface,
        "mode": task.mode,
        "status": task.status,
        "restart_policy": getattr(task, "restart_policy", "none") or "none",
        "bpf_filter": task.bpf_filter,
        "pcap_path": task.pcap_path,
        "replay_speed": task.replay_speed,
        "packet_limit": task.packet_limit,
        "duration_seconds": task.duration_seconds,
        "packets_captured": task.packets_captured,
        "bytes_captured": task.bytes_captured,
        "flows_parsed": task.flows_parsed,
        "alerts_generated": task.alerts_generated,
        "is_simulated": bool(task.is_simulated),
        "started_at": to_iso(task.started_at),
        "stopped_at": to_iso(task.stopped_at),
        "last_error": task.last_error,
        "config": task.config or {},
        "created_by": task.created_by,
        "created_at": to_iso(task.created_at),
        "updated_at": to_iso(task.updated_at),
    }


def pcap_to_dict(pcap: Any) -> dict[str, Any]:
    return {
        "id": pcap.id,
        "filename": pcap.filename,
        "storage_path": pcap.storage_path,
        "size_bytes": pcap.size_bytes,
        "sha256": pcap.sha256,
        "packet_count": pcap.packet_count,
        "start_time": to_iso(pcap.start_time),
        "end_time": to_iso(pcap.end_time),
        "capture_task_id": pcap.capture_task_id,
        "source": pcap.source,
        "interface": pcap.interface,
        "link_type": pcap.link_type,
        "related_flow_id": pcap.related_flow_id,
        "related_alert_id": pcap.related_alert_id,
        "related_incident_id": pcap.related_incident_id,
        "probe_id": pcap.probe_id,
        "description": pcap.description,
        "created_by": pcap.created_by,
        "created_at": to_iso(pcap.created_at),
    }


def flow_to_dict(flow: Any, *, include_meta: bool = True) -> dict[str, Any]:
    meta = flow.meta if isinstance(flow.meta, dict) else {}
    http = flow.http
    if not include_meta:
        http = _trim_json(http)
        meta = _trim_json(meta if meta else {})
    return {
        "id": flow.id,
        "flow_key": flow.flow_key,
        "capture_task_id": flow.capture_task_id,
        "probe_id": flow.probe_id,
        "src_ip": flow.src_ip,
        "src_port": flow.src_port,
        "dst_ip": flow.dst_ip,
        "dst_port": flow.dst_port,
        "src_mac": getattr(flow, "src_mac", None),
        "dst_mac": getattr(flow, "dst_mac", None),
        "protocol": flow.protocol,
        "app_protocol": flow.app_protocol,
        "direction": flow.direction,
        "start_time": to_iso(flow.start_time),
        "end_time": to_iso(flow.end_time),
        "duration_ms": flow.duration_ms,
        "packets_fwd": flow.packets_fwd,
        "packets_rev": flow.packets_rev,
        "bytes_fwd": flow.bytes_fwd,
        "bytes_rev": flow.bytes_rev,
        "packets_total": flow.packets_total,
        "bytes_total": flow.bytes_total,
        "src_asset_id": flow.src_asset_id,
        "dst_asset_id": flow.dst_asset_id,
        "src_country": flow.src_country,
        "src_city": flow.src_city,
        "dst_country": flow.dst_country,
        "dst_city": flow.dst_city,
        "tcp_state": flow.tcp_state,
        "pcap_file_id": flow.pcap_file_id,
        "alert_count": flow.alert_count,
        "risk_score": flow.risk_score,
        "http": http,
        "metadata": meta,
        "created_at": to_iso(flow.created_at),
    }


def dns_to_dict(record: Any) -> dict[str, Any]:
    return {
        "id": record.id,
        "flow_id": record.flow_id,
        "probe_id": record.probe_id,
        "query_time": to_iso(record.query_time),
        "src_ip": record.src_ip,
        "src_port": record.src_port,
        "dst_ip": record.dst_ip,
        "dst_port": record.dst_port,
        "transaction_id": record.transaction_id,
        "query_name": record.query_name,
        "query_type": record.query_type,
        "query_class": record.query_class,
        "response_code": record.response_code,
        "answers": record.answers or [],
        "ttl": record.ttl,
        "response_size": record.response_size,
        "latency_ms": record.latency_ms,
        "asset_id": record.asset_id,
        "threat_flags": record.threat_flags or [],
        "created_at": to_iso(record.created_at),
    }


def tls_to_dict(session: Any) -> dict[str, Any]:
    return {
        "id": session.id,
        "flow_id": session.flow_id,
        "probe_id": session.probe_id,
        "src_ip": session.src_ip,
        "src_port": session.src_port,
        "dst_ip": session.dst_ip,
        "dst_port": session.dst_port,
        "sni": session.sni,
        "tls_version": session.tls_version,
        "cipher_suite": session.cipher_suite,
        "ja3": session.ja3,
        "ja3s": session.ja3s,
        "ja4": session.ja4,
        "ja4s": session.ja4s,
        "alpn": session.alpn or [],
        "cert_subject": session.cert_subject,
        "cert_issuer": session.cert_issuer,
        "cert_sha256": session.cert_sha256,
        "cert_serial": session.cert_serial,
        "cert_not_before": to_iso(session.cert_not_before),
        "cert_not_after": to_iso(session.cert_not_after),
        "cert_is_self_signed": bool(session.cert_is_self_signed),
        "cert_is_expired": bool(session.cert_is_expired),
        "handshake_time": to_iso(session.handshake_time),
        "client_bytes": session.client_bytes,
        "server_bytes": session.server_bytes,
        "packet_length_stats": session.packet_length_stats or {},
        "timing_stats": session.timing_stats or {},
        "asset_id": session.asset_id,
        "risk_flags": session.risk_flags or [],
        "decrypt_status": session.decrypt_status or "not_attempted",
        "decrypted_protocol": session.decrypted_protocol,
        "decrypt_error": session.decrypt_error,
        "created_at": to_iso(session.created_at),
    }


def tls_key_to_dict(key: Any) -> dict[str, Any]:
    """Key-log metadata. The secret (encrypted or plaintext) is never exposed."""
    return {
        "id": key.id,
        "label": key.label,
        "client_random": key.client_random,
        "source": key.source,
        "created_by": key.created_by,
        "created_at": to_iso(key.created_at),
        "last_used_at": to_iso(key.last_used_at),
    }


def file_to_dict(record: Any) -> dict[str, Any]:
    """Recovered file metadata. storage_path is never exposed."""
    return {
        "id": record.id,
        "flow_id": record.flow_id,
        "probe_id": record.probe_id,
        "filename": record.filename,
        "size_bytes": record.size_bytes,
        "md5": record.md5,
        "sha1": record.sha1,
        "sha256": record.sha256,
        "mime_type": record.mime_type,
        "file_type": record.file_type,
        "extension": record.extension,
        "source_protocol": record.source_protocol,
        "direction": record.direction,
        "source_url": record.source_url,
        "source_ip": record.source_ip,
        "dest_ip": record.dest_ip,
        "quarantined": bool(record.quarantined),
        "av_verdict": record.av_verdict,
        "av_signature": record.av_signature,
        "malware_family": record.malware_family,
        "first_seen": to_iso(record.first_seen),
        "created_at": to_iso(record.created_at),
    }
