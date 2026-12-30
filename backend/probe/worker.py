"""Convert capture-engine analysis results into probe ingest records."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from app.domains.capture.analyzer import AnalysisResult, FlowResult


def iso(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        dt = value if value.tzinfo else value.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).replace(tzinfo=None).isoformat(timespec="milliseconds") + "Z"
    return str(value)


def flow_record(flow: FlowResult) -> dict[str, Any]:
    return {
        "flow_key": flow.flow_key,
        "src_ip": flow.src_ip,
        "src_port": flow.src_port,
        "dst_ip": flow.dst_ip,
        "dst_port": flow.dst_port,
        "src_mac": getattr(flow, "src_mac", None),
        "dst_mac": getattr(flow, "dst_mac", None),
        "protocol": flow.protocol,
        "app_protocol": flow.app_protocol,
        "direction": flow.direction,
        "start_time": iso(flow.start_time),
        "end_time": iso(flow.end_time),
        "duration_ms": float(flow.duration_ms or 0.0),
        "packets_fwd": flow.packets_fwd,
        "packets_rev": flow.packets_rev,
        "bytes_fwd": flow.bytes_fwd,
        "bytes_rev": flow.bytes_rev,
        "packets_total": flow.packets_total,
        "bytes_total": flow.bytes_total,
        "tcp_state": flow.tcp_state,
        "risk_score": flow.risk_score,
        "http": flow.http,
        "metadata": flow.meta or {},
    }


def dns_records(flow: FlowResult) -> list[dict[str, Any]]:
    out = []
    for d in flow.dns:
        out.append({
            "flow_key": flow.flow_key,
            "query_time": iso(d.query_time),
            "src_ip": d.src_ip,
            "src_port": d.src_port,
            "dst_ip": d.dst_ip,
            "dst_port": d.dst_port,
            "transaction_id": d.transaction_id,
            "query_name": d.query_name,
            "query_type": d.query_type,
            "query_class": d.query_class,
            "response_code": d.response_code,
            "answers": d.answers,
            "ttl": d.ttl,
            "response_size": d.response_size,
            "latency_ms": d.latency_ms,
            "threat_flags": list(d.threat_flags or []),
        })
    return out


def tls_records(flow: FlowResult) -> list[dict[str, Any]]:
    t = flow.tls
    if t is None:
        return []
    return [{
        "flow_key": flow.flow_key,
        "src_ip": flow.src_ip,
        "src_port": flow.src_port,
        "dst_ip": flow.dst_ip,
        "dst_port": flow.dst_port,
        "sni": t.sni,
        "tls_version": t.tls_version,
        "cipher_suite": t.cipher_suite,
        "ja3": t.ja3,
        "ja3s": t.ja3s,
        "ja4": t.ja4,
        "ja4s": t.ja4s,
        "alpn": list(t.alpn or []),
        "cert_subject": t.cert_subject,
        "cert_issuer": t.cert_issuer,
        "cert_sha256": t.cert_sha256,
        "cert_serial": t.cert_serial,
        "cert_not_before": iso(t.cert_not_before),
        "cert_not_after": iso(t.cert_not_after),
        "cert_is_self_signed": bool(t.cert_is_self_signed),
        "cert_is_expired": bool(t.cert_is_expired),
        "handshake_time": iso(t.handshake_time),
        "client_bytes": t.client_bytes,
        "server_bytes": t.server_bytes,
        "packet_length_stats": t.packet_length_stats or {},
        "timing_stats": t.timing_stats or {},
        "risk_flags": list(t.risk_flags or []),
    }]


def file_records(flow: FlowResult) -> list[dict[str, Any]]:
    out = []
    for f in flow.files:
        out.append({
            "flow_key": flow.flow_key,
            "filename": f.filename,
            "size_bytes": f.size_bytes,
            "md5": f.md5,
            "sha1": f.sha1,
            "sha256": f.sha256,
            "mime_type": f.mime_type,
            "file_type": f.file_type,
            "extension": f.extension,
            "source_protocol": f.source_protocol,
            "direction": f.direction,
            "source_url": f.source_url,
            "source_ip": f.source_ip,
            "dest_ip": f.dest_ip,
            "quarantined": bool(f.quarantined),
            "av_verdict": f.av_verdict,
            "av_signature": f.av_signature,
            "malware_family": f.malware_family,
            "first_seen": iso(f.first_seen),
        })
    return out


def result_to_records(result: AnalysisResult) -> dict[str, list[dict[str, Any]]]:
    """Return {data_type: [record, ...]} for flows/dns/tls/files (only analysis data)."""
    flows: list[dict[str, Any]] = []
    dns: list[dict[str, Any]] = []
    tls: list[dict[str, Any]] = []
    files: list[dict[str, Any]] = []
    for flow in result.flows:
        flows.append(flow_record(flow))
        dns.extend(dns_records(flow))
        tls.extend(tls_records(flow))
        files.extend(file_records(flow))
    return {"flows": flows, "dns": dns, "tls": tls, "files": files}
