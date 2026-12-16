"""Traffic capture, deep parsing, file carving, TLS fingerprinting and PCAP engine.

Public entry points re-exported here for other domains (search, distributed probes, demo seeding).
"""
from __future__ import annotations

from .analyzer import (
    AnalysisResult,
    DnsRecordData,
    FileData,
    FlowAnalyzer,
    FlowResult,
    TlsData,
    analyze_capture_bytes,
    analyze_packets,
    analyze_raw_packets,
    classify_direction,
    flow_key_for_packet,
    make_flow_key,
)
from .pcap_io import (
    PcapError,
    PcapSummary,
    RawPacket,
    build_pcap_bytes,
    iter_capture,
    pcap_format,
    read_pcap_bytes,
    read_pcap_file,
    validate_pcap,
    write_pcap_file,
)
from .service import slice_alert_pcap
from .storage import slice_by_alert, slice_by_flow, slice_by_filter
from .tls_fingerprint import parse_certificate, parse_client_hello, parse_server_flight

__all__ = [
    "AnalysisResult",
    "DnsRecordData",
    "FileData",
    "FlowAnalyzer",
    "FlowResult",
    "PcapError",
    "PcapSummary",
    "RawPacket",
    "TlsData",
    "analyze_capture_bytes",
    "analyze_packets",
    "analyze_raw_packets",
    "build_pcap_bytes",
    "classify_direction",
    "flow_key_for_packet",
    "generate_demo_pcap_bytes",
    "generate_demo_packets",
    "iter_capture",
    "make_flow_key",
    "parse_certificate",
    "parse_client_hello",
    "parse_server_flight",
    "pcap_format",
    "read_pcap_bytes",
    "read_pcap_file",
    "slice_alert_pcap",
    "slice_by_alert",
    "slice_by_flow",
    "slice_by_filter",
    "validate_pcap",
    "write_demo_pcap",
    "write_pcap_file",
]

# Demo PCAP generation is loaded lazily so release packages may omit demo_pcap.py
# without breaking capture imports/health.
_DEMO_EXPORTS = {
    "generate_demo_pcap_bytes": "generate_demo_pcap_bytes",
    "generate_demo_packets": "generate_demo_packets",
    "write_demo_pcap": "write_demo_pcap",
}


def __getattr__(name: str):
    target = _DEMO_EXPORTS.get(name)
    if target is not None:
        from . import demo_pcap

        return getattr(demo_pcap, target)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
