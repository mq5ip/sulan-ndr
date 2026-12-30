"""Capture tasks, flows, DNS, TLS, recovered files and PCAP artifacts."""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import BigInteger, Boolean, DateTime, Float, ForeignKey, Index, Integer, JSON, String, Text, UniqueConstraint, text
from sqlalchemy.orm import Mapped, mapped_column

from .base import Base, CreatedAtMixin, TimestampMixin, utcnow


class CaptureTask(TimestampMixin, Base):
    __tablename__ = "capture_tasks"
    __table_args__ = (
        Index("ix_capture_tasks_status", "status"),
        Index("ix_capture_tasks_created_at", "created_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    interface: Mapped[str | None] = mapped_column(String(64), nullable=True)
    # live | replay | demo
    mode: Mapped[str] = mapped_column(String(16), default="live", nullable=False)
    # pending | running | paused | stopped | completed | failed
    status: Mapped[str] = mapped_column(String(16), default="pending", nullable=False)
    # Boot behaviour for desired-running live tasks: none | on_boot
    restart_policy: Mapped[str] = mapped_column(String(16), default="none", nullable=False)
    bpf_filter: Mapped[str | None] = mapped_column(String(512), nullable=True)
    pcap_path: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    replay_speed: Mapped[float] = mapped_column(Float, default=1.0, nullable=False)
    packet_limit: Mapped[int | None] = mapped_column(Integer, nullable=True)
    duration_seconds: Mapped[int | None] = mapped_column(Integer, nullable=True)
    packets_captured: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    bytes_captured: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    flows_parsed: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    alerts_generated: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    is_simulated: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    stopped_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    config: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    created_by: Mapped[int | None] = mapped_column(Integer, nullable=True)


class PcapFile(CreatedAtMixin, Base):
    __tablename__ = "pcap_files"
    __table_args__ = (
        Index("ix_pcap_files_start_time", "start_time"),
        Index("ix_pcap_files_capture_task_id", "capture_task_id"),
        Index("ix_pcap_files_sha256", "sha256"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    storage_path: Mapped[str] = mapped_column(String(1024), nullable=False)
    size_bytes: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    packet_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    start_time: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    end_time: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    capture_task_id: Mapped[int | None] = mapped_column(
        ForeignKey("capture_tasks.id", ondelete="SET NULL"), nullable=True
    )
    # live | replay | upload | slice | generated
    source: Mapped[str] = mapped_column(String(16), default="live", nullable=False)
    interface: Mapped[str | None] = mapped_column(String(64), nullable=True)
    link_type: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    related_flow_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    related_alert_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    related_incident_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    probe_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_by: Mapped[int | None] = mapped_column(Integer, nullable=True)


class Flow(TimestampMixin, Base):
    __tablename__ = "flows"
    __table_args__ = (
        Index("ix_flows_start_time", "start_time"),
        Index("ix_flows_start_time_id", "start_time", "id"),
        Index("ix_flows_src_dst", "src_ip", "dst_ip"),
        Index("ix_flows_dst_ip", "dst_ip"),
        Index("ix_flows_src_port", "src_port"),
        Index("ix_flows_dst_port", "dst_port"),
        Index("ix_flows_app_protocol", "app_protocol"),
        Index("ix_flows_src_asset_id", "src_asset_id"),
        Index("ix_flows_dst_asset_id", "dst_asset_id"),
        Index("ix_flows_probe_id", "probe_id"),
        Index("ix_flows_start_app", "start_time", "app_protocol"),
        Index("ix_flows_bytes_total", "bytes_total"),
        Index("ix_flows_risk_score", "risk_score"),
        Index("ix_flows_capture_task_id", "capture_task_id"),
        # t21: distributed /stats counts only probe-ingested rows in a rolling
        # 24h created_at range. Partial covering index keeps that count off the
        # 7M-row table scan; local-capture rows (probe_id NULL) are not indexed.
        Index("ix_flows_probe_created_at", "created_at", postgresql_where=text("probe_id IS NOT NULL")),
        # Covering indexes for the 24h/7d/30d Geo & Topology dashboards:
        # PostgreSQL can answer the GROUP BY from the index without touching the huge
        # flows table for every row.
        Index("ix_flows_geo_cover", "start_time", "src_ip", "dst_ip", "bytes_total"),
        Index(
            "ix_flows_topology_cover",
            "start_time", "src_ip", "dst_ip", "protocol", "app_protocol",
            "direction", "bytes_total", "packets_total", "alert_count",
        ),
        # t21: one covering index for every traffic-24h dimension (protocol,
        # app, direction, hourly timeline, ports, conversations, assets).
        # The 7M synthetic DB builds it in ~32s and grows ~625MB; query time
        # for the eight aggregate statements drops from ~140s to ~58s.
        Index(
            "ix_flows_traffic_cover",
            "start_time", "protocol", "app_protocol", "direction", "dst_port",
            "bytes_total", "packets_total", "src_ip", "dst_ip",
            "src_asset_id", "dst_asset_id",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    flow_key: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    capture_task_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    probe_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    src_ip: Mapped[str] = mapped_column(String(64), nullable=False)
    src_port: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    dst_ip: Mapped[str] = mapped_column(String(64), nullable=False)
    dst_port: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    # L2 addresses of the flow's forward direction (src -> dst). Nullable: only
    # Ethernet captures carry MACs (raw IP / tunnel link types leave them NULL).
    src_mac: Mapped[str | None] = mapped_column(String(17), nullable=True)
    dst_mac: Mapped[str | None] = mapped_column(String(17), nullable=True)
    protocol: Mapped[str] = mapped_column(String(16), default="TCP", nullable=False)
    app_protocol: Mapped[str] = mapped_column(String(32), default="Unknown", nullable=False)
    # internal | inbound | outbound | lateral | unknown
    direction: Mapped[str] = mapped_column(String(16), default="unknown", nullable=False)
    start_time: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    end_time: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    duration_ms: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    packets_fwd: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    packets_rev: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    bytes_fwd: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    bytes_rev: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    packets_total: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    bytes_total: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    src_asset_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    dst_asset_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    src_country: Mapped[str | None] = mapped_column(String(64), nullable=True)
    src_city: Mapped[str | None] = mapped_column(String(128), nullable=True)
    dst_country: Mapped[str | None] = mapped_column(String(64), nullable=True)
    dst_city: Mapped[str | None] = mapped_column(String(128), nullable=True)
    tcp_state: Mapped[str | None] = mapped_column(String(16), nullable=True)
    pcap_file_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    alert_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    risk_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    http: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    # Exposed as "metadata" in the API; attribute renamed to avoid clashing with SQLAlchemy MetaData.
    meta: Mapped[dict] = mapped_column("metadata", JSON, default=dict, nullable=False)


class DnsRecord(CreatedAtMixin, Base):
    __tablename__ = "dns_records"
    __table_args__ = (
        Index("ix_dns_records_query_time", "query_time"),
        Index("ix_dns_records_query_time_id", "query_time", "id"),
        Index("ix_dns_records_query_name", "query_name"),
        Index("ix_dns_records_src_ip", "src_ip"),
        Index("ix_dns_records_asset_id", "asset_id"),
        Index("ix_dns_records_flow_id", "flow_id"),
        Index("ix_dns_records_probe_created_at", "created_at", postgresql_where=text("probe_id IS NOT NULL")),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    flow_id: Mapped[int | None] = mapped_column(
        ForeignKey("flows.id", ondelete="SET NULL"), nullable=True
    )
    probe_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    query_time: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    src_ip: Mapped[str] = mapped_column(String(64), nullable=False)
    src_port: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    dst_ip: Mapped[str] = mapped_column(String(64), nullable=False)
    dst_port: Mapped[int] = mapped_column(Integer, default=53, nullable=False)
    transaction_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    query_name: Mapped[str] = mapped_column(String(255), nullable=False)
    query_type: Mapped[str] = mapped_column(String(16), default="A", nullable=False)
    query_class: Mapped[str] = mapped_column(String(16), default="IN", nullable=False)
    response_code: Mapped[str | None] = mapped_column(String(16), nullable=True)
    answers: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    ttl: Mapped[int | None] = mapped_column(Integer, nullable=True)
    response_size: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    latency_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    asset_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    threat_flags: Mapped[list] = mapped_column(JSON, default=list, nullable=False)


class TlsSession(CreatedAtMixin, Base):
    __tablename__ = "tls_sessions"
    __table_args__ = (
        Index("ix_tls_sessions_sni", "sni"),
        Index("ix_tls_sessions_ja3", "ja3"),
        Index("ix_tls_sessions_ja4", "ja4"),
        Index("ix_tls_sessions_src_ip", "src_ip"),
        Index("ix_tls_sessions_dst_ip", "dst_ip"),
        Index("ix_tls_sessions_flow_id", "flow_id"),
        Index("ix_tls_sessions_asset_id", "asset_id"),
        Index("ix_tls_sessions_handshake_time_id", "handshake_time", "id"),
        Index("ix_tls_sessions_probe_created_at", "created_at", postgresql_where=text("probe_id IS NOT NULL")),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    flow_id: Mapped[int | None] = mapped_column(
        ForeignKey("flows.id", ondelete="SET NULL"), nullable=True
    )
    probe_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    src_ip: Mapped[str] = mapped_column(String(64), nullable=False)
    src_port: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    dst_ip: Mapped[str] = mapped_column(String(64), nullable=False)
    dst_port: Mapped[int] = mapped_column(Integer, default=443, nullable=False)
    sni: Mapped[str | None] = mapped_column(String(255), nullable=True)
    tls_version: Mapped[str | None] = mapped_column(String(32), nullable=True)
    cipher_suite: Mapped[str | None] = mapped_column(String(128), nullable=True)
    ja3: Mapped[str | None] = mapped_column(String(64), nullable=True)
    ja3s: Mapped[str | None] = mapped_column(String(64), nullable=True)
    ja4: Mapped[str | None] = mapped_column(String(64), nullable=True)
    ja4s: Mapped[str | None] = mapped_column(String(64), nullable=True)
    alpn: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    cert_subject: Mapped[str | None] = mapped_column(String(512), nullable=True)
    cert_issuer: Mapped[str | None] = mapped_column(String(512), nullable=True)
    cert_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    cert_serial: Mapped[str | None] = mapped_column(String(128), nullable=True)
    cert_not_before: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    cert_not_after: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    cert_is_self_signed: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    cert_is_expired: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    handshake_time: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    client_bytes: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    server_bytes: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    packet_length_stats: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    timing_stats: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    asset_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    risk_flags: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    decrypt_status: Mapped[str] = mapped_column(String(32), default="not_attempted", nullable=False)
    decrypted_protocol: Mapped[str | None] = mapped_column(String(16), nullable=True)
    decrypt_error: Mapped[str | None] = mapped_column(String(128), nullable=True)


class TlsSessionKey(TimestampMixin, Base):
    """Imported NSS key-log entries for passive TLS decryption.

    The traffic secret is always stored encrypted (app.core.crypto.encrypt_secret);
    it is never returned by any API and never written to logs.
    """

    __tablename__ = "tls_session_keys"
    __table_args__ = (
        UniqueConstraint("label", "client_random", name="uq_tls_session_keys_label_client_random"),
        Index("ix_tls_session_keys_client_random", "client_random"),
        Index("ix_tls_session_keys_label", "label"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    label: Mapped[str] = mapped_column(String(64), nullable=False)
    client_random: Mapped[str] = mapped_column(String(64), nullable=False)
    secret_encrypted: Mapped[str] = mapped_column(Text, nullable=False)
    source: Mapped[str | None] = mapped_column(String(255), nullable=True)
    created_by: Mapped[int | None] = mapped_column(Integer, nullable=True)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class RecoveredFile(CreatedAtMixin, Base):
    """File reconstructed from traffic. Stored quarantined; never executed."""

    __tablename__ = "recovered_files"
    __table_args__ = (
        Index("ix_recovered_files_sha256", "sha256"),
        Index("ix_recovered_files_flow_id", "flow_id"),
        Index("ix_recovered_files_av_verdict", "av_verdict"),
        Index("ix_recovered_files_created_at", "created_at"),
        Index("ix_recovered_files_first_seen", "first_seen"),
        Index("ix_recovered_files_first_seen_id", "first_seen", "id"),
        # t21: probe-ingested recovered-file counts in distributed /stats.
        Index("ix_recovered_files_probe_created_at", "created_at", postgresql_where=text("probe_id IS NOT NULL")),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    flow_id: Mapped[int | None] = mapped_column(
        ForeignKey("flows.id", ondelete="SET NULL"), nullable=True
    )
    probe_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    storage_path: Mapped[str] = mapped_column(String(1024), nullable=False)
    size_bytes: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    md5: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    sha1: Mapped[str | None] = mapped_column(String(40), nullable=True)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    mime_type: Mapped[str | None] = mapped_column(String(128), nullable=True)
    file_type: Mapped[str | None] = mapped_column(String(64), nullable=True)
    extension: Mapped[str | None] = mapped_column(String(32), nullable=True)
    source_protocol: Mapped[str] = mapped_column(String(16), default="HTTP", nullable=False)
    # download | upload | attachment | unknown
    direction: Mapped[str] = mapped_column(String(16), default="download", nullable=False)
    source_url: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    source_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    dest_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    quarantined: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    # clean | malicious | suspicious | unknown
    av_verdict: Mapped[str] = mapped_column(String(16), default="unknown", nullable=False)
    av_signature: Mapped[str | None] = mapped_column(String(255), nullable=True)
    malware_family: Mapped[str | None] = mapped_column(String(128), nullable=True)
    first_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
