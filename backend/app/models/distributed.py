"""Distributed probe nodes, enrollment, config, commands and ingest batches."""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Index, Integer, JSON, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from .base import Base, CreatedAtMixin, TimestampMixin, utcnow


class ProbeNode(TimestampMixin, Base):
    """A remote capture probe. The string node_id is chosen by the center at enrollment."""

    __tablename__ = "probe_nodes"
    __table_args__ = (
        Index("ix_probe_nodes_status", "status"),
        Index("ix_probe_nodes_group_name", "group_name"),
        Index("ix_probe_nodes_last_heartbeat_at", "last_heartbeat_at"),
    )

    node_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    group_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    # online | offline | degraded | disabled
    status: Mapped[str] = mapped_column(String(16), default="offline", nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    # hash of the per-node secret issued at enrollment (never returned)
    secret_hash: Mapped[str] = mapped_column(String(128), nullable=False)
    version: Mapped[str | None] = mapped_column(String(32), nullable=True)
    platform: Mapped[str | None] = mapped_column(String(64), nullable=True)
    hostname: Mapped[str | None] = mapped_column(String(128), nullable=True)
    ip_address: Mapped[str | None] = mapped_column(String(64), nullable=True)
    capture_interface: Mapped[str | None] = mapped_column(String(64), nullable=True)
    bpf_filter: Mapped[str | None] = mapped_column(String(512), nullable=True)
    sampling_rate: Mapped[float] = mapped_column(Float, default=1.0, nullable=False)
    center_url: Mapped[str | None] = mapped_column(String(512), nullable=True)
    config: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    config_version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    last_heartbeat_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    registered_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    backlog_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    backlog_bytes: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    dropped_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    sent_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    cpu_usage: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    memory_usage: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    disk_usage: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    capture_packets: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    capture_bytes: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    clock_offset_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    tags: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    is_demo: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)


class ProbeEnrollmentToken(CreatedAtMixin, Base):
    __tablename__ = "probe_enrollment_tokens"
    __table_args__ = (Index("ix_probe_enrollment_tokens_active", "revoked_at"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    token_prefix: Mapped[str] = mapped_column(String(24), unique=True, index=True, nullable=False)
    token_hash: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    description: Mapped[str | None] = mapped_column(String(255), nullable=True)
    group_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    max_uses: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    used_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_by: Mapped[int | None] = mapped_column(Integer, nullable=True)


class ProbeCommand(CreatedAtMixin, Base):
    __tablename__ = "probe_commands"
    __table_args__ = (
        Index("ix_probe_commands_node_status", "node_id", "status"),
        Index("ix_probe_commands_status", "status"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    node_id: Mapped[str] = mapped_column(
        ForeignKey("probe_nodes.node_id", ondelete="CASCADE"), nullable=False
    )
    # reload_config | restart_capture | start_capture | stop_capture | sync_now | upgrade | ping
    command: Mapped[str] = mapped_column(String(32), nullable=False)
    payload: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    # pending | delivered | acknowledged | success | failed | expired | cancelled
    status: Mapped[str] = mapped_column(String(16), default="pending", nullable=False)
    issued_by: Mapped[int | None] = mapped_column(Integer, nullable=True)
    issued_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    delivered_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    acked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    result: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class IngestBatch(CreatedAtMixin, Base):
    """Idempotent upload batch from a probe. batch_id is globally unique (UUID)."""

    __tablename__ = "ingest_batches"
    __table_args__ = (
        Index("ix_ingest_batches_node_id", "node_id"),
        Index("ix_ingest_batches_data_type", "data_type"),
        Index("ix_ingest_batches_status", "status"),
        Index("ix_ingest_batches_node_type", "node_id", "data_type"),
        Index("ix_ingest_batches_received_at", "received_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    batch_id: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    node_id: Mapped[str] = mapped_column(
        ForeignKey("probe_nodes.node_id", ondelete="CASCADE"), nullable=False
    )
    # flows | dns | tls | files | alerts | logs | pcap_manifest
    data_type: Mapped[str] = mapped_column(String(16), nullable=False)
    record_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    byte_size: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    checksum_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    # received | processing | applied | duplicate | partial | failed
    status: Mapped[str] = mapped_column(String(16), default="received", nullable=False)
    applied_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    duplicate_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    failed_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    seq_start: Mapped[int | None] = mapped_column(Integer, nullable=True)
    seq_end: Mapped[int | None] = mapped_column(Integer, nullable=True)
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    processed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class ProbeSyncState(TimestampMixin, Base):
    """Per-node, per-data-type cursor used to resume interrupted syncs."""

    __tablename__ = "probe_sync_states"
    __table_args__ = (
        Index("ix_probe_sync_states_node", "node_id", "data_type", unique=True),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    node_id: Mapped[str] = mapped_column(
        ForeignKey("probe_nodes.node_id", ondelete="CASCADE"), nullable=False
    )
    data_type: Mapped[str] = mapped_column(String(16), nullable=False)
    last_seq: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    last_batch_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    last_sync_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
