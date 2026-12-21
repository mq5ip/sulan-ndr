"""Log sources and normalized log entries."""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import Boolean, DateTime, ForeignKey, Index, Integer, JSON, String, Text, text
from sqlalchemy.orm import Mapped, mapped_column

from .base import Base, TimestampMixin, utcnow


class LogSource(TimestampMixin, Base):
    __tablename__ = "log_sources"
    __table_args__ = (
        Index("ix_log_sources_enabled", "enabled"),
        Index("ix_log_sources_source_type", "source_type"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    # syslog_udp | syslog_tcp | http | file | demo
    source_type: Mapped[str] = mapped_column(String(16), default="syslog_udp", nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    bind_host: Mapped[str] = mapped_column(String(64), default="0.0.0.0", nullable=False)
    port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # auto | rfc3164 | rfc5424 | cef | leef | json | kv
    format: Mapped[str] = mapped_column(String(16), default="auto", nullable=False)
    file_path: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    config: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    # running | stopped | error
    status: Mapped[str] = mapped_column(String(16), default="stopped", nullable=False)
    last_received_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    received_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    parsed_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    parse_failed_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)


class LogEntry(Base):
    __tablename__ = "log_entries"
    __table_args__ = (
        Index("ix_log_entries_event_time", "event_time"),
        Index("ix_log_entries_source_id", "source_id"),
        Index("ix_log_entries_src_ip", "src_ip"),
        Index("ix_log_entries_dst_ip", "dst_ip"),
        Index("ix_log_entries_severity", "severity"),
        Index("ix_log_entries_event_time_source", "event_time", "source_id"),
        Index("ix_log_entries_parse_status", "parse_status"),
        Index("ix_log_entries_src_asset_id", "src_asset_id"),
        Index("ix_log_entries_dst_asset_id", "dst_asset_id"),
        Index("ix_log_entries_event_time_id", "event_time", "id"),
        Index(
            "ix_log_entries_probe_created_at",
            "created_at",
            postgresql_where=text("source_name LIKE 'probe:%'"),
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    source_id: Mapped[int | None] = mapped_column(
        ForeignKey("log_sources.id", ondelete="SET NULL"), nullable=True
    )
    source_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    event_time: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    host: Mapped[str | None] = mapped_column(String(255), nullable=True)
    device: Mapped[str | None] = mapped_column(String(128), nullable=True)
    vendor: Mapped[str | None] = mapped_column(String(128), nullable=True)
    product: Mapped[str | None] = mapped_column(String(128), nullable=True)
    facility: Mapped[str | None] = mapped_column(String(32), nullable=True)
    # info | low | medium | high | critical
    severity: Mapped[str] = mapped_column(String(16), default="info", nullable=False)
    level_raw: Mapped[str | None] = mapped_column(String(32), nullable=True)
    src_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    dst_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    src_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    dst_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    src_asset_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    dst_asset_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    user_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    action: Mapped[str | None] = mapped_column(String(128), nullable=True)
    # log_type: auth | firewall | ids | web | system | app | ...
    log_type: Mapped[str | None] = mapped_column(String(32), nullable=True)
    message: Mapped[str | None] = mapped_column(Text, nullable=True)
    raw: Mapped[str | None] = mapped_column(Text, nullable=True)
    # parsed | failed
    parse_status: Mapped[str] = mapped_column(String(16), default="parsed", nullable=False)
    parse_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    format: Mapped[str | None] = mapped_column(String(16), nullable=True)
    fields: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
