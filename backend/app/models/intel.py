"""Threat intelligence providers, IOC library, cache and sandbox submissions."""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Index, Integer, JSON, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from .base import Base, CreatedAtMixin, TimestampMixin, utcnow


class Ioc(TimestampMixin, Base):
    __tablename__ = "iocs"
    __table_args__ = (
        Index("ix_iocs_type_value", "ioc_type", "normalized_value", unique=True),
        Index("ix_iocs_ioc_type", "ioc_type"),
        Index("ix_iocs_is_active", "is_active"),
        Index("ix_iocs_last_hit_at", "last_hit_at"),
        Index("ix_iocs_updated_at", "updated_at"),
        Index("ix_iocs_last_seen_id", "last_seen", "id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ioc_type: Mapped[str] = mapped_column(String(16), nullable=False)
    value: Mapped[str] = mapped_column(String(2048), nullable=False)
    normalized_value: Mapped[str] = mapped_column(String(2048), nullable=False)
    threat_type: Mapped[str | None] = mapped_column(String(64), nullable=True)
    threat_level: Mapped[str] = mapped_column(String(16), default="medium", nullable=False)
    confidence: Mapped[float] = mapped_column(Float, default=0.7, nullable=False)
    # manual | threatbook | otx | urlhaus | abuse_ch | import | demo
    source: Mapped[str] = mapped_column(String(32), default="manual", nullable=False)
    source_ref: Mapped[str | None] = mapped_column(String(512), nullable=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    tags: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    tlp: Mapped[str] = mapped_column(String(16), default="amber", nullable=False)
    first_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    hit_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    last_hit_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_by: Mapped[int | None] = mapped_column(Integer, nullable=True)


class IntelProvider(TimestampMixin, Base):
    """Configuration of an external threat-intel source (ThreatBook, OTX, URLhaus...)."""

    __tablename__ = "intel_providers"
    __table_args__ = (Index("ix_intel_providers_enabled", "enabled"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    provider: Mapped[str] = mapped_column(String(32), nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    api_key: Mapped[str | None] = mapped_column(String(512), nullable=True)
    base_url: Mapped[str | None] = mapped_column(String(512), nullable=True)
    timeout_seconds: Mapped[float] = mapped_column(Float, default=8.0, nullable=False)
    rate_limit_per_minute: Mapped[int] = mapped_column(Integer, default=30, nullable=False)
    cache_ttl_seconds: Mapped[int] = mapped_column(Integer, default=3600, nullable=False)
    config: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    last_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_status: Mapped[str | None] = mapped_column(String(16), nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)


class IntelCache(Base):
    """Cached provider answers; works when the network is unavailable."""

    __tablename__ = "intel_cache"
    __table_args__ = (
        Index("ix_intel_cache_lookup", "provider", "indicator_type", "indicator", unique=True),
        Index("ix_intel_cache_expires_at", "expires_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    provider: Mapped[str] = mapped_column(String(32), nullable=False)
    indicator: Mapped[str] = mapped_column(String(2048), nullable=False)
    indicator_type: Mapped[str] = mapped_column(String(16), nullable=False)
    verdict: Mapped[str] = mapped_column(String(16), default="unknown", nullable=False)
    score: Mapped[float | None] = mapped_column(Float, nullable=True)
    raw: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    fetched_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class IntelQuery(CreatedAtMixin, Base):
    __tablename__ = "intel_queries"
    __table_args__ = (
        Index("ix_intel_queries_indicator", "indicator"),
        Index("ix_intel_queries_created_at", "created_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    provider: Mapped[str] = mapped_column(String(32), nullable=False)
    indicator: Mapped[str] = mapped_column(String(2048), nullable=False)
    indicator_type: Mapped[str] = mapped_column(String(16), nullable=False)
    user_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # success | cached | empty | failed | degraded
    status: Mapped[str] = mapped_column(String(16), default="success", nullable=False)
    request_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    duration_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class SandboxSubmission(Base):
    """Static/remote sandbox analysis result. Files are NEVER executed locally."""

    __tablename__ = "sandbox_submissions"
    __table_args__ = (
        Index("ix_sandbox_sha256", "sha256"),
        Index("ix_sandbox_status", "status"),
        Index("ix_sandbox_created_at", "created_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    submission_uid: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    file_id: Mapped[int | None] = mapped_column(
        ForeignKey("recovered_files.id", ondelete="SET NULL"), nullable=True
    )
    filename: Mapped[str | None] = mapped_column(String(255), nullable=True)
    sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    md5: Mapped[str | None] = mapped_column(String(32), nullable=True)
    file_size: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    # queued | analyzing | completed | failed
    status: Mapped[str] = mapped_column(String(16), default="queued", nullable=False)
    # malicious | suspicious | clean | unknown
    verdict: Mapped[str] = mapped_column(String(16), default="unknown", nullable=False)
    score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    threat_family: Mapped[str | None] = mapped_column(String(128), nullable=True)
    # local_static | remote_api | simulated
    engine: Mapped[str] = mapped_column(String(24), default="local_static", nullable=False)
    is_simulated: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    report: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    timeline: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    network_indicators: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    submitted_by: Mapped[int | None] = mapped_column(Integer, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class IocSource(TimestampMixin, Base):
    """Subscription feed of public IOC lists (bulk sync, unlike per-indicator IntelProvider)."""

    __tablename__ = "ioc_sources"
    __table_args__ = (
        Index("ix_ioc_sources_enabled", "enabled"),
        Index("ix_ioc_sources_kind", "kind"),
        Index("ix_ioc_sources_next_due_at", "next_due_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    builtin_key: Mapped[str | None] = mapped_column(String(64), unique=True, nullable=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    # builtin | custom
    kind: Mapped[str] = mapped_column(String(16), default="custom", nullable=False)
    url: Mapped[str] = mapped_column(String(1024), nullable=False)
    # lines | hosts | ips | domains | urls
    format: Mapped[str] = mapped_column(String(32), default="lines", nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    auto_sync: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    interval_minutes: Mapped[int] = mapped_column(Integer, default=360, nullable=False)
    threat_type: Mapped[str | None] = mapped_column(String(64), nullable=True)
    threat_level: Mapped[str] = mapped_column(String(16), default="malicious", nullable=False)
    confidence: Mapped[float] = mapped_column(Float, default=80.0, nullable=False)
    tlp: Mapped[str] = mapped_column(String(16), default="amber", nullable=False)
    tags: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    homepage: Mapped[str | None] = mapped_column(String(512), nullable=True)
    license: Mapped[str | None] = mapped_column(String(128), nullable=True)
    attribution: Mapped[str | None] = mapped_column(String(512), nullable=True)
    parser_config: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    last_sync_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # never | success | failed
    last_sync_status: Mapped[str] = mapped_column(String(16), default="never", nullable=False)
    last_sync_counts: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    last_http_status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    last_duration_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    next_due_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    etag: Mapped[str | None] = mapped_column(String(256), nullable=True)
    last_modified: Mapped[str | None] = mapped_column(String(256), nullable=True)
    created_by: Mapped[int | None] = mapped_column(Integer, nullable=True)
