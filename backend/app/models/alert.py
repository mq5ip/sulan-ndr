"""Unified Alert model: one table for every detection engine."""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Index, Integer, JSON, String, Text, text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .base import Base, TimestampMixin, utcnow


class Alert(TimestampMixin, Base):
    __tablename__ = "alerts"
    __table_args__ = (
        Index("ix_alerts_created_at", "created_at"),
        Index("ix_alerts_severity", "severity"),
        Index("ix_alerts_status", "status"),
        Index("ix_alerts_src_ip", "src_ip"),
        Index("ix_alerts_dst_ip", "dst_ip"),
        Index("ix_alerts_incident_id", "incident_id"),
        Index("ix_alerts_asset_id", "asset_id"),
        Index("ix_alerts_dedup_key", "dedup_key"),
        Index("ix_alerts_source", "source"),
        Index("ix_alerts_engine", "engine"),
        Index("ix_alerts_mitre_tactic", "mitre_tactic"),
        Index("ix_alerts_status_created", "status", "created_at"),
        Index("ix_alerts_type", "alert_type"),
        Index("ix_alerts_probe_id", "probe_id"),
        # t21: distributed /stats counts probe-ingested alerts in a rolling
        # 24h created_at window; only those rows belong in this partial index.
        Index("ix_alerts_probe_created_at", "created_at", postgresql_where=text("probe_id IS NOT NULL")),
        # perf indexes (t3): window filters, keyset pagination, cache stamp
        Index("ix_alerts_first_seen", "first_seen"),
        Index("ix_alerts_first_seen_id", "first_seen", "id"),
        Index("ix_alerts_last_seen_id", "last_seen", "id"),
        Index("ix_alerts_updated_at", "updated_at"),
        Index("ix_alerts_status_severity", "status", "severity"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    alert_uid: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    # info | low | medium | high | critical
    severity: Mapped[str] = mapped_column(String(16), default="medium", nullable=False)
    confidence: Mapped[float] = mapped_column(Float, default=0.5, nullable=False)
    # new | acknowledged | investigating | resolved | closed | false_positive
    status: Mapped[str] = mapped_column(String(20), default="new", nullable=False)
    # ids | av | behavior | intel | anomaly | sandbox | correlation | manual
    source: Mapped[str] = mapped_column(String(20), default="ids", nullable=False)
    # signature | av | behavior | ioc | dga | dns_tunnel | icmp_tunnel | tor | tls_anomaly | sandbox_malware | correlation | manual
    engine: Mapped[str] = mapped_column(String(32), default="signature", nullable=False)
    # logical category used by UI filters: sqli | xss | rce | webfile | scan | brute_force | trojan | c2 | exfil | anomaly | ioc | malware | ...
    alert_type: Mapped[str | None] = mapped_column(String(64), nullable=True)
    # t31: IDS rule ids are persisted as text (API.md: str(id)); distributed
    # probes also send opaque string rule ids. PostgreSQL cannot compare an
    # integer column with ILIKE or a VARCHAR parameter, so keep it text.
    rule_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    rule_sid: Mapped[str | None] = mapped_column(String(64), nullable=True)
    av_signature_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    mitre_tactic: Mapped[str | None] = mapped_column(String(64), nullable=True)
    mitre_technique: Mapped[str | None] = mapped_column(String(64), nullable=True)
    kill_chain_phase: Mapped[str | None] = mapped_column(String(32), nullable=True)
    src_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    src_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    dst_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    dst_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    protocol: Mapped[str | None] = mapped_column(String(16), nullable=True)
    app_protocol: Mapped[str | None] = mapped_column(String(32), nullable=True)
    asset_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    incident_id: Mapped[int | None] = mapped_column(
        ForeignKey("incidents.id", ondelete="SET NULL"), nullable=True
    )
    flow_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    dns_record_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    tls_session_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    file_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    pcap_file_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    ioc_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    probe_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    # sha256-style deterministic key used for dedup/merging within a time window
    dedup_key: Mapped[str | None] = mapped_column(String(128), nullable=True)
    hit_count: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    evidence: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    tags: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    false_positive: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    acknowledged_by: Mapped[int | None] = mapped_column(Integer, nullable=True)
    acknowledged_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    resolved_by: Mapped[int | None] = mapped_column(Integer, nullable=True)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    assignee_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    note: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    incident = relationship("Incident", back_populates="alerts", foreign_keys=[incident_id])
