"""Incidents, correlation rules, comments, timeline and attack chains."""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Index, Integer, JSON, String, Text, text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .base import Base, CreatedAtMixin, TimestampMixin, utcnow


class Incident(TimestampMixin, Base):
    __tablename__ = "incidents"
    __table_args__ = (
        Index("ix_incidents_status", "status"),
        Index("ix_incidents_severity", "severity"),
        Index("ix_incidents_created_at", "created_at"),
        Index("ix_incidents_last_seen", "last_seen"),
        Index("ix_incidents_assignee_id", "assignee_id"),
        # perf indexes (t3): window filters, cache stamp, ordered pagination
        Index("ix_incidents_updated_at", "updated_at"),
        Index("ix_incidents_first_seen", "first_seen"),
        Index("ix_incidents_last_seen_id", "last_seen", "id"),
        # Correlation merge/gate lookups filter open incidents by the JSON
        # group_key; the partial expression index avoids scanning every open
        # incident on a busy host (tens of thousands of auto-created rows).
        Index(
            "ix_incidents_open_group_key",
            text("(extra->>'group_key')"),
            postgresql_where=text("status IN ('open', 'investigating')"),
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    incident_uid: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    severity: Mapped[str] = mapped_column(String(16), default="medium", nullable=False)
    # open | investigating | contained | resolved | closed
    status: Mapped[str] = mapped_column(String(20), default="open", nullable=False)
    priority: Mapped[str] = mapped_column(String(16), default="medium", nullable=False)
    risk_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    confidence: Mapped[float] = mapped_column(Float, default=0.5, nullable=False)
    attack_type: Mapped[str | None] = mapped_column(String(64), nullable=True)
    attack_stage: Mapped[str | None] = mapped_column(String(32), nullable=True)
    kill_chain_phases: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    mitre_tactics: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    src_ip: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    dst_ip: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    affected_asset_ids: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    alert_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    assignee_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_by: Mapped[int | None] = mapped_column(Integer, nullable=True)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    tags: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    extra: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    alerts = relationship("Alert", back_populates="incident", foreign_keys="Alert.incident_id")
    comments = relationship(
        "IncidentComment", back_populates="incident", cascade="all, delete-orphan"
    )
    timeline = relationship(
        "IncidentTimeline", back_populates="incident", cascade="all, delete-orphan"
    )
    attack_chains = relationship(
        "AttackChain", back_populates="incident", cascade="all, delete-orphan"
    )


class IncidentComment(CreatedAtMixin, Base):
    __tablename__ = "incident_comments"
    __table_args__ = (Index("ix_incident_comments_incident_id", "incident_id"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    incident_id: Mapped[int] = mapped_column(
        ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False
    )
    user_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    author: Mapped[str | None] = mapped_column(String(64), nullable=True)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    incident = relationship("Incident", back_populates="comments")


class IncidentTimeline(CreatedAtMixin, Base):
    __tablename__ = "incident_timeline"
    __table_args__ = (
        Index("ix_incident_timeline_incident_time", "incident_id", "event_time"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    incident_id: Mapped[int] = mapped_column(
        ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False
    )
    event_time: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    # alert | status_change | comment | action | chain | assignment | note | evidence
    event_type: Mapped[str] = mapped_column(String(24), nullable=False)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    actor: Mapped[str | None] = mapped_column(String(64), nullable=True)
    ref_type: Mapped[str | None] = mapped_column(String(32), nullable=True)
    ref_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    detail: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    incident = relationship("Incident", back_populates="timeline")


class CorrelationRule(TimestampMixin, Base):
    __tablename__ = "correlation_rules"
    __table_args__ = (Index("ix_correlation_rules_enabled", "enabled"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    priority: Mapped[int] = mapped_column(Integer, default=100, nullable=False)
    # conditions: {severities: [...], sources: [...], alert_types: [...], mitre_tactics: [...], min_confidence: 0.0}
    conditions: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    # group_by: ["src_ip"] | ["dst_ip"] | ["asset_id"] | ["rule_category"] ... default ["dst_ip"]
    group_by: Mapped[list] = mapped_column(JSON, default=lambda: ["dst_ip"], nullable=False)
    window_seconds: Mapped[int] = mapped_column(Integer, default=600, nullable=False)
    min_alerts: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    severity: Mapped[str] = mapped_column(String(16), default="high", nullable=False)
    attack_type: Mapped[str | None] = mapped_column(String(64), nullable=True)
    mitre_stages: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    is_builtin: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_by: Mapped[int | None] = mapped_column(Integer, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)


class AttackChain(TimestampMixin, Base):
    __tablename__ = "attack_chains"
    __table_args__ = (
        Index("ix_attack_chains_incident_id", "incident_id"),
        Index("ix_attack_chains_generated_at", "generated_at"),
        Index("ix_attack_chains_updated_at", "updated_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    chain_uid: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    incident_id: Mapped[int] = mapped_column(
        ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False
    )
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    algorithm: Mapped[str] = mapped_column(String(64), default="time_ip_mitre", nullable=False)
    confidence: Mapped[float] = mapped_column(Float, default=0.5, nullable=False)
    # ordered list of phases that actually have evidence, e.g. ["recon", "initial_access"]
    phases: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    generated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    window_start: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    window_end: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    extra: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)

    incident = relationship("Incident", back_populates="attack_chains")
    nodes = relationship("AttackChainNode", back_populates="chain", cascade="all, delete-orphan")
    edges = relationship("AttackChainEdge", back_populates="chain", cascade="all, delete-orphan")


class AttackChainNode(CreatedAtMixin, Base):
    __tablename__ = "attack_chain_nodes"
    __table_args__ = (
        Index("ix_attack_chain_nodes_chain_id", "chain_id"),
        Index("ix_attack_chain_nodes_phase", "phase"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    chain_id: Mapped[int] = mapped_column(
        ForeignKey("attack_chains.id", ondelete="CASCADE"), nullable=False
    )
    node_key: Mapped[str] = mapped_column(String(64), nullable=False)
    # recon | initial_access | execution | persistence | privilege_escalation |
    # lateral_movement | command_and_control | exfiltration | impact | unknown
    phase: Mapped[str] = mapped_column(String(32), default="unknown", nullable=False)
    label: Mapped[str] = mapped_column(String(255), nullable=False)
    # alert | flow | dns | tls | log | asset | file | ioc | action
    kind: Mapped[str] = mapped_column(String(16), default="alert", nullable=False)
    ref_type: Mapped[str | None] = mapped_column(String(32), nullable=True)
    ref_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    timestamp: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    confidence: Mapped[float] = mapped_column(Float, default=0.5, nullable=False)
    is_inferred: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    mitre_tactic: Mapped[str | None] = mapped_column(String(64), nullable=True)
    mitre_technique: Mapped[str | None] = mapped_column(String(64), nullable=True)
    evidence: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    order_index: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    chain = relationship("AttackChain", back_populates="nodes")


class AttackChainEdge(CreatedAtMixin, Base):
    __tablename__ = "attack_chain_edges"
    __table_args__ = (Index("ix_attack_chain_edges_chain_id", "chain_id"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    chain_id: Mapped[int] = mapped_column(
        ForeignKey("attack_chains.id", ondelete="CASCADE"), nullable=False
    )
    src_node_key: Mapped[str] = mapped_column(String(64), nullable=False)
    dst_node_key: Mapped[str] = mapped_column(String(64), nullable=False)
    label: Mapped[str | None] = mapped_column(String(128), nullable=True)
    relation: Mapped[str] = mapped_column(String(32), default="leads_to", nullable=False)
    confidence: Mapped[float] = mapped_column(Float, default=0.5, nullable=False)
    evidence: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    chain = relationship("AttackChain", back_populates="edges")
