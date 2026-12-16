"""Response actions, firewall devices, policies and execution logs."""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Index, Integer, JSON, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from .base import Base, CreatedAtMixin, TimestampMixin, utcnow


class FirewallDevice(TimestampMixin, Base):
    __tablename__ = "firewall_devices"
    __table_args__ = (
        Index("ix_firewall_devices_vendor", "vendor"),
        Index("ix_firewall_devices_enabled", "enabled"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    vendor: Mapped[str] = mapped_column(String(32), default="generic", nullable=False)
    model: Mapped[str | None] = mapped_column(String(128), nullable=True)
    # rest | webhook | ssh_cli | command_template | mock
    adapter_type: Mapped[str] = mapped_column(String(24), default="mock", nullable=False)
    # simulated | live ; default simulated; live must be chosen explicitly
    mode: Mapped[str] = mapped_column(String(16), default="simulated", nullable=False)
    is_simulated: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    base_url: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    host: Mapped[str | None] = mapped_column(String(255), nullable=True)
    port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    username: Mapped[str | None] = mapped_column(String(128), nullable=True)
    password: Mapped[str | None] = mapped_column(String(512), nullable=True)
    api_key: Mapped[str | None] = mapped_column(String(512), nullable=True)
    verify_tls: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    timeout_seconds: Mapped[float] = mapped_column(Float, default=10.0, nullable=False)
    # vendor-specific mapping: {"block_ip": {"method": "POST", "path": "/api/..."}}
    field_mapping: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    command_templates: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    device_group: Mapped[str | None] = mapped_column(String(64), nullable=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    last_test_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_test_status: Mapped[str | None] = mapped_column(String(16), nullable=True)
    last_test_message: Mapped[str | None] = mapped_column(Text, nullable=True)


class ResponsePolicy(TimestampMixin, Base):
    __tablename__ = "response_policies"
    __table_args__ = (Index("ix_response_policies_enabled", "enabled"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    # approval | auto | dry_run
    mode: Mapped[str] = mapped_column(String(16), default="approval", nullable=False)
    # {severities: [...], alert_types: [...], min_confidence: 0.0, asset_importance: [...], sources: [...]}
    conditions: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    action_type: Mapped[str] = mapped_column(String(24), nullable=False)
    device_id: Mapped[int | None] = mapped_column(
        ForeignKey("firewall_devices.id", ondelete="SET NULL"), nullable=True
    )
    dry_run: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    priority: Mapped[int] = mapped_column(Integer, default=100, nullable=False)
    created_by: Mapped[int | None] = mapped_column(Integer, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)


class ResponseAction(TimestampMixin, Base):
    __tablename__ = "response_actions"
    __table_args__ = (
        Index("ix_response_actions_status", "status"),
        Index("ix_response_actions_action_type", "action_type"),
        Index("ix_response_actions_target_value", "target_value"),
        Index("ix_response_actions_created_at", "created_at"),
        Index("ix_response_actions_incident_id", "incident_id"),
        Index("ix_response_actions_firewall_device_id", "firewall_device_id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    action_uid: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    action_type: Mapped[str] = mapped_column(String(24), nullable=False)
    # ip | domain | url | session | host | asset
    target_type: Mapped[str] = mapped_column(String(16), default="ip", nullable=False)
    target_value: Mapped[str] = mapped_column(String(1024), nullable=False)
    target_asset_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    firewall_device_id: Mapped[int | None] = mapped_column(
        ForeignKey("firewall_devices.id", ondelete="SET NULL"), nullable=True
    )
    incident_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    alert_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    policy_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # pending_approval | pending | running | success | failed | rolled_back | cancelled | rejected
    status: Mapped[str] = mapped_column(String(20), default="pending", nullable=False)
    # not_required | pending | approved | rejected
    approval_status: Mapped[str] = mapped_column(String(16), default="not_required", nullable=False)
    is_simulated: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    dry_run: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    parameters: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    result: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    retry_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    max_retries: Mapped[int] = mapped_column(Integer, default=3, nullable=False)
    rollback_of_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    requested_by: Mapped[int | None] = mapped_column(Integer, nullable=True)
    requested_by_name: Mapped[str | None] = mapped_column(String(64), nullable=True)
    approved_by: Mapped[int | None] = mapped_column(Integer, nullable=True)
    approved_by_name: Mapped[str | None] = mapped_column(String(64), nullable=True)
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class ResponseActionLog(CreatedAtMixin, Base):
    """One execution attempt against a firewall adapter."""

    __tablename__ = "response_action_logs"
    __table_args__ = (Index("ix_response_action_logs_action_id", "action_id"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    action_id: Mapped[int] = mapped_column(
        ForeignKey("response_actions.id", ondelete="CASCADE"), nullable=False
    )
    attempt: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    # success | failed | simulated | skipped
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    is_simulated: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    request: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    response: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    duration_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
