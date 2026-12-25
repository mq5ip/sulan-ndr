"""Notification channels, routing, delivery log and broadcast queue."""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Index, Integer, JSON, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from .base import Base, CreatedAtMixin, TimestampMixin, utcnow


class NotificationChannel(TimestampMixin, Base):
    __tablename__ = "notification_channels"
    __table_args__ = (Index("ix_notification_channels_type", "type"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    # wecom | feishu | dingtalk | webhook | email
    type: Mapped[str] = mapped_column(String(16), nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    # wecom/feishu/dingtalk: webhook_url, secret, keyword
    # webhook: url, method, headers, secret, signature_header
    # email: smtp_host, smtp_port, username, password, from_addr, to_addrs, use_tls
    config: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    events: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    min_severity: Mapped[str] = mapped_column(String(16), default="medium", nullable=False)
    timeout_seconds: Mapped[float] = mapped_column(default=5.0, nullable=False)
    last_test_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_test_status: Mapped[str | None] = mapped_column(String(16), nullable=True)
    last_test_message: Mapped[str | None] = mapped_column(Text, nullable=True)


class NotificationRoute(TimestampMixin, Base):
    __tablename__ = "notification_routes"
    __table_args__ = (
        Index("ix_notification_routes_channel_id", "channel_id"),
        Index("ix_notification_routes_enabled", "enabled"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    channel_id: Mapped[int] = mapped_column(
        ForeignKey("notification_channels.id", ondelete="CASCADE"), nullable=False
    )
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    priority: Mapped[int] = mapped_column(Integer, default=100, nullable=False)
    # {severities: [...], event_types: ["alert","incident","broadcast","response"], sources: [...], alert_types: [...]}
    match: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    # {"start": "22:00", "end": "07:00", "timezone": "Asia/Shanghai"}
    quiet_hours: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    rate_limit_per_minute: Mapped[int] = mapped_column(Integer, default=30, nullable=False)
    dedup_window_seconds: Mapped[int] = mapped_column(Integer, default=300, nullable=False)
    template: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_by: Mapped[int | None] = mapped_column(Integer, nullable=True)


class NotificationDelivery(TimestampMixin, Base):
    __tablename__ = "notification_deliveries"
    __table_args__ = (
        Index("ix_notification_deliveries_created_at", "created_at"),
        Index("ix_notification_deliveries_status", "status"),
        Index("ix_notification_deliveries_channel_id", "channel_id"),
        Index("ix_notification_deliveries_ref", "ref_type", "ref_id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    channel_id: Mapped[int] = mapped_column(
        ForeignKey("notification_channels.id", ondelete="CASCADE"), nullable=False
    )
    route_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # alert | incident | broadcast | response | test | manual
    event_type: Mapped[str] = mapped_column(String(16), nullable=False)
    ref_type: Mapped[str | None] = mapped_column(String(32), nullable=True)
    ref_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    title: Mapped[str | None] = mapped_column(String(255), nullable=True)
    payload: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    # pending | sent | failed | suppressed | retrying
    status: Mapped[str] = mapped_column(String(16), default="pending", nullable=False)
    attempts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    response_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    response_body: Mapped[str | None] = mapped_column(Text, nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    next_retry_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    sent_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)


class Broadcast(CreatedAtMixin, Base):
    """Spoken/announced alert queue consumed by the big screen (browser TTS)."""

    __tablename__ = "broadcasts"
    __table_args__ = (
        Index("ix_broadcasts_created_at", "created_at"),
        Index("ix_broadcasts_status", "status"),
        # Queue reads filter status IN (...) AND expires_at/scheduled_at; the
        # composite index keeps the 4-15s polling cheap when stale pending
        # rows exist (the on-read expiry drains them, this bounds the scan).
        Index("ix_broadcasts_status_expires", "status", "expires_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    broadcast_uid: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    # alert | incident | system | manual
    broadcast_type: Mapped[str] = mapped_column(String(16), default="manual", nullable=False)
    text: Mapped[str] = mapped_column(Text, nullable=False)
    tts_text: Mapped[str | None] = mapped_column(Text, nullable=True)
    priority: Mapped[str] = mapped_column(String(16), default="normal", nullable=False)
    # tts | text | chime
    mode: Mapped[str] = mapped_column(String(8), default="tts", nullable=False)
    # pending | queued | spoken | suppressed | expired
    status: Mapped[str] = mapped_column(String(16), default="pending", nullable=False)
    suppressed_reason: Mapped[str | None] = mapped_column(String(64), nullable=True)
    ref_type: Mapped[str | None] = mapped_column(String(32), nullable=True)
    ref_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    template: Mapped[str | None] = mapped_column(String(64), nullable=True)
    source: Mapped[str] = mapped_column(String(32), default="manual", nullable=False)
    # t31: the API accepts fractional spoken durations (e.g. 7.5s).
    duration_seconds: Mapped[float | None] = mapped_column(Float, nullable=True)
    scheduled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    spoken_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_by: Mapped[int | None] = mapped_column(Integer, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
