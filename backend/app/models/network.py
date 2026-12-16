"""Network interface and static route configuration records."""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import Boolean, DateTime, Index, Integer, JSON, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from .base import Base, CreatedAtMixin, TimestampMixin, utcnow


class NetworkInterface(TimestampMixin, Base):
    __tablename__ = "network_interfaces"
    __table_args__ = (Index("ix_network_interfaces_role", "role"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    role: Mapped[str] = mapped_column(String(16), default="unused", nullable=False)
    alias: Mapped[str | None] = mapped_column(String(128), nullable=True)
    mac: Mapped[str | None] = mapped_column(String(32), nullable=True)
    is_up: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    speed_mbps: Mapped[int | None] = mapped_column(Integer, nullable=True)
    mtu: Mapped[int | None] = mapped_column(Integer, nullable=True)
    mode: Mapped[str] = mapped_column(String(8), default="static", nullable=False)
    ipv4_address: Mapped[str | None] = mapped_column(String(64), nullable=True)
    prefix_len: Mapped[int | None] = mapped_column(Integer, nullable=True)
    gateway: Mapped[str | None] = mapped_column(String(64), nullable=True)
    dns_servers: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    is_management: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    capture_enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    promiscuous: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    last_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class StaticRoute(CreatedAtMixin, Base):
    __tablename__ = "static_routes"
    __table_args__ = (Index("ix_static_routes_destination", "destination"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    destination: Mapped[str] = mapped_column(String(64), nullable=False)
    prefix_len: Mapped[int] = mapped_column(Integer, nullable=False)
    gateway: Mapped[str] = mapped_column(String(64), nullable=False)
    interface: Mapped[str | None] = mapped_column(String(64), nullable=True)
    metric: Mapped[int] = mapped_column(Integer, default=100, nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_by: Mapped[int | None] = mapped_column(Integer, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
