"""Request schemas for the notifications and broadcasts domain."""
from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict


class _In(BaseModel):
    model_config = ConfigDict(extra="ignore")


class ChannelCreateIn(_In):
    name: Any = None
    type: Any = None
    enabled: Any = None
    config: Any = None
    events: Any = None
    min_severity: Any = None
    timeout_seconds: Any = None


class ChannelUpdateIn(_In):
    name: Any = None
    type: Any = None
    enabled: Any = None
    config: Any = None
    events: Any = None
    min_severity: Any = None
    timeout_seconds: Any = None


class RouteCreateIn(_In):
    name: Any = None
    channel_id: Any = None
    enabled: Any = None
    priority: Any = None
    match: Any = None
    quiet_hours: Any = None
    rate_limit_per_minute: Any = None
    dedup_window_seconds: Any = None
    template: Any = None


class RouteUpdateIn(_In):
    name: Any = None
    channel_id: Any = None
    enabled: Any = None
    priority: Any = None
    match: Any = None
    quiet_hours: Any = None
    rate_limit_per_minute: Any = None
    dedup_window_seconds: Any = None
    template: Any = None


class BroadcastCreateIn(_In):
    text: Any = None
    tts_text: Any = None
    priority: Any = None
    mode: Any = None
    broadcast_type: Any = None
    ref_type: Any = None
    ref_id: Any = None
    template: Any = None
    source: Any = None
    scheduled_at: Any = None
    expires_at: Any = None


class BroadcastAckIn(_In):
    status: Any = None
    duration_seconds: Any = None
    reason: Any = None


class BroadcastSuppressIn(_In):
    reason: Any = None
