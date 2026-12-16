"""Request schemas for the AI domain (validation is performed in services)."""
from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict


class _In(BaseModel):
    model_config = ConfigDict(extra="ignore")


class ProviderIn(_In):
    name: Any = None
    provider_type: Any = None
    base_url: Any = None
    model: Any = None
    api_key: Any = None
    enabled: Any = None
    is_default: Any = None
    temperature: Any = None
    max_tokens: Any = None
    timeout_seconds: Any = None
    max_retries: Any = None
    rate_limit_per_minute: Any = None
    privacy_mode: Any = None
    system_prompt: Any = None
    config: Any = None


class ConversationCreateIn(_In):
    title: Any = None
    kind: Any = None
    context_type: Any = None
    context_id: Any = None
    provider: Any = None
    meta: Any = None


class ConversationUpdateIn(_In):
    title: Any = None
    is_archived: Any = None


class MessageCreateIn(_In):
    content: Any = None
    stream: Any = None


class InsightCreateIn(_In):
    kind: Any = None
    ref_type: Any = None
    ref_id: Any = None
    force: Any = None


class ReportCreateIn(_In):
    report_type: Any = None
    title: Any = None
    format: Any = None
    ref_type: Any = None
    ref_id: Any = None
    period_start: Any = None
    period_end: Any = None
    prompt: Any = None
