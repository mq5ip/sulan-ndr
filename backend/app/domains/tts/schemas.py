"""Request models for the TTS configuration domain (unknown fields are rejected)."""
from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict


class _In(BaseModel):
    model_config = ConfigDict(extra="forbid")


class TtsConfigIn(_In):
    provider: Any = None
    base_url: Any = None
    api_key: Any = None
    clear_api_key: Any = None
    model: Any = None
    voice: Any = None
    speed: Any = None
    audio_format: Any = None
    timeout_seconds: Any = None
    extra_params: Any = None
    fallback_policy: Any = None


class TtsSynthesizeIn(_In):
    text: Any = None
    voice: Any = None
    speed: Any = None


class TtsTestIn(_In):
    text: Any = None
    voice: Any = None
    speed: Any = None
