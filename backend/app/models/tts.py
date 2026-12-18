"""Single-row TTS service configuration (credentials are encrypted at rest)."""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import Boolean, DateTime, Float, Integer, JSON, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from .base import Base, TimestampMixin


class TtsConfig(TimestampMixin, Base):
    """Operational TTS settings; the API never serializes the encrypted key."""

    __tablename__ = "tts_config"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, default=1)
    # local | openai_compatible | azure_speech
    provider: Mapped[str] = mapped_column(String(32), default="local", nullable=False)
    base_url: Mapped[str] = mapped_column(String(2048), default="", nullable=False)
    api_key_encrypted: Mapped[str | None] = mapped_column(Text, nullable=True)
    model: Mapped[str] = mapped_column(String(128), default="", nullable=False)
    voice: Mapped[str] = mapped_column(String(128), default="", nullable=False)
    speed: Mapped[float] = mapped_column(Float, default=1.0, nullable=False)
    audio_format: Mapped[str] = mapped_column(String(16), default="mp3", nullable=False)
    timeout_seconds: Mapped[float] = mapped_column(Float, default=10.0, nullable=False)
    extra_params: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    # local (browser speechSynthesis) | text (visible text only)
    fallback_policy: Mapped[str] = mapped_column(String(16), default="local", nullable=False)
    last_test_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_test_ok: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    last_test_status: Mapped[str | None] = mapped_column(String(32), nullable=True)
    last_test_message: Mapped[str | None] = mapped_column(String(512), nullable=True)
    last_test_latency_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    last_probe_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_probe_ok: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    last_probe_status: Mapped[str | None] = mapped_column(String(32), nullable=True)
    last_probe_message: Mapped[str | None] = mapped_column(String(512), nullable=True)
    last_probe_latency_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
