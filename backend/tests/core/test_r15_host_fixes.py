"""r15 host data-plane defaults and capture backpressure helpers."""
from __future__ import annotations

from app.core.events import EventBus
from app.domains.capture import service as capture_service


def test_event_bus_default_batch_is_1024_in_production_release(monkeypatch):
    monkeypatch.setenv("NDR_ENV", "production")
    monkeypatch.setenv("NDR_EDITION", "release")
    monkeypatch.delenv("NDR_EVENT_MAX_BATCH", raising=False)
    bus = EventBus(maxsize=8)
    assert bus.stats()["max_batch"] == 1024
    monkeypatch.setenv("NDR_EVENT_MAX_BATCH", "512")
    assert EventBus(maxsize=8).stats()["max_batch"] == 512


def test_event_bus_default_batch_stays_256_outside_production_release(monkeypatch):
    monkeypatch.setenv("NDR_ENV", "test")
    monkeypatch.setenv("NDR_EDITION", "release")
    monkeypatch.delenv("NDR_EVENT_MAX_BATCH", raising=False)
    assert EventBus(maxsize=8).stats()["max_batch"] == 256
    monkeypatch.setenv("NDR_ENV", "production")
    monkeypatch.setenv("NDR_EDITION", "standard")
    assert EventBus(maxsize=8).stats()["max_batch"] == 256


def test_live_chunk_packets_and_backpressure_defaults_and_clamps(monkeypatch):
    monkeypatch.delenv("NDR_CAPTURE_CHUNK_PACKETS", raising=False)
    monkeypatch.delenv("NDR_CAPTURE_BACKPRESSURE_RATIO", raising=False)
    assert capture_service._live_chunk_packets() == 1000
    assert capture_service._live_backpressure_ratio() == 0.5

    monkeypatch.setenv("NDR_CAPTURE_CHUNK_PACKETS", "1500")
    monkeypatch.setenv("NDR_CAPTURE_BACKPRESSURE_RATIO", "0")
    assert capture_service._live_chunk_packets() == 1500
    assert capture_service._live_backpressure_ratio() == 0.0

    for raw, expected in (("bad", 1000), ("5", 10), ("999999", 100000)):
        monkeypatch.setenv("NDR_CAPTURE_CHUNK_PACKETS", raw)
        assert capture_service._live_chunk_packets() == expected
    for raw, expected in (("nan", 0.5), ("-1", 0.0), ("2", 0.95), ("0.25", 0.25)):
        monkeypatch.setenv("NDR_CAPTURE_BACKPRESSURE_RATIO", raw)
        assert capture_service._live_backpressure_ratio() == expected


def test_live_group_chunks_default_and_clamp(monkeypatch):
    monkeypatch.delenv("NDR_CAPTURE_GROUP_CHUNKS", raising=False)
    assert capture_service._live_group_chunks() == 64
    monkeypatch.setenv("NDR_CAPTURE_GROUP_CHUNKS", "9999")
    assert capture_service._live_group_chunks() == 512
    monkeypatch.setenv("NDR_CAPTURE_GROUP_CHUNKS", "abc")
    assert capture_service._live_group_chunks() == 64
