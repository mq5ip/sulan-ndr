"""t27: adaptive snapshot refresh cadence derived from measured build time."""
from __future__ import annotations

import threading
import time

from app.domains.dashboards import long_snapshots


def _wait(predicate, timeout: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.01)
    return predicate()


def _setup(monkeypatch, tmp_path) -> None:
    monkeypatch.setattr(long_snapshots, "snapshot_dir", lambda: tmp_path / "snaps")
    long_snapshots.reset_for_tests()


def test_min_refresh_tracks_measured_duration_and_can_be_disabled(monkeypatch, tmp_path) -> None:
    _setup(monkeypatch, tmp_path)
    monkeypatch.setenv("NDR_DASHBOARD_SNAPSHOT_MIN_REFRESH", "1")
    monkeypatch.setenv("NDR_DASHBOARD_SNAPSHOT_ERROR_COOLDOWN", "1")
    gate = threading.Event()

    def slow(session):  # noqa: ANN001
        gate.wait(5)
        return {"ok": True}

    try:
        event = long_snapshots.request_refresh("slow-key", slow, endpoint="traffic")
        assert event is not None
        gate.set()
        assert event.wait(5)
        entry = long_snapshots.load("slow-key")
        assert entry is not None
        duration_ms = long_snapshots.status()["last_duration_ms"]["slow-key"]
        assert duration_ms > 0
        # The measured build time is the floor even though the env floor is 1s.
        assert long_snapshots.min_refresh_for("slow-key") >= max(1.0, duration_ms / 1000.0)
        assert long_snapshots.request_refresh("slow-key", slow) is None
        assert long_snapshots.status()["refresh_not_before_at"]["slow-key"] > time.time()
        # Explicit 0 disables the spacing guard entirely.
        monkeypatch.setenv("NDR_DASHBOARD_SNAPSHOT_MIN_REFRESH", "0")
        assert long_snapshots.min_refresh_for("slow-key") == 0.0
        monkeypatch.setenv("NDR_DASHBOARD_SNAPSHOT_MIN_REFRESH", "60")
        assert long_snapshots.min_refresh_for("slow-key") >= 60.0
    finally:
        gate.set()
        assert _wait(lambda: not long_snapshots.status()["building"])
        long_snapshots.reset_for_tests()


def test_failure_cooldown_covers_the_failed_attempt(monkeypatch, tmp_path) -> None:
    _setup(monkeypatch, tmp_path)
    monkeypatch.setenv("NDR_DASHBOARD_SNAPSHOT_ERROR_COOLDOWN", "0.5")
    monkeypatch.setenv("NDR_DASHBOARD_SNAPSHOT_MIN_REFRESH", "0")
    attempts: list[int] = []

    def boom(session):  # noqa: ANN001
        attempts.append(1)
        time.sleep(0.25)
        raise RuntimeError("snapshot boom")

    try:
        first = long_snapshots.request_refresh("boom-key", boom, endpoint="geo")
        assert first is not None and first.wait(5)
        assert long_snapshots.cooldown_for("boom-key") >= 0.25
        assert long_snapshots.request_refresh("boom-key", boom) is None
        # Once the cooldown has elapsed the key is allowed to retry.
        with long_snapshots._LOCK:
            long_snapshots._LAST_ATTEMPT["boom-key"] -= 10.0
        second = long_snapshots.request_refresh("boom-key", boom, endpoint="geo")
        assert second is not None and second.wait(5)
        assert len(attempts) == 2
        # Explicit 0 disables the failure backoff as before.
        monkeypatch.setenv("NDR_DASHBOARD_SNAPSHOT_ERROR_COOLDOWN", "0")
        assert long_snapshots.cooldown_for("boom-key") == 0.0
    finally:
        assert _wait(lambda: not long_snapshots.status()["building"])
        long_snapshots.reset_for_tests()


def test_slow_snapshot_build_is_not_registered_for_proactive_refresh(monkeypatch, tmp_path) -> None:
    _setup(monkeypatch, tmp_path)
    monkeypatch.setenv("NDR_DASHBOARD_SNAPSHOT_AUTOREFRESH_MAX_BUILD_S", "30")
    monkeypatch.setenv("NDR_DASHBOARD_SNAPSHOT_MIN_REFRESH", "0")
    long_snapshots.register_refresh(
        "slow-auto-key", lambda session: {"ok": True},
        computed_at=time.time(), duration_ms=31_000,
    )
    assert "slow-auto-key" not in long_snapshots.status()["refresh_registered_keys"]
    long_snapshots.reset_for_tests()


def test_warm_max_flows_default_and_override(monkeypatch) -> None:
    monkeypatch.delenv("NDR_DASHBOARD_WARM_MAX_FLOWS", raising=False)
    assert long_snapshots.snapshot_warm_max_flows() == 5_000_000
    monkeypatch.setenv("NDR_DASHBOARD_WARM_MAX_FLOWS", "0")
    assert long_snapshots.snapshot_warm_max_flows() == 0
    monkeypatch.setenv("NDR_DASHBOARD_WARM_MAX_FLOWS", "12345")
    assert long_snapshots.snapshot_warm_max_flows() == 12345
