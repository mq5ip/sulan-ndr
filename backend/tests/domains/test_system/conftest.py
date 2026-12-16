"""Shared fixtures for GeoIP builtin dataset / upgrade tests (t34)."""
from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from app.core.scheduler import scheduler
from app.domains.system import geoip_data


def _wipe_geoip_state(geo_dir: Path) -> None:
    if not geo_dir.exists():
        return
    for child in list(geo_dir.iterdir()):
        try:
            if child.is_dir():
                shutil.rmtree(child, ignore_errors=True)
            else:
                child.unlink()
        except OSError:
            pass


@pytest.fixture(autouse=True)
def geoip_isolated_state(monkeypatch):
    """Isolate GeoIP config/current/previous state and allow loopback test sources."""
    monkeypatch.setenv("NDR_GEOIP_ALLOW_LOCAL", "1")
    monkeypatch.delenv("NDR_GEOIP_ALLOW_PRIVATE", raising=False)
    geo_dir = geoip_data.geoip_data_dir()
    _wipe_geoip_state(geo_dir)
    geoip_data.reset_caches()
    scheduler.unregister(geoip_data.SCHEDULER_JOB_NAME)
    yield
    scheduler.unregister(geoip_data.SCHEDULER_JOB_NAME)
    geoip_data.reset_caches()
    _wipe_geoip_state(geo_dir)
