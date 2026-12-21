"""T69: release edition (NDR_EDITION=release) disables demo features.

Release forces demo_mode/seed_demo off even when NDR_DEMO_MODE/NDR_SEED_DEMO are
true, hides/rejects demo settings, rejects demo entry points with a structured 403
DEMO_DISABLED error, keeps standard edition behavior intact, and starts without
app.seeds / demo_pcap installed.
"""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from app.core import config as core_config
from app.core.db import SessionLocal
from app.domains.logs import service as logs_service
from app.domains.system import geoip
from app.models.log import LogEntry, LogSource
from app.models.system import GeoIpRecord
from app.models.traffic import CaptureTask

BACKEND_DIR = Path(__file__).resolve().parents[2]


@pytest.fixture()
def release_edition():
    """Switch the running app to NDR_EDITION=release (and try to force demo on)."""
    keys = ("NDR_EDITION", "NDR_DEMO_MODE", "NDR_SEED_DEMO", "NDR_ENABLE_DOCS")
    saved = {k: os.environ.get(k) for k in keys}
    os.environ["NDR_EDITION"] = "release"
    os.environ["NDR_DEMO_MODE"] = "true"
    os.environ["NDR_SEED_DEMO"] = "true"
    os.environ.pop("NDR_ENABLE_DOCS", None)
    core_config.reload_settings()
    try:
        yield
    finally:
        for key, value in saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        core_config.reload_settings()


def _error(response):
    body = response.json()
    assert "error" in body, body
    return body["error"]


def _assert_demo_disabled(response, feature):
    assert response.status_code == 403, response.text
    err = _error(response)
    assert err["code"] == "DEMO_DISABLED", err
    d = err["details"]
    assert d["reason"] == "release_edition", d
    assert d["feature"] == feature, d
    return d


def test_release_forces_demo_off_and_exposes_edition(release_edition, client, admin_headers):
    from app.core import settings
    assert settings.edition == "release"
    assert settings.is_release is True
    assert settings.demo_mode is False
    assert settings.seed_demo is False
    assert settings.docs_enabled is False

    health = client.get("/api/v1/health")
    assert health.status_code == 200, health.text
    assert health.json()["edition"] == "release"

    version = client.get("/api/v1/version")
    assert version.status_code == 200, version.text
    assert version.json()["edition"] == "release"

    info = client.get("/api/v1/system/info", headers=admin_headers)
    assert info.status_code == 200, info.text
    body = info.json()
    assert body["edition"] == "release"
    assert body["app"]["edition"] == "release"
    assert body["features"]["demo_features"] is False
    assert body["features"]["demo_mode"] is False


def test_release_hides_demo_settings_and_rejects_writes(release_edition, client, admin_headers, viewer_headers):
    r = client.get("/api/v1/system/settings", headers=viewer_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    keys = {item["key"] for item in body["items"]}
    for hidden in ("demo.traffic_enabled", "capture.demo_traffic_enabled", "geo.demo_seed_enabled"):
        assert hidden not in keys
    assert "demo" not in body["categories"]
    # "geo" only contained the demo seed switch; release must not advertise an
    # empty "地理信息" category in system settings.
    assert "geo" not in body["categories"]
    assert body["total"] == len(body["items"])

    r = client.get("/api/v1/system/settings?category=demo", headers=viewer_headers)
    d = _assert_demo_disabled(r, "demo_settings_category")
    assert d["category"] == "demo"

    r = client.get("/api/v1/system/settings?category=site", headers=viewer_headers)
    assert r.status_code == 200, r.text
    assert "site.name" in {item["key"] for item in r.json()["items"]}

    r = client.get("/api/v1/system/settings?category=geo", headers=viewer_headers)
    assert r.status_code == 422

    r = client.put(
        "/api/v1/system/settings",
        headers=admin_headers,
        json={"items": [{"key": "demo.traffic_enabled", "value": False}]},
    )
    d = _assert_demo_disabled(r, "demo_settings")
    assert "demo.traffic_enabled" in d["keys"]

    r = client.put(
        "/api/v1/system/settings",
        headers=admin_headers,
        json={"items": [{"key": "geo.demo_seed_enabled", "value": False}]},
    )
    d = _assert_demo_disabled(r, "demo_settings")
    assert "geo.demo_seed_enabled" in d["keys"]

    # Non-demo settings still save normally in release.
    r = client.put(
        "/api/v1/system/settings",
        headers=admin_headers,
        json={"items": [{"key": "retention.log_days", "value": 45}]},
    )
    assert r.status_code == 200, r.text
    assert r.json()["updated"] == [{"key": "retention.log_days", "value": 45}]
    r = client.get("/api/v1/system/settings?category=retention", headers=viewer_headers)
    assert r.status_code == 200, r.text
    by_key = {item["key"]: item for item in r.json()["items"]}
    assert by_key["retention.log_days"]["value"] == 45

    # Historical hidden rows must not leak back through get_setting.
    from app.core.settings_service import get_setting
    db = SessionLocal()
    try:
        assert get_setting(db, "demo.traffic_enabled", False) is False
        assert get_setting(db, "geo.demo_seed_enabled", False) is False
    finally:
        db.close()


def test_release_rejects_demo_capture_tasks(release_edition, client, admin_headers):
    r = client.post(
        "/api/v1/capture/tasks",
        headers=admin_headers,
        json={"name": "demo-task", "mode": "demo", "auto_start": False},
    )
    d = _assert_demo_disabled(r, "capture_demo_task")
    assert d["mode"] == "demo"

    # A historical demo task row must also refuse to start.
    db = SessionLocal()
    try:
        task = CaptureTask(name="legacy-demo", mode="demo", status="stopped", is_simulated=True, config={})
        db.add(task)
        db.commit()
        db.refresh(task)
        task_id = task.id
    finally:
        db.close()
    r = client.post(f"/api/v1/capture/tasks/{task_id}/start", headers=admin_headers)
    d = _assert_demo_disabled(r, "capture_demo_task")
    assert d["task_id"] == task_id
    assert d["mode"] == "demo"


def test_release_rejects_demo_log_sources_and_jobs(release_edition, client, admin_headers, db_session, monkeypatch):
    assert logs_service.demo_enabled() is False
    r = client.post(
        "/api/v1/logs/sources",
        headers=admin_headers,
        json={"name": "demo-logs", "source_type": "demo", "enabled": True},
    )
    d = _assert_demo_disabled(r, "logs_demo_source")
    assert d["source_type"] == "demo"

    source = LogSource(name="legacy-demo-logs", source_type="demo", enabled=True, status="stopped", config={})
    db_session.add(source)
    db_session.commit()
    db_session.refresh(source)
    r = client.post(f"/api/v1/logs/sources/{source.id}/start", headers=admin_headers)
    d = _assert_demo_disabled(r, "logs_demo_source")
    assert d["source_id"] == source.id

    # demo_tick is a no-op and demo job is not registered in release.
    logs_service.demo_tick()
    db_session.expire_all()
    assert db_session.query(LogEntry).count() == 0
    registered = []
    monkeypatch.setattr(logs_service.scheduler, "register", lambda name, *a, **kw: registered.append(name))
    logs_service.register_jobs()
    assert "logs.retention" in registered
    assert "logs.file_poll" in registered
    assert "logs.demo_tick" not in registered

    # Real syslog source creation still works in release.
    r = client.post(
        "/api/v1/logs/sources",
        headers=admin_headers,
        json={"name": "real-syslog", "source_type": "syslog_udp", "enabled": False, "port": 5515},
    )
    assert r.status_code == 201, r.text


def test_release_geoip_blocks_demo_and_never_seeds(release_edition, client, admin_headers, db_session):
    r = client.post(
        "/api/v1/system/geoip/records",
        headers=admin_headers,
        json={"cidr": "198.51.100.0/24", "country_code": "US", "is_demo": True},
    )
    d = _assert_demo_disabled(r, "geoip_demo_record")
    assert d["cidr"] == "198.51.100.0/24"

    # Reload on an empty database must not seed demo ranges in release.
    assert geoip.ensure_demo_seed(db_session) == 0
    r = client.post("/api/v1/system/geoip/reload", headers=admin_headers)
    assert r.status_code == 200, r.text
    assert r.json()["demo_records"] == 0
    r = client.get("/api/v1/system/geoip/records", headers=admin_headers)
    assert r.status_code == 200, r.text
    assert r.json()["total"] == 0

    legacy = GeoIpRecord(cidr="203.0.113.0/24", country_code="US", is_demo=True, source="demo", created_at=geoip.utcnow())
    db_session.add(legacy)
    db_session.commit()
    db_session.refresh(legacy)
    r = client.patch(f"/api/v1/system/geoip/records/{legacy.id}", headers=admin_headers, json={"country_code": "CN"})
    d = _assert_demo_disabled(r, "geoip_demo_record")
    assert d["record_id"] == legacy.id

    # Real (non-demo) records still work.
    r = client.post(
        "/api/v1/system/geoip/records",
        headers=admin_headers,
        json={"cidr": "192.0.2.0/24", "country_code": "CN", "is_demo": False},
    )
    assert r.status_code == 201, r.text
    assert r.json()["is_demo"] is False
    r = client.get("/api/v1/system/geoip/records", headers=admin_headers)
    assert r.status_code == 200, r.text
    assert r.json()["total"] == 2  # legacy demo row + new real row


def test_release_sandbox_rejects_simulated_engine(release_edition, client, analyst_headers):
    r = client.post(
        "/api/v1/intel/sandbox/submissions",
        headers=analyst_headers,
        json={"file_id": 999999, "engine": "simulated"},
    )
    d = _assert_demo_disabled(r, "sandbox_simulated")
    assert d["engine"] == "simulated"

    # Real static engine path is not blocked by the release demo gate.
    r = client.post(
        "/api/v1/intel/sandbox/submissions",
        headers=analyst_headers,
        json={"file_id": 999999, "engine": "local_static"},
    )
    assert r.status_code != 403 or _error(r)["code"] != "DEMO_DISABLED", r.text


def test_release_seed_hook_is_skipped(release_edition, monkeypatch):
    import app.main as main_module

    calls = []
    fake_seeds = SimpleNamespace(run_demo_seeds=lambda: calls.append("called") or {"seeded": True})
    monkeypatch.setitem(sys.modules, "app.seeds", fake_seeds)
    main_module._run_seed_hook()
    assert calls == []


def test_release_startup_without_seeds_or_demo_pcap(tmp_path, pg_database_url):
    script = tmp_path / "startup_without_demo.py"
    script.write_text(
        "\n".join([
            "import importlib.abc, sys",
            "class Block(importlib.abc.MetaPathFinder):",
            "    def find_spec(self, fullname, path=None, target=None):",
            "        if fullname == 'app.seeds' or fullname.startswith('app.seeds.') or fullname == 'app.domains.capture.demo_pcap':",
            "            raise ModuleNotFoundError(f\"No module named '{fullname}'\", name=fullname)",
            "        return None",
            "sys.meta_path.insert(0, Block())",
            "from fastapi.testclient import TestClient",
            "from app.main import app",
            "with TestClient(app) as c:",
            "    h = c.get('/api/v1/health')",
            "    assert h.status_code == 200, h.text",
            "    assert h.json()['edition'] == 'release', h.json()",
            "    v = c.get('/api/v1/version')",
            "    assert v.status_code == 200, v.text",
            "    assert v.json()['edition'] == 'release', v.json()",
            "print('STARTUP_OK')",
        ]),
        encoding="utf-8",
    )
    data_dir = tmp_path / "data"
    from sqlalchemy.engine import make_url

    from tests.conftest import create_database, drop_database

    base = make_url(pg_database_url)
    release_db = create_database(
        base.set(database=f"{base.database}_release").render_as_string(hide_password=False)
    )
    env = os.environ.copy()
    for key in list(env):
        if key.startswith("NDR_") or key == "DATABASE_URL":
            env.pop(key, None)
    env.update({
        "PYTHONPATH": str(BACKEND_DIR) + os.pathsep + env.get("PYTHONPATH", ""),
        "PYTHONDONTWRITEBYTECODE": "1",
        "NDR_EDITION": "release",
        "NDR_DEMO_MODE": "true",
        "NDR_SEED_DEMO": "true",
        "NDR_ENV": "test",
        "NDR_DATA_DIR": str(data_dir),
        "DATABASE_URL": release_db,
        "NDR_DATABASE_URL": release_db,
        "NDR_TSDB_ENABLED": "0",
        "NDR_SECRET_KEY": "release-startup-secret-0123456789abcdef0123456789",
        "NDR_CAPTURE_AUTO_CREATE": "0",
        "NDR_LOG_LEVEL": "CRITICAL",
        "NDR_RESPONSE_LIVE_ENABLED": "false",
        "NDR_HOST_OPS_ENABLED": "false",
    })
    try:
        proc = subprocess.run(
            [sys.executable, "-B", str(script)],
            env=env,
            cwd=str(tmp_path),
            capture_output=True,
            text=True,
            timeout=120,
        )
        assert proc.returncode == 0, (proc.stdout + "\n" + proc.stderr)[-4000:]
        assert "STARTUP_OK" in proc.stdout
        assert "No module named 'app.seeds'" not in proc.stderr
        assert "No module named 'app.domains.capture.demo_pcap'" not in proc.stderr
    finally:
        drop_database(release_db)


def test_standard_edition_keeps_demo_features(client, admin_headers):
    body = client.get("/api/v1/system/info", headers=admin_headers).json()
    assert body["edition"] == "standard"
    assert body["features"]["demo_features"] is True
    assert body["features"]["demo_mode"] is False
    r = client.post(
        "/api/v1/logs/sources",
        headers=admin_headers,
        json={"name": "std-demo", "source_type": "demo", "enabled": True},
    )
    assert r.status_code == 422, r.text
    assert _error(r)["code"] != "DEMO_DISABLED"
