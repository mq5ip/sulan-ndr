"""Performance/robustness guards: singleflight, API gzip scope, auto update check."""
from __future__ import annotations

import threading
import time
from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.domains.dashboards import service as dashboards
from app.domains.system import online_upgrade
from app.domains.system import router as system_router


def test_singleflight_coalesces_concurrent_builds_and_isolates_results() -> None:
    key = "test-singleflight:coalesce"
    started = threading.Event()
    release = threading.Event()
    calls = {"n": 0}
    results: list[dict] = []
    errors: list[BaseException] = []

    def build():
        calls["n"] += 1
        started.set()
        release.wait(5)
        return {"items": [1, 2, 3]}

    def worker():
        try:
            results.append(dashboards._singleflight(key, build))
        except BaseException as exc:  # pragma: no cover - surfaced in assertion
            errors.append(exc)

    leader = threading.Thread(target=worker)
    leader.start()
    assert started.wait(5)
    waiters = [threading.Thread(target=worker) for _ in range(5)]
    for t in waiters:
        t.start()
    time.sleep(0.15)
    release.set()
    for t in [leader, *waiters]:
        t.join(5)
    assert not errors
    assert calls["n"] == 1
    assert len(results) == 6
    assert all(r == {"items": [1, 2, 3]} for r in results)
    # 返回值是副本：修改一个结果不影响其他调用方
    results[0]["items"].append(99)
    assert all(r["items"] == [1, 2, 3] for r in results[1:])
    assert not [k for k in dashboards._INFLIGHT if k == key]


def test_singleflight_waiter_falls_back_when_leader_raises() -> None:
    key = "test-singleflight:error"
    started = threading.Event()
    release = threading.Event()
    calls = {"n": 0}
    waiters: list[str] = []
    errors: list[BaseException] = []

    def bad_build():
        calls["n"] += 1
        started.set()
        release.wait(5)
        raise RuntimeError("boom")

    def good_build():
        calls["n"] += 1
        return "fallback"

    def leader_worker():
        try:
            dashboards._singleflight(key, bad_build)
        except RuntimeError as exc:
            errors.append(exc)

    def waiter_worker():
        try:
            waiters.append(dashboards._singleflight(key, good_build))
        except BaseException as exc:  # pragma: no cover
            errors.append(exc)

    leader = threading.Thread(target=leader_worker)
    leader.start()
    assert started.wait(5)
    waiter = threading.Thread(target=waiter_worker)
    waiter.start()
    time.sleep(0.2)
    release.set()
    leader.join(5)
    waiter.join(5)
    assert len(errors) == 1 and isinstance(errors[0], RuntimeError)
    assert waiters == ["fallback"]
    assert calls["n"] == 2
    assert not [k for k in dashboards._INFLIGHT if k == key]


def test_api_gzip_middleware_only_compresses_json_not_binary_downloads() -> None:
    from app.main import ApiGZipMiddleware

    app = FastAPI()
    app.add_middleware(ApiGZipMiddleware, minimum_size=32, compresslevel=4)

    @app.get("/api/v1/demo")
    def demo():
        return {"data": "x" * 4000}

    @app.get("/api/v1/capture/files/1/pcap")
    def pcap():
        return {"data": "x" * 4000}

    @app.get("/api/v1/ai/reports/1/download")
    def report():
        return {"data": "x" * 4000}

    client = TestClient(app)
    headers = {"Accept-Encoding": "gzip"}
    compressed = client.get("/api/v1/demo", headers=headers)
    assert compressed.status_code == 200
    assert compressed.headers.get("content-encoding") == "gzip"
    assert compressed.json()["data"] == "x" * 4000
    for path in ("/api/v1/capture/files/1/pcap", "/api/v1/ai/reports/1/download"):
        plain = client.get(path, headers=headers)
        assert plain.status_code == 200
        assert plain.headers.get("content-encoding") is None
        assert plain.json()["data"] == "x" * 4000


def test_auto_check_settings_clamp_and_toggle(monkeypatch) -> None:
    monkeypatch.delenv(online_upgrade.ENV_AUTO_CHECK, raising=False)
    assert online_upgrade.auto_check_enabled() is True
    for raw in ("0", "false", "OFF", "no", "disabled"):
        monkeypatch.setenv(online_upgrade.ENV_AUTO_CHECK, raw)
        assert online_upgrade.auto_check_enabled() is False
    monkeypatch.setenv(online_upgrade.ENV_AUTO_CHECK, "1")
    assert online_upgrade.auto_check_enabled() is True

    monkeypatch.delenv(online_upgrade.ENV_AUTO_CHECK_INTERVAL, raising=False)
    assert online_upgrade.auto_check_interval_seconds() == online_upgrade.AUTO_CHECK_DEFAULT_INTERVAL_SECONDS
    monkeypatch.setenv(online_upgrade.ENV_AUTO_CHECK_INTERVAL, "5")
    assert online_upgrade.auto_check_interval_seconds() == online_upgrade.AUTO_CHECK_MIN_INTERVAL_SECONDS
    monkeypatch.setenv(online_upgrade.ENV_AUTO_CHECK_INTERVAL, "999999999")
    assert online_upgrade.auto_check_interval_seconds() == online_upgrade.AUTO_CHECK_MAX_INTERVAL_SECONDS
    monkeypatch.setenv(online_upgrade.ENV_AUTO_CHECK_INTERVAL, "not-a-number")
    assert online_upgrade.auto_check_interval_seconds() == online_upgrade.AUTO_CHECK_DEFAULT_INTERVAL_SECONDS
    monkeypatch.delenv(online_upgrade.ENV_AUTO_CHECK_INTERVAL, raising=False)
    monkeypatch.delenv("NDR_ONLINE_UPGRADE_CHECK_INITIAL_DELAY_SECONDS", raising=False)
    assert online_upgrade.auto_check_initial_delay_seconds() == online_upgrade.AUTO_CHECK_DEFAULT_INITIAL_DELAY_SECONDS


def test_auto_check_tick_stores_snapshot_and_never_raises(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.delenv(online_upgrade.ENV_AUTO_CHECK, raising=False)
    stored: list[dict] = []
    checks: list[tuple] = []
    home = tmp_path
    monkeypatch.setattr(online_upgrade.offline_upgrade, "install_home", lambda: home)
    monkeypatch.setattr(online_upgrade.offline_upgrade, "_manifest", lambda h: {"version": "1.0.9"})
    monkeypatch.setattr(
        online_upgrade.offline_upgrade, "_current_info",
        lambda m: {"version": "1.0.9", "build": "1.0.9.20261217000000"},
    )
    monkeypatch.setattr(online_upgrade, "_source_info", lambda: {"url": "https://example.com/latest"})

    result_payload = {
        "ok": True,
        "checked_at": "2026-12-17T00:00:00Z",
        "update_available": True,
        "latest": {"version": "1.1.0", "build": "1.1.0.20261217000000"},
        "_error": None,
        "_asset_url": "https://example.com/a.zip",
    }

    def fake_check(h, current, source=None):
        checks.append((h, current, source))
        return dict(result_payload)

    monkeypatch.setattr(online_upgrade, "_perform_check", fake_check)
    monkeypatch.setattr(online_upgrade, "_store_cache", lambda h, entry: stored.append(entry))

    out = online_upgrade.auto_check_tick()
    assert out["update_available"] is True
    assert not any(k.startswith("_") for k in out)
    assert len(checks) == 1 and checks[0][0] == home
    assert len(stored) == 1 and stored[0]["update_available"] is True
    assert "_error" not in stored[0] and "_asset_url" not in stored[0]

    # 失败结果不覆盖旧缓存
    monkeypatch.setattr(
        online_upgrade, "_perform_check",
        lambda h, current, source=None: {"ok": False, "reason": "network_error"},
    )
    out2 = online_upgrade.auto_check_tick()
    assert out2["ok"] is False
    assert len(stored) == 1

    # 异常被吞掉并返回结构化失败，绝不向调度器抛出
    def boom(*a, **k):
        raise OSError("network down")

    monkeypatch.setattr(online_upgrade, "_perform_check", boom)
    out3 = online_upgrade.auto_check_tick()
    assert out3 == {"ok": False, "reason": "auto_check_failed"}
    assert len(stored) == 1

    # 环境变量关闭时完全跳过网络访问
    monkeypatch.setenv(online_upgrade.ENV_AUTO_CHECK, "0")
    out4 = online_upgrade.auto_check_tick()
    assert out4 == {"skipped": True, "reason": "disabled"}


def test_startup_registers_auto_check_scheduler_job(monkeypatch) -> None:
    registered: list[tuple] = []
    monkeypatch.setattr(system_router.geoip, "on_startup", lambda app=None: None)
    monkeypatch.setattr(system_router.geoip_data, "on_startup", lambda app=None: None)
    monkeypatch.setattr(system_router.hostmetrics, "on_startup", lambda app=None: None)
    from app.core import scheduler as scheduler_instance

    monkeypatch.setattr(
        scheduler_instance, "register",
        lambda name, func, interval, **kw: registered.append((name, func, interval, kw)),
    )
    monkeypatch.delenv(online_upgrade.ENV_AUTO_CHECK, raising=False)
    system_router.on_startup(None)
    names = [r[0] for r in registered]
    assert online_upgrade.AUTO_CHECK_JOB_NAME in names
    job = next(r for r in registered if r[0] == online_upgrade.AUTO_CHECK_JOB_NAME)
    assert job[1] is online_upgrade.auto_check_tick
    assert job[2] == online_upgrade.auto_check_interval_seconds()
    assert job[3].get("initial_delay") == online_upgrade.auto_check_initial_delay_seconds()

    registered.clear()
    monkeypatch.setenv(online_upgrade.ENV_AUTO_CHECK, "0")
    system_router.on_startup(None)
    assert online_upgrade.AUTO_CHECK_JOB_NAME not in [r[0] for r in registered]
