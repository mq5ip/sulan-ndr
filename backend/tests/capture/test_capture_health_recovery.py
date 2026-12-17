"""E-02 capture health truth / restart policy / startup recovery tests (T47)."""
from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
from sqlalchemy import text as sql_text

from app.core import utcnow
from app.domains.capture import interfaces, service
from app.domains.capture.pcap_io import RawPacket
from app.models.traffic import CaptureTask

PREFIX = "/api/v1/capture"


class _FakeThread:
    def __init__(self, alive: bool = True) -> None:
        self.alive = alive

    def is_alive(self) -> bool:
        return self.alive


@pytest.fixture
def live_env(monkeypatch):
    """Simulate a Linux host with AF_PACKET capability and a fake live runner."""
    state = SimpleNamespace(started=[], threads={})

    def fake_start(task_id, target):
        handle = service._Runner(task_id)
        handle.thread = _FakeThread()
        state.threads[task_id] = handle.thread
        with service._runners_lock:
            service._runners[task_id] = handle
        state.started.append(task_id)
        return handle

    monkeypatch.setattr(service, "_start_background", fake_start)
    monkeypatch.setattr(interfaces, "raw_capture_available", lambda: True)
    monkeypatch.setattr(interfaces, "raw_capture_note", lambda: None)
    monkeypatch.setattr(
        interfaces,
        "probe_capture_capability",
        lambda: {"available": True, "reason": None, "platform": "linux", "note": None},
    )
    yield state
    for task_id in list(state.started):
        service._drop_runner(task_id)
    # Never leak fake runners into other tests.
    for task_id in list(service._runners.keys()):
        handle = service._runners.get(task_id)
        if handle is not None and isinstance(handle.thread, _FakeThread):
            service._drop_runner(task_id)


def _patch_no_capability(
    monkeypatch,
    *,
    reason: str = "non_linux_platform",
    platform: str = "windows",
    note: str = "Windows 平台不支持 Linux AF_PACKET 旁路抓包；已自动降级为 PCAP 回放/演示模式",
):
    monkeypatch.setattr(
        interfaces,
        "probe_capture_capability",
        lambda: {"available": False, "reason": reason, "platform": platform, "note": note},
    )
    monkeypatch.setattr(interfaces, "raw_capture_available", lambda: False)
    monkeypatch.setattr(interfaces, "raw_capture_note", lambda: note)


def _register_fake_runner(task_id: int):
    handle = service._Runner(task_id)
    handle.thread = _FakeThread()
    with service._runners_lock:
        service._runners[task_id] = handle
    return handle


def _create_live_task(client, analyst_headers, **extra):
    body = {"name": "live-task", "mode": "live", "interface": "eth1", **extra}
    r = client.post(f"{PREFIX}/tasks", json=body, headers=analyst_headers)
    assert r.status_code == 201, r.text
    return r.json()


# ---------------------------------------------------------------------------
# health truth (E-02)
# ---------------------------------------------------------------------------
def test_health_capture_capability_unavailable_degrades(client, monkeypatch):
    _patch_no_capability(monkeypatch)
    monkeypatch.setattr(service.settings, "demo_mode", False)
    r = client.get("/api/v1/health")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok"
    assert "websocket" in body["components"]
    cap = body["components"]["capture"]
    assert cap["status"] == "degraded"
    assert cap["ready"] is False
    assert cap["raw_capture"] is False
    assert cap["simulated"] is True
    assert cap["reason"] == "non_linux_platform"
    assert cap["degraded_reasons"][0] == "non_linux_platform"
    assert "no_live_task" in cap["degraded_reasons"]
    assert cap["mode"] == "idle"
    assert cap["active_task"] is None and cap["live_tasks"] == []
    assert cap["active_tasks"] == 0 and cap["runner_alive"] is False
    assert cap["receiving"] is False and cap["recent_packets"] == 0
    assert cap["recent_window_seconds"] == 60
    assert cap["evaluated_at"].endswith("Z")
    assert cap["capability"]["available"] is False
    assert cap["capability"]["platform"] == "windows"
    assert "AF_PACKET" in cap["note"]
    # Root-level alias exposes the same truthful snapshot.
    root = client.get("/health")
    assert root.status_code == 200
    assert root.json()["components"]["capture"]["reason"] == "non_linux_platform"


def test_health_demo_mode_flips_capability_but_not_fake_ready(client, monkeypatch):
    _patch_no_capability(monkeypatch, reason="unused", note="unused")
    monkeypatch.setattr(
        interfaces,
        "probe_capture_capability",
        lambda: {"available": True, "reason": None, "platform": "linux", "note": None},
    )
    monkeypatch.setattr(service.settings, "demo_mode", True)
    r = client.get("/api/v1/health")
    assert r.status_code == 200
    cap = r.json()["components"]["capture"]
    assert cap["status"] == "degraded" and cap["ready"] is False
    assert cap["raw_capture"] is False and cap["simulated"] is True
    assert cap["reason"] == "demo_mode"
    assert "demo_mode" in cap["degraded_reasons"]
    assert cap["capability"]["available"] is True
    assert cap["capability"]["demo_mode"] is True
    assert cap["mode"] == "demo"
    assert "演示模式" in cap["note"]


def test_health_reports_ready_only_when_live_packets_arrive(client, analyst_headers, live_env):
    task = _create_live_task(client, analyst_headers, name="live-ready")
    tid = task["id"]
    assert task["status"] == "running"
    assert task["restart_policy"] == "on_boot"
    assert "auto_start" not in task

    # Task running, runner alive, capability fine, but no packets yet.
    h = client.get("/api/v1/health").json()["components"]["capture"]
    assert h["status"] == "degraded" and h["ready"] is False
    assert h["raw_capture"] is True and h["simulated"] is False
    assert h["reason"] == "awaiting_packets"
    assert h["degraded_reasons"] == ["awaiting_packets"]
    assert h["active_task"]["id"] == tid
    assert h["active_tasks"] == 1 and h["running_live_tasks"] == 1
    assert h["runner_alive"] is True and h["receiving"] is False
    assert h["interface"] == "eth1" and h["mode"] == "live"
    assert h["recent_packets"] == 0

    # A real packet is observed by the telemetry registry → ready.
    service._live_record(tid, RawPacket(ts=utcnow(), data=b"x" * 60))
    service._live_record(tid, RawPacket(ts=utcnow(), data=b"y" * 80))
    h = client.get("/api/v1/health").json()["components"]["capture"]
    assert h["status"] == "ready" and h["ready"] is True
    assert h["degraded_reasons"] == [] and h["reason"] is None
    assert h["receiving"] is True
    assert h["recent_packets"] == 2
    assert h["active_task"]["recent_bytes"] == 140
    assert h["last_packet_at"].endswith("Z")
    assert h["active_task"]["id"] == tid
    assert h["active_task"]["recent_packets"] == 2
    assert h["active_task"]["receiving"] is True
    assert "收包" in h["note"]


def test_health_packets_stale_and_runner_not_running(client, analyst_headers, live_env, monkeypatch):
    task = _create_live_task(client, analyst_headers, name="live-stale")
    tid = task["id"]
    service._live_record(tid, RawPacket(ts=utcnow(), data=b"z" * 64))
    original_snapshot = service._live_snapshot

    def stale_snapshot(task_id, *, window=60.0):
        snap = original_snapshot(task_id, window=window)
        if snap is None:
            return None
        stale = dict(snap)
        stale["recent_packets"] = 0
        stale["recent_bytes"] = 0
        stale["receiving"] = False
        stale["last_packet_at"] = utcnow() - timedelta(seconds=120)
        stale["seconds_since_last_packet"] = 120.0
        return stale

    monkeypatch.setattr(service, "_live_snapshot", stale_snapshot)
    h = client.get("/api/v1/health").json()["components"]["capture"]
    assert h["status"] == "degraded" and h["ready"] is False
    assert h["reason"] == "packets_stale"
    assert h["degraded_reasons"] == ["packets_stale"]
    assert h["raw_capture"] is True and h["simulated"] is False
    assert h["receiving"] is False and h["recent_packets"] == 0
    assert h["last_packet_at"].endswith("Z")
    assert h["active_task"]["id"] == tid
    assert "最近 60 秒未收到数据包" in h["note"]

    # Runner death is surfaced separately and flips ready off.
    monkeypatch.setattr(service, "_live_snapshot", original_snapshot)
    live_env.threads[tid].alive = False
    h = client.get("/api/v1/health").json()["components"]["capture"]
    assert h["status"] == "degraded" and h["ready"] is False
    assert h["runner_alive"] is False and h["receiving"] is False
    assert "runner_not_running" in h["degraded_reasons"]
    assert h["active_task"]["id"] == tid


def test_health_simulated_live_task_and_demo_mode_capability_semantics(client, db_session, monkeypatch):
    task = CaptureTask(
        name="sim-live", mode="live", status="running", is_simulated=True,
        restart_policy="on_boot", interface="eth1", config={},
    )
    db_session.add(task)
    db_session.commit()
    tid = int(task.id)
    try:
        _register_fake_runner(tid)
        service._live_record(tid, RawPacket(ts=utcnow(), data=b"q" * 64))
        h = client.get("/api/v1/health").json()["components"]["capture"]
        assert h["status"] == "degraded" and h["ready"] is False
        assert "live_task_simulated" in h["degraded_reasons"]
        assert h["active_task"]["id"] == tid
        assert h["active_task"]["is_simulated"] is True
        assert h["active_task"]["receiving"] is True
    finally:
        service._drop_runner(tid)

    # demo_mode flips the CAPABILITY flags even when packets are arriving.
    task = CaptureTask(
        name="real-live-in-demo", mode="live", status="running", is_simulated=False,
        restart_policy="on_boot", interface="eth1", config={},
    )
    db_session.add(task)
    db_session.commit()
    tid2 = int(task.id)
    monkeypatch.setattr(
        interfaces,
        "probe_capture_capability",
        lambda: {"available": True, "reason": None, "platform": "linux", "note": None},
    )
    monkeypatch.setattr(service.settings, "demo_mode", True)
    try:
        _register_fake_runner(tid2)
        service._live_record(tid2, RawPacket(ts=utcnow(), data=b"w" * 64))
        h = client.get("/api/v1/health").json()["components"]["capture"]
        assert h["status"] == "degraded" and h["ready"] is False
        assert h["raw_capture"] is False and h["simulated"] is True
        assert h["reason"] == "demo_mode"
        assert h["active_task"]["id"] == tid2
        assert h["active_task"]["receiving"] is True
    finally:
        service._drop_runner(tid2)


@pytest.mark.parametrize(
    "status,subtype",
    [
        ("paused", "live_task_paused"),
        ("failed", "live_task_failed"),
        ("pending", "live_task_pending"),
        ("stopped", "live_task_stopped"),
        ("completed", "live_task_stopped"),
    ],
)
def test_health_no_running_live_task_reports_subtype(client, db_session, live_env, status, subtype):
    task = CaptureTask(
        name=f"live-{status}", mode="live", status=status, is_simulated=False,
        restart_policy="none", interface="eth1", config={},
    )
    db_session.add(task)
    db_session.commit()
    r = client.get("/api/v1/health")
    assert r.status_code == 200
    cap = r.json()["components"]["capture"]
    assert cap["status"] == "degraded" and cap["ready"] is False
    assert cap["reason"] == "no_live_task"
    assert "live_task_not_running" in cap["degraded_reasons"]
    assert subtype in cap["degraded_reasons"]
    assert cap["active_task"] is None and cap["live_tasks"] == []
    if status == "paused":
        assert cap["mode"] == "live"
    else:
        assert cap["mode"] == "idle"


def test_health_query_failure_degrades_structurally(client, monkeypatch):
    def boom():
        raise RuntimeError("db down")

    monkeypatch.setattr(service, "session_scope", boom)
    snap = service.capture_health()
    assert snap["status"] == "degraded" and snap["ready"] is False
    assert "db down" in snap["note"]
    assert "no_live_task" in snap["degraded_reasons"]
    assert snap["active_task"] is None

    # HTTP /health must still be 200 even if capture_health itself explodes.
    def explode(db=None):
        raise RuntimeError("probe boom")

    monkeypatch.setattr(service, "capture_health", explode)
    r = client.get("/api/v1/health")
    assert r.status_code == 200
    cap = r.json()["components"]["capture"]
    assert cap["status"] == "degraded" and cap["ready"] is False
    assert cap["reason"] == "health_error"
    assert cap["degraded_reasons"] == ["health_error"]
    assert cap["mode"] == "idle" and cap["active_task"] is None
    assert "probe boom" in cap["capability"]["note"]
    assert set(cap) >= {
        "status", "ready", "raw_capture", "simulated", "mode", "reason", "degraded_reasons",
        "capability", "active_task", "live_tasks", "active_tasks", "running_live_tasks",
        "runner_alive", "interface", "last_packet_at", "recent_packets",
        "recent_window_seconds", "receiving", "evaluated_at", "note",
    }


def test_capture_health_capability_probe_exception(client, monkeypatch):
    def probe_boom():
        raise OSError("netlink unavailable")

    monkeypatch.setattr(interfaces, "probe_capture_capability", probe_boom)
    snap = service.capture_health()
    assert snap["status"] == "degraded" and snap["ready"] is False
    assert snap["capability"]["available"] is False
    assert snap["capability"]["reason"] == "raw_socket_unavailable"
    assert "netlink unavailable" in snap["capability"]["note"]
    assert "raw_socket_unavailable" in snap["degraded_reasons"]
    assert snap["raw_capture"] is False and snap["simulated"] is True


# ---------------------------------------------------------------------------
# restart_policy + PATCH /tasks/{id}
# ---------------------------------------------------------------------------
def test_task_restart_policy_defaults_and_patch_lifecycle(
    client, analyst_headers, viewer_headers, live_env, monkeypatch,
):
    # live + auto_start default → on_boot
    running = _create_live_task(client, analyst_headers, name="live-auto")
    tid = running["id"]
    assert running["status"] == "running" and running["restart_policy"] == "on_boot"

    # live + auto_start=false (no explicit policy) → none, pending
    pending = _create_live_task(client, analyst_headers, name="live-manual", auto_start=False)
    pid = pending["id"]
    assert pending["status"] == "pending" and pending["restart_policy"] == "none"

    # explicit policy wins over defaults
    explicit_off = _create_live_task(
        client, analyst_headers, name="live-off", auto_start=False, restart_policy="none",
    )
    assert explicit_off["restart_policy"] == "none"
    explicit_on = _create_live_task(
        client, analyst_headers, name="live-on", auto_start=False, restart_policy="on_boot",
    )
    assert explicit_on["restart_policy"] == "on_boot"

    # invalid policy → 422 at validation
    bad = client.post(
        f"{PREFIX}/tasks",
        json={"name": "bad", "mode": "live", "interface": "eth1", "restart_policy": "always"},
        headers=analyst_headers,
    )
    assert bad.status_code == 422

    # viewer cannot patch
    assert client.patch(f"{PREFIX}/tasks/{tid}", json={"restart_policy": "none"}, headers=viewer_headers).status_code == 403
    assert client.patch(f"{PREFIX}/tasks/{tid}", json={"restart_policy": "none"}).status_code == 401
    assert client.patch(f"{PREFIX}/tasks/999999", json={"restart_policy": "none"}, headers=analyst_headers).status_code == 404

    # running task: only restart_policy may change
    r = client.patch(f"{PREFIX}/tasks/{tid}", json={"name": "renamed"}, headers=analyst_headers)
    assert r.status_code == 409, r.text
    assert r.json()["error"]["code"] == "CONFLICT"
    r = client.patch(f"{PREFIX}/tasks/{tid}", json={"bpf_filter": "tcp port 443"}, headers=analyst_headers)
    assert r.status_code == 409
    r = client.patch(f"{PREFIX}/tasks/{tid}", json={"restart_policy": "none"}, headers=analyst_headers)
    assert r.status_code == 200, r.text
    assert r.json()["restart_policy"] == "none" and r.json()["status"] == "running"
    assert r.json()["name"] == "live-auto"
    r = client.patch(f"{PREFIX}/tasks/{tid}", json={"restart_policy": "on_boot"}, headers=analyst_headers)
    assert r.status_code == 200 and r.json()["restart_policy"] == "on_boot"
    r = client.patch(f"{PREFIX}/tasks/{tid}", json={"restart_policy": "sometimes"}, headers=analyst_headers)
    assert r.status_code == 422

    # pause → policy none; paused still only allows restart_policy edits
    r = client.post(f"{PREFIX}/tasks/{tid}/pause", headers=analyst_headers)
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "paused" and r.json()["restart_policy"] == "none"
    r = client.patch(f"{PREFIX}/tasks/{tid}", json={"name": "paused-rename"}, headers=analyst_headers)
    assert r.status_code == 409
    r = client.patch(f"{PREFIX}/tasks/{tid}", json={"restart_policy": "on_boot"}, headers=analyst_headers)
    assert r.status_code == 200 and r.json()["restart_policy"] == "on_boot"
    assert r.json()["status"] == "paused"

    # resume → on_boot; stop → none; start from stopped → on_boot
    r = client.post(f"{PREFIX}/tasks/{tid}/resume", headers=analyst_headers)
    assert r.status_code == 200 and r.json()["status"] == "running"
    assert r.json()["restart_policy"] == "on_boot"
    r = client.post(f"{PREFIX}/tasks/{tid}/stop", headers=analyst_headers)
    assert r.status_code == 200 and r.json()["status"] == "stopped"
    assert r.json()["restart_policy"] == "none"
    r = client.post(f"{PREFIX}/tasks/{tid}/start", headers=analyst_headers)
    assert r.status_code == 200 and r.json()["status"] == "running"
    assert r.json()["restart_policy"] == "on_boot"

    # non-active task: full field set editable + validation
    r = client.patch(
        f"{PREFIX}/tasks/{pid}",
        json={
            "name": "  live-renamed  ", "bpf_filter": "tcp port 443", "packet_limit": 100,
            "duration_seconds": 30, "config": {"note": "x"}, "restart_policy": "on_boot",
        },
        headers=analyst_headers,
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["name"] == "live-renamed" and body["bpf_filter"] == "tcp port 443"
    assert body["packet_limit"] == 100 and body["duration_seconds"] == 30
    assert body["config"] == {"note": "x"} and body["restart_policy"] == "on_boot"
    assert body["status"] == "pending"

    # blank name, bad bpf, bad config, unknown interface → 422
    assert client.patch(f"{PREFIX}/tasks/{pid}", json={"name": "   "}, headers=analyst_headers).status_code == 422
    assert client.patch(f"{PREFIX}/tasks/{pid}", json={"bpf_filter": "bogus primitive"}, headers=analyst_headers).status_code == 422
    assert client.patch(f"{PREFIX}/tasks/{pid}", json={"config": "not-an-object"}, headers=analyst_headers).status_code == 422
    monkeypatch.setattr(
        interfaces, "list_interfaces",
        lambda db=None, sync=True: {"items": [{"name": "eth1"}, {"name": "eth0"}], "recommended_interface": "eth1"},
    )
    r = client.patch(f"{PREFIX}/tasks/{pid}", json={"interface": "ghost0"}, headers=analyst_headers)
    assert r.status_code == 422
    r = client.patch(f"{PREFIX}/tasks/{pid}", json={"interface": "eth0"}, headers=analyst_headers)
    assert r.status_code == 200 and r.json()["interface"] == "eth0"

    # cleanup fake runners created by this test
    for task in (running, pending, explicit_off, explicit_on):
        service._drop_runner(task["id"])


def test_task_restart_policy_defaults_and_start_sets_on_boot(client, analyst_headers):
    r = client.post(
        f"{PREFIX}/tasks",
        json={"name": "demo-default", "mode": "demo"},
        headers=analyst_headers,
    )
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["mode"] == "demo" and body["is_simulated"] is True
    # Explicit start (auto_start) always sets restart_policy='on_boot' per the
    # restart-policy contract, even for a synchronous demo run.
    assert body["status"] == "completed" and body["restart_policy"] == "on_boot"
    assert "auto_start" not in body
    # Without an immediate start, the creation default for non-live tasks is 'none'.
    r_pending = client.post(
        f"{PREFIX}/tasks",
        json={"name": "demo-pending", "mode": "demo", "auto_start": False},
        headers=analyst_headers,
    )
    assert r_pending.status_code == 201, r_pending.text
    pending_body = r_pending.json()
    assert pending_body["status"] == "pending" and pending_body["restart_policy"] == "none"
    # explicit on_boot on a demo task is accepted but never auto-started later
    r2 = client.post(
        f"{PREFIX}/tasks",
        json={"name": "demo-onboot", "mode": "demo", "restart_policy": "on_boot"},
        headers=analyst_headers,
    )
    assert r2.status_code == 201 and r2.json()["restart_policy"] == "on_boot"


# ---------------------------------------------------------------------------
# startup recovery (E-02)
# ---------------------------------------------------------------------------
def test_stale_recovery_ignores_registered_dead_runner(client, db_session):
    task = CaptureTask(
        name="stale-dead-handle", mode="replay", status="running", is_simulated=False,
        restart_policy="none", interface=None, config={},
    )
    db_session.add(task)
    db_session.commit()
    task_id = int(task.id)
    handle = _register_fake_runner(task_id)
    handle.thread = _FakeThread(alive=False)
    try:
        assert service.recover_stale_tasks() == 1
        db_session.expire_all()
        row = db_session.get(CaptureTask, task_id)
        assert row.status == "failed"
        assert "服务重启" in (row.last_error or "")
    finally:
        service._drop_runner(task_id)


def test_startup_recovery_autostarts_live_on_boot_only(client, db_session, monkeypatch, live_env):
    monkeypatch.setenv("NDR_CAPTURE_AUTO_CREATE", "0")
    specs = {
        "live_run": ("live", "running", False, "on_boot"),
        "live_stopped": ("live", "stopped", False, "on_boot"),
        "live_failed": ("live", "failed", False, "on_boot"),
        "live_pending": ("live", "pending", False, "on_boot"),
        "live_paused_none": ("live", "paused", False, "none"),
        "live_paused_boot": ("live", "paused", False, "on_boot"),
        "live_off": ("live", "running", False, "none"),
        "replay_run": ("replay", "running", False, "on_boot"),
        "demo_run": ("demo", "running", True, "on_boot"),
    }
    ids = {}
    for key, (mode, status, simulated, policy) in specs.items():
        task = CaptureTask(
            name=key, mode=mode, status=status, is_simulated=simulated,
            restart_policy=policy, interface="eth1", config={},
        )
        db_session.add(task)
        db_session.flush()
        ids[key] = int(task.id)
    db_session.commit()

    result = service.startup_capture_tasks()
    expected_resumed = {ids["live_run"], ids["live_stopped"], ids["live_failed"], ids["live_pending"]}
    assert set(result["resumed"]) == expected_resumed
    assert result["auto_created"] is None
    assert result["recovered"] == 4  # live_off, live_paused_none, replay_run, demo_run

    db_session.expire_all()
    for key in ("live_run", "live_stopped", "live_failed", "live_pending"):
        row = db_session.get(CaptureTask, ids[key])
        assert row.status == "running", key
        assert row.restart_policy == "on_boot", key
        assert row.last_error is None, key
        handle = service._get_runner(ids[key])
        assert handle is not None and handle.thread.is_alive(), key

    for key in ("live_off", "live_paused_none", "replay_run", "demo_run"):
        row = db_session.get(CaptureTask, ids[key])
        assert row.status == "failed", key
        assert "服务重启" in (row.last_error or ""), key
        assert service._get_runner(ids[key]) is None, key
    assert db_session.get(CaptureTask, ids["replay_run"]).mode == "replay"
    assert db_session.get(CaptureTask, ids["demo_run"]).is_simulated is True
    assert db_session.get(CaptureTask, ids["live_paused_none"]).restart_policy == "none"

    # Manually paused task flagged on_boot is left untouched and never started.
    paused = db_session.get(CaptureTask, ids["live_paused_boot"])
    assert paused.status == "paused" and paused.restart_policy == "on_boot"
    assert paused.last_error is None
    assert service._get_runner(ids["live_paused_boot"]) is None
    assert ids["live_paused_boot"] not in result["resumed"]
    assert ids["live_paused_boot"] not in result["failed"]


def test_startup_recovery_fails_visibly_without_degrading_to_demo(client, db_session, monkeypatch):
    monkeypatch.setenv("NDR_CAPTURE_AUTO_CREATE", "0")
    _patch_no_capability(monkeypatch)
    monkeypatch.setattr(service.settings, "demo_mode", False)
    task = CaptureTask(
        name="boot-live", mode="live", status="running", is_simulated=False,
        restart_policy="on_boot", interface="eth1", config={},
    )
    db_session.add(task)
    db_session.commit()
    tid = int(task.id)

    result = service.startup_capture_tasks()
    assert result["resumed"] == [] and result["auto_created"] is None
    assert len(result["failed"]) == 1
    assert result["failed"][0]["id"] == tid
    assert "AF_PACKET" in result["failed"][0]["reason"]
    assert result["note"] and "AF_PACKET" in result["note"]
    assert service.active_runner_count() == 0
    db_session.expire_all()
    row = db_session.get(CaptureTask, tid)
    assert row.status == "failed"
    assert row.mode == "live" and row.is_simulated is False
    assert row.restart_policy == "on_boot"  # keeps flag for next boot retry
    assert row.started_at is None
    assert "AF_PACKET" in (row.last_error or "")
    # Never degraded into a simulated demo task.
    demos = db_session.query(CaptureTask).filter(CaptureTask.mode == "demo").all()
    assert demos == []


def test_startup_recovery_demo_mode_reason_and_retry_next_boot(client, db_session, monkeypatch, live_env):
    monkeypatch.setenv("NDR_CAPTURE_AUTO_CREATE", "0")
    monkeypatch.setattr(service.settings, "demo_mode", True)
    # capability available at the interface layer, but demo mode disables live capture
    monkeypatch.setattr(interfaces, "raw_capture_available", lambda: True)
    task = CaptureTask(
        name="boot-demo-mode", mode="live", status="failed", is_simulated=False,
        restart_policy="on_boot", interface="eth1", config={},
    )
    db_session.add(task)
    db_session.commit()
    tid = int(task.id)

    result = service.startup_capture_tasks()
    assert result["resumed"] == []
    assert result["failed"][0]["id"] == tid
    assert "演示模式" in result["failed"][0]["reason"]
    db_session.expire_all()
    row = db_session.get(CaptureTask, tid)
    assert row.status == "failed" and row.restart_policy == "on_boot"
    assert row.mode == "live" and row.is_simulated is False
    assert "演示模式" in (row.last_error or "")

    # Next boot with live capability restored retries because the flag was kept.
    monkeypatch.setattr(service.settings, "demo_mode", False)
    live_env.started.clear()
    result2 = service.startup_capture_tasks()
    assert result2["resumed"] == [tid]
    assert result2["failed"] == []
    db_session.expire_all()
    row = db_session.get(CaptureTask, tid)
    assert row.status == "running" and row.restart_policy == "on_boot"
    assert row.last_error is None
    assert service._get_runner(tid) is not None


# ---------------------------------------------------------------------------
# auto-create default live task (E-02)
# ---------------------------------------------------------------------------
def _second_nic_listing():
    return {
        "items": [
            {"name": "eth0", "is_management": True, "is_loopback": False, "is_virtual": False, "is_capture_candidate": True},
            {"name": "eth1", "is_management": False, "is_loopback": False, "is_virtual": False, "is_capture_candidate": True},
        ],
        "recommended_interface": "eth1",
    }


def test_auto_create_default_live_task_once(client, db_session, monkeypatch, live_env, tmp_path):
    monkeypatch.setenv("NDR_CAPTURE_AUTO_CREATE", "1")
    monkeypatch.setattr(service.settings, "data_dir", tmp_path)
    monkeypatch.setattr(interfaces, "list_interfaces", lambda db=None, sync=True: _second_nic_listing())
    marker = tmp_path / service._AUTO_CREATE_MARKER
    assert not marker.exists()

    result = service.startup_capture_tasks()
    tid = result["auto_created"]
    assert isinstance(tid, int)
    assert tid in result["resumed"] and result["failed"] == []
    task = db_session.get(CaptureTask, tid)
    assert task.name == "默认旁路采集"
    assert task.mode == "live" and task.interface == "eth1"
    assert task.status == "running" and task.is_simulated is False
    assert task.restart_policy == "on_boot"
    assert task.config.get("auto_created") is True
    assert task.started_at is not None and task.last_error is None
    assert marker.is_file()
    assert service._get_runner(tid) is not None

    # Second boot: the running task is kept (runner alive), no duplicate is created.
    again = service.startup_capture_tasks()
    assert again["auto_created"] is None
    assert again["resumed"] == []
    db_session.expire_all()
    assert db_session.query(CaptureTask).filter(CaptureTask.mode == "live").count() == 1

    # Operator stops + deletes the auto-created task: it must never come back.
    task = db_session.get(CaptureTask, tid)
    service.stop_task(db_session, task, user=None)
    db_session.commit()
    db_session.refresh(task)
    assert task.status == "stopped" and task.restart_policy == "none"
    service._drop_runner(tid)
    service.delete_task(db_session, task, user=None)
    db_session.commit()
    assert db_session.get(CaptureTask, tid) is None

    third = service.startup_capture_tasks()
    assert third["auto_created"] is None
    assert third["resumed"] == []
    assert db_session.query(CaptureTask).filter(CaptureTask.mode == "live").count() == 0
    assert marker.is_file()


def test_auto_create_skips_without_second_physical_nic(client, db_session, monkeypatch, live_env, tmp_path):
    monkeypatch.setenv("NDR_CAPTURE_AUTO_CREATE", "1")
    monkeypatch.setattr(service.settings, "data_dir", tmp_path)
    mgmt_only = {
        "items": [
            {"name": "eth0", "is_management": True, "is_loopback": False, "is_virtual": False, "is_capture_candidate": True},
            {"name": "lo", "is_management": False, "is_loopback": True, "is_virtual": False, "is_capture_candidate": False},
        ],
        "recommended_interface": None,
    }
    monkeypatch.setattr(interfaces, "list_interfaces", lambda db=None, sync=True: mgmt_only)
    result = service.startup_capture_tasks()
    assert result["auto_created"] is None
    assert "未找到推荐的非管理口第二物理网卡" in (result["note"] or "")
    assert db_session.query(CaptureTask).count() == 0
    assert not (tmp_path / service._AUTO_CREATE_MARKER).exists()

    # Even a bogus recommendation pointing at the management NIC is rejected.
    bad_rec = {
        "items": [
            {"name": "eth0", "is_management": True, "is_loopback": False, "is_virtual": False, "is_capture_candidate": True},
        ],
        "recommended_interface": "eth0",
    }
    monkeypatch.setattr(interfaces, "list_interfaces", lambda db=None, sync=True: bad_rec)
    result2 = service.startup_capture_tasks()
    assert result2["auto_created"] is None
    assert db_session.query(CaptureTask).count() == 0
    assert not (tmp_path / service._AUTO_CREATE_MARKER).exists()

    # An existing live task also blocks auto-create.
    task = CaptureTask(name="manual-live", mode="live", status="stopped", is_simulated=False, restart_policy="none", interface="eth1", config={})
    db_session.add(task)
    db_session.commit()
    monkeypatch.setattr(interfaces, "list_interfaces", lambda db=None, sync=True: _second_nic_listing())
    result3 = service.startup_capture_tasks()
    assert result3["auto_created"] is None
    assert db_session.query(CaptureTask).count() == 1
    assert not (tmp_path / service._AUTO_CREATE_MARKER).exists()


def test_auto_create_disabled_by_env(client, db_session, monkeypatch, live_env, tmp_path):
    monkeypatch.setenv("NDR_CAPTURE_AUTO_CREATE", "0")
    monkeypatch.setattr(service.settings, "data_dir", tmp_path)
    monkeypatch.setattr(interfaces, "list_interfaces", lambda db=None, sync=True: _second_nic_listing())
    result = service.startup_capture_tasks()
    assert result["auto_created"] is None
    assert "NDR_CAPTURE_AUTO_CREATE" in (result["note"] or "")
    assert db_session.query(CaptureTask).count() == 0
    assert not (tmp_path / service._AUTO_CREATE_MARKER).exists()


def test_auto_create_start_failure_marks_failed_keeps_boot_flag(client, db_session, monkeypatch, live_env, tmp_path):
    monkeypatch.setenv("NDR_CAPTURE_AUTO_CREATE", "1")
    monkeypatch.setattr(service.settings, "data_dir", tmp_path)
    monkeypatch.setattr(interfaces, "list_interfaces", lambda db=None, sync=True: _second_nic_listing())
    from app.core.errors import AppError

    def start_boom(db, task, *, user=None):
        raise AppError(409, "UNSUPPORTED_PLATFORM", "模拟网卡启动失败", details={"reason": "mock"})

    monkeypatch.setattr(service, "start_task", start_boom)
    result = service.startup_capture_tasks()
    assert result["auto_created"] is None
    assert len(result["failed"]) == 1
    failed = result["failed"][0]
    assert "模拟网卡启动失败" in failed["reason"]
    task = db_session.get(CaptureTask, failed["id"])
    assert task.status == "failed"
    assert task.mode == "live" and task.is_simulated is False
    assert task.restart_policy == "on_boot"
    assert task.last_error == "模拟网卡启动失败"
    assert task.config.get("auto_created") is True
    assert task.stopped_at is not None
    assert (tmp_path / service._AUTO_CREATE_MARKER).is_file()
    assert service._runners.get(task.id) is None


# ---------------------------------------------------------------------------
# legacy DB migration / backfill
# ---------------------------------------------------------------------------
LEGACY_ROWS = [
    ("legacy-live-running", "live", "running", 0, "on_boot"),
    ("legacy-live-paused", "live", "paused", 0, "none"),
    ("legacy-live-failed", "live", "failed", 0, "none"),
    ("legacy-live-pending", "live", "pending", 0, "none"),
    ("legacy-live-stopped", "live", "stopped", 0, "none"),
    ("legacy-demo-running", "demo", "running", 0, "none"),
    ("legacy-replay-running", "replay", "running", 0, "none"),
    ("legacy-sim-live-running", "live", "running", 1, "none"),
]


def test_ensure_schema_compat_adds_restart_policy_and_backfills_only_interrupted_live(
    tmp_path, monkeypatch,
):
    """Legacy capture_tasks table → compat migration adds + backfills restart_policy.

    Runs against an isolated legacy SQLite engine (not the shared session DB) so
    the schema mutation cannot race background writers/scheduler threads from
    other tests in the same process.
    """
    from sqlalchemy import create_engine

    import app.core.db as db_module

    legacy_engine = create_engine("sqlite:///" + (tmp_path / "legacy_schema.db").as_posix())
    try:
        with legacy_engine.begin() as conn:
            conn.execute(sql_text(
                "CREATE TABLE capture_tasks ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, name VARCHAR(128) NOT NULL, "
                "interface VARCHAR(64), mode VARCHAR(16) NOT NULL DEFAULT 'live', "
                "status VARCHAR(16) NOT NULL DEFAULT 'pending', bpf_filter VARCHAR(512), "
                "pcap_path VARCHAR(1024), replay_speed FLOAT NOT NULL DEFAULT 1.0, "
                "packet_limit INTEGER, duration_seconds INTEGER, "
                "packets_captured INTEGER NOT NULL DEFAULT 0, "
                "bytes_captured INTEGER NOT NULL DEFAULT 0, "
                "flows_parsed INTEGER NOT NULL DEFAULT 0, "
                "alerts_generated INTEGER NOT NULL DEFAULT 0, "
                "is_simulated BOOLEAN NOT NULL DEFAULT 0, started_at DATETIME, "
                "stopped_at DATETIME, last_error TEXT, "
                "config JSON NOT NULL DEFAULT '{}', created_by INTEGER, "
                "created_at DATETIME NOT NULL, updated_at DATETIME NOT NULL)"
            ))
            for name, mode, status, simulated, _expected in LEGACY_ROWS:
                conn.execute(
                    sql_text(
                        "INSERT INTO capture_tasks (name, mode, status, is_simulated, "
                        "created_at, updated_at) VALUES (:n, :m, :s, :sim, "
                        "CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)"
                    ),
                    {"n": name, "m": mode, "s": status, "sim": simulated},
                )
        monkeypatch.setattr(db_module, "engine", legacy_engine)

        db_module._ensure_schema_compat()
        with legacy_engine.connect() as conn:
            got = dict(conn.execute(sql_text("SELECT name, restart_policy FROM capture_tasks")).all())
        assert len(got) == len(LEGACY_ROWS)
        for name, _mode, _status, _sim, expected in LEGACY_ROWS:
            assert got[name] == expected, name

        # Idempotent: a second pass neither errors nor re-backfills paused rows.
        db_module._ensure_schema_compat()
        with legacy_engine.connect() as conn:
            got2 = dict(conn.execute(sql_text("SELECT name, restart_policy FROM capture_tasks")).all())
        assert got2 == got
    finally:
        legacy_engine.dispose()


def test_deploy_migrate_script_backfills_legacy_db(tmp_path):
    repo_root = Path(__file__).resolve().parents[3]
    db_path = tmp_path / "legacy.db"
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute(
            "CREATE TABLE capture_tasks ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, name VARCHAR(128) NOT NULL, interface VARCHAR(64), "
            "mode VARCHAR(16) NOT NULL DEFAULT 'live', status VARCHAR(16) NOT NULL DEFAULT 'pending', "
            "bpf_filter VARCHAR(512), pcap_path VARCHAR(1024), replay_speed FLOAT NOT NULL DEFAULT 1.0, "
            "packet_limit INTEGER, duration_seconds INTEGER, packets_captured INTEGER NOT NULL DEFAULT 0, "
            "bytes_captured INTEGER NOT NULL DEFAULT 0, flows_parsed INTEGER NOT NULL DEFAULT 0, "
            "alerts_generated INTEGER NOT NULL DEFAULT 0, is_simulated BOOLEAN NOT NULL DEFAULT 0, "
            "started_at DATETIME, stopped_at DATETIME, last_error TEXT, config JSON NOT NULL DEFAULT '{}', "
            "created_by INTEGER, created_at DATETIME NOT NULL, updated_at DATETIME NOT NULL)"
        )
        for name, mode, status, simulated, _expected in LEGACY_ROWS:
            conn.execute(
                "INSERT INTO capture_tasks (name, mode, status, is_simulated, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)",
                (name, mode, status, simulated),
            )
        conn.commit()
    finally:
        conn.close()

    env = dict(os.environ)
    env.update(
        {
            "NDR_DATA_DIR": str(data_dir),
            "DATABASE_URL": "sqlite:///" + db_path.as_posix(),
            "NDR_ENV": "production",
            "NDR_DEMO_MODE": "false",
            "NDR_SEED_DEMO": "false",
            "NDR_LOG_LEVEL": "WARNING",
            "NDR_CAPTURE_AUTO_CREATE": "0",
            "PYTHONDONTWRITEBYTECODE": "1",
        }
    )
    proc = subprocess.run(
        [sys.executable, "-B", str(repo_root / "deploy" / "migrate.py")],
        cwd=str(repo_root / "backend"),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=180,
    )
    assert proc.returncode == 0, f"stdout={proc.stdout[-2000:]}\nstderr={proc.stderr[-2000:]}"
    summary = json.loads(proc.stdout.strip().splitlines()[-1])
    assert summary["ok"] is True
    cols = {(item["table"], item["column"]) for item in summary["added_columns"]}
    assert ("capture_tasks", "restart_policy") in cols
    assert summary["backfills"] == [{"table": "capture_tasks", "column": "restart_policy", "rows": 1}]

    conn = sqlite3.connect(str(db_path))
    try:
        got = dict(conn.execute("SELECT name, restart_policy FROM capture_tasks").fetchall())
    finally:
        conn.close()
    for name, _mode, _status, _sim, expected in LEGACY_ROWS:
        assert got[name] == expected, name

    # Second run on the migrated DB is a no-op.
    proc2 = subprocess.run(
        [sys.executable, "-B", str(repo_root / "deploy" / "migrate.py")],
        cwd=str(repo_root / "backend"),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=180,
    )
    assert proc2.returncode == 0, proc2.stderr[-2000:]
    summary2 = json.loads(proc2.stdout.strip().splitlines()[-1])
    assert summary2["added_columns"] == [] and summary2["backfills"] == []
