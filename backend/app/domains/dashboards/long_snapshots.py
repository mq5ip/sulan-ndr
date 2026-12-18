"""Long-window snapshot store for heavy dashboard aggregates (t17).

On multi-million-flow hosts a 24h traffic/geo/topology aggregate takes tens
of seconds to minutes.  Interactive requests must not wait for that: the last
successful payload is kept on local disk (``<data_dir>/dashboard_snapshots``)
and served immediately, while a background daemon thread rebuilds it
(stale-while-revalidate).  When no snapshot exists yet the caller waits a
bounded time for the first build and otherwise receives a degraded
placeholder (``computing: true``) that the frontend already tolerates via the
existing ``degraded`` contract.

Design constraints:
* local only (SQLite + one JSON file per key) - no new dependency, offline ok;
* fail-open - any store/rebuild error falls back to the synchronous builder;
* one rebuild per key at a time (single-flight) and a cooldown after failures
  so a broken build can never turn into a hot rebuild loop;
* optional: ``NDR_DASHBOARD_SNAPSHOT=0`` disables the whole path.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import threading
import time
from pathlib import Path
from typing import Any, Callable

logger = logging.getLogger("ndr.dashboards.snapshots")

_LOCK = threading.RLock()
# key -> {"payload": dict, "computed_at": epoch seconds, "duration_ms": float}
_MEM: dict[str, dict[str, Any]] = {}
_BUILDING: dict[str, threading.Event] = {}
_LAST_ERROR: dict[str, str] = {}
_LAST_ATTEMPT: dict[str, float] = {}
# t21: serialise every heavy snapshot rebuild (across keys), not only per-key.
# Concurrent traffic/geo/topology builds on the same 7M-flow SQLite database
# multiply I/O, RAM and write-lock pressure; queued keys stay in _BUILDING.
_BUILD_GATE = threading.Lock()
_ACTIVE_BUILD: str | None = None
# Successful builds are not restarted more often than this, even when TTL is
# shorter than the build itself (stale-while-revalidate refresh storm guard).
_SUCCESS_FINISHED: dict[str, float] = {}
_MEM_MAX = 64


def _env_float(name: str, default: float, lo: float = 0.0, hi: float | None = None) -> float:
    raw = os.environ.get(name)
    if raw is None:
        return default
    try:
        value = float(raw)
    except (TypeError, ValueError):
        return default
    if hi is not None:
        value = min(hi, value)
    return max(lo, value)


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None:
        return default
    try:
        return int(float(raw))
    except (TypeError, ValueError):
        return default


def snapshot_enabled() -> bool:
    raw = os.environ.get("NDR_DASHBOARD_SNAPSHOT")
    if raw is None:
        return True
    return raw.strip().lower() not in ("0", "false", "off", "no")


def snapshot_ttl() -> float:
    """Seconds a snapshot counts as fresh (stale snapshots are still served)."""
    return _env_float("NDR_DASHBOARD_SNAPSHOT_TTL", 300.0, 0.0)


def snapshot_wait() -> float:
    """Max seconds a request waits for a first (cold) snapshot build."""
    return _env_float("NDR_DASHBOARD_SNAPSHOT_WAIT", 8.0, 0.0, 60.0)


def snapshot_min_window() -> int:
    return _env_int("NDR_DASHBOARD_SNAPSHOT_MIN_WINDOW", 86400)


def snapshot_min_flows() -> int:
    return _env_int("NDR_DASHBOARD_SNAPSHOT_MIN_FLOWS", 100000)


def error_cooldown() -> float:
    return _env_float("NDR_DASHBOARD_SNAPSHOT_ERROR_COOLDOWN", 30.0, 0.0)


def min_refresh_interval() -> float:
    """Minimum seconds between successful builds of the same snapshot key."""
    return _env_float("NDR_DASHBOARD_SNAPSHOT_MIN_REFRESH", 30.0, 0.0)


def snapshot_dir() -> Path:
    from app.core.config import settings

    return Path(settings.data_dir) / "dashboard_snapshots"


def _path(key: str) -> Path:
    digest = hashlib.sha1(key.encode("utf-8")).hexdigest()[:24]
    return snapshot_dir() / (digest + ".json")


def load(key: str) -> dict[str, Any] | None:
    """Return the in-memory or on-disk snapshot entry for ``key`` (or None)."""
    with _LOCK:
        entry = _MEM.get(key)
        if entry is not None:
            return entry
    try:
        path = _path(key)
        if not path.exists():
            return None
        raw = json.loads(path.read_text(encoding="utf-8"))
        if raw.get("key") != key or not isinstance(raw.get("payload"), dict):
            return None
        entry = {
            "payload": raw["payload"],
            "computed_at": float(raw.get("computed_at") or 0.0),
            "duration_ms": float(raw.get("duration_ms") or 0.0),
        }
    except Exception:
        logger.debug("dashboard snapshot load failed for %s", key, exc_info=True)
        return None
    with _LOCK:
        _MEM[key] = entry
        if len(_MEM) > _MEM_MAX:
            oldest = sorted(_MEM.items(), key=lambda kv: kv[1].get("computed_at") or 0.0)
            for stale_key, _ in oldest[: len(_MEM) - _MEM_MAX]:
                _MEM.pop(stale_key, None)
    return entry


def store(key: str, payload: dict[str, Any], duration_ms: float) -> None:
    entry = {"payload": payload, "computed_at": time.time(), "duration_ms": float(duration_ms)}
    with _LOCK:
        _MEM[key] = entry
    try:
        path = _path(key)
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(path.name + "." + str(os.getpid()) + "." + str(threading.get_ident()) + ".tmp")
        data = {
            "key": key,
            "computed_at": entry["computed_at"],
            "duration_ms": entry["duration_ms"],
            "payload": payload,
        }
        tmp.write_text(json.dumps(data, ensure_ascii=False, default=str), encoding="utf-8")
        os.replace(tmp, path)
    except Exception:
        logger.warning("dashboard snapshot persist failed for %s", key, exc_info=True)


def request_refresh(key: str, rebuild: Callable[[Any], Any], *, endpoint: str = "") -> threading.Event | None:
    """Start a background rebuild unless one is already in flight.

    ``rebuild`` receives a fresh SQLAlchemy session owned by the worker
    thread.  Returns the in-flight event so a caller without a snapshot can
    wait a bounded time for the first build; returns None when a recent
    failure is still cooling down.
    """
    with _LOCK:
        event = _BUILDING.get(key)
        if event is not None:
            return event
        err = _LAST_ERROR.get(key)
        if err is not None and (time.time() - _LAST_ATTEMPT.get(key, 0.0)) < error_cooldown():
            return None
        finished = _SUCCESS_FINISHED.get(key)
        if finished is not None and (time.time() - finished) < min_refresh_interval():
            return None
        event = threading.Event()
        _BUILDING[key] = event
    thread = threading.Thread(
        target=_run_build,
        args=(key, rebuild, event, endpoint),
        name="ndr-dash-snapshot-" + (endpoint or "build"),
        daemon=True,
    )
    try:
        thread.start()
    except Exception:
        with _LOCK:
            if _BUILDING.get(key) is event:
                _BUILDING.pop(key, None)
        event.set()
        logger.warning("dashboard snapshot worker start failed for %s", key, exc_info=True)
        return None
    return event


def _run_build(key: str, rebuild: Callable[[Any], Any], event: threading.Event, endpoint: str) -> None:
    global _ACTIVE_BUILD
    session = None
    # The gate covers the DB session and rebuild only; queued keys already
    # hold their single-flight Event so callers still wait/fail-open normally.
    with _BUILD_GATE:
        started = time.perf_counter()
        with _LOCK:
            _ACTIVE_BUILD = key
        try:
            from app.core.db import SessionLocal

            session = SessionLocal()
            payload = rebuild(session)
            if not isinstance(payload, dict):
                raise TypeError("snapshot builder must return a dict payload")
            duration_ms = (time.perf_counter() - started) * 1000.0
            store(key, payload, duration_ms)
            with _LOCK:
                _LAST_ERROR.pop(key, None)
                _SUCCESS_FINISHED[key] = time.time()
            logger.info("dashboard snapshot rebuilt key=%s duration_ms=%.1f", key, duration_ms)
        except Exception as exc:  # noqa: BLE001 - background worker must never crash the app
            with _LOCK:
                _LAST_ERROR[key] = (type(exc).__name__ + ": " + str(exc))[:500]
            try:
                if session is not None:
                    session.rollback()
            except Exception:
                pass
            logger.warning("dashboard snapshot rebuild failed for %s: %s", key, exc)
        finally:
            try:
                if session is not None:
                    session.close()
            except Exception:
                pass
            with _LOCK:
                _LAST_ATTEMPT[key] = time.time()
                _ACTIVE_BUILD = None
                if _BUILDING.get(key) is event:
                    _BUILDING.pop(key, None)
    event.set()


def clear(prefix: str | None = None) -> None:
    """Drop in-memory entries and matching on-disk snapshot files."""
    with _LOCK:
        keys = [k for k in _MEM if prefix is None or k.startswith(prefix)]
        for key in keys:
            _MEM.pop(key, None)
    files: list[Path] = []
    try:
        directory = snapshot_dir()
        if directory.is_dir():
            if prefix is None:
                files = list(directory.glob("*.json"))
            else:
                for path in directory.glob("*.json"):
                    try:
                        raw = json.loads(path.read_text(encoding="utf-8"))
                    except Exception:
                        continue
                    if str(raw.get("key", "")).startswith(prefix):
                        files.append(path)
    except Exception:
        logger.debug("dashboard snapshot clear failed", exc_info=True)
    for path in files:
        try:
            path.unlink()
        except Exception:
            pass


def status() -> dict[str, Any]:
    """Diagnostics for tests / ops endpoints (never raises)."""
    with _LOCK:
        building = list(_BUILDING)
        return {
            "enabled": snapshot_enabled(),
            "ttl_seconds": snapshot_ttl(),
            "wait_seconds": snapshot_wait(),
            "min_window_seconds": snapshot_min_window(),
            "min_flows": snapshot_min_flows(),
            "building": building,
            "active_build": _ACTIVE_BUILD,
            "min_refresh_seconds": min_refresh_interval(),
            "last_error": dict(_LAST_ERROR),
            "last_attempt_at": dict(_LAST_ATTEMPT),
            "cached_keys": list(_MEM),
        }


def reset_for_tests() -> None:
    """Clear in-memory state without touching disk (unit tests only)."""
    with _LOCK:
        _MEM.clear()
        _BUILDING.clear()
        _LAST_ERROR.clear()
        _LAST_ATTEMPT.clear()
        _SUCCESS_FINISHED.clear()
