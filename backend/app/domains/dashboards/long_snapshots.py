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
* local only (one JSON file per key) - no new dependency, offline ok;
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
# Concurrent traffic/geo/topology builds on the same 7M-flow database
# multiply I/O, RAM and writer pressure; queued keys stay in _BUILDING.
# t12/T5: the old single global gate let one slow builder starve every other
# snapshot until it expired again.  Builds now share a small bounded pool
# (default 3, operator-configurable); single-flight per key is unchanged.
_BUILD_SLOT_COND = threading.Condition(_LOCK)
_RUNNING_BUILDS: set[str] = set()
_ACTIVE_BUILD: str | None = None
# Successful builds are not restarted more often than this, even when TTL is
# shorter than the build itself (stale-while-revalidate refresh storm guard).
_SUCCESS_FINISHED: dict[str, float] = {}
# t27: remember how long each build took.  A refresh cadence shorter than the
# build itself is a rebuild loop: the result is stale again before the worker
# can finish.  Both success spacing and failure cooldown are derived from it.
_LAST_DURATION_MS: dict[str, float] = {}
_LAST_FAILURE_DURATION_MS: dict[str, float] = {}
_MEM_MAX = 64
# Active refreshers registered by _cached_long.  The scheduler wakes before
# the freshness budget expires, so a healthy process refreshes snapshots
# proactively instead of waiting for the first request after expiry.
_REFRESHERS: dict[str, dict[str, Any]] = {}
_SCHEDULER_WAKE = threading.Event()
_SCHEDULER_THREAD: threading.Thread | None = None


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


def refresh_factor() -> float:
    """Multiplier applied to the measured build duration (never below 1.0)."""
    return _env_float("NDR_DASHBOARD_SNAPSHOT_REFRESH_FACTOR", 1.0, 1.0, 10.0)


def snapshot_concurrency() -> int:
    """Maximum simultaneous heavy snapshot builds (bounded, default 3)."""
    return max(1, min(8, _env_int("NDR_DASHBOARD_SNAPSHOT_CONCURRENCY", 3)))


def snapshot_autorefresh() -> bool:
    raw = os.environ.get("NDR_DASHBOARD_SNAPSHOT_AUTOREFRESH")
    if raw is None:
        return True
    return raw.strip().lower() not in ("0", "false", "off", "no")


def snapshot_scheduler_interval() -> float:
    return _env_float("NDR_DASHBOARD_SNAPSHOT_SCHEDULER_INTERVAL", 1.0, 0.05, 30.0)


def snapshot_autorefresh_max_build_s() -> float:
    """Stop proactive background refreshes when one snapshot build is too slow.

    On very large / uncompressed flow tables a 24h traffic/geo/topology build
    can take minutes.  Rebuilding such a snapshot in the background on every
    TTL cycle keeps the database saturated and starves live capture writes,
    so slow builds are refreshed only on demand (when a request finds the
    snapshot stale).  ``0`` disables the guard (no upper bound).
    """
    return _env_float("NDR_DASHBOARD_SNAPSHOT_AUTOREFRESH_MAX_BUILD_S", 30.0, 0.0)


def snapshot_warm_max_flows() -> int:
    """Maximum Flow id/row count that still gets startup snapshot warmup.

    Startup warmup exists to make the first 24h dashboard request fast on
    mid-sized databases.  When the flow table is already huge, the warmup
    itself runs multi-minute full-range aggregates during boot and competes
    with live capture persistence; skip it in that case.  ``0`` means no
    upper bound (keep the old behaviour).
    """
    return _env_int("NDR_DASHBOARD_WARM_MAX_FLOWS", 5000000)


def _refresh_lead_for(duration_s: float) -> float:
    grace = _env_float("NDR_DASHBOARD_SNAPSHOT_REFRESH_GRACE", 5.0, 0.0, 60.0)
    return max(0.0, duration_s) * refresh_factor() * 1.25 + grace


def _refresh_cadence_for(duration_s: float, ttl: float) -> float:
    """Spacing between completed builds for a measured build duration.

    Start early enough to finish before the TTL when possible.  If one build
    is longer than the TTL, spacing at least the duration avoids a hot loop;
    freshness_for() then reports the honestly attainable age (roughly two
    build durations), never a fabricated generated_at.
    """
    if ttl <= 0:
        return 0.0
    duration_s = max(0.0, duration_s)
    base = min_refresh_interval()
    duration_guard = duration_s * refresh_factor()
    guard = 0.0 if base <= 0 else max(base, duration_guard)
    proactive = max(0.0, ttl - _refresh_lead_for(duration_s))
    if proactive <= 0:
        # Build slower than the TTL: cadence of at least one build prevents a
        # rebuild loop even when the operator set MIN_REFRESH=0.
        return max(guard, duration_guard)
    return max(guard, proactive)


def refresh_cadence_for(key: str, duration_s: float | None = None) -> float:
    if duration_s is None:
        duration_s = max(0.0, _LAST_DURATION_MS.get(key, 0.0) / 1000.0)
    return _refresh_cadence_for(duration_s, snapshot_ttl())


def freshness_for(key: str, duration_s: float | None = None) -> float:
    """Age (seconds) during which the backend still calls this entry fresh.

    Fast builders refresh inside the TTL, so this is the TTL.  A builder slower
    than the TTL cannot satisfy it: budget one cadence plus one build plus the
    same scheduling lead, and expose that number to clients as fresh_for_ms.
    """
    ttl = snapshot_ttl()
    if duration_s is None:
        duration_s = max(0.0, _LAST_DURATION_MS.get(key, 0.0) / 1000.0)
    duration_s = max(0.0, duration_s)
    if ttl <= 0:
        return 0.0
    lead = _refresh_lead_for(duration_s)
    cadence = _refresh_cadence_for(duration_s, ttl)
    return max(ttl, cadence + lead)


def min_refresh_for(key: str) -> float:
    """Per-key minimum spacing, at least the last measured build duration.

    An explicit NDR_DASHBOARD_SNAPSHOT_MIN_REFRESH=0 disables the guard
    entirely (used by tests and by operators who prefer the old behaviour).
    """
    base = min_refresh_interval()
    if base <= 0:
        return 0.0
    duration_s = max(0.0, _LAST_DURATION_MS.get(key, 0.0) / 1000.0)
    return max(base, duration_s * refresh_factor())


def cooldown_for(key: str) -> float:
    """Failure backoff, at least the duration of the failed attempt.

    Aggressive cadence (TTL shorter than build time) must not turn into a
    rebuild loop, but an explicit 0 still disables the cooldown.
    """
    base = error_cooldown()
    if base <= 0:
        return 0.0
    failed_s = max(0.0, _LAST_FAILURE_DURATION_MS.get(key, 0.0) / 1000.0)
    return max(base, failed_s * refresh_factor())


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
        now = time.time()
        if err is not None and (now - _LAST_ATTEMPT.get(key, 0.0)) < cooldown_for(key):
            return None
        finished = _SUCCESS_FINISHED.get(key)
        if finished is not None and (now - finished) < min_refresh_for(key):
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


def _ensure_scheduler_locked() -> None:
    global _SCHEDULER_THREAD
    if _SCHEDULER_THREAD is not None and _SCHEDULER_THREAD.is_alive():
        return
    _SCHEDULER_WAKE.clear()
    thread = threading.Thread(target=_scheduler_loop, name="ndr-dash-snapshot-scheduler", daemon=True)
    _SCHEDULER_THREAD = thread
    try:
        thread.start()
    except Exception:
        _SCHEDULER_THREAD = None
        logger.warning("dashboard snapshot scheduler start failed", exc_info=True)


def register_refresh(
    key: str,
    rebuild: Callable[[Any], Any],
    *,
    endpoint: str = "",
    computed_at: float | None = None,
    duration_ms: float | None = None,
) -> None:
    """Remember how to rebuild a served snapshot and when it should next run.

    Called by _cached_long for every served/hit snapshot.  Registration is in
    memory only; after a restart the first request registers the persisted
    entry again.  Rebuilds always receive a fresh session, never a request's.
    """
    if not snapshot_enabled() or not snapshot_autorefresh():
        return
    max_build = snapshot_autorefresh_max_build_s()
    if max_build > 0:
        measured_s = (
            max(0.0, float(duration_ms) / 1000.0)
            if duration_ms is not None
            else max(0.0, _LAST_DURATION_MS.get(key, 0.0) / 1000.0)
        )
        if measured_s > max_build:
            with _LOCK:
                _REFRESHERS.pop(key, None)
            return
    now = time.time()
    with _LOCK:
        duration_s = (
            max(0.0, float(duration_ms) / 1000.0)
            if duration_ms is not None
            else max(0.0, _LAST_DURATION_MS.get(key, 0.0) / 1000.0)
        )
        if key in _BUILDING:
            due_at = now + snapshot_scheduler_interval()
        elif computed_at is not None:
            due_at = float(computed_at) + refresh_cadence_for(key, duration_s)
        else:
            due_at = now
        _REFRESHERS[key] = {
            "rebuild": rebuild,
            "endpoint": endpoint,
            "due_at": due_at,
        }
        _ensure_scheduler_locked()
        _SCHEDULER_WAKE.set()


def _scheduler_loop() -> None:
    global _SCHEDULER_THREAD
    while True:
        with _LOCK:
            _SCHEDULER_WAKE.clear()
            if not _REFRESHERS or not snapshot_autorefresh() or not snapshot_enabled():
                _SCHEDULER_THREAD = None
                return
            now = time.time()
            max_build = snapshot_autorefresh_max_build_s()
            if max_build > 0:
                for slow_key in [
                    key for key in _REFRESHERS
                    if (_LAST_DURATION_MS.get(key, 0.0) / 1000.0) > max_build
                ]:
                    _REFRESHERS.pop(slow_key, None)
            due = [
                (key, item["rebuild"], str(item.get("endpoint") or ""))
                for key, item in _REFRESHERS.items()
                if item["due_at"] <= now and key not in _BUILDING
            ]
            future = [
                item["due_at"]
                for key, item in _REFRESHERS.items()
                if key not in _BUILDING and item["due_at"] > now
            ]
            sleep_for = snapshot_scheduler_interval()
            if future:
                sleep_for = min(sleep_for, max(0.01, min(future) - now))
        if due:
            for key, rebuild, endpoint in due:
                ready = request_refresh(key, rebuild, endpoint=endpoint)
                if ready is not None:
                    continue
                # Refused (failure cooldown or spacing guard): reschedule at
                # the exact earliest permitted time instead of polling hot.
                with _LOCK:
                    item = _REFRESHERS.get(key)
                    if item is None:
                        continue
                    now = time.time()
                    remaining = 0.0
                    if _LAST_ERROR.get(key) is not None:
                        remaining = max(remaining, _LAST_ATTEMPT.get(key, 0.0) + cooldown_for(key) - now)
                    finished = _SUCCESS_FINISHED.get(key)
                    if finished is not None:
                        remaining = max(remaining, finished + min_refresh_for(key) - now)
                    if key in _BUILDING:
                        remaining = max(remaining, snapshot_scheduler_interval())
                    if remaining <= 0:
                        remaining = snapshot_scheduler_interval()
                    item["due_at"] = now + remaining
            continue
        _SCHEDULER_WAKE.wait(sleep_for)


def _run_build(key: str, rebuild: Callable[[Any], Any], event: threading.Event, endpoint: str) -> None:
    global _ACTIVE_BUILD
    session = None
    # The bounded pool covers the DB session and rebuild only; queued keys
    # already hold their single-flight Event so callers still wait/fail-open.
    acquired = False
    with _LOCK:
        while len(_RUNNING_BUILDS) >= snapshot_concurrency() and key not in _RUNNING_BUILDS:
            _BUILD_SLOT_COND.wait(timeout=0.5)
        _RUNNING_BUILDS.add(key)
        acquired = True
        _ACTIVE_BUILD = key
    try:
        started = time.perf_counter()
        try:
            from app.core.db import SessionLocal

            session = SessionLocal()
            payload = rebuild(session)
            if not isinstance(payload, dict):
                raise TypeError("snapshot builder must return a dict payload")
            duration_ms = (time.perf_counter() - started) * 1000.0
            store(key, payload, duration_ms)
            with _LOCK:
                finished = time.time()
                _LAST_ERROR.pop(key, None)
                _SUCCESS_FINISHED[key] = finished
                _LAST_DURATION_MS[key] = duration_ms
                _LAST_FAILURE_DURATION_MS.pop(key, None)
                refresher = _REFRESHERS.get(key)
                if refresher is not None:
                    refresher["due_at"] = finished + refresh_cadence_for(key, duration_ms / 1000.0)
            logger.info("dashboard snapshot rebuilt key=%s duration_ms=%.1f next_refresh_in_s=%.1f", key, duration_ms, refresh_cadence_for(key, duration_ms / 1000.0))
        except Exception as exc:  # noqa: BLE001 - background worker must never crash the app
            failed_ms = (time.perf_counter() - started) * 1000.0
            with _LOCK:
                _LAST_ERROR[key] = (type(exc).__name__ + ": " + str(exc))[:500]
                _LAST_FAILURE_DURATION_MS[key] = failed_ms
                refresher = _REFRESHERS.get(key)
                if refresher is not None:
                    refresher["due_at"] = time.time() + max(
                        snapshot_scheduler_interval(), cooldown_for(key)
                    )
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
                if acquired:
                    _RUNNING_BUILDS.discard(key)
                    _ACTIVE_BUILD = next(iter(_RUNNING_BUILDS), None)
                    _BUILD_SLOT_COND.notify_all()
                if _BUILDING.get(key) is event:
                    _BUILDING.pop(key, None)
    except Exception:
        logger.exception("dashboard snapshot worker failed unexpectedly for %s", key)
    event.set()


def clear(prefix: str | None = None) -> None:
    """Drop in-memory entries and matching on-disk snapshot files."""
    with _LOCK:
        keys = [k for k in _MEM if prefix is None or k.startswith(prefix)]
        for key in keys:
            _MEM.pop(key, None)
        refresh_keys = [k for k in _REFRESHERS if prefix is None or k.startswith(prefix)]
        for key in refresh_keys:
            _REFRESHERS.pop(key, None)
        if refresh_keys:
            _SCHEDULER_WAKE.set()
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
        now = time.time()
        refresh_not_before = {
            k: f + min_refresh_for(k) for k, f in _SUCCESS_FINISHED.items()
        }
        cooldown_until = {
            k: _LAST_ATTEMPT.get(k, 0.0) + cooldown_for(k) for k in _LAST_ERROR
        }
        return {
            "enabled": snapshot_enabled(),
            "ttl_seconds": snapshot_ttl(),
            "wait_seconds": snapshot_wait(),
            "min_window_seconds": snapshot_min_window(),
            "min_flows": snapshot_min_flows(),
            "building": building,
            "active_build": _ACTIVE_BUILD,
            "active_builds": sorted(_RUNNING_BUILDS),
            "min_refresh_seconds": min_refresh_interval(),
            "refresh_factor": refresh_factor(),
            "concurrency": snapshot_concurrency(),
            "autorefresh": snapshot_autorefresh(),
            "scheduler_alive": bool(_SCHEDULER_THREAD is not None and _SCHEDULER_THREAD.is_alive()),
            "refresh_registered_keys": list(_REFRESHERS),
            "last_duration_ms": dict(_LAST_DURATION_MS),
            "refresh_not_before_at": refresh_not_before,
            "failure_cooldown_until_at": cooldown_until,
            "last_error": dict(_LAST_ERROR),
            "last_attempt_at": dict(_LAST_ATTEMPT),
            "cached_keys": list(_MEM),
        }


def reset_for_tests() -> None:
    """Clear in-memory state without touching disk (unit tests only)."""
    global _ACTIVE_BUILD
    with _LOCK:
        _MEM.clear()
        _BUILDING.clear()
        _LAST_ERROR.clear()
        _LAST_ATTEMPT.clear()
        _SUCCESS_FINISHED.clear()
        _LAST_DURATION_MS.clear()
        _LAST_FAILURE_DURATION_MS.clear()
        _REFRESHERS.clear()
        _RUNNING_BUILDS.clear()
        _ACTIVE_BUILD = None
        _SCHEDULER_WAKE.set()
        _BUILD_SLOT_COND.notify_all()
