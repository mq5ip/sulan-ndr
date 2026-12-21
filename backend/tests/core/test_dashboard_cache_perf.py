"""Dashboard cache/query-count regression coverage (t3)."""
from __future__ import annotations

import threading
from datetime import timedelta

from sqlalchemy import event, text

from app.core import utcnow
from app.core.db import engine
from app.domains.dashboards import service as dashboards


def _record_statements() -> tuple[list[str], object]:
    statements: list[str] = []
    owner = threading.get_ident()

    def on_before_cursor(conn, cursor, statement, parameters, context, executemany):  # noqa: ANN001
        # The engine is process-global; exclude statements made by background threads.
        if threading.get_ident() != owner:
            return
        statements.append(statement)

    listener = on_before_cursor
    event.listen(engine, "before_cursor_execute", listener)
    return statements, listener


def test_db_stamp_uses_single_union_statement(db_session) -> None:
    """Data-stamp generation is one round trip, not eight COUNT/MAX probes."""
    statements, listener = _record_statements()
    try:
        stamp = dashboards._db_stamp(db_session)
    finally:
        event.remove(engine, "before_cursor_execute", listener)
    assert len(stamp) == 32
    assert sum("UNION ALL" in s.upper() for s in statements) == 1
    assert not any("COUNT(" in s.upper() for s in statements)


def test_named_window_cache_key_ignores_rolling_boundaries() -> None:
    """24h/6h polls share a snapshot despite now()-derived start/end."""
    first = dashboards._cache_key("overview", {"window": "24h", "start": "A", "end": "B"}, "stamp")
    second = dashboards._cache_key("overview", {"window": "24h", "start": "C", "end": "D"}, "stamp")
    assert first == second
    custom_a = dashboards._cache_key("overview", {"window": "custom", "start": "A", "end": "B"}, "stamp")
    custom_b = dashboards._cache_key("overview", {"window": "custom", "start": "C", "end": "D"}, "stamp")
    assert custom_a != custom_b


def test_cached_snapshot_hits_within_ttl_and_realtime_bypasses(monkeypatch, db_session) -> None:
    """Repeated non-realtime reads hit the in-process cache; realtime never does."""
    monkeypatch.setattr(dashboards, "cache_ttl", lambda: 60.0)
    dashboards.clear_cache("perf-test:")
    calls = {"n": 0}

    def build():
        calls["n"] += 1
        return {"value": calls["n"]}

    params = {"window": "24h", "start": "old", "end": "older"}
    first = dashboards._cached(db_session, "perf-test:overview", params, build)
    second = dashboards._cached(db_session, "perf-test:overview", params, build)
    assert first == second == {"value": 1}
    assert calls["n"] == 1

    dashboards._cached(db_session, "perf-test:realtime", params, build, realtime=True)
    dashboards._cached(db_session, "perf-test:realtime", params, build, realtime=True)
    assert calls["n"] == 3
    dashboards.clear_cache("perf-test:")


def test_db_stamp_ignores_raw_flows_but_tracks_mutated_entities(db_session) -> None:
    """Raw flows are inserted continuously by capture; including them in the
    cache stamp made 24h/7d TTL snapshots unreachable and re-ran heavy scans on
    every poll. Alert/incident/asset mutations must still invalidate at once."""
    statements, listener = _record_statements()
    try:
        stamp = dashboards._db_stamp(db_session)
    finally:
        event.remove(engine, "before_cursor_execute", listener)
    assert len(stamp) == 32
    union = next(s for s in statements if "UNION ALL" in s.upper())
    lowered = union.lower()
    assert " from flows" not in lowered
    assert "from alerts" in lowered
    assert "from incidents" in lowered
    assert "from assets" in lowered


def test_cached_snapshot_hits_with_stable_stamp_and_misses_when_entities_change(
    monkeypatch, db_session
) -> None:
    monkeypatch.setattr(dashboards, "cache_ttl", lambda: 60.0)
    stamps = {"n": 0}

    def bumping_stamp(db):
        return f"stamp-{stamps['n']}"

    monkeypatch.setattr(dashboards, "_db_stamp", bumping_stamp)
    dashboards.clear_cache("perf-test:")
    calls = {"n": 0}

    def build():
        calls["n"] += 1
        return {"value": calls["n"]}

    params = {"window": "24h", "start": "old", "end": "older"}
    first = dashboards._cached(db_session, "perf-test:overview", params, build)
    second = dashboards._cached(db_session, "perf-test:overview", params, build)
    assert first == second == {"value": 1}
    assert calls["n"] == 1
    stamps["n"] += 1
    third = dashboards._cached(db_session, "perf-test:overview", params, build)
    assert third == {"value": 2}
    assert calls["n"] == 2
    dashboards.clear_cache("perf-test:")


def test_realtime_threat_stats_uses_two_aggregate_statements(db_session) -> None:
    """Six separate COUNT/MAX queries collapse to one alert + one incident statement."""
    end = utcnow()
    start = end - timedelta(hours=1)
    statements, listener = _record_statements()
    try:
        counts, _latest = dashboards._realtime_threat_stats(db_session, start, end)
    finally:
        event.remove(engine, "before_cursor_execute", listener)
    assert set(counts) >= {"alerts_new", "incidents_active", "incidents_new"}
    selects = [s for s in statements if s.lstrip().upper().startswith("SELECT")]
    assert selects, "the test's own aggregate statements were not observed"
    assert len(selects) <= 2


def test_realtime_singleflight_key_includes_endpoint_options_and_normalizes_boundaries(
    monkeypatch, db_session
) -> None:
    keys: list[str] = []

    def record(key, builder):
        keys.append(key)
        return builder()

    monkeypatch.setattr(dashboards, "_singleflight", record)
    base = {"window": "realtime", "start": "A", "end": "B", "limit": 80, "include_probes": True}
    dashboards._cached(db_session, "topology", base, lambda: 1, realtime=True)
    dashboards._cached(db_session, "topology", {**base, "start": "later", "end": "newer"}, lambda: 2, realtime=True)
    dashboards._cached(db_session, "topology", {**base, "limit": 200}, lambda: 3, realtime=True)
    dashboards._cached(
        db_session, "topology", {**base, "include_probes": False}, lambda: 4, realtime=True
    )
    assert len(keys) == 4
    assert keys[0] == keys[1]
    assert len(set(keys)) == 3
    assert keys[0] != keys[2] and keys[0] != keys[3] and keys[2] != keys[3]


def test_singleflight_wait_is_configurable_and_times_out_then_rebuilds(monkeypatch) -> None:
    """Followers must outwait a >30s long-window build; a shorter configured
    wait still falls back to an own rebuild instead of returning None."""
    monkeypatch.delenv("NDR_DASHBOARD_INFLIGHT_WAIT", raising=False)
    assert dashboards._inflight_wait_seconds() == 120.0
    monkeypatch.setenv("NDR_DASHBOARD_INFLIGHT_WAIT", "0")
    assert dashboards._inflight_wait_seconds() == 1.0
    monkeypatch.setenv("NDR_DASHBOARD_INFLIGHT_WAIT", "9999")
    assert dashboards._inflight_wait_seconds() == 600.0
    monkeypatch.setenv("NDR_DASHBOARD_INFLIGHT_WAIT", "not-a-number")
    assert dashboards._inflight_wait_seconds() == 120.0

    monkeypatch.setenv("NDR_DASHBOARD_INFLIGHT_WAIT", "0.05")
    started = threading.Event()
    release = threading.Event()
    results: list[object] = []

    def slow_build():
        started.set()
        release.wait(5)
        return {"leader": True}

    key = "perf-test:slow-leader"
    leader = threading.Thread(target=lambda: results.append(dashboards._singleflight(key, slow_build)))
    leader.start()
    try:
        assert started.wait(5)
        value = dashboards._singleflight(key, lambda: {"fallback": True})
    finally:
        release.set()
        leader.join(5)
    assert value == {"fallback": True}
    assert results == [{"leader": True}]
    assert not [k for k in dashboards._INFLIGHT if k == key]
