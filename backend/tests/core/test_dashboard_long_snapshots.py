"""Long-window dashboard snapshot regression tests (t17)."""
from __future__ import annotations

import threading
import time
from datetime import timedelta

from sqlalchemy import bindparam, event, text

from app.core import utcnow
from app.core.db import engine
from app.domains.dashboards import long_snapshots
from app.domains.dashboards import service as dashboards
from app.models import Flow


def _wait(predicate, timeout: float = 5.0, interval: float = 0.02) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return bool(predicate())


def _flow(db, index: int = 0, **overrides):
    values = dict(
        src_ip="10.0.0.1",
        dst_ip="10.0.0.2",
        src_port=40000 + index,
        dst_port=80,
        protocol="TCP",
        app_protocol="HTTP",
        direction="lateral",
        start_time=utcnow() - timedelta(minutes=5),
        bytes_total=100 + index,
        packets_total=2,
        alert_count=0,
        src_asset_id=None,
        dst_asset_id=None,
    )
    values.update(overrides)
    row = Flow(**values)
    db.add(row)
    return row


def _seed_flows(db) -> None:
    for index in range(3):
        _flow(db, index)
    db.commit()


def _record_statements():
    statements: list[str] = []
    owner_thread = threading.get_ident()

    def listener(conn, cursor, statement, parameters, context, executemany):  # noqa: ANN001
        current = threading.current_thread()
        # The traffic 24h first-build assertion intentionally observes SQL
        # executed by the freshly requested snapshot worker, not just the
        # requesting test thread. Allow only that snapshot worker; exclude
        # global warm/scheduler/event-bus threads.
        if current.ident != owner_thread and current.name != "ndr-dash-snapshot-traffic":
            return
        statements.append(statement)

    event.listen(engine, "before_cursor_execute", listener)
    return statements, listener


def _plain_geo_sql():
    """The plain aggregation equivalent to _GEO_FLOW_SQL (no index hint)."""
    return text(
        "SELECT src_ip, dst_ip, COALESCE(sum(bytes_total), 0), count(id) "
        "FROM flows WHERE start_time >= :start AND start_time < :end "
        "GROUP BY src_ip, dst_ip"
    ).bindparams(
        bindparam("start", type_=Flow.start_time.type),
        bindparam("end", type_=Flow.start_time.type),
    )


def _plain_topology_sql():
    """The plain aggregation equivalent to _TOPOLOGY_FLOW_SQL."""
    return text(
        "SELECT src_ip, dst_ip, protocol, app_protocol, direction, "
        "COALESCE(sum(bytes_total), 0), COALESCE(sum(packets_total), 0), "
        "count(id), COALESCE(sum(alert_count), 0), min(start_time), min(id) "
        "FROM flows WHERE start_time >= :start AND start_time < :end "
        "GROUP BY src_ip, dst_ip, protocol, app_protocol, direction"
    ).bindparams(
        bindparam("start", type_=Flow.start_time.type),
        bindparam("end", type_=Flow.start_time.type),
    )


def test_snapshot_key_normalizes_named_window_but_keeps_options() -> None:
    first = dashboards._snapshot_key("traffic", {"window": "24h", "start": "A", "end": "B"})
    second = dashboards._snapshot_key("traffic", {"window": "24h", "start": "C", "end": "D"})
    assert first == second
    limited = dashboards._snapshot_key("topology", {"window": "24h", "start": "A", "end": "B", "limit": 20})
    wide = dashboards._snapshot_key("topology", {"window": "24h", "start": "A", "end": "B", "limit": 80})
    assert limited != wide
    probes = dashboards._snapshot_key("topology", {"window": "24h", "limit": 20, "include_probes": False})
    assert probes != limited
    custom_a = dashboards._snapshot_key("geo", {"window": "custom", "start": "A", "end": "B"})
    custom_b = dashboards._snapshot_key("geo", {"window": "custom", "start": "C", "end": "B"})
    assert custom_a != custom_b
    assert dashboards._snapshot_key("geo", {"window": "24h"}) != first


def test_snapshot_eligibility_only_for_large_named_long_windows(db_session, monkeypatch) -> None:
    _seed_flows(db_session)
    monkeypatch.delenv("NDR_DASHBOARD_SNAPSHOT", raising=False)
    monkeypatch.setenv("NDR_DASHBOARD_SNAPSHOT_MIN_FLOWS", "1")
    assert dashboards._snapshot_eligible(db_session, "traffic", {"window": "24h"}) is True
    assert dashboards._snapshot_eligible(db_session, "geo", {"window": "7d"}) is True
    assert dashboards._snapshot_eligible(db_session, "traffic", {"window": "1h"}) is False
    assert dashboards._snapshot_eligible(db_session, "traffic", {"window": "realtime"}) is False
    custom = {"window": "custom", "start": "2026-01-01T00:00:00Z", "end": "2026-01-02T00:00:00Z"}
    assert dashboards._snapshot_eligible(db_session, "traffic", custom) is False
    assert dashboards._snapshot_eligible(db_session, "overview", {"window": "24h"}) is False
    monkeypatch.setenv("NDR_DASHBOARD_SNAPSHOT", "0")
    assert dashboards._snapshot_eligible(db_session, "traffic", {"window": "24h"}) is False
    monkeypatch.setenv("NDR_DASHBOARD_SNAPSHOT", "1")
    monkeypatch.setenv("NDR_DASHBOARD_SNAPSHOT_MIN_FLOWS", "100000")
    assert dashboards._snapshot_eligible(db_session, "traffic", {"window": "24h"}) is False


def test_placeholder_payloads_are_well_formed() -> None:
    win = dashboards.resolve_window("24h")
    traffic = dashboards._snapshot_placeholder("traffic", win, {"window": "24h"})
    assert traffic["computing"] is True and traffic["degraded"] is True
    assert traffic["kpi"] == {"flows": 0, "bytes": 0, "packets": 0, "avg_bytes_per_flow": 0.0}
    assert len(traffic["timeline"]) == len(dashboards._buckets(win))
    assert traffic["window"] == "24h"
    for field in (
        "protocol_distribution",
        "app_protocol_distribution",
        "direction_distribution",
        "top_conversations",
        "top_assets",
        "top_ports",
    ):
        assert traffic[field] == []
    topo = dashboards._snapshot_placeholder("topology", win, {"window": "24h", "limit": 25, "include_probes": False})
    assert topo["nodes"] == [] and topo["edges"] == []
    assert topo["meta"]["max_nodes"] == 25
    assert topo["meta"]["include_probes"] is False
    assert topo["meta"]["scope"] == "assets+ip"
    assert topo["meta"]["node_count"] == 0 and topo["meta"]["edge_count"] == 0
    assert topo["computing"] is True and topo["degraded"] is True
    geo = dashboards._snapshot_placeholder("geo", win, {"window": "24h"})
    assert geo["points"] == [] and geo["arcs"] == [] and geo["countries"] == []
    assert geo["geo_source"] == "none" and geo["degraded"] is True
    assert geo["geoip"]["available"] is False
    assert geo["public_ip_count"] == 0 and geo["unmatched_public"] == 0
    assert geo["computing"] is True and geo["window"] == "24h"


def test_snapshot_store_roundtrip_disk_and_clear(monkeypatch, tmp_path) -> None:
    monkeypatch.setattr(long_snapshots, "snapshot_dir", lambda: tmp_path / "snaps")
    long_snapshots.reset_for_tests()
    try:
        long_snapshots.store("traffic:24h", {"kpi": {"flows": 3}, "note": "中文"}, 12.5)
        snap_dir = tmp_path / "snaps"
        assert len(list(snap_dir.glob("*.json"))) == 1
        assert list(snap_dir.glob("*.tmp")) == []
        first = long_snapshots.load("traffic:24h")
        assert first is not None and first["payload"]["kpi"]["flows"] == 3
        assert first["duration_ms"] == 12.5
        long_snapshots.reset_for_tests()  # drop memory -> read back from disk
        again = long_snapshots.load("traffic:24h")
        assert again is not None and again["payload"]["note"] == "中文"
        long_snapshots.store("geo:24h", {"points": []}, 1.0)
        long_snapshots.clear("traffic:")
        assert long_snapshots.load("traffic:24h") is None
        assert long_snapshots.load("geo:24h") is not None
        assert len(list(snap_dir.glob("*.json"))) == 1
        long_snapshots.clear()
        assert list(snap_dir.glob("*.json")) == []
        # corrupt or mismatched files are ignored, never raised
        bad_path = long_snapshots._path("bad:24h")
        bad_path.parent.mkdir(parents=True, exist_ok=True)
        bad_path.write_text("{not json", encoding="utf-8")
        assert long_snapshots.load("bad:24h") is None
        wrong_path = long_snapshots._path("x:24h")
        wrong_path.write_text('{"key": "y:24h", "payload": {}}', encoding="utf-8")
        assert long_snapshots.load("x:24h") is None
    finally:
        long_snapshots.reset_for_tests()


def test_request_refresh_single_flight_and_error_cooldown(monkeypatch, tmp_path) -> None:
    monkeypatch.setattr(long_snapshots, "snapshot_dir", lambda: tmp_path / "snaps")
    long_snapshots.reset_for_tests()
    gate = threading.Event()
    try:
        def boom(session):  # noqa: ANN001
            raise RuntimeError("snapshot boom")

        failed = long_snapshots.request_refresh("err-key", boom, endpoint="traffic")
        assert failed is not None and failed.wait(5.0)
        status = long_snapshots.status()
        assert "snapshot boom" in status["last_error"]["err-key"]
        assert "err-key" in status["last_attempt_at"]
        assert long_snapshots.request_refresh("err-key", boom) is None  # cooldown
        monkeypatch.setenv("NDR_DASHBOARD_SNAPSHOT_ERROR_COOLDOWN", "0")
        calls = []

        def slow(session):  # noqa: ANN001
            calls.append(session is not None)
            gate.wait(5)
            return {"ok": True}

        first = long_snapshots.request_refresh("err-key", slow)
        assert first is not None and first is not failed
        assert long_snapshots.request_refresh("err-key", slow) is first  # single-flight
        gate.set()
        assert first.wait(5.0)
        assert calls == [True]
        entry = long_snapshots.load("err-key")
        assert entry is not None and entry["payload"] == {"ok": True}
        assert "err-key" not in long_snapshots.status()["last_error"]
        assert "err-key" not in long_snapshots.status()["building"]
    finally:
        gate.set()
        long_snapshots.reset_for_tests()


def test_cached_long_placeholder_then_hit_then_stale_refresh(monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("NDR_DASHBOARD_SNAPSHOT_TTL", "300")
    monkeypatch.setenv("NDR_DASHBOARD_SNAPSHOT_MIN_REFRESH", "0")
    monkeypatch.setenv("NDR_DASHBOARD_SNAPSHOT_WAIT", "0.05")
    monkeypatch.setattr(long_snapshots, "snapshot_dir", lambda: tmp_path / "snaps")
    long_snapshots.reset_for_tests()
    gate = threading.Event()
    calls = {"n": 0}

    def rebuild(session):  # noqa: ANN001
        assert session is not None
        calls["n"] += 1
        gate.wait(5)
        return {"kpi": {"flows": calls["n"]}, "degraded": False}

    placeholder = lambda: {"degraded": True, "computing": True}  # noqa: E731
    params = {"window": "24h", "start": "A", "end": "B"}
    key = dashboards._snapshot_key("traffic", params)
    try:
        started = time.monotonic()
        cold = dashboards._cached_long("traffic", params, rebuild, placeholder)
        assert cold == {"degraded": True, "computing": True}
        assert time.monotonic() - started < 3
        assert key in long_snapshots.status()["building"]
        gate.set()
        assert _wait(
            lambda: long_snapshots.load(key) is not None and not long_snapshots.status()["building"]
        )
        hit = dashboards._cached_long("traffic", params, rebuild, placeholder)
        assert hit["kpi"]["flows"] == 1
        assert "computing" not in hit and hit["snapshot_age_ms"] >= 0
        assert calls["n"] == 1
        # age the snapshot beyond the TTL: stale payload is served and one
        # background rebuild is scheduled.
        entry = long_snapshots.load(key)
        assert entry is not None
        entry["computed_at"] -= 10_000
        stale = dashboards._cached_long("traffic", params, rebuild, placeholder)
        assert stale["snapshot_stale"] is True and stale["kpi"]["flows"] == 1
        assert _wait(
            lambda: calls["n"] == 2 and not long_snapshots.status()["building"] and long_snapshots.load(key)["computed_at"] > entry["computed_at"] + 1
        )
        fresh = dashboards._cached_long("traffic", params, rebuild, placeholder)
        assert "snapshot_stale" not in fresh
        assert fresh["kpi"]["flows"] == 2
        assert calls["n"] == 2
    finally:
        gate.set()
        assert _wait(lambda: not long_snapshots.status()["building"])
        long_snapshots.reset_for_tests()


def test_geo_and_topology_grouped_sql_and_plain_statements_agree(db_session, monkeypatch) -> None:
    monkeypatch.setattr(dashboards, "cache_ttl", lambda: 0.0)
    _seed_flows(db_session)
    now = utcnow()
    start = (now - timedelta(hours=1)).isoformat()
    end = (now + timedelta(minutes=1)).isoformat()
    statements, listener = _record_statements()
    try:
        geo = dashboards.geo(db_session, start=start, end=end)
        topo = dashboards.topology(db_session, start=start, end=end)
    finally:
        event.remove(engine, "before_cursor_execute", listener)
    # t31: PostgreSQL has no INDEXED BY hint; the grouped parameterised SQL
    # (which can use the covering index) is still what the dashboard executes.
    assert any("GROUP BY src_ip, dst_ip" in s and "FROM flows" in s for s in statements)
    assert any("GROUP BY src_ip, dst_ip, protocol, app_protocol, direction" in s for s in statements)
    assert {p["ip"] for p in geo["points"]} == {"10.0.0.1", "10.0.0.2"}
    assert topo["meta"]["node_count"] == 2 and topo["meta"]["edge_count"] == 1
    geo_points = geo["points"]
    topo_nodes = topo["nodes"]
    topo_edges = topo["edges"]
    # The plain aggregation statements (the ORM fallback shape) must return
    # exactly the same data as the covering-index SQL.
    monkeypatch.setattr(dashboards, "_GEO_FLOW_SQL", _plain_geo_sql())
    monkeypatch.setattr(dashboards, "_TOPOLOGY_FLOW_SQL", _plain_topology_sql())
    geo_fallback = dashboards.geo(db_session, start=start, end=end)
    topo_fallback = dashboards.topology(db_session, start=start, end=end)
    assert geo_fallback["points"] == geo_points
    assert topo_fallback["nodes"] == topo_nodes
    assert topo_fallback["edges"] == topo_edges


def test_traffic_24h_serves_snapshot_after_first_build(db_session, monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("NDR_DASHBOARD_SNAPSHOT_MIN_FLOWS", "1")
    monkeypatch.setenv("NDR_DASHBOARD_SNAPSHOT_WAIT", "10")
    monkeypatch.setenv("NDR_DASHBOARD_SNAPSHOT_TTL", "300")
    monkeypatch.delenv("NDR_DASHBOARD_SNAPSHOT", raising=False)
    monkeypatch.setattr(long_snapshots, "snapshot_dir", lambda: tmp_path / "snaps")
    long_snapshots.reset_for_tests()
    dashboards.clear_cache()
    _seed_flows(db_session)
    key = dashboards._snapshot_key("traffic", {"window": "24h"})
    try:
        statements, listener = _record_statements()
        try:
            first = dashboards.traffic(db_session, window="24h")
        finally:
            event.remove(engine, "before_cursor_execute", listener)
        assert first["kpi"]["flows"] == 3
        assert "computing" not in first and "snapshot_age_ms" in first
        assert long_snapshots.load(key) is not None
        # t21: snapshot rebuild aggregates in SQL (eight dimensions plus the
        # epoch-bucketed timeline) instead of streaming every row into Python.
        assert [s for s in statements if "EXTRACT(EPOCH" in s]
        assert [s for s in statements if "GROUP BY 1" in s]
        second = dashboards.traffic(db_session, window="24h")
        assert second["kpi"]["flows"] == 3 and "snapshot_age_ms" in second
        # The synchronous (indexed ORM) builder must return the same data.
        monkeypatch.setenv("NDR_DASHBOARD_SNAPSHOT_MIN_FLOWS", "100000000")
        dashboards.clear_cache()
        assert long_snapshots.load(key) is None
        sync = dashboards.traffic(db_session, window="24h")
        for field in (
            "kpi",
            "protocol_distribution",
            "app_protocol_distribution",
            "direction_distribution",
            "top_conversations",
            "top_assets",
            "top_ports",
        ):
            assert sync[field] == first[field], field
        assert sync["degraded"] is False and first["degraded"] is False
        assert len(sync["timeline"]) == len(first["timeline"])
        for measure in ("bytes", "packets", "flows"):
            assert sum(t[measure] for t in sync["timeline"]) == sum(t[measure] for t in first["timeline"])
    finally:
        dashboards.clear_cache()
        long_snapshots.reset_for_tests()


def test_snapshot_disabled_uses_synchronous_path(db_session, monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("NDR_DASHBOARD_SNAPSHOT", "0")
    monkeypatch.setenv("NDR_DASHBOARD_SNAPSHOT_MIN_FLOWS", "1")
    monkeypatch.setattr(long_snapshots, "snapshot_dir", lambda: tmp_path / "snaps")
    monkeypatch.setattr(dashboards, "cache_ttl", lambda: 60.0)
    long_snapshots.reset_for_tests()
    dashboards.clear_cache()
    _seed_flows(db_session)
    try:
        result = dashboards.traffic(db_session, window="24h")
        assert result["kpi"]["flows"] == 3
        assert "snapshot_age_ms" not in result
        assert not (tmp_path / "snaps").exists()
    finally:
        dashboards.clear_cache()
        long_snapshots.reset_for_tests()


def test_request_refresh_serializes_heavy_builds_across_keys(monkeypatch, tmp_path) -> None:
    monkeypatch.setattr(long_snapshots, "snapshot_dir", lambda: tmp_path / "snaps")
    monkeypatch.setenv("NDR_DASHBOARD_SNAPSHOT_MIN_REFRESH", "0")
    # Explicit operator override: one shared slot preserves the old serial path.
    monkeypatch.setenv("NDR_DASHBOARD_SNAPSHOT_CONCURRENCY", "1")
    long_snapshots.reset_for_tests()
    release = threading.Event()
    first_started = threading.Event()
    second_started = threading.Event()
    order: list[str] = []
    try:
        def first(session):  # noqa: ANN001
            order.append("first-start")
            first_started.set()
            assert release.wait(5)
            order.append("first-end")
            return {"which": "first"}

        def second(session):  # noqa: ANN001
            order.append("second-start")
            second_started.set()
            return {"which": "second"}

        e1 = long_snapshots.request_refresh("key-a", first, endpoint="traffic")
        assert e1 is not None and first_started.wait(5)
        e2 = long_snapshots.request_refresh("key-b", second, endpoint="geo")
        assert e2 is not None
        # Different keys are both tracked as in-flight, but only one uses the DB.
        assert _wait(lambda: set(long_snapshots.status()["building"]) == {"key-a", "key-b"})
        assert not second_started.wait(0.25)
        assert long_snapshots.status()["active_build"] == "key-a"
        assert long_snapshots.request_refresh("key-b", second) is e2
        release.set()
        assert e1.wait(5) and e2.wait(5)
        assert second_started.is_set()
        assert order == ["first-start", "first-end", "second-start"]
        assert long_snapshots.load("key-a")["payload"] == {"which": "first"}
        assert long_snapshots.load("key-b")["payload"] == {"which": "second"}
        assert long_snapshots.status()["active_build"] is None
    finally:
        release.set()
        assert _wait(lambda: not long_snapshots.status()["building"])
        long_snapshots.reset_for_tests()


def test_snapshot_build_pool_is_bounded_and_not_globally_serial(monkeypatch, tmp_path) -> None:
    monkeypatch.setattr(long_snapshots, "snapshot_dir", lambda: tmp_path / "snaps")
    monkeypatch.setenv("NDR_DASHBOARD_SNAPSHOT_MIN_REFRESH", "0")
    monkeypatch.setenv("NDR_DASHBOARD_SNAPSHOT_CONCURRENCY", "2")
    long_snapshots.reset_for_tests()
    release = threading.Event()
    started = {name: threading.Event() for name in ("a", "b", "c")}

    def builder(name):
        def run(session):  # noqa: ANN001
            assert session is not None
            started[name].set()
            assert release.wait(5)
            return {"which": name}
        return run

    events = {}
    try:
        for name in ("a", "b", "c"):
            events[name] = long_snapshots.request_refresh("key-" + name, builder(name))
            assert events[name] is not None
        assert started["a"].wait(5) and started["b"].wait(5)
        # The default pool is 3 but this test explicitly set 2: one slow
        # builder no longer blocks every key, while the third stays queued.
        assert not started["c"].wait(0.25)
        status = long_snapshots.status()
        assert status["concurrency"] == 2
        assert set(status["active_builds"]) == {"key-a", "key-b"}
        assert set(status["building"]) == {"key-a", "key-b", "key-c"}
        release.set()
        assert all(event.wait(5) for event in events.values())
        assert started["c"].is_set()
        assert long_snapshots.load("key-c")["payload"] == {"which": "c"}
        assert long_snapshots.status()["active_builds"] == []
    finally:
        release.set()
        assert _wait(lambda: not long_snapshots.status()["building"])
        long_snapshots.reset_for_tests()


def test_snapshot_scheduler_refreshes_proactively_without_requests(monkeypatch, tmp_path) -> None:
    monkeypatch.setattr(long_snapshots, "snapshot_dir", lambda: tmp_path / "snaps")
    monkeypatch.setenv("NDR_DASHBOARD_SNAPSHOT_MIN_REFRESH", "0")
    monkeypatch.setenv("NDR_DASHBOARD_SNAPSHOT_TTL", "0.5")
    monkeypatch.setenv("NDR_DASHBOARD_SNAPSHOT_REFRESH_GRACE", "0.05")
    monkeypatch.setenv("NDR_DASHBOARD_SNAPSHOT_SCHEDULER_INTERVAL", "0.02")
    monkeypatch.setenv("NDR_DASHBOARD_SNAPSHOT_AUTOREFRESH", "1")
    long_snapshots.reset_for_tests()
    calls = []

    def rebuild(session):  # noqa: ANN001
        calls.append(1)
        return {"n": len(calls)}

    try:
        long_snapshots.register_refresh(
            "auto-key", rebuild, computed_at=time.time(), duration_ms=50
        )
        assert _wait(lambda: len(calls) >= 2, timeout=4.0)
        assert long_snapshots.load("auto-key")["payload"]["n"] >= 2
    finally:
        assert _wait(lambda: not long_snapshots.status()["building"])
        long_snapshots.reset_for_tests()


def test_slow_builder_uses_honest_freshness_budget(monkeypatch, tmp_path) -> None:
    monkeypatch.setattr(long_snapshots, "snapshot_dir", lambda: tmp_path / "snaps")
    monkeypatch.setenv("NDR_DASHBOARD_SNAPSHOT_TTL", "300")
    monkeypatch.setenv("NDR_DASHBOARD_SNAPSHOT_MIN_REFRESH", "0")
    long_snapshots.reset_for_tests()
    params = {"window": "24h", "start": "A", "end": "B"}
    key = dashboards._snapshot_key("traffic", params)
    assert long_snapshots.refresh_cadence_for("slow", 600.0) >= 600.0
    try:
        long_snapshots.store(key, {"kpi": {"flows": 7}, "generated_at": "old"}, 600_000)
        entry = long_snapshots.load(key)
        entry["computed_at"] = time.time() - 400
        result = dashboards._cached_long(
            "traffic", params, lambda session: {"kpi": {"flows": 999}}, lambda: {}
        )
        assert result["kpi"]["flows"] == 7 and result["generated_at"] == "old"
        assert result["snapshot_age_ms"] >= 400_000
        assert result["build_duration_ms"] == 600_000
        assert result["fresh_for_ms"] > 1_300_000
        assert "snapshot_stale" not in result
        entry["computed_at"] = time.time() - 6000
        stale = dashboards._cached_long(
            "traffic", params, lambda session: {"kpi": {"flows": 999}}, lambda: {}
        )
        assert stale["snapshot_stale"] is True and stale["kpi"]["flows"] == 7
    finally:
        assert _wait(lambda: not long_snapshots.status()["building"])
        long_snapshots.reset_for_tests()


def test_named_snapshot_window_is_resolved_afresh(monkeypatch) -> None:
    calls = []

    def fake_resolve(name):  # noqa: ANN001
        calls.append(name)
        return {"window": name, "realtime": False, "at": len(calls)}

    monkeypatch.setattr(dashboards, "resolve_window", fake_resolve)
    old = {"window": "24h", "realtime": False, "at": 0}
    first = dashboards._snapshot_build_window(old)
    second = dashboards._snapshot_build_window(old)
    assert calls == ["24h", "24h"] and first is not second and first["at"] != second["at"]
    custom = {"window": "custom", "realtime": False, "at": 0}
    assert dashboards._snapshot_build_window(custom) is custom and calls == ["24h", "24h"]
    realtime = {"window": "realtime", "realtime": True, "at": 0}
    assert dashboards._snapshot_build_window(realtime) is realtime


def test_geo_degraded_only_when_geolocation_is_actually_unavailable() -> None:
    # r2 host snapshot: 276,404 public IPs, only 27 unmatched.
    assert dashboards._geo_is_degraded("db", 276404, 27) is False
    assert dashboards._geo_is_degraded("db", 10, 10) is True
    assert dashboards._geo_is_degraded("none", 0, 0) is True
    assert dashboards._geo_is_degraded("db", 0, 0) is False


def test_request_refresh_min_interval_stops_storm_then_allows(monkeypatch, tmp_path) -> None:
    monkeypatch.setattr(long_snapshots, "snapshot_dir", lambda: tmp_path / "snaps")
    monkeypatch.setenv("NDR_DASHBOARD_SNAPSHOT_MIN_REFRESH", "60")
    monkeypatch.setenv("NDR_DASHBOARD_SNAPSHOT_ERROR_COOLDOWN", "0")
    long_snapshots.reset_for_tests()
    calls: list[int] = []
    try:
        def rebuild(session):  # noqa: ANN001
            calls.append(1)
            return {"n": len(calls)}

        first = long_snapshots.request_refresh("throttle-key", rebuild)
        assert first is not None and first.wait(5)
        assert calls == [1] and long_snapshots.status()["min_refresh_seconds"] == 60.0
        # A second stale-triggered refresh must not launch another heavy build.
        assert long_snapshots.request_refresh("throttle-key", rebuild) is None
        time.sleep(0.05)
        assert calls == [1] and not long_snapshots.status()["building"]
        # Once the cooldown has elapsed the same key refreshes normally.
        with long_snapshots._LOCK:
            long_snapshots._SUCCESS_FINISHED["throttle-key"] -= 61.0
        second = long_snapshots.request_refresh("throttle-key", rebuild)
        assert second is not None and second.wait(5)
        assert calls == [1, 1]
        assert long_snapshots.load("throttle-key")["payload"] == {"n": 2}
    finally:
        assert _wait(lambda: not long_snapshots.status()["building"])
        long_snapshots.reset_for_tests()
