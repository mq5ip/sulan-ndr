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

    def listener(conn, cursor, statement, parameters, context, executemany):  # noqa: ANN001
        statements.append(statement)

    event.listen(engine, "before_cursor_execute", listener)
    return statements, listener


def _with_broken_index(statement, index_name: str):
    sql = statement.text.replace("INDEXED BY " + index_name, "INDEXED BY ix_missing_cover_idx")
    return text(sql).bindparams(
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


def test_geo_and_topology_force_covering_index_and_fall_back(db_session, monkeypatch) -> None:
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
    assert any("INDEXED BY ix_flows_geo_cover" in s for s in statements)
    assert any("INDEXED BY ix_flows_topology_cover" in s for s in statements)
    assert {p["ip"] for p in geo["points"]} == {"10.0.0.1", "10.0.0.2"}
    assert topo["meta"]["node_count"] == 2 and topo["meta"]["edge_count"] == 1
    geo_points = geo["points"]
    topo_nodes = topo["nodes"]
    topo_edges = topo["edges"]
    # An older database without the covering index must fall back to the
    # plain ORM statement and still return identical data.
    monkeypatch.setattr(dashboards, "_GEO_FLOW_SQL", _with_broken_index(dashboards._GEO_FLOW_SQL, "ix_flows_geo_cover"))
    monkeypatch.setattr(dashboards, "_TOPOLOGY_FLOW_SQL", _with_broken_index(dashboards._TOPOLOGY_FLOW_SQL, "ix_flows_topology_cover"))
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
        # t21: snapshot rebuild aggregates on the traffic covering index in SQL
        # instead of streaming every row into Python.
        indexed_reads = [s for s in statements if "INDEXED BY ix_flows_traffic_cover" in s]
        assert len(indexed_reads) == 8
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
