"""Dashboard SQL pushdown regression tests (t3)."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import threading

from sqlalchemy import delete, event
from sqlalchemy import inspect as sa_inspect
from sqlalchemy.exc import OperationalError

from app.core.db import engine
from app.domains.dashboards import service as dashboards
from app.domains.system import geoip
from app.models import Alert, Asset, AttackChain, AttackChainEdge, AttackChainNode, Flow, GeoIpRecord, Incident

T0 = datetime(2026, 1, 1, tzinfo=timezone.utc)
START = "2026-01-01T00:00:00Z"
END = "2026-01-02T00:00:00Z"


def _record():
    statements: list[str] = []
    owner_thread = threading.get_ident()
    def listener(conn, cursor, statement, parameters, context, executemany):  # noqa: ANN001
        if threading.get_ident() != owner_thread:
            return
        statements.append(statement)
    event.listen(engine, "before_cursor_execute", listener)
    return statements, listener


def _alert(db, uid: str, at: datetime, **overrides):
    values = dict(
        alert_uid=uid, title=uid, severity="low", status="new", source="ids",
        engine="signature", alert_type="scan", first_seen=at, last_seen=at,
        mitre_tactic=None, mitre_technique=None, kill_chain_phase=None,
        false_positive=False, resolved_at=None, src_ip=None, dst_ip=None,
    )
    values.update(overrides)
    row = Alert(**values)
    db.add(row)
    return row


def _flow(db, **overrides):
    values = dict(
        src_ip="10.0.0.1", dst_ip="10.0.0.2", src_port=40000, dst_port=80,
        protocol="TCP", app_protocol="HTTP", direction="lateral",
        start_time=T0 + timedelta(seconds=10), bytes_total=100, packets_total=2,
        alert_count=0, src_asset_id=None, dst_asset_id=None,
    )
    values.update(overrides)
    row = Flow(**values)
    db.add(row)
    return row


def test_overview_groups_in_sql_while_threats_uses_one_alert_scan(db_session, monkeypatch) -> None:
    monkeypatch.setattr(dashboards, "cache_ttl", lambda: 0.0)
    db_session.execute(delete(Alert))
    db_session.execute(delete(Incident))
    db_session.commit()
    _alert(db_session, "a1", T0 + timedelta(minutes=10), severity="critical", source="ids", engine="signature", alert_type="scan", src_ip="1.1.1.1", dst_ip="10.0.0.5", mitre_tactic="TA0001", mitre_technique="T1190", kill_chain_phase="recon")
    _alert(db_session, "a2", T0 + timedelta(hours=1), severity="high", source="ids", engine="signature", alert_type="scan", status="resolved", resolved_at=T0 + timedelta(hours=2), false_positive=True, src_ip="1.1.1.1", dst_ip="10.0.0.5")
    _alert(db_session, "a3", T0 + timedelta(hours=2), severity="medium", source="manual", engine="behavior", alert_type="c2", status="acknowledged", src_ip="2.2.2.2", dst_ip="10.0.0.6", mitre_tactic="TA0001", kill_chain_phase="c2")
    _alert(db_session, "outside", T0 + timedelta(hours=24), severity="critical")
    asset = Asset(ip="10.0.0.5", hostname="target-host", is_internal=True, status="discovered")
    db_session.add(asset)
    db_session.commit()
    original_alert_rows = dashboards._alert_rows
    calls: list[int] = []

    def counted(db, win):
        calls.append(1)
        return original_alert_rows(db, win)

    def forbidden(*args, **kwargs):
        raise AssertionError("overview must not load raw Alert rows")

    # Overview stays aggregated in SQL; removing the raw loader must not break it.
    monkeypatch.setattr(dashboards, "_alert_rows", forbidden)
    statements, listener = _record()
    try:
        overview = dashboards.overview(db_session, start=START, end=END)
        monkeypatch.setattr(dashboards, "_alert_rows", counted)
        statements.clear()
        threats = dashboards.threats(db_session, start=START, end=END)
    finally:
        event.remove(engine, "before_cursor_execute", listener)

    assert overview["kpi"]["alerts_total"] == 3
    assert overview["kpi"]["alerts_open"] == 2
    assert overview["kpi"]["alerts_critical"] == 1
    assert overview["kpi"]["alerts_high"] == 1
    assert len(overview["trends"]) == 24
    assert [p["alerts"] for p in overview["trends"][:3]] == [1, 1, 1]
    assert all(p["alerts"] == 0 for p in overview["trends"][3:])
    assert all(p["incidents"] == 0 for p in overview["trends"])
    assert {d["severity"]: d["count"] for d in overview["severity_distribution"]}["critical"] == 1
    assert {d["severity"]: d["count"] for d in overview["severity_distribution"]}["high"] == 1
    assert overview["top_sources"][0] == {"source": "ids", "count": 2}
    assert overview["top_alert_types"][0]["count"] == 2

    # Threats deliberately keeps one raw alert pass: SQLite benchmarks showed
    # fourteen GROUP BY scans cost ~2.2x more than this single pass.
    assert len(calls) == 1
    raw_alert_reads = [s for s in statements if "SELECT alerts.id, alerts.severity" in s and "FROM alerts" in s]
    assert len(raw_alert_reads) == 1
    assert not [s for s in statements if "GROUP BY" in s.upper() and "alerts." in s]
    assert threats["kpi"]["alerts_total"] == 3
    assert threats["kpi"]["false_positive_rate"] == 0.3333
    assert threats["kpi"]["mttr_seconds"] == 3600.0
    assert [(p["count"], p["critical"], p["high"]) for p in threats["timeline"][:3]] == [(1, 1, 0), (1, 0, 1), (1, 0, 0)]
    assert threats["source_distribution"] == [{"source": "ids", "count": 2}, {"source": "manual", "count": 1}]
    assert [d for d in threats["engine_distribution"] if d["count"]] == [{"engine": "signature", "count": 2}, {"engine": "behavior", "count": 1}]
    assert threats["attack_type_top"][0] == {"attack_type": "scan", "count": 2, "severity": "critical"}
    assert {(d["tactic"], d["technique"]): d["count"] for d in threats["mitre_distribution"]} == {("TA0001", "T1190"): 1, ("TA0001", None): 1}
    assert {d["phase"]: d["count"] for d in threats["kill_chain_distribution"]} == {"recon": 1, "c2": 1}
    assert threats["top_attackers"][0] == {"ip": "1.1.1.1", "count": 2, "max_severity": "critical"}
    assert threats["top_targets"][0]["hostname"] == "target-host"
    assert threats["top_targets"][0]["asset_id"] == asset.id
    assert threats["top_targets"][0]["count"] == 2


def test_alert_equal_count_rankings_keep_first_seen_order_after_sql_pushdown(db_session, monkeypatch) -> None:
    """Ties in overview/threats used to follow the raw first_seen scan order."""
    monkeypatch.setattr(dashboards, "cache_ttl", lambda: 0.0)
    db_session.execute(delete(Alert))
    db_session.execute(delete(Incident))
    db_session.commit()
    # Insert alphabetical-loser first in table order but later in event time:
    # both the original first_seen scan and the grouped MIN() must prefer zeta.
    _alert(db_session, "tie-alpha", T0 + timedelta(seconds=20), source="alpha", engine="engine-alpha", alert_type="alpha-scan")
    _alert(db_session, "tie-zeta", T0 + timedelta(seconds=10), source="zeta", engine="engine-zeta", alert_type="zeta-scan")
    db_session.commit()
    overview = dashboards.overview(db_session, start=START, end=END)
    threats = dashboards.threats(db_session, start=START, end=END)
    assert overview["top_sources"] == [{"source": "zeta", "count": 1}, {"source": "alpha", "count": 1}]
    assert overview["top_alert_types"] == [
        {"alert_type": "zeta-scan", "count": 1, "engine": "engine-zeta"},
        {"alert_type": "alpha-scan", "count": 1, "engine": "engine-alpha"},
    ]
    assert threats["source_distribution"] == [{"source": "zeta", "count": 1}, {"source": "alpha", "count": 1}]
    assert threats["engine_distribution"] == [{"engine": "engine-zeta", "count": 1}, {"engine": "engine-alpha", "count": 1}]


def test_topology_equal_count_label_ties_follow_first_event_not_group_key(db_session, monkeypatch) -> None:
    monkeypatch.setattr(dashboards, "cache_ttl", lambda: 0.0)
    db_session.execute(delete(Flow))
    db_session.execute(delete(Alert))
    db_session.execute(delete(Asset))
    db_session.commit()
    a = Asset(ip="10.9.9.9", hostname="first", is_internal=True, status="discovered", alert_count=0)
    b = Asset(ip="10.0.0.2", hostname="second", is_internal=True, status="discovered", alert_count=0)
    db_session.add_all([a, b])
    db_session.flush()
    # The first raw event uses labels that sort LAST in their SQL groups.
    # Later rows tie every count, so the first label must remain dominant.
    _flow(db_session, src_ip="10.9.9.9", protocol="UDP", app_protocol="QUIC", direction="lateral", src_asset_id=a.id, dst_asset_id=b.id, start_time=T0 + timedelta(seconds=10))
    _flow(db_session, src_ip="10.9.9.9", protocol="TCP", app_protocol="HTTP", direction="internal", src_asset_id=a.id, dst_asset_id=b.id, start_time=T0 + timedelta(seconds=20))
    _flow(db_session, src_ip="10.9.9.9", protocol="UDP", app_protocol="QUIC", direction="lateral", src_asset_id=a.id, dst_asset_id=b.id, start_time=T0 + timedelta(seconds=30))
    _flow(db_session, src_ip="10.9.9.9", protocol="TCP", app_protocol="HTTP", direction="internal", src_asset_id=a.id, dst_asset_id=b.id, start_time=T0 + timedelta(seconds=40))
    db_session.commit()
    result = dashboards.topology(db_session, start=START, end=END, limit=10, include_probes=False)
    assert len(result["edges"]) == 1
    edge = result["edges"][0]
    assert (edge["source"], edge["target"]) == (f"asset:{a.id}", f"asset:{b.id}")
    assert edge["flows"] == 4 and edge["bytes"] == 400
    assert edge["protocol"] == "UDP"
    assert edge["app_protocol"] == "QUIC"
    assert edge["direction"] == "lateral"

def test_traffic_single_scan_preserves_totals_rankings_and_self_pairs(db_session, monkeypatch) -> None:
    monkeypatch.setattr(dashboards, "cache_ttl", lambda: 0.0)
    db_session.execute(delete(Flow))
    db_session.execute(delete(Asset))
    db_session.commit()
    a = Asset(ip="10.0.0.1", hostname="alpha", is_internal=True, status="discovered")
    b = Asset(ip="10.0.0.2", hostname="beta", is_internal=True, status="discovered")
    db_session.add_all([a, b])
    db_session.flush()
    _flow(db_session, src_asset_id=a.id, dst_asset_id=b.id, bytes_total=100, packets_total=2, alert_count=3)
    _flow(db_session, src_asset_id=a.id, dst_asset_id=b.id, bytes_total=50, packets_total=1, alert_count=1, start_time=T0 + timedelta(seconds=15))
    _flow(db_session, src_ip="10.0.0.1", dst_ip="10.0.0.1", dst_port=53, protocol="UDP", app_protocol="DNS", direction="internal", bytes_total=10, packets_total=1, src_asset_id=a.id, dst_asset_id=a.id, start_time=T0 + timedelta(seconds=20))
    _flow(db_session, start_time=T0 + timedelta(hours=24), bytes_total=9999, packets_total=99)
    db_session.commit()
    statements, listener = _record()
    try:
        result = dashboards.traffic(db_session, start=START, end=END)
    finally:
        event.remove(engine, "before_cursor_execute", listener)
    assert result["kpi"] == {"flows": 3, "bytes": 160, "packets": 4, "avg_bytes_per_flow": 53.3}
    assert len(result["timeline"]) == 24
    assert result["timeline"][0]["flows"] == 3 and result["timeline"][0]["bytes"] == 160 and result["timeline"][0]["packets"] == 4
    assert all(x["flows"] == 0 for x in result["timeline"][1:])
    assert result["protocol_distribution"] == [{"protocol": "TCP", "bytes": 150, "flows": 2}, {"protocol": "UDP", "bytes": 10, "flows": 1}]
    assert result["app_protocol_distribution"][0] == {"app_protocol": "HTTP", "flows": 2}
    assert result["direction_distribution"] == [{"direction": "lateral", "flows": 2, "bytes": 150}, {"direction": "internal", "flows": 1, "bytes": 10}]
    assert result["top_conversations"][0] == {"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "dst_port": 80, "app_protocol": "HTTP", "bytes": 150, "packets": 3, "flows": 2}
    assert result["top_conversations"][1]["bytes"] == 10 and result["top_conversations"][1]["flows"] == 1
    assert result["top_ports"] == [{"port": 80, "flows": 2}, {"port": 53, "flows": 1}]
    assert result["top_assets"] == [
        {"asset_id": a.id, "ip": "10.0.0.1", "hostname": "alpha", "bytes_out": 160, "bytes_in": 10, "flows": 3},
        {"asset_id": b.id, "ip": "10.0.0.2", "hostname": "beta", "bytes_out": 0, "bytes_in": 150, "flows": 2},
    ]
    # t21/t31: eight bounded covering-index aggregates (kpi, protocol, app,
    # direction, ports, conversations, assets, timeline) replace the single
    # Python streaming pass; one small IN lookup resolves top asset ids.
    # PostgreSQL has no textual INDEXED BY hint: the planner chooses the best
    # covering index, and the former SQLite hint must be gone from every query.
    flow_reads = [s for s in statements if "FROM flows" in s]
    assert len(flow_reads) == 8, flow_reads
    assert all("INDEXED BY" not in s.upper() for s in statements)
    assert len([s for s in statements if "GROUP BY" in s.upper()]) == 7  # kpi has none
    assert len(statements) == 9, statements
    # The covering indexes the PG pushdown relies on are still declared on the model.
    indexes = {ix["name"]: set(ix["column_names"]) for ix in sa_inspect(db_session.get_bind()).get_indexes("flows")}
    assert {"start_time", "protocol", "app_protocol", "direction", "dst_port", "bytes_total",
            "packets_total", "src_ip", "dst_ip", "src_asset_id", "dst_asset_id"} <= indexes["ix_flows_traffic_cover"]
    assert {"start_time", "src_ip", "dst_ip", "protocol", "app_protocol", "direction", "bytes_total",
            "packets_total", "alert_count"} <= indexes["ix_flows_topology_cover"]


def test_traffic_covering_index_missing_falls_back_and_empty_window_is_zero(db_session, monkeypatch) -> None:
    monkeypatch.setattr(dashboards, "cache_ttl", lambda: 0.0)
    db_session.execute(delete(Flow))
    db_session.commit()
    empty = dashboards.traffic(db_session, start=START, end=END)
    assert empty["kpi"] == {"flows": 0, "bytes": 0, "packets": 0, "avg_bytes_per_flow": 0.0}
    assert empty["timeline"] and all(row["flows"] == 0 for row in empty["timeline"])
    assert empty["protocol_distribution"] == empty["top_conversations"] == []
    assert empty["top_assets"] == empty["top_ports"] == []
    _flow(db_session, protocol="", app_protocol="", direction="", dst_port=None, bytes_total=0, packets_total=0)
    _flow(db_session, protocol="UDP", app_protocol="DNS", direction="internal", dst_port=53, bytes_total=7, packets_total=1, start_time=T0 + timedelta(seconds=20))
    db_session.commit()
    pushed = dashboards.traffic(db_session, start=START, end=END)
    assert pushed["kpi"]["flows"] == 2 and pushed["kpi"]["bytes"] == 7
    assert {"protocol": "unknown", "bytes": 0, "flows": 1} in pushed["protocol_distribution"]
    assert {"port": 53, "flows": 1} in pushed["top_ports"]
    # Simulate a database where the covering-index plan is unavailable (for
    # example after a plan/catalog problem): traffic() must roll back and fall
    # back to the Python streaming path with identical results.
    def _broken_pushdown(*_args, **_kwargs):
        raise OperationalError("EXPLAIN-fallback-test", {}, Exception("forced pushdown failure"))
    monkeypatch.setattr(dashboards, "_traffic_pushdown", _broken_pushdown)
    fallback = dashboards.traffic(db_session, start=START, end=END)
    for field in ("kpi", "protocol_distribution", "app_protocol_distribution", "direction_distribution", "top_conversations", "top_assets", "top_ports"):
        assert fallback[field] == pushed[field], field
    for measure in ("bytes", "packets", "flows"):
        assert sum(row[measure] for row in fallback["timeline"]) == sum(row[measure] for row in pushed["timeline"])


def test_topology_grouped_flows_keep_weights_alerts_and_edge_limit_semantics(db_session, monkeypatch) -> None:
    monkeypatch.setattr(dashboards, "cache_ttl", lambda: 0.0)
    db_session.execute(delete(Flow))
    db_session.execute(delete(Alert))
    db_session.execute(delete(Asset))
    db_session.commit()
    a = Asset(ip="10.0.0.1", hostname="alpha", is_internal=True, status="discovered", alert_count=0)
    b = Asset(ip="10.0.0.2", hostname="beta", is_internal=True, status="discovered", alert_count=0)
    db_session.add_all([a, b])
    db_session.flush()
    _flow(db_session, src_asset_id=a.id, dst_asset_id=b.id, bytes_total=100, packets_total=2, alert_count=3)
    _flow(db_session, src_asset_id=a.id, dst_asset_id=b.id, bytes_total=50, packets_total=1, alert_count=1, start_time=T0 + timedelta(seconds=15))
    _flow(db_session, src_ip="10.0.0.1", dst_ip="10.0.0.1", dst_port=53, protocol="UDP", app_protocol="DNS", direction="internal", bytes_total=10, packets_total=1, src_asset_id=a.id, dst_asset_id=a.id, start_time=T0 + timedelta(seconds=20))
    _alert(db_session, "ta1", T0 + timedelta(minutes=5), severity="critical", src_ip="10.0.0.1", dst_ip="10.0.0.2")
    _alert(db_session, "ta2", T0 + timedelta(minutes=6), severity="high", src_ip="10.0.0.1", dst_ip="8.8.8.8")
    db_session.commit()
    statements, listener = _record()
    try:
        result = dashboards.topology(db_session, start=START, end=END, limit=10, include_probes=False)
    finally:
        event.remove(engine, "before_cursor_execute", listener)
    nodes = {n["id"]: n for n in result["nodes"]}
    assert list(nodes) == [f"asset:{a.id}", f"asset:{b.id}"]
    assert nodes[f"asset:{a.id}"]["alert_count"] == 2
    assert nodes[f"asset:{b.id}"]["alert_count"] == 1
    assert result["edges"] == [{
        "source": f"asset:{a.id}", "target": f"asset:{b.id}", "bytes": 150,
        "packets": 3, "flows": 2, "protocol": "TCP", "app_protocol": "HTTP",
        "alert_count": 4, "direction": "lateral", "severity": "critical",
    }]
    # t17: the grouped Flow scan is now parameterised text SQL that forces the
    # covering index (FROM flows INDEXED BY ix_flows_topology_cover ...), so it
    # no longer carries the ORM's "flows." column prefix.
    grouped_flow = [
        s for s in statements
        if "GROUP BY" in s.upper() and "FROM flows" in s and "protocol" in s.lower()
    ]
    grouped_alert = [s for s in statements if "GROUP BY" in s.upper() and "alerts." in s and "alerts.src_ip" in s]
    assert len(grouped_flow) == 1 and len(grouped_alert) == 1


def test_attack_chain_nodes_and_edges_are_loaded_in_two_batched_queries(db_session, monkeypatch) -> None:
    monkeypatch.setattr(dashboards, "cache_ttl", lambda: 0.0)
    db_session.execute(delete(Alert))
    db_session.execute(delete(AttackChainEdge))
    db_session.execute(delete(AttackChainNode))
    db_session.execute(delete(AttackChain))
    db_session.execute(delete(Incident))
    db_session.commit()
    incident = Incident(incident_uid="inc-batch", title="batch incident", first_seen=T0, last_seen=T0 + timedelta(hours=1))
    db_session.add(incident)
    db_session.flush()
    for i in range(8):
        chain = AttackChain(chain_uid=f"chain-{i}", incident_id=incident.id, title=f"chain {i}", generated_at=T0 + timedelta(minutes=i))
        db_session.add(chain)
        db_session.flush()
        # Insert in reverse order to prove ORDER BY order_index (not insertion id).
        for order_index, label in ((1, "second"), (0, "first")):
            db_session.add(AttackChainNode(chain_id=chain.id, node_key=f"node-{order_index}", label=label, order_index=order_index))
        db_session.add(AttackChainEdge(chain_id=chain.id, src_node_key="node-0", dst_node_key="node-1"))
    db_session.commit()
    statements, listener = _record()
    try:
        result = dashboards.attack_chains(db_session, start=START, end=END)
    finally:
        event.remove(engine, "before_cursor_execute", listener)
    # The endpoint keeps its default page size (5 items) while reporting total=8.
    assert result["total"] == 8 and len(result["chains"]) == 5
    assert all([n["label"] for n in c["nodes"]] == ["first", "second"] for c in result["chains"])
    assert all(c["node_count"] == 2 and c["edge_count"] == 1 for c in result["chains"])
    node_queries = [s for s in statements if "attack_chain_nodes" in s and s.lstrip().upper().startswith("SELECT")]
    edge_queries = [s for s in statements if "attack_chain_edges" in s and s.lstrip().upper().startswith("SELECT")]
    assert len(node_queries) == 1 and len(edge_queries) == 1
    assert "IN (" in node_queries[0].upper() and "IN (" in edge_queries[0].upper()


def test_geo_batch_on_empty_table_has_one_freshness_check_and_skips_invalid(db_session) -> None:
    db_session.execute(delete(GeoIpRecord))
    db_session.commit()
    geoip.invalidate_index()
    statements, listener = _record()
    try:
        assert geoip._db_fingerprint(db_session).startswith("0:0:")
        statements.clear()
        result = geoip.lookup_ips(db_session, ["8.8.8.8", "1.1.1.1", "8.8.8.8", "not-an-ip", ""], skip_invalid=True)
    finally:
        event.remove(engine, "before_cursor_execute", listener)
        geoip.invalidate_index()
    assert set(result) == {"8.8.8.8", "1.1.1.1"}
    assert all("matched" in value for value in result.values())
    geo_queries = [s for s in statements if "geoip_records" in s]
    fingerprint_queries = [s for s in geo_queries if "MAX(GEOIP_RECORDS.CREATED_AT)" in s.upper()]
    # A cold refresh is exactly one MAX/count freshness probe plus the one
    # full index load (never one freshness query per public IP).
    assert len(fingerprint_queries) == 1
    assert len(geo_queries) == 2


def test_traffic_top_assets_rank_by_summed_bytes_not_inner_column_names(db_session, monkeypatch) -> None:
    """Aliasing SUM(bo)/SUM(bi) back to bo/bi made ORDER BY resolve a raw row."""
    monkeypatch.setattr(dashboards, "cache_ttl", lambda: 0.0)
    db_session.execute(delete(Flow))
    db_session.execute(delete(Asset))
    db_session.commit()
    assets = [
        Asset(ip=f"10.0.0.{i + 1}", hostname=f"rank-{i}", is_internal=True, status="discovered")
        for i in range(12)
    ]
    db_session.add_all(assets)
    db_session.flush()
    # Every asset sends and receives; totals exceed insertion order and expose
    # both directions of the union. Asset i has total 100*((i+1)+(i-1 mod 12 +1)).
    for i, asset in enumerate(assets):
        peer = assets[(i + 1) % len(assets)]
        _flow(
            db_session, src_ip=asset.ip, dst_ip=peer.ip, dst_port=80,
            bytes_total=100 * (i + 1), packets_total=1, start_time=T0 + timedelta(seconds=i),
            src_asset_id=asset.id, dst_asset_id=peer.id,
        )
    db_session.commit()
    result = dashboards.traffic(db_session, start=START, end=END)
    totals = [(i, 100 * ((i + 1) + ((i - 1) % 12 + 1))) for i in range(12)]
    expected = sorted(totals, key=lambda item: (-item[1], assets[item[0]].id))[:10]
    assert [(row["asset_id"], row["bytes_out"] + row["bytes_in"]) for row in result["top_assets"]] == [
        (assets[i].id, total) for i, total in expected
    ]
    first = result["top_assets"][0]
    assert (first["bytes_out"], first["bytes_in"], first["flows"]) == (1200, 1100, 2)


def test_traffic_top_ports_tie_prefers_earliest_start_not_insertion_id(db_session, monkeypatch) -> None:
    monkeypatch.setattr(dashboards, "cache_ttl", lambda: 0.0)
    db_session.execute(delete(Flow))
    db_session.commit()
    # Higher id arrives earlier in the scan; legacy Counter keeps first seen.
    _flow(db_session, dst_port=4444, app_protocol="TLS", start_time=T0 + timedelta(seconds=30))
    _flow(db_session, dst_port=3333, app_protocol="DNS", start_time=T0 + timedelta(seconds=10))
    db_session.commit()
    result = dashboards.traffic(db_session, start=START, end=END)
    assert result["top_ports"] == [{"port": 3333, "flows": 1}, {"port": 4444, "flows": 1}]
