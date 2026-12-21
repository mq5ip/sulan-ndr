"""r19: one engine-config snapshot per drained batch + additive /health diagnostics."""
from __future__ import annotations

import json
import time
import uuid

import pytest
from sqlalchemy import select, update

from app.core import SessionLocal, event_bus, utcnow
from app.core.settings_service import get_setting
from app.domains.detection import orchestrator, prepared_cache
from app.models.alert import Alert
from app.models.signature import IdsRule
from app.models.system import SystemSetting
from app.models.traffic import Flow


def _set_engines(db, **changes):
    cfg = dict(get_setting(db, "detection.engines", {}))
    row = db.scalar(select(SystemSetting).where(SystemSetting.key == "detection.engines"))
    assert row is not None
    row.value = {**cfg, **changes}
    db.commit()


def _seed_one_rule(db):
    db.execute(update(IdsRule).values(enabled=False))
    db.add(IdsRule(
        sid="R19DIAG0001", name="r19diag-rule-secretname", description="r19 diagnostics",
        protocol="http", pattern_type="contains", pattern="R19MARK", match={},
        alert_type="r19_diag_probe", category="generic", severity="low",
        enabled=True, is_builtin=False, source="custom", tags=["r19"],
    ))
    _set_engines(db, ids=True, app=False, av=False)


def _new_flow(db, uri):
    flow = Flow(
        flow_key="r19-" + uuid.uuid4().hex, src_ip="192.0.2.19", src_port=42119,
        dst_ip="198.51.100.19", dst_port=8080, protocol="TCP", app_protocol="HTTP",
        direction="outbound", start_time=utcnow(),
        http={"host": "r19.invalid", "request": {
            "method": "GET", "uri": uri, "host": "r19.invalid", "headers": {}}},
        meta={},
    )
    db.add(flow)
    db.flush()
    flow_id = int(flow.id)
    db.commit()
    return flow_id


def _run(db, flow_id):
    orchestrator._dispatch_batch([{"type": "flow.created", "data": {"flow_id": flow_id}}])
    return orchestrator.get_batch_diagnostics()


@pytest.fixture(autouse=True)
def _clear_prepared_cache():
    prepared_cache.clear()
    yield
    prepared_cache.clear()


def test_one_engine_config_per_batch_and_external_update_visible_next_batch(clean_db):
    with SessionLocal() as db:
        _seed_one_rule(db)
        flow1 = _new_flow(db, "/r19/R19MARK")
        stats1 = _run(db, flow1)
        assert stats1["engine_config_reads"] == 1
        assert stats1["get_setting_calls"] == 2  # engine config + dedup window
        assert stats1["input_events"] == 1
        assert stats1["total_ms"] >= 0
        for key in (
            "ids_context", "prefetch", "flow_ids", "app_context", "app_identify",
            "app_persist", "dns_ids", "tls_ids", "av_context", "file_av", "commit",
        ):
            assert isinstance(stats1["ms"][key], (int, float)) and stats1["ms"][key] >= 0
        for key in ("fingerprints", "fingerprint_ms", "hits", "misses", "rebuilds"):
            assert key in stats1["prepared_cache"]
            assert stats1["prepared_cache"][key] >= 0
        # ids + app are prepared for a flow batch; av is only prepared when
        # the batch actually has recovered files.
        assert stats1["prepared_cache"]["fingerprints"] >= 2
        assert isinstance(stats1["savepoints"], int) and stats1["savepoints"] >= 1
        assert isinstance(stats1["fallbacks"], dict)
        assert db.scalar(select(Alert.id).where(Alert.flow_id == flow1)) is not None

    # A committed external settings change is observed by the very next batch;
    # the previous batch's dict is an independent snapshot and does not mutate.
    with SessionLocal() as db:
        _set_engines(db, ids=False, app=False, av=False)
        flow2 = _new_flow(db, "/r19/R19MARK")
        stats2 = _run(db, flow2)
        assert stats2["engine_config_reads"] == 1
        assert stats2["get_setting_calls"] == 1  # no IDS match => no dedup read
        assert db.scalar(select(Alert.id).where(Alert.flow_id == flow2)) is None
        assert stats1["get_setting_calls"] == 2

        _set_engines(db, ids=True, app=False, av=False)
        flow3 = _new_flow(db, "/r19/R19MARK")
        stats3 = _run(db, flow3)
        assert stats3["engine_config_reads"] == 1
        assert stats3["get_setting_calls"] == 2
        assert db.scalar(select(Alert.id).where(Alert.flow_id == flow3)) is not None


def test_health_exposes_numeric_batch_diagnostics_without_rule_or_setting_values(client):
    with SessionLocal() as db:
        _set_engines(db, ids=False, app=False, av=False)
        flow_id = _new_flow(db, "/r19/health-no-match")
        _run(db, flow_id)

    # Drive one real EventBus cycle with a harmless probe event.
    before = (event_bus.stats().get("cycles") or 0)
    event_bus.publish("r19.health.probe", {"n": 1})
    deadline = time.time() + 5.0
    cycle = None
    while time.time() < deadline:
        bus = event_bus.stats()
        cycle = bus.get("last_cycle_diagnostics")
        if (
            (bus.get("cycles") or 0) > before
            and bus.get("queued") == 0
            and not bus.get("active_cycle")
            and isinstance(cycle, dict)
            and cycle.get("event_types", {}).get("r19.health.probe") == 1
        ):
            break
        time.sleep(0.02)
    assert cycle is not None
    assert cycle["root_event_types"]["r19.health.probe"] == 1
    assert cycle["root_events"] >= 1

    response = client.get("/api/v1/health")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    comps = body["components"]
    for name in ("database", "scheduler", "event_bus", "capture", "websocket"):
        assert name in comps
    diag = comps["event_bus"]["diagnostics"]
    det = diag["detection_batch"]
    assert isinstance(det, dict)
    assert det["input_events"] == 1
    assert det["engine_config_reads"] == 1
    assert isinstance(det["total_ms"], (int, float))
    assert isinstance(det["get_setting_calls"], int)
    assert isinstance(det["savepoints"], int)
    assert isinstance(det["fallbacks"], dict)
    for key in ("ids_context", "flow_ids", "prefetch", "app_context", "app_identify",
                "app_persist", "dns_ids", "tls_ids", "file_av", "commit"):
        assert isinstance(det["ms"][key], (int, float))
    for key in ("fingerprints", "fingerprint_ms", "hits", "misses", "rebuilds"):
        assert isinstance(det["prepared_cache"][key], (int, float))
    assert diag["prepared_cache"] == {"supported": True, "schema": "r19-xmin-v3"}

    ec = diag["event_bus_cycle"]
    assert isinstance(ec, dict)
    for key in ("cycle_seq", "started_at", "ended_at", "started_epoch", "ended_epoch",
                "duration_ms", "root_events", "root_event_types", "event_types",
                "subscriber_groups"):
        assert key in ec, key
    assert ec["ended_epoch"] >= ec["started_epoch"]
    assert ec["duration_ms"] >= 0
    assert ec["root_event_types"].get("r19.health.probe") == 1
    assert isinstance(ec["event_types"], dict) and ec["event_types"]
    assert isinstance(ec["subscriber_groups"], dict)
    for group in ec["subscriber_groups"].values():
        assert isinstance(group["calls"], int) and group["calls"] >= 0
        assert isinstance(group["ms"], (int, float)) and group["ms"] >= 0

    # Existing queue/publish/drop counters stay present next to diagnostics.
    eb = comps["event_bus"]
    for key in ("queued", "published", "dispatched", "dropped", "failed", "batches",
                "max_batch", "queue_capacity"):
        assert key in eb, key

    # Only numeric measurements/timestamps and fixed code-group labels are exposed.
    encoded = json.dumps(diag, ensure_ascii=False)
    for forbidden in ("R19MARK", "r19diag-rule-secretname", "detection.engines",
                      "signature.app_version", "dedup_window_seconds", "pattern"):
        assert forbidden not in encoded
