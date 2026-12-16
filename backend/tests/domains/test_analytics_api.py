"""Analytics API tests: detector registry, config validation, run endpoints, baselines, stats, RBAC."""
from __future__ import annotations

from datetime import timedelta

from sqlalchemy import select

from app.core import utcnow
from app.models import Alert, Asset, Flow, Ioc

ALL_DETECTORS = [
    "port_scan", "host_sweep", "brute_force", "dns_tunnel", "dga_domain", "c2_beacon",
    "data_exfiltration", "traffic_anomaly", "lateral_movement", "long_connection",
    "icmp_tunnel", "tor_anonymizer", "tls_anomaly",
]


def _flow(db, **kw):
    now = kw.pop("now", utcnow().replace(microsecond=0))
    start = kw.pop("start_time", now - timedelta(seconds=30))
    defaults = dict(
        src_ip="10.0.0.5", src_port=40000, dst_ip="10.0.0.9", dst_port=80, protocol="TCP",
        app_protocol="HTTP", direction="internal", start_time=start,
        end_time=start + timedelta(seconds=1), duration_ms=1000.0, packets_fwd=10,
        packets_rev=8, bytes_fwd=1000, bytes_rev=2000, packets_total=18, bytes_total=3000,
    )
    defaults.update(kw)
    f = Flow(**defaults)
    db.add(f)
    db.flush()
    return f


def test_detector_registry_listing(client, viewer_headers):
    r = client.get("/api/v1/analytics/detectors", headers=viewer_headers)
    assert r.status_code == 200, r.text
    data = r.json()
    items = data["items"]
    assert [i["name"] for i in items] == ALL_DETECTORS
    assert "engine_enabled" in data and isinstance(data["engine_enabled"], bool)
    for item in items:
        for key in ("name", "display_name", "category", "description", "enabled", "config",
                    "config_schema", "defaults", "last_run_at", "last_alert_at", "alerts_24h", "builtin"):
            assert key in item, (item["name"], key)
        assert item["builtin"] is True
        assert item["enabled"] is True
        assert item["category"] in ("behavior", "anomaly")
        assert isinstance(item["config_schema"], dict)
        assert item["config"] == item["defaults"]
        assert item["alerts_24h"] == 0
    by_name = {i["name"]: i for i in items}
    assert by_name["port_scan"]["category"] == "anomaly"
    assert by_name["port_scan"]["config"]["threshold"] == 20
    assert by_name["dga_domain"]["category"] == "behavior"
    assert by_name["tor_anonymizer"]["category"] == "behavior"
    # detail endpoint
    r2 = client.get("/api/v1/analytics/detectors/dga_domain", headers=viewer_headers)
    assert r2.status_code == 200
    assert r2.json()["name"] == "dga_domain"
    r3 = client.get("/api/v1/analytics/detectors/does_not_exist", headers=viewer_headers)
    assert r3.status_code == 404
    assert r3.json()["error"]["code"]


def test_detector_config_patch_and_validation(client, analyst_headers, viewer_headers, db_session):
    url = "/api/v1/analytics/detectors/port_scan"
    r = client.patch(url, json={"enabled": False}, headers=analyst_headers)
    assert r.status_code == 200, r.text
    data = r.json()
    assert data["enabled"] is False
    assert data["config"]["threshold"] == 20

    # persisted
    r2 = client.get(url, headers=viewer_headers)
    assert r2.json()["enabled"] is False

    # config merge + validation
    r3 = client.patch(url, json={"enabled": True, "config": {"threshold": 25}}, headers=analyst_headers)
    assert r3.status_code == 200, r3.text
    assert r3.json()["enabled"] is True
    assert r3.json()["config"]["threshold"] == 25
    assert r3.json()["config"]["window_seconds"] == 60  # unchanged default

    # type mismatch -> 422
    r4 = client.patch(url, json={"config": {"threshold": "many"}}, headers=analyst_headers)
    assert r4.status_code == 422, r4.text
    err = r4.json()["error"]
    assert err["code"] == "VALIDATION_ERROR"
    # unknown config key -> 422
    r5 = client.patch(url, json={"config": {"nope": 1}}, headers=analyst_headers)
    assert r5.status_code == 422, r5.text
    # out-of-range -> 422
    r6 = client.patch(url, json={"config": {"threshold": 1}}, headers=analyst_headers)
    assert r6.status_code == 422, r6.text
    # config did not change after failed validations
    r7 = client.get(url, headers=viewer_headers)
    assert r7.json()["config"]["threshold"] == 25

    # viewer cannot patch
    r8 = client.patch(url, json={"enabled": False}, headers=viewer_headers)
    assert r8.status_code == 403
    # unauthenticated
    r9 = client.patch(url, json={"enabled": False})
    assert r9.status_code == 401


def test_engine_flags_reflected(client, viewer_headers, db_session):
    from app.core import get_setting
    from app.domains.analytics import service

    # default engine flags from detection.engines
    r = client.get("/api/v1/analytics/detectors", headers=viewer_headers)
    assert r.json()["engine_enabled"] is True
    flags = service.get_engine_flags(db_session)
    assert flags["behavior"] is True and flags["anomaly"] is True
    assert "analytics.detectors" == service.DETECTORS_SETTING_KEY


def test_run_single_and_all(client, analyst_headers, viewer_headers, db_session):
    now = utcnow().replace(microsecond=0)
    for i in range(25):
        _flow(db_session, now=now, src_ip="10.0.0.5", dst_ip="10.0.0.9",
              dst_port=4000 + i, start_time=now - timedelta(seconds=25))
    db_session.commit()

    # single detector run (default window = last hour)
    r = client.post("/api/v1/analytics/detectors/port_scan/run", json={}, headers=analyst_headers)
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["detector"] == "port_scan"
    assert out["alerts_created"] == 1
    assert out["scanned"] >= 25
    assert out["duration_ms"] >= 0
    assert out["window"]["start"] < out["window"]["end"]
    assert "truncated" in out

    # stats reflect detector run + alert
    st = client.get("/api/v1/analytics/stats", headers=viewer_headers)
    assert st.status_code == 200, st.text
    stats = st.json()
    assert stats["detectors"]["total"] == 13
    assert stats["detectors"]["enabled"] == 13
    assert stats["last_run_at"] is not None
    assert stats["last_alert_at"] is not None
    by = {(row["engine"], row["detector"]): row["count"] for row in stats["alerts_24h_by_detector"]}
    assert by.get(("anomaly", "port_scan")) == 1
    assert all(row["engine"] in ("behavior", "anomaly") for row in stats["alerts_24h_by_detector"])

    # run all with explicit names
    r2 = client.post("/api/v1/analytics/run", json={"names": ["port_scan", "dga_domain", "long_connection"]},
                     headers=analyst_headers)
    assert r2.status_code == 200, r2.text
    data = r2.json()
    assert [x["detector"] for x in data["results"]] == ["port_scan", "dga_domain", "long_connection"]
    for x in data["results"]:
        assert "scanned" in x and "alerts_created" in x and "duration_ms" in x and "error" not in x
    assert data["alerts_created"] == sum(x["alerts_created"] for x in data["results"])
    # second run merges into the same dedup bucket where applicable
    assert data["results"][0]["alerts_created"] == 0 and data["results"][0]["alerts_updated"] >= 1

    # unknown detector name in run-all reports per-detector error (no 500)
    r3 = client.post("/api/v1/analytics/run", json={"names": ["nope"]}, headers=analyst_headers)
    assert r3.status_code == 200, r3.text
    assert r3.json()["results"][0]["error"] == "unknown_detector"

    # unknown detector single run -> 404
    r4 = client.post("/api/v1/analytics/detectors/nope/run", json={}, headers=analyst_headers)
    assert r4.status_code == 404

    # disabled detector is skipped by default run-all unless named explicitly
    client.patch("/api/v1/analytics/detectors/dga_domain", json={"enabled": False}, headers=analyst_headers)
    r5 = client.post("/api/v1/analytics/run", json={}, headers=analyst_headers)
    assert r5.status_code == 200, r5.text
    names_run = [x["detector"] for x in r5.json()["results"]]
    assert "dga_domain" not in names_run
    assert len(names_run) == 12
    r6 = client.post("/api/v1/analytics/run", json={"names": ["dga_domain"]}, headers=analyst_headers)
    assert r6.status_code == 200
    assert r6.json()["results"][0]["detector"] == "dga_domain"

    # viewer cannot run
    r7 = client.post("/api/v1/analytics/detectors/port_scan/run", json={}, headers=viewer_headers)
    assert r7.status_code == 403
    r8 = client.post("/api/v1/analytics/run", json={})
    assert r8.status_code == 401

    # persisted alert alert_type/source
    rows = list(db_session.scalars(select(Alert).where(Alert.alert_type == "port_scan")).all())
    assert len(rows) == 1
    assert rows[0].dedup_key.startswith("port_scan:")


def test_run_limit_validation(client, analyst_headers):
    r = client.post("/api/v1/analytics/detectors/port_scan/run", json={"limit": 0}, headers=analyst_headers)
    assert r.status_code == 422
    r2 = client.post("/api/v1/analytics/detectors/port_scan/run", json={"limit": 50001}, headers=analyst_headers)
    assert r2.status_code == 422
    r3 = client.post("/api/v1/analytics/detectors/port_scan/run", json={"start": "2026-01-01T00:00:00"},
                     headers=analyst_headers)
    assert r3.status_code == 422  # naive datetime rejected


def test_behavior_baselines(client, viewer_headers, db_session):
    now = utcnow().replace(microsecond=0)
    asset = Asset(ip="10.1.0.5", hostname="host-a", is_internal=True)
    db_session.add(asset)
    db_session.flush()
    for d in range(1, 4):
        for j in range(2):
            start = now - timedelta(days=d) - timedelta(minutes=10 + j)
            _flow(db_session, now=now, src_ip="10.1.0.5", dst_ip="203.0.113.9", dst_port=443,
                  bytes_total=1000 * (j + 1), bytes_fwd=500, bytes_rev=1000, packets_total=20,
                  src_asset_id=asset.id, start_time=start)
    # another asset outside the filter
    _flow(db_session, now=now, src_ip="10.1.0.6", dst_ip="203.0.113.9", dst_port=443,
          bytes_total=500, start_time=now - timedelta(days=1))
    db_session.commit()

    r = client.get(f"/api/v1/analytics/behavior/baselines?asset_id={asset.id}&metric=bytes&window_days=7&page_size=100",
                   headers=viewer_headers)
    assert r.status_code == 200, r.text
    data = r.json()
    assert data["window_days"] == 7
    assert data["computed_at"].endswith("Z")
    assert data["total"] == len(data["items"]) > 0
    for item in data["items"]:
        for key in ("asset_id", "ip", "hostname", "metric", "period", "bucket", "mean", "stddev", "p95",
                    "samples", "updated_at"):
            assert key in item, key
        assert item["asset_id"] == asset.id
        assert item["ip"] == "10.1.0.5" and item["hostname"] == "host-a"
        assert item["metric"] == "bytes"
        assert item["period"] in ("hour_of_day", "day")
        assert 0 <= item["bucket"] <= (23 if item["period"] == "hour_of_day" else 6)
        assert item["samples"] >= 1
        assert item["mean"] > 0
    # only this asset's flows were used
    assert all(i["ip"] == "10.1.0.5" for i in data["items"])
    hour_items = [i for i in data["items"] if i["period"] == "hour_of_day"]
    assert hour_items and max(i["samples"] for i in hour_items) == 3

    # no metric filter -> all 4 metrics present
    r2 = client.get(f"/api/v1/analytics/behavior/baselines?asset_id={asset.id}&window_days=7&page_size=200",
                    headers=viewer_headers)
    assert r2.status_code == 200, r2.text
    metrics = {i["metric"] for i in r2.json()["items"]}
    assert metrics == {"bytes", "packets", "flows", "connections"}
    # pagination fields
    r3 = client.get("/api/v1/analytics/behavior/baselines?page=2&page_size=1", headers=viewer_headers)
    body = r3.json()
    assert body["page"] == 2 and body["page_size"] == 1
    assert len(body["items"]) <= 1
    assert "pages" in body and "degraded" in body
    # invalid params -> 422
    for qs in ("window_days=0", "window_days=31", "metric=foo"):
        rr = client.get(f"/api/v1/analytics/behavior/baselines?{qs}", headers=viewer_headers)
        assert rr.status_code == 422, qs
    # viewer-only read: unauthenticated 401
    assert client.get("/api/v1/analytics/behavior/baselines").status_code == 401


def test_analytics_stats_empty(client, viewer_headers):
    r = client.get("/api/v1/analytics/stats", headers=viewer_headers)
    assert r.status_code == 200, r.text
    data = r.json()
    assert data["detectors"] == {"total": 13, "enabled": 13}
    assert data["alerts_24h_by_detector"] == []
    assert data["last_run_at"] is None and data["last_alert_at"] is None
