"""Builtin detector behaviour tests: crafted samples must raise unified alerts."""
from __future__ import annotations

import threading
import time
from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from app.core import event_bus, to_iso, utcnow
from app.domains.analytics.detectors import bucket_of
from app.models import Alert, DnsRecord, Flow, Ioc, TlsSession

UTC = None  # helper marker


def _flow(db, **kw):
    now = kw.pop("now", utcnow().replace(microsecond=0))
    start = kw.pop("start_time", now - timedelta(seconds=30))
    defaults = dict(
        src_ip="10.0.0.5",
        src_port=40000,
        dst_ip="10.0.0.9",
        dst_port=80,
        protocol="TCP",
        app_protocol="HTTP",
        direction="internal",
        start_time=start,
        end_time=start + timedelta(seconds=1),
        duration_ms=1000.0,
        packets_fwd=10,
        packets_rev=8,
        bytes_fwd=1000,
        bytes_rev=2000,
        packets_total=18,
        bytes_total=3000,
    )
    defaults.update(kw)
    f = Flow(**defaults)
    db.add(f)
    db.flush()
    return f


def _dns(db, **kw):
    now = kw.pop("now", utcnow().replace(microsecond=0))
    defaults = dict(
        query_time=now - timedelta(seconds=20),
        src_ip="10.0.0.7",
        src_port=53000,
        dst_ip="8.8.8.8",
        dst_port=53,
        query_name="example.com",
        query_type="A",
        query_class="IN",
        response_code="NOERROR",
        answers=["93.184.216.34"],
    )
    defaults.update(kw)
    r = DnsRecord(**defaults)
    db.add(r)
    db.flush()
    return r


def _tls(db, **kw):
    defaults = dict(
        src_ip="10.0.0.14",
        src_port=50000,
        dst_ip="203.0.113.60",
        dst_port=443,
        sni="foo.example",
        cert_subject="CN=foo.example",
        cert_issuer="CN=foo.example",
        tls_version="TLSv1.2",
        cipher_suite="TLS_AES_128_GCM_SHA256",
    )
    defaults.update(kw)
    t = TlsSession(**defaults)
    db.add(t)
    db.flush()
    return t


def _run(client, headers, name, **body):
    r = client.post(f"/api/v1/analytics/detectors/{name}/run", json=body, headers=headers)
    assert r.status_code == 200, f"{name}: {r.status_code} {r.text}"
    data = r.json()
    assert data["detector"] == name
    for key in ("scanned", "alerts_created", "duration_ms", "started_at", "finished_at", "window"):
        assert key in data, (name, key)
    return data


def _alerts(db, detector):
    db.expire_all()
    return list(db.scalars(select(Alert).where(Alert.alert_type == detector)).all())


# ---------------------------------------------------------------------------
# anomaly detectors
# ---------------------------------------------------------------------------
def test_port_scan_detector(client, db_session, analyst_headers):
    now = utcnow().replace(microsecond=0)
    for i in range(28):
        _flow(db_session, now=now, src_ip="10.0.0.5", dst_ip="10.0.0.9",
              dst_port=2000 + i, start_time=now - timedelta(seconds=20 + i % 10))
    db_session.commit()
    out = _run(client, analyst_headers, "port_scan")
    assert out["alerts_created"] >= 1
    alerts = _alerts(db_session, "port_scan")
    assert len(alerts) == 1
    a = alerts[0]
    assert a.source == "anomaly" and a.engine == "anomaly"
    assert a.mitre_technique == "T1046"
    assert a.severity in ("medium", "high", "critical")
    assert a.evidence["detector"] == "port_scan"
    assert a.evidence["observed"] >= 20
    assert a.evidence["threshold"] == 20
    assert a.evidence["window"]["start"] and a.evidence["sample"]
    assert a.dedup_key.startswith("port_scan:src_ip:10.0.0.5:")
    assert 0 < a.confidence <= 100


def test_host_sweep_detector(client, db_session, analyst_headers):
    now = utcnow().replace(microsecond=0)
    for i in range(33):
        _flow(db_session, now=now, src_ip="10.0.0.5", dst_ip=f"10.0.1.{10 + i}",
              dst_port=80, start_time=now - timedelta(seconds=15 + i % 10))
    db_session.commit()
    out = _run(client, analyst_headers, "host_sweep")
    assert out["alerts_created"] >= 1
    alerts = _alerts(db_session, "host_sweep")
    assert len(alerts) == 1
    assert alerts[0].mitre_technique == "T1018"
    assert alerts[0].evidence["observed"] >= 30
    assert alerts[0].source == "anomaly"


def test_brute_force_detector(client, db_session, analyst_headers):
    now = utcnow().replace(microsecond=0)
    for i in range(18):
        _flow(db_session, now=now, src_ip="10.0.0.6", dst_ip="10.0.0.20", dst_port=22,
              protocol="TCP", app_protocol="SSH", duration_ms=120.0, tcp_state="S0",
              packets_rev=0, bytes_rev=0, start_time=now - timedelta(seconds=40 - i % 30))
    db_session.commit()
    out = _run(client, analyst_headers, "brute_force")
    assert out["alerts_created"] >= 1
    alerts = _alerts(db_session, "brute_force")
    assert len(alerts) == 1
    a = alerts[0]
    assert a.source == "behavior" and a.mitre_technique == "T1110"
    assert a.src_ip == "10.0.0.6" and a.dst_ip == "10.0.0.20" and a.dst_port == 22
    assert a.evidence["observed"] >= 15


def test_c2_beacon_detector(client, db_session, analyst_headers):
    now = utcnow().replace(microsecond=0)
    base = now - timedelta(seconds=700)
    for i in range(11):
        ts = base + timedelta(seconds=60 * i)
        _flow(db_session, now=now, src_ip="10.0.0.9", dst_ip="203.0.113.50", dst_port=443,
              protocol="TCP", app_protocol="TLS", bytes_fwd=600, bytes_rev=400,
              start_time=ts, duration_ms=1500.0)
    db_session.commit()
    out = _run(client, analyst_headers, "c2_beacon")
    assert out["alerts_created"] >= 1
    alerts = _alerts(db_session, "c2_beacon")
    assert len(alerts) == 1
    a = alerts[0]
    assert a.mitre_technique == "T1071"
    assert a.source == "behavior"
    obs = a.evidence["observed"]
    assert obs["connections"] >= 8
    assert obs["cv"] <= 0.25
    assert obs["mean_interval_seconds"] == 60


def test_long_connection_detector(client, db_session, analyst_headers):
    now = utcnow().replace(microsecond=0)
    _flow(db_session, now=now, src_ip="10.0.0.15", dst_ip="203.0.113.70", dst_port=22,
          app_protocol="SSH", duration_ms=7_200_000.0, start_time=now - timedelta(seconds=100))
    db_session.commit()
    out = _run(client, analyst_headers, "long_connection")
    assert out["alerts_created"] >= 1
    alerts = _alerts(db_session, "long_connection")
    assert len(alerts) == 1
    assert alerts[0].source == "anomaly"
    assert alerts[0].evidence["observed"] >= 3600


def test_traffic_anomaly_detector(client, db_session, analyst_headers):
    now = utcnow().replace(microsecond=0)
    cur = now - timedelta(seconds=30)
    # 6 days of baseline at the same hour-of-day: 1000 bytes each
    for d in range(1, 7):
        _flow(db_session, now=now, src_ip="10.0.0.30", dst_ip="203.0.113.80", dst_port=443,
              bytes_total=1000, bytes_fwd=500, bytes_rev=500, packets_total=10,
              start_time=cur - timedelta(days=d))
    # current 5-minute bucket: 2 MB spike
    _flow(db_session, now=now, src_ip="10.0.0.30", dst_ip="203.0.113.80", dst_port=443,
          bytes_total=2_000_000, bytes_fwd=1_000_000, bytes_rev=1_000_000, packets_total=1500,
          start_time=cur)
    db_session.commit()
    out = _run(client, analyst_headers, "traffic_anomaly")
    assert out["alerts_created"] >= 1
    alerts = _alerts(db_session, "traffic_anomaly")
    assert len(alerts) == 1
    a = alerts[0]
    assert a.source == "anomaly"
    assert a.src_ip == "10.0.0.30"
    obs = a.evidence["observed"]
    assert obs["metric"] == "bytes" and obs["zscore"] >= 3.0
    assert obs["value"] >= 2_000_000
    assert a.evidence["observed_detail"]["baseline"]["samples"] >= 6


def test_data_exfiltration_detector(client, db_session, analyst_headers):
    now = utcnow().replace(microsecond=0)
    for i in range(25):
        _flow(db_session, now=now, src_ip="10.0.0.10", dst_ip="8.8.8.8", dst_port=443,
              bytes_fwd=500_000, bytes_rev=2_000, bytes_total=502_000,
              start_time=now - timedelta(seconds=100 - i))
    db_session.commit()
    out = _run(client, analyst_headers, "data_exfiltration")
    assert out["alerts_created"] >= 1
    alerts = _alerts(db_session, "data_exfiltration")
    assert len(alerts) == 1
    a = alerts[0]
    assert a.mitre_technique == "T1041"
    assert a.evidence["observed"] >= 10485760


def test_lateral_movement_detector(client, db_session, analyst_headers):
    now = utcnow().replace(microsecond=0)
    for i in range(7):
        _flow(db_session, now=now, src_ip="10.0.0.11", dst_ip=f"10.0.0.{21 + i}", dst_port=445,
              protocol="TCP", app_protocol="SMB", start_time=now - timedelta(seconds=30 - i * 2))
    db_session.commit()
    out = _run(client, analyst_headers, "lateral_movement")
    assert out["alerts_created"] >= 1
    alerts = _alerts(db_session, "lateral_movement")
    assert len(alerts) == 1
    a = alerts[0]
    assert a.source == "behavior" and a.mitre_technique == "T1021"
    assert a.evidence["observed"] >= 5


def test_icmp_tunnel_detector(client, db_session, analyst_headers):
    now = utcnow().replace(microsecond=0)
    # Place all flows inside the previous complete 5-minute bucket, and pin the scan window,
    # so the test is deterministic regardless of where "now" falls inside the current bucket.
    bucket_start = now.replace(second=0, microsecond=0) - timedelta(minutes=now.minute % 5)
    base = bucket_start - timedelta(seconds=298)
    start_times = [base + timedelta(seconds=i * 3) for i in range(12)]
    win_start, win_end = base - timedelta(seconds=10), base + timedelta(seconds=60)
    # Determinism guards: every flow lies inside the pinned scan window and maps to one bucket.
    assert all(win_start <= t <= win_end for t in start_times)
    assert len({bucket_of(t, 300) for t in start_times}) == 1
    for i, st in enumerate(start_times):
        _flow(db_session, now=now, src_ip="10.0.0.12", dst_ip="198.51.100.9", dst_port=0,
              protocol="ICMP", app_protocol="ICMP", bytes_total=20000, packets_total=20,
              meta={"icmp_payload_avg": 512, "icmp_payload_entropy": 7.4},
              start_time=st)
    db_session.commit()
    out = _run(client, analyst_headers, "icmp_tunnel", start=to_iso(win_start), end=to_iso(win_end))
    assert out["scanned"] == 12, out
    assert out["alerts_created"] == 1, out
    alerts = _alerts(db_session, "icmp_tunnel")
    assert len(alerts) == 1
    assert alerts[0].mitre_technique == "T1572"
    obs = alerts[0].evidence["observed"]
    assert obs["flows"] >= 10
    assert obs["avg_payload_bytes"] >= 256 and obs["max_entropy"] >= 6.5


def test_tor_anonymizer_detector(client, db_session, analyst_headers):
    now = utcnow().replace(microsecond=0)
    _flow(db_session, now=now, src_ip="10.0.0.13", dst_ip="185.220.100.240", dst_port=9001,
          protocol="TCP", start_time=now - timedelta(seconds=20))
    db_session.commit()
    out = _run(client, analyst_headers, "tor_anonymizer")
    assert out["alerts_created"] >= 1
    alerts = _alerts(db_session, "tor_anonymizer")
    assert len(alerts) == 1
    a = alerts[0]
    assert a.source == "behavior" and a.severity in ("high", "critical")
    assert a.mitre_technique == "T1090.003"
    assert a.src_ip == "10.0.0.13"


def test_tls_anomaly_detector(client, db_session, analyst_headers):
    _tls(db_session, src_ip="10.0.0.14", dst_ip="203.0.113.60", dst_port=443,
         sni="foo.example", cert_subject="CN=foo.example", cert_is_self_signed=True,
         ja3="eb1d94daa7e0344597e756a1fb6e7054", cert_is_expired=False)
    db_session.commit()
    out = _run(client, analyst_headers, "tls_anomaly")
    assert out["alerts_created"] >= 1
    alerts = _alerts(db_session, "tls_anomaly")
    assert len(alerts) == 1
    a = alerts[0]
    assert a.source == "anomaly" and a.mitre_technique == "T1573"
    assert a.app_protocol == "TLS"
    assert a.tls_session_id is not None
    flags = {c["feature"] for c in a.evidence.get("contributions", [])}
    assert "suspicious_ja3" in flags and "self_signed" in flags


# ---------------------------------------------------------------------------
# behaviour detectors on DNS
# ---------------------------------------------------------------------------
def test_dga_domain_detector(client, db_session, analyst_headers):
    now = utcnow().replace(microsecond=0)
    _dns(db_session, now=now, src_ip="10.0.0.7", query_name="xj3k9q2m8v1p7w4z.com", query_type="A")
    # benign domain must NOT trigger
    _dns(db_session, now=now, src_ip="10.0.0.7", query_name="www.google.com", query_type="A")
    db_session.commit()
    out = _run(client, analyst_headers, "dga_domain")
    assert out["alerts_created"] >= 1
    alerts = _alerts(db_session, "dga_domain")
    assert len(alerts) == 1
    a = alerts[0]
    assert a.source == "behavior" and a.mitre_technique == "T1568.002"
    assert "xj3k9q2m8v1p7w4z.com" in a.title or "xj3k9q2m8v1p7w4z.com" in str(a.evidence)
    assert a.evidence.get("contributions")
    assert a.confidence >= 50


def test_dns_tunnel_detector(client, db_session, analyst_headers):
    now = utcnow().replace(microsecond=0)
    # Keep all queries inside the previous complete 5-minute bucket and pin the scan window,
    # so the detector groups them into exactly one alert regardless of the wall-clock second.
    # The detector groups queries by (src_ip, base_domain, UTC epoch // window_seconds), so the
    # sample must stay strictly inside ONE bucket no matter where "now" falls in the current
    # 5-minute bucket. Deriving times from the previous bucket boundary (not from "now") and
    # pinning the scan window to that bucket makes the grouping deterministic at any wall clock.
    bucket_start = now.replace(second=0, microsecond=0) - timedelta(minutes=now.minute % 5)
    base = bucket_start - timedelta(seconds=296)
    q_times = [base + timedelta(seconds=i * 2) for i in range(34)]
    win_start, win_end = bucket_start - timedelta(seconds=300), bucket_start
    # Guard the invariance explicitly: every query is inside the pinned window and in one bucket.
    assert all(win_start <= t <= win_end for t in q_times)
    assert len({bucket_of(t, 300) for t in q_times}) == 1
    label = "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0u1v2wx"
    for i, qt in enumerate(q_times):
        _dns(db_session, now=now, src_ip="10.0.0.8",
             query_name=f"{i}{label}.tunnel.example.com", query_type="TXT" if i % 2 else "A",
             query_time=qt)
    db_session.commit()
    out = _run(client, analyst_headers, "dns_tunnel", start=to_iso(win_start), end=to_iso(win_end))
    assert out["scanned"] == 34, out
    assert out["alerts_created"] == 1, out
    assert out["alerts_updated"] == 0, out
    alerts = _alerts(db_session, "dns_tunnel")
    assert len(alerts) == 1
    a = alerts[0]
    assert a.source == "behavior" and a.mitre_technique == "T1071.004"
    assert a.evidence["observed"] >= 30
    assert a.dedup_key.startswith("dns_tunnel:domain:10.0.0.8_example.com:")
    assert a.dedup_key.endswith(f":{bucket_of(base, 300)}")


def test_tunnel_bucket_boundary_semantics():
    """Detector bucketing is UTC-epoch aligned and treats naive DB timestamps as UTC.

    Regression guard for the non-determinism root cause: SQLite hands back naive datetimes
    (UTC values) while scan windows are timezone-aware; bucket_of must normalise both to UTC
    and assign the exact boundary second to the new bucket only.
    """
    before = datetime(2026, 3, 1, 12, 4, 59, tzinfo=timezone.utc)
    at = datetime(2026, 3, 1, 12, 5, 0, tzinfo=timezone.utc)
    assert bucket_of(before, 300) + 1 == bucket_of(at, 300)
    assert bucket_of(before.replace(tzinfo=None), 300) == bucket_of(before, 300)
    assert bucket_of(at.replace(tzinfo=None), 300) == bucket_of(at, 300)


# ---------------------------------------------------------------------------
# dedup + event bus
# ---------------------------------------------------------------------------
def test_detector_dedup_and_event_bus(client, db_session, analyst_headers):
    now = utcnow().replace(microsecond=0)
    for i in range(25):
        _flow(db_session, now=now, src_ip="10.0.0.5", dst_ip="10.0.0.9",
              dst_port=3000 + i, start_time=now - timedelta(seconds=20))
    db_session.commit()
    start = utcnow() - timedelta(minutes=5)
    end = utcnow()

    seen = []
    ev = threading.Event()

    def handler(event):
        seen.append(event)
        ev.set()

    event_bus.subscribe("alert.created", handler)
    try:
        first = _run(client, analyst_headers, "port_scan", start=to_iso(start), end=to_iso(end))
        assert first["alerts_created"] == 1
        assert ev.wait(3.0), "alert.created event not published"
        assert seen and seen[0]["type"] == "alert.created"
        assert isinstance(seen[0]["data"], dict)

        ev2 = threading.Event()

        def handler2(event):
            ev2.set()

        event_bus.subscribe("alert.updated", handler2)
        second = _run(client, analyst_headers, "port_scan", start=to_iso(start), end=to_iso(end))
        assert second["alerts_created"] == 0
        assert second["alerts_updated"] >= 1
        assert ev2.wait(3.0), "alert.updated event not published"
    finally:
        event_bus.unsubscribe("alert.created", handler)
        event_bus.unsubscribe("alert.updated", handler2)

    alerts = _alerts(db_session, "port_scan")
    assert len(alerts) == 1
    assert alerts[0].hit_count >= 2
