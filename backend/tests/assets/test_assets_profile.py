"""Asset risk scoring, profile aggregation and timeline."""
from __future__ import annotations

from datetime import timedelta

import pytest

from app.core import utcnow
from app.models.alert import Alert
from app.models.incident import Incident
from app.models.intel import Ioc
from app.models.log import LogEntry
from app.models.traffic import Flow, RecoveredFile

API = "/api/v1/assets"


def _create_asset(client, headers, **kw):
    payload = {"ip": "10.20.30.40", "is_internal": True, "status": "confirmed"}
    payload.update(kw)
    r = client.post(API, json=payload, headers=headers)
    assert r.status_code == 201, r.text
    return r.json()


def test_profile_risk_factors_and_timeline(client, analyst_headers, viewer_headers, db_session):
    now = utcnow()
    asset = _create_asset(
        client, analyst_headers,
        ip="10.20.30.40", hostname="web-01", importance="high",
        services=[{"port": 445, "protocol": "tcp"}, "3389", 22],
        tags=["web"], owner="张三", department="运维部",
    )
    aid = asset["id"]
    db_session.add_all([
        Alert(alert_uid="A-1", title="critical alert", severity="critical", status="new",
              alert_type="intrusion", src_ip="10.20.30.40", asset_id=aid,
              first_seen=now - timedelta(minutes=30), last_seen=now - timedelta(minutes=20)),
        Alert(alert_uid="A-2", title="high alert", severity="high", status="investigating",
              alert_type="malware", dst_ip="10.20.30.40", source="av",
              first_seen=now - timedelta(minutes=50), last_seen=now - timedelta(minutes=45)),
        Alert(alert_uid="A-3", title="anomaly alert", severity="medium", status="resolved",
              alert_type="anomaly", src_ip="10.20.30.40", source="anomaly",
              first_seen=now - timedelta(minutes=70), last_seen=now - timedelta(minutes=60)),
        # unrelated alert must not count
        Alert(alert_uid="A-4", title="other", severity="critical", status="new",
              src_ip="10.9.9.9", dst_ip="10.9.9.8", first_seen=now),
        Incident(incident_uid="I-1", title="incident via id", severity="high", status="open",
                 affected_asset_ids=[aid], src_ip="10.0.0.1", dst_ip="10.20.30.40",
                 first_seen=now - timedelta(hours=1), last_seen=now - timedelta(minutes=10)),
        Incident(incident_uid="I-2", title="incident via ip", severity="medium", status="open",
                 affected_asset_ids=[], src_ip="10.20.30.40", dst_ip="10.0.0.9",
                 first_seen=now - timedelta(hours=2), last_seen=now - timedelta(hours=1)),
        Incident(incident_uid="I-3", title="unrelated", severity="low", status="open",
                 affected_asset_ids=[99999], src_ip="10.8.8.8", dst_ip="10.8.8.9",
                 first_seen=now - timedelta(hours=3), last_seen=now - timedelta(hours=2)),
        Ioc(ioc_type="ip", value="10.20.30.40", normalized_value="10.20.30.40", threat_type="c2",
            threat_level="high", is_active=True, hit_count=2, last_hit_at=now - timedelta(minutes=5),
            description="C2 server"),
        # inactive IOC must not count
        Ioc(ioc_type="ip", value="10.20.30.41", normalized_value="10.20.30.41", threat_type="c2",
            threat_level="high", is_active=False),
        Flow(flow_key="pf1", src_ip="10.20.30.40", dst_ip="10.0.0.99", protocol="TCP", app_protocol="HTTP",
             packets_total=10, bytes_total=1000, start_time=now - timedelta(hours=1),
             end_time=now - timedelta(minutes=59), src_asset_id=aid),
        Flow(flow_key="pf2", src_ip="10.0.0.99", dst_ip="10.20.30.40", protocol="TCP", app_protocol="HTTP",
             packets_total=5, bytes_total=2500, start_time=now - timedelta(hours=2),
             end_time=now - timedelta(hours=1), dst_asset_id=aid),
        Flow(flow_key="pf3", src_ip="10.20.30.40", dst_ip="10.0.0.77", bytes_total=99999,
             start_time=now - timedelta(hours=48)),  # outside 24h
        LogEntry(source_name="fw", src_ip="10.20.30.40", dst_ip="10.0.0.99", host="fw-01",
                 event_time=now - timedelta(minutes=20), message="denied inbound", severity="warning",
                 log_type="firewall", format="syslog"),
        LogEntry(source_name="fw", src_ip="10.0.0.99", dst_ip="10.20.30.40", host="fw-01",
                 event_time=now - timedelta(minutes=40), message="allowed outbound", severity="info"),
        LogEntry(source_name="fw", src_ip="10.20.30.40", host="fw-01",
                 event_time=now - timedelta(hours=30), message="old log"),  # outside 24h
        RecoveredFile(filename="invoice.pdf", storage_path="files/x.pdf", size_bytes=1234,
                      sha256="a" * 64, md5="b" * 32, mime_type="application/pdf",
                      source_ip="10.0.0.99", dest_ip="10.20.30.40",
                      av_verdict="clean", first_seen=now - timedelta(minutes=15)),
    ])
    db_session.commit()

    r = client.get(f"{API}/{aid}/profile", headers=viewer_headers)
    assert r.status_code == 200, r.text
    p = r.json()
    assert p["asset"]["id"] == aid and p["asset"]["hostname"] == "web-01"

    risk = p["risk"]
    factors = {f["factor"]: f["weight"] for f in risk["factors"]}
    assert factors["alerts"] == 40
    assert factors["incidents"] == 10
    assert factors["threat_intel"] == 8
    assert factors["anomalies"] == 4
    assert factors["risky_services"] == 6
    assert factors["importance"] == 3
    assert "external_exposure" not in factors
    assert risk["risk_score"] == 71.0
    assert risk["risk_level"] == "high"
    assert all(f["detail"] for f in risk["factors"])

    # alerts section
    assert p["alerts"]["total"] == 3
    assert p["alerts"]["open"] == 2  # new + investigating
    assert p["alerts"]["by_severity"] == {"critical": 1, "high": 1, "medium": 1}
    assert len(p["alerts"]["recent"]) == 3
    assert p["alerts"]["recent"][0]["alert_uid"] == "A-1"
    assert "evidence" not in p["alerts"]["recent"][0]

    # incidents section
    assert p["incidents"]["total"] == 2
    assert {i["incident_uid"] for i in p["incidents"]["recent"]} == {"I-1", "I-2"}

    # flows section (24h only)
    flows = p["flows"]
    assert flows["total_24h"] == 2
    assert flows["bytes_out_24h"] == 1000
    assert flows["bytes_in_24h"] == 2500
    assert flows["top_peers"][0] == {"ip": "10.0.0.99", "bytes": 3500, "count": 2}
    assert all(peer["ip"] != "10.0.0.77" for peer in flows["top_peers"])

    # logs section (24h only)
    assert p["logs"]["total_24h"] == 2
    assert len(p["logs"]["recent"]) == 2
    assert all(lg["message"] != "old log" for lg in p["logs"]["recent"])

    # files / iocs
    assert len(p["files"]) == 1 and p["files"][0]["filename"] == "invoice.pdf"
    assert p["files"][0]["av_verdict"] == "clean"
    assert len(p["iocs"]) == 1 and p["iocs"][0]["threat_type"] == "c2"
    assert p["iocs"][0]["last_hit_at"] is not None

    # timeline: asset + alerts + incidents + file + logs + ioc, sorted desc, capped at 30
    tl = p["timeline"]
    assert 5 <= len(tl) <= 30
    assert [e["time"] for e in tl] == sorted([e["time"] for e in tl], reverse=True)
    kinds = {e["kind"] for e in tl}
    assert {"asset", "alert", "incident", "file", "log", "ioc"} <= kinds
    for e in tl:
        assert {"time", "kind", "title"} <= set(e)
    assert p["generated_at"].endswith("Z")

    # asset risk persisted + counts synced
    detail = client.get(f"{API}/{aid}", headers=viewer_headers).json()
    assert detail["risk_score"] == 71.0 and detail["risk_level"] == "high"
    assert detail["alert_count"] == 3 and detail["incident_count"] == 2
    assert detail["last_alert_at"] is not None

    # list filter by risk_level and sort
    listed = client.get(API, params={"risk_level": "high"}, headers=viewer_headers).json()
    assert listed["total"] == 1 and listed["items"][0]["id"] == aid


def test_profile_empty_asset_and_404(client, analyst_headers, viewer_headers):
    asset = _create_asset(client, analyst_headers, ip="8.8.4.4", is_internal=False, status="confirmed")
    r = client.get(f"{API}/{asset['id']}/profile", headers=viewer_headers)
    assert r.status_code == 200
    p = r.json()
    assert p["risk"]["risk_score"] == 5.0
    assert p["risk"]["risk_level"] == "low"
    assert [f["factor"] for f in p["risk"]["factors"]] == ["external_exposure"]
    assert p["alerts"] == {"total": 0, "open": 0, "by_severity": {}, "recent": []}
    assert p["incidents"] == {"total": 0, "recent": []}
    assert p["flows"]["total_24h"] == 0 and p["flows"]["bytes_in_24h"] == 0 and p["flows"]["top_peers"] == []
    assert p["logs"]["total_24h"] == 0 and p["logs"]["recent"] == []
    assert p["files"] == [] and p["iocs"] == []
    assert [e["kind"] for e in p["timeline"]] == ["asset"]

    assert client.get(f"{API}/999999/profile", headers=viewer_headers).status_code == 404
    assert client.get(f"{API}/999999/profile").status_code == 401
