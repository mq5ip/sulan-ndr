"""Asset discovery (flow/DNS/TLS/log -> candidates) and network settings."""
from __future__ import annotations

from datetime import timedelta

import pytest

from app.core import utcnow
from app.models.asset import Asset, AssetDiscoveryCandidate
from app.models.log import LogEntry
from app.models.traffic import DnsRecord, Flow, TlsSession

API = "/api/v1/assets"


def _seed_traffic(db):
    now = utcnow()
    db.add_all([
        Flow(flow_key="f1", src_ip="10.0.0.10", dst_ip="10.0.0.20", dst_port=443, app_protocol="TLS",
             start_time=now - timedelta(minutes=5)),
        Flow(flow_key="f2", src_ip="10.0.0.10", dst_ip="8.8.8.8", dst_port=443, app_protocol="TLS",
             start_time=now - timedelta(minutes=5)),
        Flow(flow_key="f3", src_ip="10.0.0.5", dst_ip="10.0.0.20", dst_port=8080, app_protocol="HTTP",
             start_time=now - timedelta(minutes=5)),
        Flow(flow_key="f4", src_ip="10.0.0.10", dst_ip="224.0.0.1", dst_port=1900, app_protocol="Unknown",
             start_time=now - timedelta(minutes=5)),
        Flow(flow_key="f5", src_ip="10.99.1.1", dst_ip="10.99.1.2", dst_port=80, app_protocol="HTTP",
             start_time=now - timedelta(minutes=5)),
        Flow(flow_key="f6", src_ip="10.0.0.12", dst_ip="10.0.0.13", dst_port=12345, app_protocol="Unknown",
             start_time=now - timedelta(hours=3)),
        DnsRecord(query_time=now, src_ip="10.0.0.30", dst_ip="10.0.0.2", query_name="db.corp.local",
                  query_type="A", answers=["10.0.0.40", "1.2.3.4"]),
        DnsRecord(query_time=now, src_ip="10.0.0.30", dst_ip="10.0.0.2", query_name="cdn.external",
                  query_type="A", answers=[{"type": "A", "value": "93.184.216.34"}]),
        TlsSession(src_ip="10.0.0.50", dst_ip="10.0.0.60", sni="api.example.com",
                   cert_subject="CN=api.corp.local,O=Corp", handshake_time=now),
        LogEntry(src_ip="10.0.0.70", dst_ip="8.8.4.4", host="loghost", vendor="Huawei",
                 event_time=now, message="login", source_name="fw"),
    ])
    db.commit()


def test_network_settings_defaults_and_update(client, admin_headers, viewer_headers, analyst_headers, db_session):
    r = client.get(f"{API}/network-settings", headers=viewer_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert "10.0.0.0/8" in body["internal_cidrs"]
    assert "192.168.0.0/16" in body["internal_cidrs"]
    assert "fc00::/7" in body["internal_cidrs"]
    assert body["exclude_cidrs"] == []
    assert body["updated_at"] is None

    # viewer/analyst cannot modify; admin can
    payload = {"internal_cidrs": ["10.0.0.0/8", "100.64.0.0/10"], "exclude_cidrs": ["10.99.0.0/16"]}
    assert client.put(f"{API}/network-settings", json=payload, headers=viewer_headers).status_code == 403
    assert client.put(f"{API}/network-settings", json=payload, headers=analyst_headers).status_code == 403
    r = client.put(f"{API}/network-settings", json=payload, headers=admin_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["internal_cidrs"] == ["10.0.0.0/8", "100.64.0.0/10"]
    assert body["exclude_cidrs"] == ["10.99.0.0/16"]
    assert body["updated_at"] is not None

    # classification now follows the updated internal list
    r = client.post(API, json={"ip": "100.64.3.4"}, headers=analyst_headers)
    assert r.status_code == 201 and r.json()["is_internal"] is True
    r = client.post(API, json={"ip": "192.168.1.1"}, headers=analyst_headers)
    assert r.status_code == 201 and r.json()["is_internal"] is False

    # validation
    assert client.put(f"{API}/network-settings", json={"internal_cidrs": ["not-a-cidr"]},
                      headers=admin_headers).status_code == 422
    assert client.put(f"{API}/network-settings", json={"internal_cidrs": "10.0.0.0/8"},
                      headers=admin_headers).status_code == 422
    assert client.put(f"{API}/network-settings", json={}, headers=admin_headers).status_code == 422


def test_discovery_run_creates_internal_candidates_only(client, analyst_headers, viewer_headers, admin_headers, db_session):
    _seed_traffic(db_session)
    # existing asset must never be proposed
    db_session.add(Asset(ip="10.0.0.5", status="confirmed", is_internal=True))
    db_session.commit()
    # exclude 10.99.0.0/16 from discovery
    client.put(f"{API}/network-settings", json={"exclude_cidrs": ["10.99.0.0/16"]}, headers=admin_headers)

    r = client.post(f"{API}/discovery/run", json={"lookback_hours": 1}, headers=analyst_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["scanned_flows"] == 5  # f6 is outside the 1h window
    assert body["scanned_dns"] == 2
    assert body["scanned_tls"] == 1
    assert body["scanned_logs"] == 1
    assert body["candidates_created"] == 7
    assert body["duration_ms"] >= 0
    assert body["created_at"].endswith("Z")

    cands = {c.ip: c for c in db_session.query(AssetDiscoveryCandidate).all()}
    assert set(cands) == {"10.0.0.10", "10.0.0.20", "10.0.0.30", "10.0.0.40", "10.0.0.50", "10.0.0.60", "10.0.0.70"}
    assert cands["10.0.0.50"].source == "tls"
    assert "8.8.8.8" not in cands and "224.0.0.1" not in cands and "1.2.3.4" not in cands
    assert "10.0.0.5" not in cands and "10.99.1.1" not in cands
    assert cands["10.0.0.20"].suggested_fields.get("device_type") == "server"
    assert cands["10.0.0.40"].suggested_fields.get("hostname") == "db.corp.local"
    assert cands["10.0.0.40"].source == "dns"
    assert cands["10.0.0.60"].suggested_fields.get("hostname") == "api.corp.local"
    assert cands["10.0.0.60"].suggested_fields.get("device_type") == "server"
    assert cands["10.0.0.70"].suggested_fields.get("hostname") == "loghost"
    assert cands["10.0.0.70"].suggested_fields.get("vendor") == "Huawei"
    assert cands["10.0.0.70"].source == "log"
    assert cands["10.0.0.10"].source == "flow"
    assert all(c.status == "pending" and c.seen_count == 1 for c in cands.values())

    # second run in the same window: no new candidates, seen_count increments
    r = client.post(f"{API}/discovery/run", json={"lookback_hours": 1}, headers=analyst_headers)
    body = r.json()
    assert body["candidates_created"] == 0
    assert body["candidates_updated"] == 7
    db_session.expire_all()
    assert db_session.query(AssetDiscoveryCandidate).filter_by(ip="10.0.0.40").one().seen_count == 2
    # older flow is picked up with a 24h lookback (10.0.0.12 -> 10.0.0.13)
    r = client.post(f"{API}/discovery/run", json={"lookback_hours": 24}, headers=analyst_headers)
    body = r.json()
    assert body["candidates_created"] == 2 and body["candidates_updated"] == 7
    db_session.expire_all()
    assert db_session.query(AssetDiscoveryCandidate).filter_by(ip="10.0.0.12").count() == 1

    # sources filter and validation
    r = client.post(f"{API}/discovery/run", json={"lookback_hours": 1, "sources": ["tls"]}, headers=analyst_headers)
    assert r.status_code == 200 and r.json()["scanned_flows"] == 0 and r.json()["scanned_tls"] == 1
    assert client.post(f"{API}/discovery/run", json={"lookback_hours": 0}, headers=analyst_headers).status_code == 422
    assert client.post(f"{API}/discovery/run", json={"lookback_hours": 9999}, headers=analyst_headers).status_code == 422
    assert client.post(f"{API}/discovery/run", json={"sources": ["bogus"]}, headers=analyst_headers).status_code == 422
    assert client.post(f"{API}/discovery/run", json={}, headers=viewer_headers).status_code == 403


def test_list_candidates_filters(client, analyst_headers, viewer_headers, db_session):
    _seed_traffic(db_session)
    client.post(f"{API}/discovery/run", json={"lookback_hours": 1}, headers=analyst_headers)

    r = client.get(f"{API}/discovery-candidates", headers=viewer_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["total"] == 10
    assert [c["ip"] for c in body["items"]]  # non-empty
    assert client.get(f"{API}/discovery-candidates", params={"source": "dns"}, headers=viewer_headers).json()["total"] == 2
    assert client.get(f"{API}/discovery-candidates", params={"source": "log"}, headers=viewer_headers).json()["total"] == 1
    assert client.get(f"{API}/discovery-candidates", params={"q": "loghost"}, headers=viewer_headers).json()["total"] == 1
    assert client.get(f"{API}/discovery-candidates", params={"q": "10.0.0.60"}, headers=viewer_headers).json()["total"] == 1
    r = client.get(f"{API}/discovery-candidates", params={"page_size": 2, "page": 2}, headers=viewer_headers)
    assert len(r.json()["items"]) == 2 and r.json()["pages"] == 5
    assert client.get(f"{API}/discovery-candidates", params={"status": "confirmed"}, headers=viewer_headers).json()["total"] == 0


def test_confirm_candidate_new_and_existing(client, analyst_headers, viewer_headers, db_session):
    _seed_traffic(db_session)
    client.post(f"{API}/discovery/run", json={"lookback_hours": 1}, headers=analyst_headers)
    db_session.expire_all()
    cand = db_session.query(AssetDiscoveryCandidate).filter_by(ip="10.0.0.60").one()
    existing = Asset(ip="10.0.0.5", status="confirmed", is_internal=True, tags=["old"])
    db_session.add(existing)
    db_session.commit()

    # confirm into a brand new asset
    r = client.post(f"{API}/discovery-candidates/{cand.id}/confirm",
                    json={"importance": "high", "owner": "张三", "tags": ["tls"]}, headers=analyst_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["merged"] is False
    assert body["candidate"]["status"] == "confirmed"
    assert body["candidate"]["asset_id"] == body["asset"]["id"]
    asset = body["asset"]
    assert asset["ip"] == "10.0.0.60"
    assert asset["hostname"] == "api.corp.local"
    assert asset["device_type"] == "server"
    assert asset["importance"] == "high"
    assert asset["owner"] == "张三"
    assert asset["tags"] == ["tls"]
    assert asset["status"] == "confirmed"
    assert asset["is_internal"] is True
    assert asset["discovery_sources"] == ["tls"]

    # already processed
    r = client.post(f"{API}/discovery-candidates/{cand.id}/confirm", json={}, headers=analyst_headers)
    assert r.status_code == 409
    # viewer cannot confirm
    r = client.post(f"{API}/discovery-candidates/{cand.id}/confirm", json={}, headers=viewer_headers)
    assert r.status_code == 403
    # unknown candidate
    assert client.post(f"{API}/discovery-candidates/999999/confirm", json={}, headers=analyst_headers).status_code == 404

    # confirm a candidate with an IP already in the ledger without asset_id -> 409 existing_asset_id
    c5 = db_session.query(AssetDiscoveryCandidate).filter_by(ip="10.0.0.10").one()
    db_session.add(Asset(ip="10.0.0.10", status="confirmed", is_internal=True))
    db_session.commit()
    r = client.post(f"{API}/discovery-candidates/{c5.id}/confirm", json={}, headers=analyst_headers)
    assert r.status_code == 409
    assert r.json()["error"]["details"]["existing_asset_id"]

    # confirm into an explicitly chosen asset (merged=true) applies fields/tags
    c20 = db_session.query(AssetDiscoveryCandidate).filter_by(ip="10.0.0.20").one()
    r = client.post(f"{API}/discovery-candidates/{c20.id}/confirm",
                    json={"asset_id": existing.id, "tags": ["new-tag"], "owner": "李四"}, headers=analyst_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["merged"] is True
    assert body["asset"]["id"] == existing.id
    assert set(body["asset"]["tags"]) == {"old", "new-tag"}
    assert body["asset"]["owner"] == "李四"
    assert "flow" in body["asset"]["discovery_sources"]
    # asset_id that does not exist / is merged
    c30 = db_session.query(AssetDiscoveryCandidate).filter_by(ip="10.0.0.30").one()
    assert client.post(f"{API}/discovery-candidates/{c30.id}/confirm", json={"asset_id": 999999},
                       headers=analyst_headers).status_code == 404


def test_ignore_candidate_and_ignored_not_recreated(client, analyst_headers, db_session):
    _seed_traffic(db_session)
    client.post(f"{API}/discovery/run", json={"lookback_hours": 1}, headers=analyst_headers)
    db_session.expire_all()
    cand = db_session.query(AssetDiscoveryCandidate).filter_by(ip="10.0.0.40").one()

    r = client.post(f"{API}/discovery-candidates/{cand.id}/ignore", json={"reason": "测试主机"}, headers=analyst_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["status"] == "ignored"
    assert body["suggested_fields"]["ignore_reason"] == "测试主机"

    # an ignored candidate is listed under status=ignored, not pending, and not re-created
    assert client.get(f"{API}/discovery-candidates", params={"status": "ignored"}, headers=analyst_headers).json()["total"] == 1
    assert client.get(f"{API}/discovery-candidates", headers=analyst_headers).json()["total"] == 9
    r = client.post(f"{API}/discovery/run", json={"lookback_hours": 1}, headers=analyst_headers)
    assert r.json()["candidates_created"] == 0
    db_session.expire_all()
    rows = db_session.query(AssetDiscoveryCandidate).filter_by(ip="10.0.0.40").all()
    assert len(rows) == 1 and rows[0].status == "ignored"

    # confirmed candidates cannot be ignored
    c60 = db_session.query(AssetDiscoveryCandidate).filter_by(ip="10.0.0.60").one()
    client.post(f"{API}/discovery-candidates/{c60.id}/confirm", json={}, headers=analyst_headers)
    r = client.post(f"{API}/discovery-candidates/{c60.id}/ignore", json={}, headers=analyst_headers)
    assert r.status_code == 409
    assert client.post(f"{API}/discovery-candidates/999999/ignore", json={}, headers=analyst_headers).status_code == 404
