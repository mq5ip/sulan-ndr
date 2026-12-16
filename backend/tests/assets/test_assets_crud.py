"""Assets CRUD, filters, RBAC, merge, delete-cleanup and stats."""
from __future__ import annotations

from datetime import timedelta

from app.core import utcnow
from app.models.alert import Alert
from app.models.asset import Asset, AssetDiscoveryCandidate
from app.models.incident import Incident
from app.models.log import LogEntry
from app.models.traffic import DnsRecord, Flow, TlsSession

API = "/api/v1/assets"


def _create(client, headers, **body):
    payload = {"ip": "10.0.0.1"}
    payload.update(body)
    return client.post(API, json=payload, headers=headers)


def _mk_asset(db, ip, **kw):
    now = utcnow()
    kw.setdefault("first_seen", now)
    kw.setdefault("last_seen", now)
    asset = Asset(
        ip=ip,
        is_internal=kw.pop("is_internal", ip.startswith("10.") or ip.startswith("192.168.")),
        status=kw.pop("status", "confirmed"),
        **kw,
    )
    db.add(asset)
    db.commit()
    db.refresh(asset)
    return asset


def _mk_flow(db, src, dst, **kw):
    flow = Flow(flow_key=kw.pop("flow_key", f"{src}-{dst}"), src_ip=src, dst_ip=dst,
                start_time=utcnow(), **kw)
    db.add(flow)
    db.commit()
    db.refresh(flow)
    return flow


def _mk_alert(db, **kw):
    alert = Alert(alert_uid=kw.pop("alert_uid", f"a-{utcnow().timestamp()}-{id(kw)}"),
                  title=kw.pop("title", "test alert"), **kw)
    db.add(alert)
    db.commit()
    db.refresh(alert)
    return alert


# ---------------------------------------------------------------------------
# Create / validation / RBAC
# ---------------------------------------------------------------------------


def test_create_infers_internal_external(client, analyst_headers):
    r = _create(client, analyst_headers, ip="10.1.2.3", hostname="web-01", importance="high",
                tags=["web", "web", " prod "], device_type="server")
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["ip"] == "10.1.2.3"
    assert body["is_internal"] is True
    assert body["status"] == "confirmed"
    assert body["importance"] == "high"
    assert body["device_type"] == "server"
    assert body["tags"] == ["web", "prod"]
    assert body["risk_score"] == 3.0  # importance=high adds 3
    assert body["risk_level"] == "low"

    r = _create(client, analyst_headers, ip="8.8.8.8")
    assert r.status_code == 201, r.text
    assert r.json()["is_internal"] is False

    # explicit override wins over inference
    r = _create(client, analyst_headers, ip="203.0.113.9", is_internal=True)
    assert r.status_code == 201
    assert r.json()["is_internal"] is True


def test_create_validation_duplicate_and_rbac(client, analyst_headers, viewer_headers, admin_headers, db_session):
    assert _create(client, analyst_headers, ip="not-an-ip").status_code == 422
    assert _create(client, analyst_headers, ip="10.0.0.5", device_type="toaster").status_code == 422
    assert _create(client, analyst_headers, ip="10.0.0.5", mac="zz:zz").status_code == 422
    assert _create(client, viewer_headers, ip="10.0.0.5").status_code == 403
    assert client.post(API, json={"ip": "10.0.0.5"}).status_code == 401

    first = _create(client, analyst_headers, ip="10.0.0.5")
    assert first.status_code == 201
    dup = _create(client, analyst_headers, ip="10.0.0.5", hostname="dup")
    assert dup.status_code == 409
    err = dup.json()["error"]
    assert err["details"]["existing_id"] == first.json()["id"]

    asset_id = first.json()["id"]
    # analyst cannot delete, admin can
    assert client.delete(f"{API}/{asset_id}", headers=analyst_headers).status_code == 403
    assert client.delete(f"{API}/{asset_id}", headers=admin_headers).status_code == 204
    assert client.get(f"{API}/{asset_id}", headers=viewer_headers).status_code == 404


# ---------------------------------------------------------------------------
# List / filters
# ---------------------------------------------------------------------------


def test_list_filters_sort_and_pagination(client, viewer_headers, db_session):
    _mk_asset(db_session, "10.0.0.10", hostname="web-01", device_type="server", importance="high",
              group_name="生产区", department="运维部", owner="张三", tags=["web", "crit"],
              risk_score=70, risk_level="high", alert_count=5)
    _mk_asset(db_session, "192.168.1.20", hostname="pc-02", device_type="workstation", importance="low",
              group_name="办公区", owner="李四", tags=["endpoint"], risk_score=10, risk_level="low")
    _mk_asset(db_session, "8.8.4.4", hostname="dns-google", device_type="unknown", importance="medium",
              is_internal=False, risk_score=40, risk_level="medium")
    merged = _mk_asset(db_session, "10.0.0.99", hostname="old-host", status="merged", risk_score=0, risk_level="low")
    db_session.add(AssetDiscoveryCandidate(ip="10.0.0.77", status="pending", source="flow", seen_count=2))
    db_session.add(AssetDiscoveryCandidate(ip="10.0.0.78", status="ignored", source="dns", seen_count=1))
    db_session.commit()

    r = client.get(API, headers=viewer_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["total"] == 3
    # risk scores are refreshed from real signals: external exposure (5) > importance=high (3) > plain (0)
    assert [a["ip"] for a in body["items"]] == ["8.8.4.4", "10.0.0.10", "192.168.1.20"]
    assert merged.id not in {a["id"] for a in body["items"]}

    r = client.get(API, params={"include_merged": "true"}, headers=viewer_headers)
    assert r.json()["total"] == 4
    assert any(a["status"] == "merged" for a in r.json()["items"])

    assert client.get(API, params={"q": "web-01"}, headers=viewer_headers).json()["total"] == 1
    assert client.get(API, params={"q": "运维部"}, headers=viewer_headers).json()["total"] == 1
    assert client.get(API, params={"is_internal": "false"}, headers=viewer_headers).json()["items"][0]["ip"] == "8.8.4.4"
    assert client.get(API, params={"device_type": "server"}, headers=viewer_headers).json()["total"] == 1
    assert client.get(API, params={"importance": "low"}, headers=viewer_headers).json()["items"][0]["ip"] == "192.168.1.20"
    assert client.get(API, params={"tag": "crit"}, headers=viewer_headers).json()["items"][0]["ip"] == "10.0.0.10"
    assert client.get(API, params={"group_name": "办公区"}, headers=viewer_headers).json()["total"] == 1
    assert client.get(API, params={"owner": "李四"}, headers=viewer_headers).json()["total"] == 1
    assert client.get(API, params={"status": "merged"}, headers=viewer_headers).json()["total"] == 1
    assert client.get(API, params={"risk_level": "low"}, headers=viewer_headers).json()["total"] == 3

    r = client.get(API, params={"sort": "ip", "page": 1, "page_size": 2}, headers=viewer_headers)
    body = r.json()
    assert body["total"] == 3 and body["pages"] == 2 and len(body["items"]) == 2
    assert [a["ip"] for a in body["items"]] == ["10.0.0.10", "192.168.1.20"]
    r2 = client.get(API, params={"sort": "ip", "page": 2, "page_size": 2}, headers=viewer_headers)
    assert [a["ip"] for a in r2.json()["items"]] == ["8.8.4.4"]

    r = client.get(API, params={"sort": "-last_seen"}, headers=viewer_headers)
    assert r.status_code == 200
    assert client.get(API, params={"page_size": 1000}, headers=viewer_headers).status_code == 422


# ---------------------------------------------------------------------------
# Patch
# ---------------------------------------------------------------------------


def test_patch_and_immutable_ip(client, analyst_headers, db_session):
    asset = _mk_asset(db_session, "10.0.0.30", hostname="old", tags=["a"])
    r = client.patch(f"{API}/{asset.id}", json={"hostname": "new-host", "importance": "critical",
                                                "tags": ["a", "b"], "owner": "王五", "status": "ignored"},
                     headers=analyst_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["hostname"] == "new-host"
    assert body["importance"] == "critical"
    assert body["tags"] == ["a", "b"]
    assert body["owner"] == "王五"
    assert body["status"] == "ignored"
    assert body["risk_score"] == 5.0  # importance critical

    # ip is immutable: sending it is rejected
    r = client.patch(f"{API}/{asset.id}", json={"ip": "10.0.0.31"}, headers=analyst_headers)
    assert r.status_code == 422
    # unknown fields are rejected
    assert client.patch(f"{API}/{asset.id}", json={"bogus": 1}, headers=analyst_headers).status_code == 422
    # status=merged cannot be set via PATCH
    assert client.patch(f"{API}/{asset.id}", json={"status": "merged"}, headers=analyst_headers).status_code == 422
    assert client.patch(f"{API}/999999", json={"hostname": "x"}, headers=analyst_headers).status_code == 404
    # viewer cannot patch
    assert client.patch(f"{API}/{asset.id}", json={"hostname": "x"}).status_code == 401


# ---------------------------------------------------------------------------
# Merge
# ---------------------------------------------------------------------------


def test_merge_assets_moves_references_and_marks_source(client, analyst_headers, db_session):
    target = _mk_asset(db_session, "10.0.0.50", hostname="target", tags=["core"], alert_count=1,
                       services=[80])
    src = _mk_asset(db_session, "10.0.0.51", hostname="source", tags=["core", "edge"],
                    services=[443, 22], first_seen=utcnow() - timedelta(days=2),
                    last_seen=utcnow() - timedelta(hours=1))
    other = _mk_asset(db_session, "10.0.0.52", hostname="other")

    _mk_alert(db_session, asset_id=src.id, src_ip=src.ip, severity="high", status="new")
    flow = _mk_flow(db_session, src.ip, "8.8.8.8", src_asset_id=src.id)
    flow2 = _mk_flow(db_session, "8.8.8.4", src.ip, dst_asset_id=src.id)
    dns = DnsRecord(query_time=utcnow(), src_ip=src.ip, dst_ip="8.8.8.8", query_name="evil.example",
                    asset_id=src.id)
    tls = TlsSession(src_ip=src.ip, dst_ip="1.1.1.1", handshake_time=utcnow(), asset_id=src.id)
    log = LogEntry(src_ip=src.ip, src_asset_id=src.id, event_time=utcnow(), message="login")
    inc = Incident(incident_uid="inc-merge-1", title="inc", affected_asset_ids=[src.id, other.id])
    db_session.add_all([dns, tls, log, inc])
    db_session.commit()

    r = client.post(f"{API}/{target.id}/merge", json={"merge_asset_ids": [src.id]}, headers=analyst_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["merged_ids"] == [src.id]
    assert body["updated"]["alerts"] == 1
    assert body["updated"]["flows"] == 2
    assert body["updated"]["dns"] == 1
    assert body["updated"]["tls"] == 1
    assert body["updated"]["logs"] == 1
    assert body["updated"]["incidents"] == 1
    assert body["updated"]["files"] == 0
    assert body["asset"]["id"] == target.id
    assert body["asset"]["tags"] == ["core", "edge"]
    assert body["asset"]["alert_count"] == 1
    assert body["asset"]["first_seen"] <= body["asset"]["last_seen"]
    assert len(body["asset"]["services"]) == 3

    db_session.expire_all()
    src_row = db_session.get(Asset, src.id)
    assert src_row.status == "merged" and src_row.merged_into_id == target.id
    assert db_session.get(Alert, db_session.query(Alert).first().id).asset_id == target.id
    assert db_session.get(Flow, flow.id).src_asset_id == target.id
    assert db_session.get(Flow, flow2.id).dst_asset_id == target.id
    assert db_session.get(DnsRecord, dns.id).asset_id == target.id
    assert db_session.get(TlsSession, tls.id).asset_id == target.id
    assert db_session.get(LogEntry, log.id).src_asset_id == target.id
    assert db_session.get(Incident, inc.id).affected_asset_ids == [target.id, other.id]

    # merging an already-merged asset is a 409
    r = client.post(f"{API}/{target.id}/merge", json={"merge_asset_ids": [src.id]}, headers=analyst_headers)
    assert r.status_code == 409
    # merging with self is a 422
    r = client.post(f"{API}/{target.id}/merge", json={"merge_asset_ids": [target.id]}, headers=analyst_headers)
    assert r.status_code == 422
    # empty list is a 422
    assert client.post(f"{API}/{target.id}/merge", json={"merge_asset_ids": []}, headers=analyst_headers).status_code == 422
    # missing asset is 404
    assert client.post(f"{API}/999999/merge", json={"merge_asset_ids": [other.id]}, headers=analyst_headers).status_code == 404
    # merged assets cannot be patched
    assert client.patch(f"{API}/{src.id}", json={"hostname": "x"}, headers=analyst_headers).status_code == 409


# ---------------------------------------------------------------------------
# Delete cleanup
# ---------------------------------------------------------------------------


def test_delete_asset_clears_references(client, admin_headers, db_session):
    asset = _mk_asset(db_session, "10.0.0.60")
    other = _mk_asset(db_session, "10.0.0.61")
    alert = _mk_alert(db_session, asset_id=asset.id, src_ip=asset.ip)
    flow = _mk_flow(db_session, asset.ip, other.ip, src_asset_id=asset.id, dst_asset_id=other.id)
    dns = DnsRecord(query_time=utcnow(), src_ip=asset.ip, dst_ip="8.8.8.8", query_name="a.example",
                    asset_id=asset.id)
    tls = TlsSession(src_ip=asset.ip, dst_ip="1.1.1.1", handshake_time=utcnow(), asset_id=asset.id)
    log = LogEntry(src_ip=asset.ip, src_asset_id=asset.id, event_time=utcnow(), message="x")
    inc = Incident(incident_uid="inc-del-1", title="inc", affected_asset_ids=[asset.id, other.id])
    cand = AssetDiscoveryCandidate(ip=asset.ip, status="confirmed", asset_id=asset.id)
    db_session.add_all([dns, tls, log, inc, cand])
    db_session.commit()

    aid = asset.id
    r = client.delete(f"{API}/{aid}", headers=admin_headers)
    assert r.status_code == 204
    db_session.expire_all()
    assert db_session.get(Asset, aid) is None
    assert db_session.get(Alert, alert.id).asset_id is None
    f = db_session.get(Flow, flow.id)
    assert f.src_asset_id is None and f.dst_asset_id == other.id
    assert db_session.get(DnsRecord, dns.id).asset_id is None
    assert db_session.get(TlsSession, tls.id).asset_id is None
    assert db_session.get(LogEntry, log.id).src_asset_id is None
    assert db_session.get(Incident, inc.id).affected_asset_ids == [other.id]
    assert db_session.get(AssetDiscoveryCandidate, cand.id).asset_id is None
    assert client.delete(f"{API}/{aid}", headers=admin_headers).status_code == 404


# ---------------------------------------------------------------------------
# Stats
# ---------------------------------------------------------------------------


def test_stats(client, viewer_headers, db_session):
    _mk_asset(db_session, "10.0.0.70", device_type="server", importance="high", risk_score=80,
              risk_level="critical", alert_count=4)
    _mk_asset(db_session, "192.168.0.71", device_type="workstation", importance="low", risk_score=5,
              risk_level="low")
    _mk_asset(db_session, "8.8.8.8", device_type="server", is_internal=False, status="discovered",
              importance="medium", risk_score=30, risk_level="medium")
    _mk_asset(db_session, "10.0.0.72", status="merged")
    db_session.add(AssetDiscoveryCandidate(ip="10.0.0.90", status="pending", source="flow"))
    db_session.add(AssetDiscoveryCandidate(ip="10.0.0.91", status="pending", source="dns"))
    db_session.add(AssetDiscoveryCandidate(ip="10.0.0.92", status="ignored", source="dns"))
    db_session.commit()

    r = client.get(f"{API}/stats", headers=viewer_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["total"] == 3
    assert body["internal"] == 2 and body["external"] == 1
    assert body["by_status"].get("confirmed", 0) >= 2
    assert body["by_status"].get("merged", 0) == 0
    assert body["discovered_candidates_pending"] == 2
    assert body["new_24h"] == 3
    assert {d["device_type"] for d in body["by_device_type"]} == {"server", "workstation"}
    assert len(body["top_risky"]) == 3
    # risks are refreshed from real signals: external exposure (5) > importance=high (3) > plain (0)
    assert body["top_risky"][0]["ip"] == "8.8.8.8"
    assert [a["ip"] for a in body["top_risky"]] == ["8.8.8.8", "10.0.0.70", "192.168.0.71"]
    assert [a["risk_level"] for a in body["top_risky"]] == ["low", "low", "low"]
    assert client.get(f"{API}/stats").status_code == 401
