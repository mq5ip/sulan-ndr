"""Attack chain reconstruction tests."""
from __future__ import annotations

import uuid
from datetime import timedelta

from app.core.time import to_iso, utcnow
from app.models.alert import Alert
from app.models.asset import Asset
from app.models.incident import AttackChain, AttackChainEdge, AttackChainNode, Incident
from app.models.log import LogEntry
from app.models.traffic import DnsRecord, Flow, TlsSession


def _mk_alert(db, **kw):
    now = utcnow()
    kw.setdefault("first_seen", now)
    kw.setdefault("last_seen", kw["first_seen"])
    kw.setdefault("title", "alert")
    kw.setdefault("severity", "high")
    kw.setdefault("status", "new")
    kw["alert_uid"] = "AL-" + uuid.uuid4().hex[:10].upper()
    row = Alert(**kw)
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


def _mk_asset(db, ip, **kw):
    now = utcnow()
    kw.setdefault("status", "confirmed")
    kw.setdefault("is_internal", True)
    kw.setdefault("first_seen", now)
    kw.setdefault("last_seen", now)
    kw.setdefault("discovery_sources", [])
    kw.setdefault("tags", [])
    row = Asset(ip=ip, **kw)
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


def test_chain_empty_and_rebuild_without_alerts(client, db_session, analyst_headers, viewer_headers):
    r = client.post("/api/v1/incidents", json={"title": "empty incident", "severity": "medium"}, headers=analyst_headers)
    assert r.status_code == 201, r.text
    iid = r.json()["id"]

    r = client.get(f"/api/v1/incidents/{iid}/attack-chain", headers=viewer_headers)
    assert r.status_code == 200
    assert r.json() == {"chain": None, "nodes": [], "edges": []}

    r = client.post(f"/api/v1/incidents/{iid}/attack-chain/rebuild", headers=analyst_headers)
    assert r.status_code == 409, r.text
    err = r.json()["error"]
    assert err["code"] == "CONFLICT" or err["details"]["reason"] == "incident_has_no_alerts"
    assert err["details"]["reason"] == "incident_has_no_alerts"
    assert err["details"]["incident_id"] == iid

    assert client.post(f"/api/v1/incidents/{iid}/attack-chain/rebuild", headers=viewer_headers).status_code == 403
    assert client.post("/api/v1/incidents/999999/attack-chain/rebuild", headers=analyst_headers).status_code == 404
    assert client.get("/api/v1/incidents/999999/attack-chain", headers=viewer_headers).status_code == 404
    assert client.post(f"/api/v1/incidents/{iid}/attack-chain/rebuild").status_code == 401

    r = client.get("/api/v1/attack-chains", params={"incident_id": iid}, headers=viewer_headers)
    assert r.status_code == 200
    assert r.json()["total"] == 0 and r.json()["items"] == []
    assert client.get("/api/v1/attack-chains/999999", headers=viewer_headers).status_code == 404
    assert client.get("/api/v1/attack-chains/abc", headers=viewer_headers).status_code == 422


def test_rebuild_builds_nodes_edges_and_writes_back(client, db_session, analyst_headers, viewer_headers):
    now = utcnow()
    asset = _mk_asset(db_session, "10.0.0.5", hostname="web-05")
    flow = Flow(flow_key="k-" + uuid.uuid4().hex[:8], src_ip="10.0.0.5", src_port=50000, dst_ip="10.0.0.9", dst_port=80,
                protocol="TCP", app_protocol="HTTP", direction="outbound", start_time=now - timedelta(minutes=9),
                end_time=now - timedelta(minutes=8), bytes_total=2048, packets_total=12, meta={})
    dns = DnsRecord(query_time=now - timedelta(minutes=9), src_ip="10.0.0.5", dst_ip="10.0.0.53", query_name="evil-c2.example.com",
                    query_type="A", response_code="0", answers=["10.0.0.9"])
    tls = TlsSession(handshake_time=now - timedelta(minutes=9), src_ip="10.0.0.5", dst_ip="10.0.0.9", src_port=50001, dst_port=443,
                     sni="evil-c2.example.com", ja3="abc")
    db_session.add_all([flow, dns, tls])
    db_session.commit()

    a1 = _mk_alert(db_session, title="Recon scan", severity="medium", alert_type="port_scan", kill_chain_phase="recon",
                   mitre_tactic="reconnaissance", src_ip="10.0.0.5", dst_ip="10.0.0.9", asset_id=asset.id,
                   flow_id=flow.id, dns_record_id=dns.id, tls_session_id=tls.id,
                   first_seen=now - timedelta(minutes=10), last_seen=now - timedelta(minutes=10))
    a2 = _mk_alert(db_session, title="C2 beacon", severity="critical", alert_type="command_and_control",
                   src_ip="10.0.0.9", dst_ip="10.0.0.20",
                   first_seen=now - timedelta(minutes=5), last_seen=now - timedelta(minutes=5))
    a3 = _mk_alert(db_session, title="odd thing", severity="low", alert_type="mystery",
                   src_ip="10.0.0.30", dst_ip="10.0.0.31",
                   first_seen=now - timedelta(minutes=4), last_seen=now - timedelta(minutes=4))
    log = LogEntry(source_name="fw", event_time=now - timedelta(minutes=6), host="fw-01", src_ip="10.0.0.5",
                   dst_ip="10.0.0.9", action="allow", severity="low", message="allow", raw="allow", parse_status="ok",
                   fields={}, format="json")
    db_session.add(log)
    db_session.commit()

    r = client.post("/api/v1/incidents", json={
        "title": "Chain incident", "severity": "critical", "alert_ids": [a1.id, a2.id, a3.id],
    }, headers=analyst_headers)
    assert r.status_code == 201, r.text
    inc = r.json()
    iid = inc["id"]

    r = client.post(f"/api/v1/incidents/{iid}/attack-chain/rebuild", json={}, headers=analyst_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    chain = body["chain"]
    nodes = body["nodes"]
    edges = body["edges"]
    assert chain["chain_uid"].startswith("CHAIN-")
    assert chain["incident_id"] == iid and chain["incident_uid"] == inc["incident_uid"]
    assert chain["incident_title"] == "Chain incident"
    assert chain["algorithm"] == "time_ip_mitre"
    assert chain["node_count"] == len(nodes) and chain["edge_count"] == len(edges)
    assert "recon" in chain["phases"] and "command_and_control" in chain["phases"]
    assert "unknown" not in chain["phases"]
    assert chain["window_start"] is not None and chain["window_end"] is not None
    assert 0.4 <= chain["confidence"] <= 0.95
    assert chain["extra"]["alert_count"] == 3

    by_key = {n["node_key"]: n for n in nodes}
    # alert nodes & phase inference
    for a in (a1, a2, a3):
        assert f"alert:{a.id}" in by_key
    n1 = by_key[f"alert:{a1.id}"]
    assert n1["kind"] == "alert" and n1["ref_type"] == "alert" and n1["ref_id"] == str(a1.id)
    assert n1["phase"] == "recon" and n1["is_inferred"] is False
    n2 = by_key[f"alert:{a2.id}"]
    assert n2["phase"] == "command_and_control" and n2["is_inferred"] is True
    n3 = by_key[f"alert:{a3.id}"]
    assert n3["phase"] == "unknown" and n3["is_inferred"] is True
    assert n3["mitre_tactic"] is None
    # ip nodes
    assert by_key["ip:10.0.0.5"]["kind"] == "ip"
    assert by_key["ip:10.0.0.9"]["kind"] == "ip"
    assert by_key["ip:10.0.0.20"]["kind"] == "ip"
    assert "ip:10.0.0.30" in by_key
    assert by_key["ip:10.0.0.9"]["evidence"]["roles"] == ["source", "target"] or set(by_key["ip:10.0.0.9"]["evidence"]["roles"]) == {"source", "target"}
    # asset node
    an = by_key[f"asset:{asset.id}"]
    assert an["kind"] == "asset" and an["label"] == "web-05" and an["is_inferred"] is True
    # evidence nodes
    assert by_key[f"flow:{flow.id}"]["kind"] == "flow"
    assert by_key[f"dns:{dns.id}"]["kind"] == "dns"
    assert by_key[f"tls:{tls.id}"]["kind"] == "tls"
    assert by_key[f"log:{log.id}"]["kind"] == "log"
    assert by_key[f"dns:{dns.id}"]["label"].startswith("DNS A evil-c2.example.com")
    # ordering: phases sorted recon → command_and_control → unknown
    phases = [n["phase"] for n in nodes]
    assert phases.index("recon") < phases.index("command_and_control") < phases.index("unknown")
    assert [n["order_index"] for n in nodes] == list(range(len(nodes)))

    edge_by = {(e["src_node_key"], e["dst_node_key"]): e for e in edges}
    assert edge_by[(f"alert:{a1.id}", f"flow:{flow.id}")]["relation"] == "uses_flow"
    assert edge_by[(f"alert:{a1.id}", f"dns:{dns.id}")]["relation"] == "supported_by"
    assert edge_by[(f"alert:{a1.id}", f"tls:{tls.id}")]["relation"] == "supported_by"
    assert edge_by[(f"alert:{a1.id}", f"ip:10.0.0.5")]["relation"] == "associated_with"
    assert edge_by[(f"alert:{a1.id}", f"asset:{asset.id}")]["relation"] == "associated_with"
    # cross-source: log linked to an alert referencing its IPs
    assert edge_by[(f"alert:{a1.id}", f"log:{log.id}")]["relation"] == "supported_by"
    # a1 → a2 share 10.0.0.9
    assert edge_by[(f"alert:{a1.id}", f"alert:{a2.id}")]["relation"] == "leads_to"
    assert edge_by[(f"alert:{a1.id}", f"alert:{a2.id}")]["evidence"]["shared_ips"] == ["10.0.0.9"]
    for e in edges:
        assert e["src_node_key"] in by_key and e["dst_node_key"] in by_key

    # incident write-back
    d = client.get(f"/api/v1/incidents/{iid}", headers=viewer_headers).json()
    assert "recon" in d["kill_chain_phases"]
    assert d["attack_stage"] == "recon"
    assert d["latest_attack_chain"] is not None
    assert d["latest_attack_chain"]["id"] == chain["id"]
    assert d["latest_attack_chain"]["chain_uid"] == chain["chain_uid"]
    assert d["latest_attack_chain"]["node_count"] == len(nodes)

    ic = client.get(f"/api/v1/incidents/{iid}/attack-chain", headers=viewer_headers).json()
    assert ic["chain"]["id"] == chain["id"] and len(ic["nodes"]) == len(nodes) and len(ic["edges"]) == len(edges)

    # rebuild replaces previous chain
    r = client.post(f"/api/v1/incidents/{iid}/attack-chain/rebuild", json={"algorithm": "time_ip_mitre", "force": True}, headers=analyst_headers)
    assert r.status_code == 200
    chain2 = r.json()["chain"]
    assert chain2["chain_uid"] != chain["chain_uid"]
    db_session.expire_all()
    rows = db_session.query(AttackChain).filter(AttackChain.incident_id == iid).all()
    assert len(rows) == 1 and rows[0].chain_uid == chain2["chain_uid"]
    # ids may be reused by sqlite after delete; verify no orphan nodes/edges remain
    assert db_session.query(AttackChainNode).count() == len(nodes)
    assert db_session.query(AttackChainEdge).count() == len(edges)
    listed = client.get(f"/api/v1/attack-chains?incident_id={iid}", headers=viewer_headers).json()
    assert listed["total"] == 1 and listed["items"][0]["chain_uid"] == chain2["chain_uid"]

    # chain detail
    r = client.get(f"/api/v1/attack-chains/{chain2['id']}", headers=viewer_headers)
    assert r.status_code == 200
    cj = r.json()
    assert cj["id"] == chain2["id"]
    assert len(cj["nodes"]) == len(nodes) and len(cj["edges"]) == len(edges)
    assert cj["nodes"][0]["id"] is not None

    # list
    r = client.get("/api/v1/attack-chains", params={"incident_id": iid}, headers=viewer_headers)
    assert r.status_code == 200
    j = r.json()
    assert j["total"] == 1
    item = j["items"][0]
    assert item["id"] == chain2["id"]
    assert item["node_count"] == len(nodes) and item["edge_count"] == len(edges)
    assert item["incident_uid"] == inc["incident_uid"] and item["incident_title"] == "Chain incident"
    assert "nodes" not in item and "edges" not in item
    assert client.get("/api/v1/attack-chains", params={"algorithm": "other"}, headers=viewer_headers).json()["total"] == 0
    assert client.get("/api/v1/attack-chains", params={"algorithm": "time_ip_mitre"}, headers=viewer_headers).json()["total"] == 1
    assert client.get("/api/v1/attack-chains", headers=viewer_headers).json()["total"] == 1
    assert client.get("/api/v1/attack-chains", params={"start": to_iso(now + timedelta(days=1))}, headers=viewer_headers).json()["total"] == 0

    from app.models.auth import AuditLog
    actions = [row.action for row in db_session.query(AuditLog).all()]
    assert actions.count("attack_chain.rebuild") >= 2
