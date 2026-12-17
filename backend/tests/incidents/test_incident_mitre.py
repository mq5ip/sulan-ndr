from __future__ import annotations

import uuid

from app.core.time import utcnow
from app.models.alert import Alert
from app.models.incident import Incident


def _mk_alert(db, **kw):
    now = utcnow()
    kw.setdefault("first_seen", now)
    kw.setdefault("last_seen", now)
    kw.setdefault("title", "测试告警")
    kw.setdefault("severity", "high")
    kw.setdefault("status", "new")
    kw.setdefault("source", "ids")
    kw.setdefault("engine", "signature")
    kw.setdefault("alert_uid", "AL-" + uuid.uuid4().hex[:10].upper())
    row = Alert(**kw)
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


def _mk_legacy_incident(db, **kw):
    fields = {
        "incident_uid": "INC-LEGACY-" + uuid.uuid4().hex[:10].upper(),
        "title": "历史空事件",
        "severity": "high",
        "status": "open",
        "mitre_tactics": [],
        "kill_chain_phases": [],
        "alert_count": 0,
    }
    fields.update(kw)
    row = Incident(**fields)
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


def test_escalating_unmapped_alert_populates_alert_and_incident(
    client, db_session, analyst_headers, viewer_headers,
):
    alert = _mk_alert(db_session, alert_type="sql_injection", title="SQL injection attempt")
    assert alert.mitre_tactic is None and alert.mitre_technique is None

    r = client.post(f"/api/v1/alerts/{alert.id}/escalate", json={}, headers=analyst_headers)
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["incident_created"] is True
    assert body["alert"]["mitre_tactic"] == "TA0001"
    assert body["alert"]["mitre_technique"] == "T1190"
    assert body["incident"]["mitre_tactics"] == ["TA0001"]
    iid = body["incident"]["id"]

    db_session.expire_all()
    stored_alert = db_session.get(Alert, alert.id)
    stored_incident = db_session.get(Incident, iid)
    assert stored_alert.mitre_tactic == "TA0001"
    assert stored_alert.mitre_technique == "T1190"
    assert stored_incident.mitre_tactics == ["TA0001"]

    detail = client.get(f"/api/v1/incidents/{iid}", headers=viewer_headers)
    assert detail.status_code == 200, detail.text
    assert detail.json()["mitre_tactics"] == ["TA0001"]
    listed = client.get(f"/api/v1/incidents/{iid}/alerts", headers=viewer_headers)
    assert listed.status_code == 200, listed.text
    items = listed.json()["items"]
    assert len(items) == 1
    assert items[0]["mitre_tactic"] == "TA0001"
    assert items[0]["mitre_technique"] == "T1190"
    one = client.get(f"/api/v1/alerts/{alert.id}", headers=viewer_headers)
    assert one.status_code == 200, one.text
    assert one.json()["mitre_tactic"] == "TA0001"
    assert one.json()["mitre_technique"] == "T1190"


def test_create_incident_aggregates_and_dedupes_alert_mitre(
    client, db_session, analyst_headers,
):
    a1 = _mk_alert(db_session, alert_type="sql_injection", title="SQLi one")
    a2 = _mk_alert(db_session, alert_type="ransomware", title="Ransom note")
    a3 = _mk_alert(db_session, alert_type="sql_injection", title="SQLi two")
    a4 = _mk_alert(
        db_session, alert_type="mystery", title="odd thing",
        mitre_tactic="Custom Legacy Tactic",
    )

    r = client.post("/api/v1/incidents", json={
        "title": "Aggregate MITRE", "severity": "high",
        "alert_ids": [a1.id, a2.id, a3.id, a4.id],
    }, headers=analyst_headers)
    assert r.status_code == 201, r.text
    inc = r.json()
    expected = ["TA0001", "TA0040", "Custom Legacy Tactic"]
    assert inc["mitre_tactics"] == expected
    iid = inc["id"]

    db_session.expire_all()
    stored_incident = db_session.get(Incident, iid)
    assert stored_incident.mitre_tactics == expected
    stored = {aid: db_session.get(Alert, aid) for aid in (a1.id, a2.id, a3.id, a4.id)}
    assert (stored[a1.id].mitre_tactic, stored[a1.id].mitre_technique) == ("TA0001", "T1190")
    assert (stored[a3.id].mitre_tactic, stored[a3.id].mitre_technique) == ("TA0001", "T1190")
    assert (stored[a2.id].mitre_tactic, stored[a2.id].mitre_technique) == ("TA0040", "T1486")
    assert stored[a4.id].mitre_tactic == "Custom Legacy Tactic"
    assert stored[a4.id].mitre_technique is None

    detail = client.get(f"/api/v1/incidents/{iid}", headers=analyst_headers)
    assert detail.status_code == 200, detail.text
    assert detail.json()["mitre_tactics"] == expected
    listed = client.get(f"/api/v1/incidents/{iid}/alerts", headers=analyst_headers)
    assert listed.status_code == 200, listed.text
    by_id = {item["id"]: item for item in listed.json()["items"]}
    assert by_id[a1.id]["mitre_tactic"] == "TA0001"
    assert by_id[a2.id]["mitre_technique"] == "T1486"
    assert by_id[a4.id]["mitre_tactic"] == "Custom Legacy Tactic"


def test_read_time_backfill_for_legacy_empty_incident_is_read_only(
    client, db_session, viewer_headers,
):
    legacy = _mk_legacy_incident(db_session, attack_type=None, alert_count=1)
    alert = _mk_alert(
        db_session, incident_id=legacy.id, alert_type="port_scan", title="Legacy scan alert",
    )
    assert alert.mitre_tactic is None and alert.mitre_technique is None

    r = client.get(f"/api/v1/incidents/{legacy.id}", headers=viewer_headers)
    assert r.status_code == 200, r.text
    assert r.json()["mitre_tactics"] == ["TA0007"]
    listed = client.get(f"/api/v1/incidents/{legacy.id}/alerts", headers=viewer_headers)
    assert listed.status_code == 200, listed.text
    item = listed.json()["items"][0]
    assert item["mitre_tactic"] == "TA0007"
    assert item["mitre_technique"] == "T1046"

    db_session.expire_all()
    stored_incident = db_session.get(Incident, legacy.id)
    stored_alert = db_session.get(Alert, alert.id)
    assert stored_incident.mitre_tactics == []
    assert stored_alert.mitre_tactic is None
    assert stored_alert.mitre_technique is None

    no_alerts = _mk_legacy_incident(db_session, attack_type="ransomware")
    r = client.get(f"/api/v1/incidents/{no_alerts.id}", headers=viewer_headers)
    assert r.status_code == 200, r.text
    assert r.json()["mitre_tactics"] == ["TA0040"]


def test_unmapped_and_orphan_alerts_never_clear_existing_tactics(
    client, db_session, analyst_headers, viewer_headers,
):
    a1 = _mk_alert(db_session, alert_type="sql_injection", title="SQLi")
    a2 = _mk_alert(db_session, alert_type="ransomware", title="Ransom")
    a3 = _mk_alert(db_session, alert_type="mystery", title="odd thing")
    a4 = _mk_alert(db_session, alert_type="port_scan", title="Port scan")

    r = client.post("/api/v1/incidents", json={
        "title": "History retention", "severity": "high", "alert_ids": [a1.id],
    }, headers=analyst_headers)
    assert r.status_code == 201, r.text
    iid = r.json()["id"]
    assert r.json()["mitre_tactics"] == ["TA0001"]

    r = client.post(f"/api/v1/incidents/{iid}/alerts", json={"alert_ids": [a2.id]}, headers=analyst_headers)
    assert r.status_code == 200, r.text
    assert r.json()["incident"]["mitre_tactics"] == ["TA0001", "TA0040"]

    r = client.post(f"/api/v1/incidents/{iid}/alerts", json={"alert_ids": [a3.id]}, headers=analyst_headers)
    assert r.status_code == 200, r.text
    assert r.json()["incident"]["mitre_tactics"] == ["TA0001", "TA0040"]

    for aid in (a1.id, a2.id):
        r = client.delete(f"/api/v1/incidents/{iid}/alerts/{aid}", headers=analyst_headers)
        assert r.status_code == 204, r.text
        detail = client.get(f"/api/v1/incidents/{iid}", headers=viewer_headers)
        assert detail.status_code == 200, detail.text
        assert detail.json()["mitre_tactics"] == ["TA0001", "TA0040"]

    r = client.delete(f"/api/v1/incidents/{iid}/alerts/{a3.id}", headers=analyst_headers)
    assert r.status_code == 204, r.text
    detail = client.get(f"/api/v1/incidents/{iid}", headers=viewer_headers)
    assert detail.status_code == 200, detail.text
    assert detail.json()["alert_count"] == 0
    assert detail.json()["mitre_tactics"] == ["TA0001", "TA0040"]

    db_session.expire_all()
    assert db_session.get(Incident, iid).mitre_tactics == ["TA0001", "TA0040"]

    r = client.post(f"/api/v1/incidents/{iid}/alerts", json={"alert_ids": [a4.id]}, headers=analyst_headers)
    assert r.status_code == 200, r.text
    assert r.json()["incident"]["mitre_tactics"] == ["TA0001", "TA0040", "TA0007"]


def test_explicit_alert_mitre_wins_over_type_inference(client, db_session, analyst_headers, viewer_headers):
    alert = _mk_alert(
        db_session, alert_type="sql_injection", title="Explicit tactic",
        mitre_tactic="TA0006", mitre_technique="T1110",
    )
    r = client.get(f"/api/v1/alerts/{alert.id}", headers=viewer_headers)
    assert r.status_code == 200, r.text
    assert (r.json()["mitre_tactic"], r.json()["mitre_technique"]) == ("TA0006", "T1110")

    r = client.post("/api/v1/incidents", json={
        "title": "Explicit wins", "severity": "high", "alert_ids": [alert.id],
    }, headers=analyst_headers)
    assert r.status_code == 201, r.text
    assert r.json()["mitre_tactics"] == ["TA0006"]
    db_session.expire_all()
    stored = db_session.get(Alert, alert.id)
    assert (stored.mitre_tactic, stored.mitre_technique) == ("TA0006", "T1110")
    assert db_session.get(Incident, r.json()["id"]).mitre_tactics == ["TA0006"]


def test_create_alert_api_derives_missing_mitre_and_keeps_explicit(
    client, db_session, analyst_headers, viewer_headers,
):
    r = client.post("/api/v1/alerts", json={
        "title": "SQL injection attempt", "severity": "high", "alert_type": "sql_injection",
    }, headers=analyst_headers)
    assert r.status_code == 201, r.text
    created = r.json()
    assert (created["mitre_tactic"], created["mitre_technique"]) == ("TA0001", "T1190")
    db_session.expire_all()
    stored = db_session.get(Alert, created["id"])
    assert (stored.mitre_tactic, stored.mitre_technique) == ("TA0001", "T1190")

    r = client.post("/api/v1/alerts", json={
        "title": "Explicit wins", "severity": "high", "alert_type": "sql_injection",
        "mitre_tactic": "TA0002", "mitre_technique": "T1059",
    }, headers=analyst_headers)
    assert r.status_code == 201, r.text
    assert (r.json()["mitre_tactic"], r.json()["mitre_technique"]) == ("TA0002", "T1059")

    r = client.post("/api/v1/alerts", json={
        "title": "Ransomware note from analyst", "severity": "medium",
    }, headers=analyst_headers)
    assert r.status_code == 201, r.text
    assert r.json()["alert_type"] == "manual"
    assert (r.json()["mitre_tactic"], r.json()["mitre_technique"]) == ("TA0040", "T1486")
    fetched = client.get(f"/api/v1/alerts/{r.json()['id']}", headers=viewer_headers)
    assert fetched.status_code == 200, fetched.text
    assert (fetched.json()["mitre_tactic"], fetched.json()["mitre_technique"]) == ("TA0040", "T1486")


def test_rebuilt_attack_chain_nodes_expose_resolved_mitre(
    client, db_session, analyst_headers, viewer_headers,
):
    alert = _mk_alert(
        db_session, alert_type="command_and_control", title="C2 beacon",
        kill_chain_phase="command_and_control",
    )
    assert alert.mitre_tactic is None and alert.mitre_technique is None
    r = client.post("/api/v1/incidents", json={
        "title": "C2 chain", "severity": "high", "alert_ids": [alert.id],
    }, headers=analyst_headers)
    assert r.status_code == 201, r.text
    iid = r.json()["id"]
    assert r.json()["mitre_tactics"] == ["TA0011"]

    r = client.post(f"/api/v1/incidents/{iid}/attack-chain/rebuild", json={}, headers=analyst_headers)
    assert r.status_code == 200, r.text
    nodes = r.json()["nodes"]
    node = next(n for n in nodes if n["node_key"] == f"alert:{alert.id}")
    assert node["mitre_tactic"] == "TA0011"
    assert node["mitre_technique"] == "T1071"

    # Persisted legacy nodes with NULL MITRE still get a phase-based read fallback.
    from app.models.incident import AttackChainNode

    db_session.expire_all()
    for row in db_session.query(AttackChainNode).filter(AttackChainNode.chain_id == r.json()["chain"]["id"]).all():
        row.mitre_tactic = None
        row.mitre_technique = None
    db_session.commit()
    got = client.get(f"/api/v1/incidents/{iid}/attack-chain", headers=viewer_headers)
    assert got.status_code == 200, got.text
    legacy_node = next(n for n in got.json()["nodes"] if n["node_key"] == f"alert:{alert.id}")
    assert legacy_node["mitre_tactic"] == "TA0011"
    assert legacy_node["mitre_technique"] == "T1071"
    detail = client.get(f"/api/v1/incidents/{iid}", headers=viewer_headers)
    assert detail.status_code == 200, detail.text
    assert detail.json()["mitre_tactics"] == ["TA0011"]
