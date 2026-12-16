"""Alerts: list/create/get/patch state machine, escalate, bulk update, stats, delete."""
from __future__ import annotations

import uuid
from datetime import timedelta

from app.core import utcnow
from app.models.alert import Alert
from app.models.asset import Asset
from app.models.auth import AuditLog
from app.models.incident import Incident, IncidentTimeline
from app.models.traffic import Flow

API = "/api/v1/alerts"


def _seed_alert(db, **kw):
    now = utcnow()
    kw.setdefault("alert_uid", "AL-" + uuid.uuid4().hex[:10].upper())
    kw.setdefault("title", "test alert")
    kw.setdefault("severity", "medium")
    kw.setdefault("status", "new")
    kw.setdefault("source", "ids")
    kw.setdefault("engine", "signature")
    kw.setdefault("alert_type", "scan")
    kw.setdefault("confidence", 0.6)
    kw.setdefault("first_seen", now)
    kw.setdefault("last_seen", now)
    kw.setdefault("evidence", {})
    kw.setdefault("tags", [])
    kw.setdefault("false_positive", False)
    a = Alert(**kw)
    db.add(a)
    db.commit()
    db.refresh(a)
    return a


def _mk_asset(db, ip="10.0.0.5", **kw):
    now = utcnow()
    kw.setdefault("is_internal", True)
    kw.setdefault("status", "confirmed")
    kw.setdefault("first_seen", now)
    kw.setdefault("last_seen", now)
    a = Asset(ip=ip, **kw)
    db.add(a)
    db.commit()
    db.refresh(a)
    return a


def _mk_flow(db, src_ip="10.0.0.5", dst_ip="10.0.0.9", **kw):
    now = utcnow()
    kw.setdefault("flow_key", "fk-" + uuid.uuid4().hex[:10])
    kw.setdefault("protocol", "TCP")
    kw.setdefault("start_time", now)
    kw.setdefault("end_time", now)
    f = Flow(src_ip=src_ip, dst_ip=dst_ip, **kw)
    db.add(f)
    db.commit()
    db.refresh(f)
    return f


def test_create_alert_validation_and_rbac(client, db_session, analyst_headers, viewer_headers, users):
    body = {"title": "  Manual suspicious login  ", "severity": "high", "description": "analyst note"}
    r = client.post(API, json=body, headers=analyst_headers)
    assert r.status_code == 201, r.text
    a = r.json()
    assert a["title"] == "Manual suspicious login"
    assert a["source"] == "manual" and a["engine"] == "manual"
    assert a["status"] == "new" and a["alert_type"] == "manual"
    assert a["hit_count"] == 1
    assert a["alert_uid"].startswith("AL-")
    assert a["dedup_key"] is None
    assert a["confidence"] == 60
    assert a["evidence"] == {}
    assert a["first_seen"].endswith("Z") and a["last_seen"].endswith("Z")
    aid = a["id"]

    # validation
    assert client.post(API, json={"severity": "high"}, headers=analyst_headers).status_code == 422
    assert client.post(API, json={"title": "x", "severity": "bogus"}, headers=analyst_headers).status_code == 422
    assert client.post(API, json={"title": "x", "severity": "high", "src_port": 70000}, headers=analyst_headers).status_code == 422
    # unknown field rejected
    assert client.post(API, json={"title": "x", "severity": "high", "source": "ids"}, headers=analyst_headers).status_code == 422

    # dangling refs -> 422 with details.field
    for field in ("asset_id", "flow_id", "dns_record_id", "tls_session_id", "file_id", "ioc_id", "assignee_id"):
        r = client.post(API, json={"title": "x", "severity": "high", field: 999999}, headers=analyst_headers)
        assert r.status_code == 422, (field, r.text)
        assert r.json()["error"]["details"]["field"] == field, (field, r.text)

    # valid refs
    asset = _mk_asset(db_session)
    flow = _mk_flow(db_session)
    r = client.post(
        API,
        json={
            "title": "referenced alert",
            "severity": "critical",
            "asset_id": asset.id,
            "flow_id": flow.id,
            "src_ip": "10.0.0.5",
            "dst_ip": "10.0.0.9",
            "protocol": "TCP",
            "app_protocol": "HTTP",
            "mitre_tactic": "reconnaissance",
            "mitre_technique": "T1046",
            "kill_chain_phase": "recon",
            "evidence": {"raw": "payload"},
            "tags": ["manual", "manual", " triage "],
        },
        headers=analyst_headers,
    )
    assert r.status_code == 201, r.text
    created = r.json()
    assert created["asset_id"] == asset.id and created["flow_id"] == flow.id
    assert created["tags"] == ["manual", "triage"]
    assert created["kill_chain_phase"] == "recon"

    # detail includes evidence
    r = client.get(f"{API}/{created['id']}", headers=viewer_headers)
    assert r.status_code == 200
    assert r.json()["evidence"] == {"raw": "payload"}

    # RBAC
    assert client.post(API, json={"title": "x", "severity": "high"}, headers=viewer_headers).status_code == 403
    assert client.post(API, json={"title": "x", "severity": "high"}).status_code == 401
    assert client.get(API).status_code == 401
    assert client.get(f"{API}/999999", headers=viewer_headers).status_code == 404

    db_session.expire_all()
    actions = [x.action for x in db_session.query(AuditLog).all()]
    assert "alert.create" in actions
    assert client.get(f"{API}/{aid}", headers=viewer_headers).status_code == 200


def test_list_filters_sort_and_evidence_truncation(
    client, db_session, viewer_headers, analyst_headers, users
):
    now = utcnow()
    asset = _mk_asset(db_session, ip="10.0.0.9", hostname="srv-09")
    a1 = _seed_alert(
        db_session,
        title="Port scan from external host",
        description="nmap SYN scan",
        severity="critical",
        status="new",
        source="ids",
        engine="signature",
        alert_type="scan",
        src_ip="10.0.0.5",
        dst_ip="10.0.0.9",
        rule_id="R-1001",
        rule_sid="100001",
        mitre_tactic="reconnaissance",
        kill_chain_phase="recon",
        asset_id=asset.id,
        first_seen=now - timedelta(hours=3),
        last_seen=now - timedelta(hours=3),
        evidence={"detail": "x" * 5000},
        hit_count=3,
        confidence=0.5,
    )
    a2 = _seed_alert(
        db_session,
        title="Brute force login attempts",
        description="many failed logins",
        severity="high",
        status="acknowledged",
        source="siem",
        engine="rule",
        alert_type="brute_force",
        src_ip="10.0.0.6",
        dst_ip="10.0.0.9",
        first_seen=now - timedelta(hours=2),
        last_seen=now - timedelta(hours=2),
        evidence={"user": "root"},
        hit_count=10,
        confidence=0.7,
    )
    a3 = _seed_alert(
        db_session,
        title="Malware beacon to c2",
        severity="medium",
        status="investigating",
        source="ndr",
        engine="av",
        alert_type="c2",
        src_ip="10.0.0.7",
        dst_ip="8.8.8.8",
        first_seen=now - timedelta(hours=1),
        last_seen=now - timedelta(minutes=30),
        hit_count=1,
        confidence=0.9,
    )
    a4 = _seed_alert(
        db_session,
        title="Low noise",
        severity="low",
        status="resolved",
        source="manual",
        engine="manual",
        alert_type="manual",
        src_ip="10.0.0.8",
        first_seen=now - timedelta(minutes=10),
        last_seen=now - timedelta(minutes=10),
        hit_count=1,
    )

    r = client.get(API, headers=viewer_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["total"] == 4
    assert [i["id"] for i in body["items"]] == [a4.id, a3.id, a2.id, a1.id]
    for item in body["items"]:
        assert "evidence" not in item
    assert body["pages"] == 1 and body["page"] == 1

    # include=evidence truncates oversized evidence
    r = client.get(API, params={"include": "evidence"}, headers=viewer_headers)
    items = {i["id"]: i for i in r.json()["items"]}
    ev1 = items[a1.id]["evidence"]
    assert ev1.get("_truncated") is True
    assert len(ev1["text"]) <= 4096
    assert items[a2.id]["evidence"] == {"user": "root"}

    # keyword search
    assert [i["id"] for i in client.get(API, params={"q": "nmap"}, headers=viewer_headers).json()["items"]] == [a1.id]
    ids = {i["id"] for i in client.get(API, params={"q": "10.0.0.9"}, headers=viewer_headers).json()["items"]}
    assert ids == {a1.id, a2.id}
    assert [i["id"] for i in client.get(API, params={"q": "R-1001"}, headers=viewer_headers).json()["items"]] == [a1.id]
    assert [i["id"] for i in client.get(API, params={"q": "brute_force"}, headers=viewer_headers).json()["items"]] == [a2.id]

    # structured filters
    def ids_for(**params):
        rr = client.get(API, params=params, headers=viewer_headers)
        assert rr.status_code == 200, rr.text
        return [i["id"] for i in rr.json()["items"]]

    assert set(ids_for(severity="critical,high")) == {a1.id, a2.id}
    assert ids_for(status="resolved") == [a4.id]
    assert set(ids_for(status="new,investigating")) == {a1.id, a3.id}
    assert ids_for(source="siem") == [a2.id]
    assert ids_for(engine="av") == [a3.id]
    assert ids_for(alert_type="brute_force") == [a2.id]
    assert ids_for(asset_id=asset.id) == [a1.id]
    assert ids_for(src_ip="10.0.0.6") == [a2.id]
    assert set(ids_for(dst_ip="10.0.0.9")) == {a1.id, a2.id}
    assert ids_for(rule_sid="100001") == [a1.id]
    assert ids_for(mitre_tactic="reconnaissance") == [a1.id]
    assert ids_for(kill_chain_phase="recon") == [a1.id]
    assert set(ids_for(false_positive="false")) == {a1.id, a2.id, a3.id, a4.id}
    assert ids_for(has_incident="true") == []
    assert set(ids_for(has_incident="false")) == {a1.id, a2.id, a3.id, a4.id}

    # time window on last_seen
    start = (now - timedelta(hours=1, minutes=30)).isoformat().replace("+00:00", "Z")
    end = (now - timedelta(minutes=5)).isoformat().replace("+00:00", "Z")
    assert ids_for(start=start, end=end) == [a4.id, a3.id]

    # sorting
    assert ids_for(sort="-severity") == [a1.id, a2.id, a3.id, a4.id]
    assert ids_for(sort="-confidence") == [a3.id, a2.id, a4.id, a1.id]
    assert ids_for(sort="hit_count") == [a4.id, a3.id, a1.id, a2.id]

    # pagination
    r = client.get(API, params={"page": 2, "page_size": 2}, headers=viewer_headers)
    body = r.json()
    assert [i["id"] for i in body["items"]] == [a2.id, a1.id]
    assert body["pages"] == 2 and body["total"] == 4


def test_update_alert_state_machine_and_timeline(
    client, db_session, analyst_headers, viewer_headers, users
):
    a = _seed_alert(db_session, severity="high", status="new")
    aid = a.id
    analyst_id = users["analyst"].id

    # illegal jump: new -> closed
    r = client.patch(f"{API}/{aid}", json={"status": "closed"}, headers=analyst_headers)
    assert r.status_code == 422, r.text
    assert r.json()["error"]["details"]["field"] == "status"
    assert set(r.json()["error"]["details"]["allowed"]) == {"acknowledged", "investigating", "resolved", "false_positive"}

    # unknown field
    assert client.patch(f"{API}/{aid}", json={"title": "hacked"}, headers=analyst_headers).status_code == 422
    # viewer cannot patch
    assert client.patch(f"{API}/{aid}", json={"status": "acknowledged"}, headers=viewer_headers).status_code == 403
    # bad assignee
    r = client.patch(f"{API}/{aid}", json={"assignee_id": 999999}, headers=analyst_headers)
    assert r.status_code == 422 and r.json()["error"]["details"]["field"] == "assignee_id"

    # new -> acknowledged sets acknowledged_by/at
    r = client.patch(
        f"{API}/{aid}",
        json={"status": "acknowledged", "assignee_id": analyst_id, "note": "triage started", "tags": ["triage"]},
        headers=analyst_headers,
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["status"] == "acknowledged"
    assert body["acknowledged_by"] == analyst_id
    assert body["acknowledged_at"] is not None
    assert body["assignee_id"] == analyst_id and body["note"] == "triage started"
    assert body["tags"] == ["triage"]

    # acknowledged -> investigating -> resolved
    r = client.patch(f"{API}/{aid}", json={"status": "investigating"}, headers=analyst_headers)
    assert r.status_code == 200 and r.json()["status"] == "investigating"
    r = client.patch(f"{API}/{aid}", json={"status": "resolved"}, headers=analyst_headers)
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "resolved" and body["resolved_by"] == analyst_id and body["resolved_at"] is not None

    # resolved -> investigating is allowed and clears resolved_at
    r = client.patch(f"{API}/{aid}", json={"status": "investigating"}, headers=analyst_headers)
    assert r.status_code == 200 and r.json()["resolved_at"] is None
    # back to resolved then closed
    assert client.patch(f"{API}/{aid}", json={"status": "resolved"}, headers=analyst_headers).status_code == 200
    r = client.patch(f"{API}/{aid}", json={"status": "closed"}, headers=analyst_headers)
    assert r.status_code == 200 and r.json()["status"] == "closed"
    # closed is terminal
    r = client.patch(f"{API}/{aid}", json={"status": "acknowledged"}, headers=analyst_headers)
    assert r.status_code == 422

    # false_positive toggling
    b = _seed_alert(db_session, status="new")
    r = client.patch(f"{API}/{b.id}", json={"false_positive": True}, headers=analyst_headers)
    assert r.status_code == 200 and r.json()["status"] == "false_positive" and r.json()["false_positive"] is True
    r = client.patch(f"{API}/{b.id}", json={"false_positive": False}, headers=analyst_headers)
    assert r.status_code == 200 and r.json()["status"] == "new" and r.json()["false_positive"] is False

    # changes on an alert linked to an incident write a status_change timeline entry
    c = _seed_alert(db_session, status="new", severity="medium")
    r = client.post(f"{API}/{c.id}/escalate", json={}, headers=analyst_headers)
    assert r.status_code == 201, r.text
    inc_id = r.json()["incident"]["id"]
    r = client.patch(f"{API}/{c.id}", json={"status": "acknowledged"}, headers=analyst_headers)
    assert r.status_code == 200
    db_session.expire_all()
    entries = (
        db_session.query(IncidentTimeline)
        .filter(IncidentTimeline.incident_id == inc_id, IncidentTimeline.event_type == "status_change")
        .all()
    )
    assert len(entries) >= 1
    assert "acknowledged" in (entries[-1].title or "") or entries[-1].detail.get("to") == "acknowledged"

    db_session.expire_all()
    actions = [x.action for x in db_session.query(AuditLog).all()]
    assert "alert.update" in actions


def test_escalate_alert_new_and_existing_incident(
    client, db_session, analyst_headers, viewer_headers, users
):
    asset = _mk_asset(db_session, ip="10.1.0.5", hostname="web-05")
    a1 = _seed_alert(
        db_session,
        title="Webshell detected",
        severity="critical",
        status="new",
        src_ip="10.1.0.5",
        dst_ip="10.1.0.9",
        asset_id=asset.id,
        first_seen=utcnow() - timedelta(minutes=20),
        last_seen=utcnow() - timedelta(minutes=5),
        hit_count=2,
    )
    r = client.post(
        f"{API}/{a1.id}/escalate",
        json={"summary": "webshell on web-05"},
        headers=analyst_headers,
    )
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["incident_created"] is True
    inc = body["incident"]
    assert inc["incident_uid"].startswith("INC-")
    assert inc["title"] == "Webshell detected"
    assert inc["severity"] == "critical"
    assert inc["status"] == "open"
    assert inc["alert_count"] == 1
    assert asset.id in inc["affected_asset_ids"]
    assert inc["src_ip"] == "10.1.0.5" and inc["dst_ip"] == "10.1.0.9"
    assert inc["risk_score"] >= 90
    assert body["alert"]["incident_id"] == inc["id"]
    assert body["alert"]["status"] == "new"

    # timeline has alert event
    tl = client.get(f"/api/v1/incidents/{inc['id']}/timeline", headers=viewer_headers).json()
    assert any(i["event_type"] == "alert" for i in tl["items"])

    # escalating again without incident_id -> 409 already_escalated
    r = client.post(f"{API}/{a1.id}/escalate", json={}, headers=analyst_headers)
    assert r.status_code == 409, r.text
    err = r.json()["error"]
    assert err["details"]["reason"] == "already_escalated"
    assert err["details"]["existing_incident_id"] == inc["id"]

    # second alert joins existing incident -> 200
    a2 = _seed_alert(db_session, title="Lateral movement", severity="high", src_ip="10.1.0.5", dst_ip="10.1.0.20", asset_id=asset.id)
    r = client.post(
        f"{API}/{a2.id}/escalate",
        json={"incident_id": inc["id"], "note": "related"},
        headers=analyst_headers,
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["incident_created"] is False
    assert body["incident"]["id"] == inc["id"]
    assert body["incident"]["alert_count"] == 2
    assert body["incident"]["src_ip"] == "10.1.0.5"
    assert body["alert"]["incident_id"] == inc["id"]

    # nonexistent incident -> 404; viewer -> 403
    a3 = _seed_alert(db_session, title="Orphan")
    assert client.post(f"{API}/{a3.id}/escalate", json={"incident_id": 999999}, headers=analyst_headers).status_code == 404
    assert client.post(f"{API}/{a3.id}/escalate", json={}, headers=viewer_headers).status_code == 403
    assert client.post(f"{API}/999999/escalate", json={}, headers=analyst_headers).status_code == 404

    # override title/severity on new incident
    r = client.post(
        f"{API}/{a3.id}/escalate",
        json={"title": "Custom title", "severity": "low", "summary": "custom"},
        headers=analyst_headers,
    )
    assert r.status_code == 201
    assert r.json()["incident"]["title"] == "Custom title"
    assert r.json()["incident"]["severity"] == "low"

    # incident detail reflects counts
    r = client.get(f"/api/v1/incidents/{inc['id']}", headers=viewer_headers)
    assert r.status_code == 200
    assert r.json()["alert_count"] == 2
    db_session.expire_all()
    actions = [x.action for x in db_session.query(AuditLog).all()]
    assert "incident.create" in actions and "alert.escalate" in actions


def test_bulk_update_and_errors(client, db_session, analyst_headers, viewer_headers):
    b1 = _seed_alert(db_session, status="new", severity="high")
    b2 = _seed_alert(db_session, status="new", severity="low")
    r = client.post(
        f"{API}/bulk-update",
        json={"ids": [b1.id, b2.id, 999999], "status": "acknowledged", "note": "bulk triage"},
        headers=analyst_headers,
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["updated"] == 2
    assert len(body["errors"]) == 1 and body["errors"][0]["id"] == 999999
    assert client.get(f"{API}/{b1.id}", headers=viewer_headers).json()["status"] == "acknowledged"
    assert client.get(f"{API}/{b2.id}", headers=viewer_headers).json()["note"] == "bulk triage"

    # invalid transition in bulk does not poison the rest
    b3 = _seed_alert(db_session, status="new")
    r = client.post(
        f"{API}/bulk-update",
        json={"ids": [b1.id, b3.id], "status": "closed"},
        headers=analyst_headers,
    )
    assert r.status_code == 200
    body = r.json()
    # acknowledged -> closed is illegal too, new -> closed illegal: both fail
    assert body["updated"] == 0 and len(body["errors"]) == 2
    assert client.get(f"{API}/{b3.id}", headers=viewer_headers).json()["status"] == "new"

    # mixed valid + invalid
    r = client.post(
        f"{API}/bulk-update",
        json={"ids": [b3.id, b1.id], "status": "resolved"},
        headers=analyst_headers,
    )
    assert r.status_code == 200
    assert r.json()["updated"] == 2, r.text

    # validation and rbac
    assert client.post(f"{API}/bulk-update", json={"ids": []}, headers=analyst_headers).status_code == 422
    assert client.post(f"{API}/bulk-update", json={"ids": list(range(1, 502))}, headers=analyst_headers).status_code == 422
    assert client.post(f"{API}/bulk-update", json={"ids": [b3.id], "status": "bogus"}, headers=analyst_headers).status_code == 422
    assert client.post(f"{API}/bulk-update", json={"ids": [b3.id], "status": "closed"}, headers=viewer_headers).status_code == 403


def test_alert_stats(client, db_session, analyst_headers, viewer_headers):
    now = utcnow()
    # open/new alerts in the last 24h
    _seed_alert(db_session, severity="critical", status="new", source="ids", engine="signature",
                first_seen=now - timedelta(hours=2), last_seen=now - timedelta(minutes=20))
    _seed_alert(db_session, severity="high", status="acknowledged", source="siem", engine="rule",
                first_seen=now - timedelta(hours=3), last_seen=now - timedelta(hours=1))
    _seed_alert(db_session, severity="medium", status="investigating", source="ids", engine="signature",
                first_seen=now - timedelta(hours=4), last_seen=now - timedelta(hours=2))
    _seed_alert(db_session, severity="low", status="resolved", source="manual", engine="manual",
                first_seen=now - timedelta(hours=6), last_seen=now - timedelta(hours=1),
                resolved_at=now - timedelta(hours=2))
    _seed_alert(db_session, severity="info", status="new", source="anomaly", engine="behavior",
                first_seen=now - timedelta(hours=5), last_seen=now - timedelta(hours=3), assignee_id=1)
    _seed_alert(db_session, severity="high", status="new", source="ids", engine="signature",
                first_seen=now - timedelta(hours=30), last_seen=now - timedelta(hours=30))
    r = client.get(f"{API}/stats", headers=viewer_headers)
    assert r.status_code == 200, r.text
    st = r.json()
    assert st["total"] == 5
    assert st["by_severity"] == {"critical": 1, "high": 1, "medium": 1, "low": 1, "info": 1}
    assert set(st["by_status"]) == {"new", "acknowledged", "investigating", "resolved", "closed", "false_positive"}
    assert st["by_status"]["new"] == 2 and st["by_status"]["resolved"] == 1
    assert st["open"] == 4
    assert st["unassigned"] == 4
    assert st["escalated"] == 0
    assert st["false_positive"] == 0
    assert st["new_24h"] == 5
    assert st["resolved_24h"] == 1
    assert st["mttr_seconds"] is not None and st["mttr_seconds"] > 0
    assert len(st["by_source"]) == 4
    assert {x["source"] for x in st["by_source"]} == {"ids", "siem", "manual", "anomaly"}
    assert {x["engine"] for x in st["by_engine"]} == {"signature", "rule", "manual", "behavior"}
    assert len(st["timeline"]) >= 1
    assert sum(b["count"] for b in st["timeline"]) == 5
    assert all("by_severity" in b for b in st["timeline"])
    # window filter: include only the old alert
    start = (now - timedelta(hours=31)).isoformat().replace("+00:00", "Z")
    end = (now - timedelta(hours=29)).isoformat().replace("+00:00", "Z")
    st2 = client.get(f"{API}/stats", params={"start": start, "end": end}, headers=viewer_headers).json()
    assert st2["total"] == 1 and st2["by_severity"]["high"] == 1
    # invalid window
    r = client.get(f"{API}/stats", params={"start": end, "end": start}, headers=viewer_headers)
    assert r.status_code == 422


def test_delete_alert_admin_recomputes_incident(client, db_session, analyst_headers, admin_headers, viewer_headers):
    a1 = _seed_alert(db_session, title="first", severity="high")
    a2 = _seed_alert(db_session, title="second", severity="high", src_ip="10.9.9.9")
    r = client.post(f"{API}/{a1.id}/escalate", json={}, headers=analyst_headers)
    inc_id = r.json()["incident"]["id"]
    r = client.post(f"{API}/{a2.id}/escalate", json={"incident_id": inc_id}, headers=analyst_headers)
    assert r.status_code == 200
    assert r.json()["incident"]["alert_count"] == 2

    # analyst cannot delete
    assert client.delete(f"{API}/{a1.id}", headers=analyst_headers).status_code == 403
    r = client.delete(f"{API}/{a1.id}", headers=admin_headers)
    assert r.status_code == 204, r.text
    assert client.get(f"{API}/{a1.id}", headers=viewer_headers).status_code == 404
    r = client.get(f"/api/v1/incidents/{inc_id}", headers=viewer_headers)
    assert r.status_code == 200
    body = r.json()
    assert body["alert_count"] == 1
    assert body["src_ip"] == "10.9.9.9"
    # deleting nonexistent -> 404
    assert client.delete(f"{API}/999999", headers=admin_headers).status_code == 404
    # timeline recorded the deletion
    tl = client.get(f"/api/v1/incidents/{inc_id}/timeline", headers=viewer_headers).json()
    assert any(i["event_type"] == "note" and "删除" in (i["title"] or "") for i in tl["items"])
    db_session.expire_all()
    actions = [x.action for x in db_session.query(AuditLog).all()]
    assert "alert.delete" in actions
