"""Correlation rules tests: builtin rules, custom CRUD/validation, manual run, event-driven."""
from __future__ import annotations

import time
import uuid
from datetime import timedelta



def wait_until(predicate, timeout: float = 3.0, interval: float = 0.02) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return predicate()


from app.core.time import utcnow
from app.models.alert import Alert
from app.models.incident import Incident
from app.models.auth import AuditLog


def _mk_alert(db, **kw):
    now = utcnow()
    kw.setdefault("first_seen", now)
    kw.setdefault("last_seen", kw["first_seen"])
    kw.setdefault("title", "alert")
    kw.setdefault("severity", "medium")
    kw.setdefault("status", "new")
    kw.setdefault("alert_type", "scan")
    kw["alert_uid"] = "AL-" + uuid.uuid4().hex[:10].upper()
    row = Alert(**kw)
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


SCAN_CONDITIONS = {"operator": "and", "items": [{"field": "alert_type", "op": "eq", "value": "scan"}]}


def _rule_payload(name, **over):
    body = {
        "name": name,
        "description": "group scans by dst",
        "conditions": SCAN_CONDITIONS,
        "group_by": ["dst_ip"],
        "window_seconds": 600,
        "min_alerts": 2,
        "severity": "high",
        "attack_type": "port_scan",
        "mitre_stages": ["recon"],
    }
    body.update(over)
    return body


def test_builtin_rules_listed_and_immutable(client, db_session, admin_headers, analyst_headers, viewer_headers):
    r = client.get("/api/v1/correlation-rules", headers=viewer_headers)
    assert r.status_code == 200, r.text
    j = r.json()
    builtins = [x for x in j["items"] if x["is_builtin"]]
    assert len(builtins) == 3
    assert [b["priority"] for b in builtins] == [10, 20, 30]
    assert all(b["enabled"] for b in builtins)
    names = [b["name"] for b in builtins]
    assert "暴力破解多告警聚合" in names
    assert all(set(b.keys()) >= {"id", "name", "conditions", "group_by", "window_seconds", "min_alerts",
                                  "severity", "is_builtin", "priority", "enabled", "attack_type", "mitre_stages"}
               for b in builtins)
    assert client.get("/api/v1/correlation-rules", params={"is_builtin": "true"}, headers=viewer_headers).json()["total"] == 3
    assert client.get("/api/v1/correlation-rules", params={"is_builtin": "false"}, headers=viewer_headers).json()["total"] == 0
    assert client.get("/api/v1/correlation-rules", params={"enabled": "true"}, headers=viewer_headers).json()["total"] == 3
    assert client.get("/api/v1/correlation-rules", params={"q": "暴力"}, headers=viewer_headers).json()["total"] == 1
    assert client.get("/api/v1/correlation-rules", headers=viewer_headers).json()["total"] >= 3
    assert client.get("/api/v1/correlation-rules").status_code == 401

    bid = builtins[0]["id"]
    g = client.get(f"/api/v1/correlation-rules/{bid}", headers=viewer_headers)
    assert g.status_code == 200 and g.json()["id"] == bid
    assert client.get("/api/v1/correlation-rules/999999", headers=viewer_headers).status_code == 404

    # builtin immutable except enabled/priority
    for blocked in ({"name": "hacked"}, {"conditions": SCAN_CONDITIONS}, {"min_alerts": 2},
                    {"window_seconds": 300}, {"group_by": ["src_ip"]}, {"severity": "low"}, {"description": "x"}):
        r = client.patch(f"/api/v1/correlation-rules/{bid}", json=blocked, headers=admin_headers)
        assert r.status_code == 409, (blocked, r.text)
        d = r.json()["error"]["details"]
        assert d["reason"] == "builtin_immutable"
        assert d["allowed"] == ["enabled", "priority"]
        assert d["fields"] == list(blocked.keys())
    r = client.patch(f"/api/v1/correlation-rules/{bid}", json={"enabled": False, "priority": 5}, headers=admin_headers)
    assert r.status_code == 200, r.text
    assert r.json()["enabled"] is False and r.json()["priority"] == 5
    r = client.patch(f"/api/v1/correlation-rules/{bid}", json={"enabled": True, "priority": 10}, headers=admin_headers)
    assert r.status_code == 200 and r.json()["enabled"] is True and r.json()["priority"] == 10
    r = client.patch(f"/api/v1/correlation-rules/{bid}", json={"enabled": False}, headers=admin_headers)
    assert client.get("/api/v1/correlation-rules", params={"enabled": "true"}, headers=viewer_headers).json()["total"] == 2
    client.patch(f"/api/v1/correlation-rules/{bid}", json={"enabled": True}, headers=admin_headers)

    r = client.delete(f"/api/v1/correlation-rules/{bid}", headers=admin_headers)
    assert r.status_code == 409
    assert r.json()["error"]["details"]["reason"] == "builtin_immutable"
    assert client.patch(f"/api/v1/correlation-rules/{bid}", json={"enabled": True}, headers=analyst_headers).status_code == 403
    assert client.patch(f"/api/v1/correlation-rules/{bid}", json={"enabled": True}, headers=viewer_headers).status_code == 403
    assert client.delete(f"/api/v1/correlation-rules/{bid}", headers=analyst_headers).status_code == 403
    assert client.delete("/api/v1/correlation-rules/999999", headers=admin_headers).status_code == 404
    assert client.patch("/api/v1/correlation-rules/999999", json={"enabled": True}, headers=admin_headers).status_code == 404


def test_custom_rule_crud_and_validation(client, db_session, admin_headers, analyst_headers, viewer_headers, users):
    r = client.post("/api/v1/correlation-rules", json=_rule_payload("Scan burst"), headers=admin_headers)
    assert r.status_code == 201, r.text
    rule = r.json()
    rid = rule["id"]
    assert rule["name"] == "Scan burst" and rule["is_builtin"] is False
    assert rule["enabled"] is True and rule["priority"] == 100
    assert rule["attack_type"] == "port_scan" and rule["severity"] == "high"
    assert rule["window_seconds"] == 600 and rule["min_alerts"] == 2
    assert rule["group_by"] == ["dst_ip"] and rule["mitre_stages"] == ["recon"]
    assert rule["conditions"]["operator"] == "and" and rule["conditions"]["items"][0]["field"] == "alert_type"
    assert rule["created_by"] == users["admin"].id

    # defaults: attack_type = name when omitted
    r2 = client.post("/api/v1/correlation-rules", json={"name": "Defaults rule"}, headers=admin_headers)
    assert r2.status_code == 201, r2.text
    d = r2.json()
    assert d["attack_type"] == "Defaults rule" and d["priority"] == 100 and d["enabled"] is True
    assert d["group_by"] == ["dst_ip"] and d["window_seconds"] == 600 and d["min_alerts"] == 2
    assert d["conditions"]["operator"] == "and" and d["conditions"]["items"] == []

    # duplicate names
    r = client.post("/api/v1/correlation-rules", json=_rule_payload("Scan burst"), headers=admin_headers)
    assert r.status_code == 409
    assert r.json()["error"]["details"]["field"] == "name"
    assert r.json()["error"]["details"]["existing_id"] == rid
    r = client.post("/api/v1/correlation-rules", json={"name": "暴力破解多告警聚合"}, headers=admin_headers)
    assert r.status_code == 409

    # RBAC
    assert client.post("/api/v1/correlation-rules", json=_rule_payload("analyst rule"), headers=analyst_headers).status_code == 403
    assert client.post("/api/v1/correlation-rules", json=_rule_payload("viewer rule"), headers=viewer_headers).status_code == 403
    assert client.post("/api/v1/correlation-rules", json=_rule_payload("anon rule")).status_code == 401
    assert client.get("/api/v1/correlation-rules", params={"q": "Scan burst"}, headers=viewer_headers).json()["total"] == 1
    assert client.get("/api/v1/correlation-rules", params={"q": "port_scan"}, headers=viewer_headers).json()["total"] == 1
    assert client.get("/api/v1/correlation-rules", params={"is_builtin": "false"}, headers=viewer_headers).json()["total"] == 2

    # schema validation
    bad_payloads = [
        {"name": ""},
        {"name": "x", "min_alerts": 1},
        {"name": "x", "min_alerts": 101},
        {"name": "x", "window_seconds": 10},
        {"name": "x", "window_seconds": 90000},
        {"name": "x", "priority": -1},
        {"name": "x", "severity": "bogus"},
        {"name": "x", "conditions": "nope"},
        {"name": "x", "group_by": "dst_ip"},
        {"name": "x", "bogus": 1},
    ]
    for body in bad_payloads:
        r = client.post("/api/v1/correlation-rules", json=body, headers=admin_headers)
        assert r.status_code == 422, (body, r.text)

    # conditions validation (domain-level) -> 422 with field=conditions
    bad_conditions = [
        {"operator": "xor", "items": []},
        {"operator": "and", "items": [{"field": "nosuch", "op": "eq", "value": 1}]},
        {"operator": "and", "items": [{"field": "alert_type", "op": "regex", "value": "x"}]},
        {"operator": "and", "items": [{"field": "alert_type", "op": "in", "value": []}]},
        {"operator": "and", "items": [{"field": "alert_type", "op": "in", "value": "scan"}]},
        {"operator": "and", "items": [{"field": "false_positive", "op": "exists", "value": "yes"}]},
        {"operator": "and", "items": [{"field": "src_port", "op": "gte", "value": "abc"}]},
        {"operator": "and", "items": [{"field": "alert_type", "op": "contains", "value": ""}]},
        {"operator": "and", "items": [{"field": "alert_type", "op": "startswith", "value": ""}]},
        {"operator": "and", "items": [{"field": "severity", "op": "eq", "value": ["high"]}]},
        {"operator": "and", "items": [{"field": "alert_type", "op": "eq", "value": "scan", "extra": 1}]},
        {"operator": "and", "items": [{"field": "alert_type", "op": "eq", "value": "scan"}], "extra": 1},
        {"operator": "and", "items": [{"field": "alert_type", "op": "eq", "value": "x"}] * 51},
    ]
    for cond in bad_conditions:
        r = client.post("/api/v1/correlation-rules", json=_rule_payload("bad cond rule", conditions=cond), headers=admin_headers)
        assert r.status_code == 422, (cond, r.text)
    bad_group = client.post("/api/v1/correlation-rules", json=_rule_payload("bad group", group_by=["nosuch"]), headers=admin_headers)
    assert bad_group.status_code == 422
    # API: empty group_by is allowed (all matched alerts share one group)
    ok_empty_group = client.post("/api/v1/correlation-rules", json=_rule_payload("empty group rule", group_by=[]), headers=admin_headers)
    assert ok_empty_group.status_code == 201 and ok_empty_group.json()["group_by"] == []
    assert client.post("/api/v1/correlation-rules", json={"name": "bad group 3"}, headers=admin_headers).json()["group_by"] == ["dst_ip"]

    # update custom
    r = client.patch(f"/api/v1/correlation-rules/{rid}", json={"name": "Scan burst v2", "description": "v2",
                                                                  "priority": 55, "min_alerts": 3,
                                                                  "severity": "critical", "enabled": False}, headers=admin_headers)
    assert r.status_code == 200, r.text
    u = r.json()
    assert u["name"] == "Scan burst v2" and u["description"] == "v2" and u["priority"] == 55
    assert u["min_alerts"] == 3 and u["severity"] == "critical" and u["enabled"] is False
    r = client.patch(f"/api/v1/correlation-rules/{rid}", json={"name": "Defaults rule"}, headers=admin_headers)
    assert r.status_code == 409 and r.json()["error"]["details"]["field"] == "name"
    assert client.patch(f"/api/v1/correlation-rules/{rid}", json={"name": "Scan burst v2"}, headers=admin_headers).status_code == 200
    r = client.patch(f"/api/v1/correlation-rules/{rid}", json={"conditions": {"operator": "or", "items": [
        {"field": "severity", "op": "in", "value": ["high", "critical"]},
        {"field": "alert_type", "op": "contains", "value": "scan"},
    ]}}, headers=admin_headers)
    assert r.status_code == 200, r.text
    assert r.json()["conditions"]["operator"] == "or" and len(r.json()["conditions"]["items"]) == 2
    assert client.patch(f"/api/v1/correlation-rules/{rid}", json={"conditions": {"operator": "xor", "items": []}}, headers=admin_headers).status_code == 422
    assert client.patch(f"/api/v1/correlation-rules/{rid}", json={"group_by": ["nosuch"]}, headers=admin_headers).status_code == 422
    assert client.patch(f"/api/v1/correlation-rules/{rid}", json={"min_alerts": 0}, headers=admin_headers).status_code == 422
    assert client.patch(f"/api/v1/correlation-rules/{rid}", json={"bogus": 1}, headers=admin_headers).status_code == 422
    assert client.patch(f"/api/v1/correlation-rules/{rid}", json={"name": "x"}, headers=analyst_headers).status_code == 403

    # delete custom
    assert client.delete(f"/api/v1/correlation-rules/{rid}", headers=analyst_headers).status_code == 403
    r = client.delete(f"/api/v1/correlation-rules/{rid}", headers=admin_headers)
    assert r.status_code == 204
    assert client.get(f"/api/v1/correlation-rules/{rid}", headers=viewer_headers).status_code == 404
    assert client.delete(f"/api/v1/correlation-rules/{rid}", headers=admin_headers).status_code == 404

    actions = {row.action for row in db_session.query(AuditLog).all()}
    assert {"correlation_rule.create", "correlation_rule.update", "correlation_rule.delete"} <= actions


def test_run_rule_creates_and_merges_incidents(client, db_session, admin_headers, analyst_headers, viewer_headers):
    r = client.post("/api/v1/correlation-rules", json=_rule_payload("Scan burst", priority=1), headers=admin_headers)
    assert r.status_code == 201, r.text
    rid = r.json()["id"]

    now = utcnow()
    a1 = _mk_alert(db_session, alert_type="scan", dst_ip="10.9.0.1", kill_chain_phase="recon", last_seen=now - timedelta(minutes=5))
    a2 = _mk_alert(db_session, alert_type="scan", dst_ip="10.9.0.1", kill_chain_phase="recon", last_seen=now - timedelta(minutes=3))
    a3 = _mk_alert(db_session, alert_type="scan", dst_ip="10.9.0.2", kill_chain_phase="recon", last_seen=now - timedelta(minutes=2))
    a4 = _mk_alert(db_session, alert_type="other", dst_ip="10.9.0.1", last_seen=now - timedelta(minutes=1))

    # RBAC + validation
    assert client.post(f"/api/v1/correlation-rules/{rid}/run", headers=viewer_headers).status_code == 403
    assert client.post(f"/api/v1/correlation-rules/{rid}/run").status_code == 401
    assert client.post("/api/v1/correlation-rules/999999/run", json={}, headers=analyst_headers).status_code == 404
    assert client.post(f"/api/v1/correlation-rules/{rid}/run", json={"lookback_seconds": 10}, headers=analyst_headers).status_code == 422
    assert client.post(f"/api/v1/correlation-rules/{rid}/run", json={"lookback_seconds": 90000}, headers=analyst_headers).status_code == 422

    r = client.post(f"/api/v1/correlation-rules/{rid}/run", json={"lookback_seconds": 3600}, headers=analyst_headers)
    assert r.status_code == 200, r.text
    res = r.json()
    assert res["rule_id"] == rid
    assert res["scanned_alerts"] == 4
    assert res["incidents_created"] == 1
    assert res["alerts_linked"] == 2
    assert isinstance(res["duration_ms"], int)
    assert len(res["incidents"]) == 1
    out = res["incidents"][0]
    assert out["incident_uid"].startswith("INC-")
    assert out["title"] == "Scan burst：dst_ip=10.9.0.1"
    assert out["severity"] == "high"
    iid = out["id"]

    d = client.get(f"/api/v1/incidents/{iid}", headers=viewer_headers).json()
    assert d["status"] == "open" and d["alert_count"] == 2
    assert set(d["alert_ids"]) == {a1.id, a2.id}
    assert d["severity"] == "high" and d["priority"] == "high"
    assert d["attack_type"] == "port_scan"
    assert d["attack_stage"] == "recon"
    assert d["extra"]["correlation_rule_id"] == rid
    assert d["extra"]["correlation_rule_name"] == "Scan burst"
    assert d["extra"]["auto_created"] is True
    assert d["extra"]["group_by"] == ["dst_ip"]
    assert d["extra"]["group_label"] == "dst_ip=10.9.0.1"
    assert d["extra"]["mitre_stages"] == ["recon"]
    assert d["src_ip"] is None and d["dst_ip"] == "10.9.0.1"
    assert d["confidence"] == 0.6
    assert d["risk_score"] >= 80
    tl = client.get(f"/api/v1/incidents/{iid}/timeline", headers=viewer_headers).json()
    assert any(t["event_type"] == "note" and "事件创建（自动关联）" in t["title"] for t in tl["items"])
    assert sum(1 for t in tl["items"] if t["event_type"] == "alert") == 2
    db_session.expire_all()
    assert db_session.get(Alert, a1.id).incident_id == iid
    assert db_session.get(Alert, a2.id).incident_id == iid
    assert db_session.get(Alert, a3.id).incident_id is None
    assert db_session.get(Alert, a4.id).incident_id is None
    assert db_session.query(Incident).count() == 1

    # second run: no new unlinked matching alerts -> nothing changes
    r = client.post(f"/api/v1/correlation-rules/{rid}/run", json={"lookback_seconds": 3600}, headers=analyst_headers)
    assert r.status_code == 200
    res2 = r.json()
    assert res2["incidents_created"] == 0 and res2["alerts_linked"] == 0 and res2["incidents"] == []
    assert res2["scanned_alerts"] == 2  # a3 (single in its group) + a4

    # two fresh matching alerts for the SAME group merge into the existing open incident
    a5 = _mk_alert(db_session, alert_type="scan", dst_ip="10.9.0.1", last_seen=now - timedelta(seconds=30))
    a6 = _mk_alert(db_session, alert_type="scan", dst_ip="10.9.0.1", last_seen=now - timedelta(seconds=20))
    r = client.post(f"/api/v1/correlation-rules/{rid}/run", headers=analyst_headers)  # default lookback 3600
    assert r.status_code == 200, r.text
    res3 = r.json()
    assert res3["incidents_created"] == 0
    assert res3["alerts_linked"] == 2
    assert [i["id"] for i in res3["incidents"]] == [iid]
    d = client.get(f"/api/v1/incidents/{iid}", headers=viewer_headers).json()
    assert d["alert_count"] == 4
    assert set(d["alert_ids"]) == {a1.id, a2.id, a5.id, a6.id}

    # time window: older alerts outside lookback are not scanned
    old = _mk_alert(db_session, alert_type="scan", dst_ip="10.9.0.3", last_seen=now - timedelta(hours=5),
                    first_seen=now - timedelta(hours=5))
    r = client.post(f"/api/v1/correlation-rules/{rid}/run", json={"lookback_seconds": 3600}, headers=analyst_headers)
    assert r.status_code == 200
    assert r.json()["incidents_created"] == 0
    assert db_session.get(Alert, old.id).incident_id is None
    # with a long enough lookback, the single old alert still does not reach min_alerts=2
    old2 = _mk_alert(db_session, alert_type="scan", dst_ip="10.9.0.3", last_seen=now - timedelta(hours=5) + timedelta(seconds=50),
                     first_seen=now - timedelta(hours=5) + timedelta(seconds=50))
    r = client.post(f"/api/v1/correlation-rules/{rid}/run", json={"lookback_seconds": 86400}, headers=analyst_headers)
    assert r.status_code == 200
    assert r.json()["incidents_created"] == 1
    new_inc = r.json()["incidents"][0]
    assert new_inc["id"] != iid and new_inc["title"] == "Scan burst：dst_ip=10.9.0.3"

    actions = [row.action for row in db_session.query(AuditLog).all()]
    assert "correlation_rule.run" in actions and "incident.auto_create" in actions


def test_event_driven_correlation_creates_incident(client, db_session, admin_headers, analyst_headers, viewer_headers):
    rule_body = {
        "name": "Lateral probe burst",
        "conditions": {"operator": "and", "items": [{"field": "alert_type", "op": "eq", "value": "lateral_probe"}]},
        "group_by": ["src_ip"],
        "window_seconds": 600,
        "min_alerts": 2,
        "severity": "medium",
        "attack_type": "lateral_movement",
        "priority": 1,
    }
    r = client.post("/api/v1/correlation-rules", json=rule_body, headers=admin_headers)
    assert r.status_code == 201, r.text
    rid = r.json()["id"]

    def incidents_for(alert_id):
        db_session.expire_all()
        row = db_session.get(Alert, alert_id)
        return row.incident_id if row is not None else None

    r = client.post("/api/v1/alerts", json={
        "title": "lateral probe 1", "severity": "medium", "alert_type": "lateral_probe",
        "src_ip": "10.7.7.7", "dst_ip": "10.7.7.8",
    }, headers=analyst_headers)
    assert r.status_code == 201, r.text
    first_id = r.json()["id"]
    time.sleep(0.3)
    db_session.expire_all()
    assert db_session.get(Alert, first_id).incident_id is None
    assert client.get("/api/v1/incidents", params={"src_ip": "10.7.7.7"}, headers=viewer_headers).json()["total"] == 0

    r = client.post("/api/v1/alerts", json={
        "title": "lateral probe 2", "severity": "medium", "alert_type": "lateral_probe",
        "src_ip": "10.7.7.7", "dst_ip": "10.7.7.9",
    }, headers=analyst_headers)
    assert r.status_code == 201, r.text
    second_id = r.json()["id"]

    occurred = wait_until(lambda: incidents_for(first_id) is not None, timeout=5.0)
    assert occurred, "event-driven correlation did not create an incident"
    iid = incidents_for(first_id)
    assert incidents_for(second_id) == iid
    d = client.get(f"/api/v1/incidents/{iid}", headers=viewer_headers).json()
    assert d["alert_count"] == 2
    assert set(d["alert_ids"]) == {first_id, second_id}
    assert d["title"].startswith("Lateral probe burst")
    assert d["extra"]["correlation_rule_id"] == rid
    assert d["extra"]["auto_created"] is True
    assert d["severity"] == "medium"
    assert d["attack_type"] == "lateral_movement"
    tl = client.get(f"/api/v1/incidents/{iid}/timeline", headers=viewer_headers).json()
    assert any("事件创建（自动关联）" in t["title"] for t in tl["items"])
    # only one incident for this group
    assert client.get("/api/v1/incidents", params={"src_ip": "10.7.7.7"}, headers=viewer_headers).json()["total"] == 1

    # a third alert joins the existing incident rather than creating a new one
    r = client.post("/api/v1/alerts", json={
        "title": "lateral probe 3", "severity": "medium", "alert_type": "lateral_probe",
        "src_ip": "10.7.7.7", "dst_ip": "10.7.7.10",
    }, headers=analyst_headers)
    assert r.status_code == 201
    third_id = r.json()["id"]
    assert wait_until(lambda: incidents_for(third_id) == iid, timeout=5.0)
    d = client.get(f"/api/v1/incidents/{iid}", headers=viewer_headers).json()
    assert d["alert_count"] == 3

    # disabled rule does not correlate; non-matching alerts do not correlate
    r = client.post("/api/v1/correlation-rules", json={
        "name": "Disabled rule", "enabled": False,
        "conditions": {"operator": "and", "items": [{"field": "alert_type", "op": "eq", "value": "disabled_type"}]},
        "group_by": ["src_ip"], "min_alerts": 2, "window_seconds": 600,
    }, headers=admin_headers)
    assert r.status_code == 201
    for i in range(2):
        r = client.post("/api/v1/alerts", json={
            "title": f"disabled {i}", "severity": "low", "alert_type": "disabled_type",
            "src_ip": "10.6.6.6", "dst_ip": "10.6.6.9",
        }, headers=analyst_headers)
        assert r.status_code == 201
    time.sleep(0.4)
    assert client.get("/api/v1/incidents", params={"src_ip": "10.6.6.6"}, headers=viewer_headers).json()["total"] == 0

    for i in range(2):
        r = client.post("/api/v1/alerts", json={
            "title": f"unmatched {i}", "severity": "low", "alert_type": "unmatched_type",
            "src_ip": "10.5.5.5", "dst_ip": "10.5.5.9",
        }, headers=analyst_headers)
        assert r.status_code == 201
    time.sleep(0.4)
    assert client.get("/api/v1/incidents", params={"src_ip": "10.5.5.5"}, headers=viewer_headers).json()["total"] == 0
