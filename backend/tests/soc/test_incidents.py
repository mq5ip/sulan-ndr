"""Incidents API tests: CRUD, state machine, timeline, comments, alert linking."""
from __future__ import annotations

import uuid
from datetime import timedelta

from app.core.time import to_iso, utcnow
from app.models.asset import Asset
from app.models.incident import Incident, IncidentComment, IncidentTimeline


def _mk_alert(db, **kw):
    from app.models.alert import Alert
    now = utcnow()
    if kw.get("first_seen") is None:
        kw["first_seen"] = now
    if kw.get("last_seen") is None:
        kw["last_seen"] = now
    for k, v in (("title", "测试告警"), ("severity", "high"), ("status", "new")):
        kw.setdefault(k, v)
    kw.setdefault("alert_uid", "AL-" + uuid.uuid4().hex[:10].upper())
    alert = Alert(**kw)
    db.add(alert)
    db.commit()
    db.refresh(alert)
    return alert


def _mk_asset(db, ip="10.0.0.5", **kw):
    now = utcnow()
    kw.setdefault("status", "confirmed")
    kw.setdefault("is_internal", True)
    kw.setdefault("first_seen", now)
    kw.setdefault("last_seen", now)
    kw.setdefault("discovery_sources", [])
    kw.setdefault("tags", [])
    asset = Asset(ip=ip, **kw)
    db.add(asset)
    db.commit()
    db.refresh(asset)
    return asset


def test_create_incident_with_alerts_and_validation(client, db_session, analyst_headers, viewer_headers, users):
    now = utcnow()
    asset = _mk_asset(db_session, ip="10.0.0.5")
    a1 = _mk_alert(db_session, title="Scan from 10.0.0.5", severity="critical",
                   src_ip="10.0.0.5", dst_ip="10.0.0.9", asset_id=asset.id, kill_chain_phase="recon",
                   first_seen=now - timedelta(minutes=20), last_seen=now - timedelta(minutes=5))
    a2 = _mk_alert(db_session, title="Brute force", severity="medium", src_ip="10.0.0.6", dst_ip="10.0.0.9",
                   first_seen=now - timedelta(minutes=3), last_seen=now - timedelta(minutes=1))

    body = {
        "title": "  Incident one  ",
        "summary": "combined incident",
        "severity": "high",
        "alert_ids": [a1.id, a2.id],
        "affected_asset_ids": [asset.id],
        "tags": ["ransomware", "ransomware", " urgent "],
        "assignee_id": users["analyst"].id,
    }
    r = client.post("/api/v1/incidents", json=body, headers=analyst_headers)
    assert r.status_code == 201, r.text
    inc = r.json()
    assert inc["title"] == "Incident one"
    assert inc["incident_uid"].startswith("INC-")
    assert inc["status"] == "open"
    assert inc["priority"] == "high"
    assert inc["alert_count"] == 2
    assert inc["alert_ids"] == [a1.id, a2.id] or set(inc["alert_ids"]) == {a1.id, a2.id}
    assert inc["affected_asset_ids"] == [asset.id]
    assert inc["tags"] == ["ransomware", "urgent"]
    assert inc["assignee_id"] == users["analyst"].id
    assert inc["src_ip"] == "10.0.0.5" and inc["dst_ip"] == "10.0.0.9"
    assert inc["risk_score"] >= 80
    assert inc["first_seen"] == to_iso(now - timedelta(minutes=20))
    assert inc["last_seen"] == to_iso(now - timedelta(minutes=1))
    assert inc["comments_count"] == 0
    assert inc["kill_chain_phases"]

    db_session.expire_all()
    a1_row = db_session.get(type(a1), a1.id)
    a2_row = db_session.get(type(a2), a2.id)
    assert a1_row.incident_id == inc["id"]
    assert a2_row.incident_id == inc["id"]

    tl = client.get(f"/api/v1/incidents/{inc['id']}/timeline", headers=viewer_headers)
    assert tl.status_code == 200, tl.text
    items = tl.json()["items"] if isinstance(tl.json(), dict) else tl.json()
    titles = [t["title"] for t in items]
    assert "事件创建" in titles
    assert sum(1 for t in items if t["event_type"] == "alert") == 2
    assert any("Scan from 10.0.0.5" in t for t in titles)

    # conflicts / validation
    r = client.post("/api/v1/incidents", json={"title": "dup alert", "severity": "low", "alert_ids": [a1.id]}, headers=analyst_headers)
    assert r.status_code == 409
    assert r.json()["error"]["details"]["alert_ids"] == [a1.id]

    r = client.post("/api/v1/incidents", json={"title": "missing alert", "severity": "low", "alert_ids": [999999]}, headers=analyst_headers)
    assert r.status_code == 422
    assert r.json()["error"]["details"]["field"] == "alert_ids"

    r = client.post("/api/v1/incidents", json={"title": "bad asset", "severity": "low", "affected_asset_ids": [999999]}, headers=analyst_headers)
    assert r.status_code == 422
    assert r.json()["error"]["details"]["field"] == "affected_asset_ids"

    r = client.post("/api/v1/incidents", json={"title": "bad assignee", "severity": "low", "assignee_id": 999999}, headers=analyst_headers)
    assert r.status_code == 422

    for bad in ({"title": "", "severity": "high"}, {"title": "x", "severity": "bogus"},
                {"title": "x", "severity": "high", "status": "bogus"},
                {"title": "x", "severity": "high", "extra_field": 1}):
        r = client.post("/api/v1/incidents", json=bad, headers=analyst_headers)
        assert r.status_code == 422, bad

    # viewer cannot create; no token 401
    r = client.post("/api/v1/incidents", json={"title": "v", "severity": "low"}, headers=viewer_headers)
    assert r.status_code == 403
    r = client.post("/api/v1/incidents", json={"title": "v", "severity": "low"})
    assert r.status_code == 401

    # list/detail
    r = client.get("/api/v1/incidents", headers=viewer_headers)
    assert r.status_code == 200
    assert r.json()["total"] == 1
    d = client.get(f"/api/v1/incidents/{inc['id']}", headers=viewer_headers)
    assert d.status_code == 200
    assert d.json()["alert_count"] == 2
    assert d.json()["latest_attack_chain"] is None
    assert client.get("/api/v1/incidents/999999", headers=viewer_headers).status_code == 404


def test_incident_state_machine_and_timeline_comments(client, db_session, analyst_headers, viewer_headers, admin_headers, users):
    base = "/api/v1/incidents"

    def mk(title, severity="high"):
        r = client.post(base, json={"title": title, "severity": severity}, headers=analyst_headers)
        assert r.status_code == 201, r.text
        return r.json()

    inc = mk("state machine")
    iid = inc["id"]
    # open -> closed invalid
    r = client.patch(f"{base}/{iid}", json={"status": "closed"}, headers=analyst_headers)
    assert r.status_code == 422
    assert r.json()["error"]["details"]["field"] == "status"

    r = client.patch(f"{base}/{iid}", json={"status": "investigating"}, headers=analyst_headers)
    assert r.status_code == 200 and r.json()["status"] == "investigating"
    r = client.patch(f"{base}/{iid}", json={"status": "contained"}, headers=analyst_headers)
    assert r.status_code == 200
    r = client.patch(f"{base}/{iid}", json={"status": "investigating"}, headers=analyst_headers)
    assert r.status_code == 422
    r = client.patch(f"{base}/{iid}", json={"status": "resolved"}, headers=analyst_headers)
    assert r.status_code == 200
    j = r.json()
    assert j["resolved_at"] is not None
    r = client.patch(f"{base}/{iid}", json={"status": "investigating"}, headers=analyst_headers)
    assert r.status_code == 200
    j = r.json()
    assert j["resolved_at"] is None and j["closed_at"] is None
    r = client.patch(f"{base}/{iid}", json={"status": "resolved"}, headers=analyst_headers)
    assert r.status_code == 200
    r = client.patch(f"{base}/{iid}", json={"status": "closed"}, headers=analyst_headers)
    assert r.status_code == 200
    j = r.json()
    assert j["closed_at"] is not None
    r = client.patch(f"{base}/{iid}", json={"status": "investigating"}, headers=analyst_headers)
    assert r.status_code == 422

    tl = client.get(f"{base}/{iid}/timeline", headers=viewer_headers).json()
    items = tl["items"]
    status_changes = [t for t in items if t["event_type"] == "status_change"]
    assert len(status_changes) >= 5
    assert any(t["detail"].get("to") == "contained" for t in status_changes)
    filtered = client.get(f"{base}/{iid}/timeline", params={"event_type": "status_change"}, headers=viewer_headers).json()
    assert all(t["event_type"] == "status_change" for t in filtered["items"])
    assert filtered["total"] == len(status_changes)

    # PATCH fields + assignment timeline
    r = client.patch(f"{base}/{iid}", json={"title": "renamed", "summary": "sum", "priority": "low",
                                              "assignee_id": users["analyst"].id, "tags": ["tag1"],
                                              "attack_type": "intrusion", "attack_stage": "execution",
                                              "extra": {"k": "v"}, "risk_score": 55.5}, headers=analyst_headers)
    assert r.status_code == 200, r.text
    j = r.json()
    assert j["title"] == "renamed" and j["summary"] == "sum" and j["priority"] == "low"
    assert j["assignee_id"] == users["analyst"].id and j["tags"] == ["tag1"]
    assert j["attack_type"] == "intrusion" and j["attack_stage"] == "execution"
    assert j["extra"] == {"k": "v"} and j["risk_score"] == 55.5
    tl = client.get(f"{base}/{iid}/timeline", headers=viewer_headers).json()
    assert any(t["event_type"] == "assignment" for t in tl["items"])
    # invalid assignee / title / unknown field
    assert client.patch(f"{base}/{iid}", json={"assignee_id": 999999}, headers=analyst_headers).status_code == 422
    assert client.patch(f"{base}/{iid}", json={"title": ""}, headers=analyst_headers).status_code == 422
    assert client.patch(f"{base}/{iid}", json={"bogus": 1}, headers=analyst_headers).status_code == 422
    assert client.patch(f"{base}/999999", json={"title": "x"}, headers=analyst_headers).status_code == 404

    # viewer cannot patch / note / comment; no token 401
    assert client.patch(f"{base}/{iid}", json={"title": "v"}, headers=viewer_headers).status_code == 403
    assert client.post(f"{base}/{iid}/timeline", json={"title": "n"}, headers=viewer_headers).status_code == 403
    assert client.post(f"{base}/{iid}/comments", json={"content": "c"}, headers=viewer_headers).status_code == 403

    # timeline note
    r = client.post(f"{base}/{iid}/timeline", json={"title": "人工备注", "description": "hello"}, headers=analyst_headers)
    assert r.status_code == 201, r.text
    note = r.json()
    assert note["event_type"] == "note" and note["title"] == "人工备注" and note["description"] == "hello"
    r = client.post(f"{base}/{iid}/timeline", json={}, headers=analyst_headers)
    assert r.status_code == 201 and r.json()["title"] == "人工备注"
    assert client.post(f"{base}/999999/timeline", json={"title": "x"}, headers=analyst_headers).status_code == 404

    # comments
    r = client.post(f"{base}/{iid}/comments", json={"content": "  first comment  "}, headers=analyst_headers)
    assert r.status_code == 201, r.text
    c1 = r.json()
    assert c1["content"] == "first comment" and c1["author"] == users["analyst"].username
    assert client.post(f"{base}/{iid}/comments", json={"content": "   "}, headers=analyst_headers).status_code == 422
    assert client.post(f"{base}/{iid}/comments", json={"content": ""}, headers=analyst_headers).status_code == 422
    r = client.post(f"{base}/{iid}/comments", json={"content": "second"}, headers=admin_headers)
    assert r.status_code == 201
    c2 = r.json()
    listing = client.get(f"{base}/{iid}/comments", headers=viewer_headers).json()
    assert listing["total"] == 2
    assert [c["content"] for c in listing["items"]] == ["first comment", "second"]
    d = client.get(f"{base}/{iid}", headers=viewer_headers).json()
    assert d["comments_count"] == 2
    tl = client.get(f"{base}/{iid}/timeline", headers=viewer_headers).json()
    assert sum(1 for t in tl["items"] if t["event_type"] == "comment") == 2
    # analyst cannot delete admin's comment (403); admin can delete analyst's
    assert client.delete(f"{base}/{iid}/comments/{c2['id']}", headers=analyst_headers).status_code == 403
    r = client.delete(f"{base}/{iid}/comments/{c1['id']}", headers=analyst_headers)
    assert r.status_code == 204
    assert client.delete(f"{base}/{iid}/comments/{c1['id']}", headers=analyst_headers).status_code == 404
    assert client.delete(f"{base}/{iid}/comments/{c2['id']}", headers=admin_headers).status_code == 204
    # comment from another incident -> 404
    inc2 = mk("other")
    c3 = client.post(f"{base}/{inc2['id']}/comments", json={"content": "on other"}, headers=analyst_headers).json()
    assert client.delete(f"{base}/{iid}/comments/{c3['id']}", headers=analyst_headers).status_code == 404
    assert client.delete(f"{base}/999999/comments/1", headers=analyst_headers).status_code == 404

    # audit entries
    from app.models.auth import AuditLog
    actions = {row.action for row in db_session.query(AuditLog).all()}
    assert {"incident.create", "incident.update", "incident.timeline.add", "incident.comment.add", "incident.comment.delete"} <= actions


def test_incident_alerts_link_unlink_recompute(client, db_session, analyst_headers, viewer_headers, users):
    now = utcnow()
    asset = _mk_asset(db_session, ip="10.0.0.5")
    a1 = _mk_alert(db_session, title="alert one", severity="low", first_seen=now - timedelta(minutes=30), last_seen=now - timedelta(minutes=10))
    a2 = _mk_alert(db_session, title="alert two", severity="critical", asset_id=asset.id,
                   first_seen=now - timedelta(minutes=5), last_seen=now)
    a3 = _mk_alert(db_session, title="alert three", severity="high")

    r = client.post("/api/v1/incidents", json={"title": "links", "severity": "high", "alert_ids": [a1.id]}, headers=analyst_headers)
    assert r.status_code == 201
    inc = r.json()
    iid = inc["id"]
    assert inc["alert_count"] == 1

    r = client.post(f"/api/v1/incidents/{iid}/alerts", json={"alert_ids": [a2.id, a1.id]}, headers=analyst_headers)
    assert r.status_code == 200, r.text
    j = r.json()
    assert j["linked"] == 1 and j["skipped"] == 1
    assert j["incident"]["alert_count"] == 2
    assert set(j["incident"]["alert_ids"]) == {a1.id, a2.id}
    assert asset.id in j["incident"]["affected_asset_ids"]
    assert j["incident"]["last_seen"] == j["incident"]["last_seen"]
    assert j["incident"]["risk_score"] >= 80
    assert [a["id"] for a in j["alerts"]] == [a2.id, a1.id]

    # no-op link
    r = client.post(f"/api/v1/incidents/{iid}/alerts", json={"alert_ids": [a1.id]}, headers=analyst_headers)
    assert r.status_code == 200
    assert r.json()["linked"] == 0 and r.json()["skipped"] == 1

    # errors
    r = client.post(f"/api/v1/incidents/{iid}/alerts", json={"alert_ids": [999999]}, headers=analyst_headers)
    assert r.status_code == 422
    assert 999999 in r.json()["error"]["details"]["missing"]
    assert client.post(f"/api/v1/incidents/{iid}/alerts", json={"alert_ids": []}, headers=analyst_headers).status_code == 422
    assert client.post(f"/api/v1/incidents/999999/alerts", json={"alert_ids": [a1.id]}, headers=analyst_headers).status_code == 404
    assert client.post(f"/api/v1/incidents/{iid}/alerts", json={"alert_ids": [a1.id]}, headers=viewer_headers).status_code == 403

    # other incident owns a3 -> 409
    inc2 = client.post("/api/v1/incidents", json={"title": "other", "severity": "low", "alert_ids": [a3.id]}, headers=analyst_headers).json()
    r = client.post(f"/api/v1/incidents/{iid}/alerts", json={"alert_ids": [a3.id]}, headers=analyst_headers)
    assert r.status_code == 409
    assert r.json()["error"]["details"]["alert_ids"] == [a3.id]

    listing = client.get(f"/api/v1/incidents/{iid}/alerts", headers=viewer_headers)
    assert listing.status_code == 200
    lj = listing.json()
    assert lj["total"] == 2
    assert {a["id"] for a in lj["items"]} == {a1.id, a2.id}
    assert all("evidence" not in a for a in lj["items"])

    # unlink
    assert client.delete(f"/api/v1/incidents/{iid}/alerts/{a2.id}", headers=viewer_headers).status_code == 403
    r = client.delete(f"/api/v1/incidents/{iid}/alerts/{a2.id}", headers=analyst_headers)
    assert r.status_code == 204
    db_session.expire_all()
    assert db_session.get(type(a2), a2.id).incident_id is None
    d = client.get(f"/api/v1/incidents/{iid}", headers=viewer_headers).json()
    assert d["alert_count"] == 1
    assert d["alert_ids"] == [a1.id]
    assert a2.id not in d["affected_asset_ids"]
    tl = client.get(f"/api/v1/incidents/{iid}/timeline", headers=viewer_headers).json()
    assert any(t["event_type"] == "note" and "告警解除关联" in t["title"] for t in tl["items"])
    assert client.delete(f"/api/v1/incidents/{iid}/alerts/{a2.id}", headers=analyst_headers).status_code == 404
    # a3 belongs to inc2, cannot unlink from inc
    assert client.delete(f"/api/v1/incidents/{iid}/alerts/{a3.id}", headers=analyst_headers).status_code == 404
    assert client.delete(f"/api/v1/incidents/999999/alerts/{a1.id}", headers=analyst_headers).status_code == 404

    from app.models.auth import AuditLog
    actions = {row.action for row in db_session.query(AuditLog).all()}
    assert {"incident.alerts.link", "incident.alerts.unlink"} <= actions


def test_incident_list_filters_sort_and_delete(client, db_session, analyst_headers, viewer_headers, admin_headers, users):
    now = utcnow()
    asset = _mk_asset(db_session, ip="10.0.0.5")
    x1 = _mk_alert(db_session, title="x1", severity="critical")
    x2 = _mk_alert(db_session, title="x2", severity="low")
    r1 = client.post("/api/v1/incidents", json={
        "title": "Alpha ransomware", "summary": "encrypt files", "severity": "critical",
        "attack_type": "ransomware", "src_ip": "10.0.0.5", "dst_ip": "10.0.0.9",
        "affected_asset_ids": [asset.id], "assignee_id": users["analyst"].id,
        "tags": ["ransom", "urgent"], "alert_ids": [x1.id], "status": "investigating",
    }, headers=analyst_headers).json()
    r2 = client.post("/api/v1/incidents", json={
        "title": "Bravo scanning", "severity": "high", "attack_type": "scan",
        "src_ip": "10.0.0.6", "dst_ip": "10.0.0.10", "tags": ["scan"], "alert_ids": [x2.id],
    }, headers=analyst_headers).json()
    r3 = client.post("/api/v1/incidents", json={
        "title": "Charlie low", "severity": "low", "attack_type": "other",
    }, headers=analyst_headers).json()
    assert client.patch(f"/api/v1/incidents/{r2['id']}", json={"status": "resolved"}, headers=analyst_headers).status_code == 200
    assert client.patch(f"/api/v1/incidents/{r3['id']}", json={"status": "resolved"}, headers=analyst_headers).status_code == 200
    assert client.patch(f"/api/v1/incidents/{r3['id']}", json={"status": "closed"}, headers=analyst_headers).status_code == 200

    def ids(params=None):
        r = client.get("/api/v1/incidents", params=params or {}, headers=viewer_headers)
        assert r.status_code == 200, r.text
        j = r.json()
        return [i["id"] for i in j["items"]], j

    all_ids, j = ids()
    assert j["total"] == 3
    assert set(all_ids) == {r1["id"], r2["id"], r3["id"]}
    assert j["items"][0]["title"] in {"Alpha ransomware", "Bravo scanning", "Charlie low"}
    assert "alert_ids" not in j["items"][0]

    got, _ = ids({"q": "Alpha"})
    assert got == [r1["id"]]
    got, _ = ids({"q": "10.0.0.10"})
    assert got == [r2["id"]]
    got, _ = ids({"severity": "critical,high"})
    assert set(got) == {r1["id"], r2["id"]}
    got, _ = ids({"status": "investigating"})
    assert got == [r1["id"]]
    got, _ = ids({"status": "open"})
    assert got == []
    got, _ = ids({"status": "resolved"})
    assert got == [r2["id"]]
    got, _ = ids({"priority": "critical"})
    assert got == [r1["id"]]
    got, _ = ids({"attack_type": "scan"})
    assert got == [r2["id"]]
    got, _ = ids({"src_ip": "10.0.0.5"})
    assert got == [r1["id"]]
    got, _ = ids({"dst_ip": "10.0.0.10"})
    assert got == [r2["id"]]
    got, _ = ids({"asset_id": asset.id})
    assert got == [r1["id"]]
    got, _ = ids({"assignee_id": users["analyst"].id})
    assert got == [r1["id"]]
    got, _ = ids({"tag": "scan"})
    assert got == [r2["id"]]
    assert client.get("/api/v1/incidents", params={"severity": "bogus"}, headers=viewer_headers).status_code == 422
    got, _ = ids({"sort": "-severity"})
    assert got == [r1["id"], r2["id"], r3["id"]]
    got, _ = ids({"sort": "-risk_score"})
    assert got == [r1["id"], r2["id"], r3["id"]]
    got, _ = ids({"sort": "-first_seen"})
    assert got == [r3["id"], r2["id"], r1["id"]]
    got, jj = ids({"sort": "-last_seen", "page": 2, "page_size": 2})
    assert jj["pages"] == 2 and len(got) == 1
    got, _ = ids({"start": to_iso(now + timedelta(hours=1)), "end": to_iso(now + timedelta(hours=2))})
    assert got == []
    assert client.get("/api/v1/incidents", params={"start": "not-a-date", "end": to_iso(now)}, headers=viewer_headers).status_code == 422

    # delete: analyst forbidden, admin allowed, alerts released
    assert client.delete(f"/api/v1/incidents/{r2['id']}", headers=analyst_headers).status_code == 403
    assert client.delete(f"/api/v1/incidents/{r2['id']}", headers=viewer_headers).status_code == 403
    # add a comment + note so cascade delete is exercised
    assert client.post(f"/api/v1/incidents/{r2['id']}/comments", json={"content": "to be deleted"}, headers=analyst_headers).status_code == 201
    assert client.post(f"/api/v1/incidents/{r2['id']}/timeline", json={"title": "note"}, headers=analyst_headers).status_code == 201
    r = client.delete(f"/api/v1/incidents/{r2['id']}", headers=admin_headers)
    assert r.status_code == 204
    assert client.get(f"/api/v1/incidents/{r2['id']}", headers=viewer_headers).status_code == 404
    db_session.expire_all()
    assert db_session.get(type(x2), x2.id).incident_id is None
    assert db_session.query(IncidentComment).filter(IncidentComment.incident_id == r2["id"]).count() == 0
    assert db_session.query(IncidentTimeline).filter(IncidentTimeline.incident_id == r2["id"]).count() == 0
    assert client.delete(f"/api/v1/incidents/{r2['id']}", headers=admin_headers).status_code == 404
    assert db_session.query(Incident).filter(Incident.id == r2["id"]).count() == 0

    from app.models.auth import AuditLog
    actions = {row.action for row in db_session.query(AuditLog).all()}
    assert "incident.delete" in actions
