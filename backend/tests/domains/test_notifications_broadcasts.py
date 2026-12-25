"""t11: 播报（broadcasts）测试：CRUD/列表/队列/状态机/抑制/重放/自动播报/静音/过期/审计/WS。"""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta

import pytest
from sqlalchemy import func, select

import app.domains.notifications.service as nsvc
from app.core import SessionLocal, event_bus, to_iso, update_settings, utcnow
from app.models.alert import Alert
from app.models.auth import AuditLog
from app.models.incident import Incident
from app.models.notification import Broadcast, NotificationDelivery
from tests.conftest import wait_until

B = "/api/v1/broadcasts"


def _settings(pairs):
    db = SessionLocal()
    try:
        update_settings(db, pairs)
        db.commit()
    finally:
        db.close()


def _hhmm(delta_minutes):
    local = (utcnow() + timedelta(hours=8)) + timedelta(minutes=delta_minutes)
    return local.strftime("%H:%M")


def _quiet_now(allow="urgent", enabled=True):
    return {"enabled": enabled, "start": _hhmm(-60), "end": _hhmm(60),
            "timezone": "Asia/Shanghai", "allow_priority": allow}


def _post(client, headers, **kw):
    body = {"text": "系统公告：请关注安全事件"}
    body.update(kw)
    return client.post(B, json=body, headers=headers)


def _make(client, headers, **kw):
    r = _post(client, headers, **kw)
    assert r.status_code == 201, r.text
    return r.json()


def _collect(event_type):
    captured = []
    event_bus.subscribe(event_type, lambda ev: captured.append(ev))
    return captured


def _make_alert(db, **kw):
    kw.setdefault("alert_uid", "ALT-BC-" + uuid.uuid4().hex[:10])
    kw.setdefault("title", "SSH 暴力破解")
    kw.setdefault("description", "多次登录失败")
    kw.setdefault("severity", "critical")
    kw.setdefault("alert_type", "brute_force")
    kw.setdefault("source", "ids")
    kw.setdefault("src_ip", "198.51.100.7")
    kw.setdefault("dst_ip", "203.0.113.10")
    a = Alert(**kw)
    db.add(a)
    db.commit()
    db.refresh(a)
    return a


def _make_incident(db, **kw):
    kw.setdefault("incident_uid", "INC-BC-" + uuid.uuid4().hex[:10])
    kw.setdefault("title", "横向移动攻击链")
    kw.setdefault("severity", "high")
    kw.setdefault("src_ip", "198.51.100.9")
    kw.setdefault("dst_ip", "10.0.0.5")
    inc = Incident(**kw)
    db.add(inc)
    db.commit()
    db.refresh(inc)
    return inc


def _all_audit_actions():
    db = SessionLocal()
    try:
        return [x.action for x in db.scalars(select(AuditLog).order_by(AuditLog.id.asc())).all()]
    finally:
        db.close()


def test_broadcast_create_validation_fields_and_permissions(client, admin_headers, analyst_headers, viewer_headers, db_session):
    # analyst creates minimal broadcast
    r = _post(client, analyst_headers, text="  手动播报内容  ")
    assert r.status_code == 201, r.text
    b = r.json()
    bid = b["id"]
    assert b["text"] == "手动播报内容" and b["tts_text"] is None
    assert b["priority"] == "normal" and b["mode"] == "tts" and b["broadcast_type"] == "manual"
    assert b["status"] == "pending" and b["suppressed_reason"] is None
    assert b["source"] == "manual" and b["ref_type"] is None and b["ref_id"] is None
    assert b["broadcast_uid"].startswith("BC-")
    assert b["created_by"] is not None
    assert b["created_at"].endswith("Z") and b["updated_at"].endswith("Z")
    sched = datetime.fromisoformat(b["scheduled_at"].replace("Z", "+00:00"))
    exp = datetime.fromisoformat(b["expires_at"].replace("Z", "+00:00"))
    assert abs((exp - sched).total_seconds() - 600) < 2
    assert b["spoken_at"] is None and b["duration_seconds"] is None and b["template"] is None
    assert set(b) >= {"id", "broadcast_uid", "broadcast_type", "text", "tts_text", "priority", "mode", "status",
                      "suppressed_reason", "ref_type", "ref_id", "template", "source", "duration_seconds",
                      "scheduled_at", "expires_at", "spoken_at", "created_by", "created_at", "updated_at"}

    # viewer: read allowed, writes forbidden
    assert _post(client, viewer_headers, text="x").status_code == 403
    assert client.post(B + f"/{bid}/ack", json={"status": "queued"}, headers=viewer_headers).status_code == 403
    assert client.post(B + f"/{bid}/suppress", headers=viewer_headers).status_code == 403
    assert client.post(B + f"/{bid}/replay", headers=viewer_headers).status_code == 403
    assert client.get(B, headers=viewer_headers).status_code == 200
    assert client.get(B + f"/{bid}", headers=viewer_headers).status_code == 200
    assert client.get(B + "/queue", headers=viewer_headers).status_code == 200

    # full fields + ref validation
    db = SessionLocal()
    try:
        a = _make_alert(db)
        inc = _make_incident(db)
    finally:
        db.close()
    full = _make(client, admin_headers, text="告警播报", tts_text="请立即处置", priority="high", mode="text",
                 broadcast_type="alert", ref_type="alert", ref_id=a.id, template="alert-v1", source="rule")
    assert full["tts_text"] == "请立即处置" and full["priority"] == "high" and full["mode"] == "text"
    assert full["broadcast_type"] == "alert" and full["ref_type"] == "alert" and full["ref_id"] == str(a.id)
    assert full["template"] == "alert-v1" and full["source"] == "rule"
    inc_b = _make(client, admin_headers, text="事件播报", broadcast_type="incident", ref_type="incident", ref_id=str(inc.id))
    assert inc_b["ref_type"] == "incident" and inc_b["ref_id"] == str(inc.id)

    # validation errors
    bad_bodies = [
        {},
        {"text": ""},
        {"text": "   "},
        {"text": "x" * 1001},
        {"text": "ok", "tts_text": "y" * 1001},
        {"text": "ok", "tts_text": 123},
        {"text": "ok", "priority": "extreme"},
        {"text": "ok", "mode": "video"},
        {"text": "ok", "broadcast_type": "bogus"},
        {"text": "ok", "template": "z" * 501},
        {"text": "ok", "source": "s" * 129},
        {"text": "ok", "ref_type": "asset", "ref_id": 1},
        {"text": "ok", "ref_type": "alert"},
        {"text": "ok", "ref_type": "alert", "ref_id": 99999},
        {"text": "ok", "ref_type": "alert", "ref_id": "abc"},
        {"text": "ok", "ref_type": "incident", "ref_id": 99999},
        {"text": "ok", "scheduled_at": "not-a-date"},
        {"text": "ok", "scheduled_at": "2026-01-01T00:00:00"},
        {"text": "ok", "scheduled_at": "2026-01-01"},
        {"text": "ok", "scheduled_at": 12345},
        {"text": "ok", "scheduled_at": to_iso(utcnow() + timedelta(hours=1)), "expires_at": to_iso(utcnow())},
        {"text": "ok", "scheduled_at": to_iso(utcnow()), "expires_at": to_iso(utcnow() + timedelta(hours=25))},
        {"text": "ok", "expires_at": 1234},
    ]
    for body in bad_bodies:
        r = client.post(B, json=body, headers=analyst_headers)
        assert r.status_code == 422, (body, r.text)

    # valid explicit future schedule/expiry
    st = utcnow() + timedelta(hours=1)
    sch = _make(client, analyst_headers, text="定时播报", scheduled_at=to_iso(st),
                expires_at=to_iso(st + timedelta(minutes=30)))
    assert sch["status"] == "pending"
    assert sch["scheduled_at"] == to_iso(st) and sch["expires_at"] == to_iso(st + timedelta(minutes=30))
    # future broadcast is not in the queue yet
    r = client.get(B + "/queue", headers=viewer_headers)
    assert sch["id"] not in {x["id"] for x in r.json()["items"]} and bid in {x["id"] for x in r.json()["items"]}

    # 404s
    r = client.get(B + "/999999", headers=viewer_headers)
    assert r.status_code == 404 and set(r.json()["error"]) >= {"code", "message", "details", "request_id"}
    r = client.post(B + "/999999/ack", json={"status": "queued"}, headers=analyst_headers)
    assert r.status_code == 404

    # audit
    acts = _all_audit_actions()
    assert "broadcast.create" in acts


def test_broadcast_list_filters_q_sort_and_pagination(client, admin_headers, analyst_headers, viewer_headers, db_session):
    db = SessionLocal()
    try:
        a = _make_alert(db)
    finally:
        db.close()
    b1 = _make(client, analyst_headers, text="低优先级系统消息", tts_text="语音低", priority="low", mode="text",
               broadcast_type="system")
    b2 = _make(client, analyst_headers, text="紧急消息", priority="urgent", broadcast_type="system")
    b3 = _make(client, analyst_headers, text="告警关联播报", priority="high", broadcast_type="alert",
               ref_type="alert", ref_id=a.id)
    b4 = _make(client, analyst_headers, text="普通手动播报", priority="normal")
    # one spoken
    client.post(B + f"/{b2['id']}/ack", json={"status": "spoken"}, headers=analyst_headers)

    r = client.get(B, headers=viewer_headers)
    assert r.status_code == 200
    page = r.json()
    assert set(page) == {"items", "total", "page", "page_size", "pages"}
    assert page["total"] == 4
    # default sort -created_at
    assert [x["id"] for x in page["items"]] == [b4["id"], b3["id"], b2["id"], b1["id"]]

    r = client.get(B, headers=viewer_headers, params={"priority": "urgent"})
    assert [x["id"] for x in r.json()["items"]] == [b2["id"]]
    r = client.get(B, headers=viewer_headers, params={"broadcast_type": "system"})
    assert {x["id"] for x in r.json()["items"]} == {b1["id"], b2["id"]}
    r = client.get(B, headers=viewer_headers, params={"mode": "text"})
    assert [x["id"] for x in r.json()["items"]] == [b1["id"]]
    r = client.get(B, headers=viewer_headers, params={"status": ["spoken"]})
    assert [x["id"] for x in r.json()["items"]] == [b2["id"]]
    r = client.get(B, headers=viewer_headers, params={"status": ["pending", "queued"]})
    assert r.json()["total"] == 3
    r = client.get(B, headers=viewer_headers, params={"ref_type": "alert", "ref_id": a.id})
    assert [x["id"] for x in r.json()["items"]] == [b3["id"]]
    r = client.get(B, headers=viewer_headers, params={"ref_type": "incident"})
    assert r.json()["total"] == 0
    # q matches text / tts_text / broadcast_uid
    r = client.get(B, headers=viewer_headers, params={"q": "紧急"})
    assert [x["id"] for x in r.json()["items"]] == [b2["id"]]
    r = client.get(B, headers=viewer_headers, params={"q": "语音低"})
    assert [x["id"] for x in r.json()["items"]] == [b1["id"]]
    r = client.get(B, headers=viewer_headers, params={"q": b3["broadcast_uid"]})
    assert [x["id"] for x in r.json()["items"]] == [b3["id"]]
    # time filters on created_at
    now = utcnow()
    r = client.get(B, headers=viewer_headers, params={"start": to_iso(now - timedelta(hours=1))})
    assert r.status_code == 200 and r.json()["total"] == 4
    r = client.get(B, headers=viewer_headers, params={"end": to_iso(now - timedelta(hours=1))})
    assert r.json()["total"] == 0
    r = client.get(B, headers=viewer_headers, params={"start": to_iso(now + timedelta(hours=1)),
                                                     "end": to_iso(now + timedelta(hours=2))})
    assert r.json()["total"] == 0
    r = client.get(B, headers=viewer_headers, params={"start": "not-a-date"})
    assert r.status_code == 422

    # sort
    r = client.get(B, headers=viewer_headers, params={"sort": "priority"})
    assert [x["id"] for x in r.json()["items"]] == [b2["id"], b3["id"], b4["id"], b1["id"]]
    r = client.get(B, headers=viewer_headers, params={"sort": "-priority"})
    assert [x["id"] for x in r.json()["items"]] == [b1["id"], b4["id"], b3["id"], b2["id"]]
    r = client.get(B, headers=viewer_headers, params={"sort": "id"})
    assert [x["id"] for x in r.json()["items"]] == [b1["id"], b2["id"], b3["id"], b4["id"]]
    # pagination
    r = client.get(B, headers=viewer_headers, params={"sort": "id", "page_size": 2, "page": 2})
    p2 = r.json()
    assert p2["total"] == 4 and p2["pages"] == 2 and p2["page"] == 2 and len(p2["items"]) == 2
    assert [x["id"] for x in p2["items"]] == [b3["id"], b4["id"]]
    r = client.get(B, headers=viewer_headers, params={"page_size": 500})
    assert r.status_code == 422


def test_broadcast_state_machine_ack_suppress_ws_and_audit(client, admin_headers, analyst_headers, viewer_headers):
    created_ev = _collect("broadcast.created")
    updated_ev = _collect("broadcast.updated")
    b1 = _make(client, analyst_headers, text="播报一")
    wait_until(lambda: any(e["data"]["id"] == b1["id"] for e in created_ev))
    ev = [e for e in created_ev if e["data"]["id"] == b1["id"]][0]
    assert set(ev["data"]) == {"id", "broadcast_uid", "text", "tts_text", "priority", "mode", "status", "created_at"}
    assert ev["topic"] == "broadcasts" and ev["data"]["status"] == "pending"
    assert ev["data"]["broadcast_uid"] == b1["broadcast_uid"]

    # pending -> queued
    r = client.post(B + f"/{b1['id']}/ack", json={"status": "queued"}, headers=analyst_headers)
    assert r.status_code == 200 and r.json()["status"] == "queued"
    # queued -> queued is invalid
    r = client.post(B + f"/{b1['id']}/ack", json={"status": "queued"}, headers=analyst_headers)
    assert r.status_code == 409 and r.json()["error"]["details"]["reason"] == "invalid_status_transition"
    # queued -> spoken with duration
    r = client.post(B + f"/{b1['id']}/ack", json={"status": "spoken", "duration_seconds": 7.5}, headers=analyst_headers)
    assert r.status_code == 200, r.text
    sp = r.json()
    assert sp["status"] == "spoken" and sp["spoken_at"].endswith("Z") and sp["duration_seconds"] == 7.5
    # terminal state: no further transitions
    for tgt in ("queued", "spoken", "suppressed"):
        r = client.post(B + f"/{b1['id']}/ack", json={"status": tgt}, headers=analyst_headers)
        assert r.status_code == 409 and r.json()["error"]["details"]["reason"] == "invalid_status_transition"
    r = client.post(B + f"/{b1['id']}/suppress", json={"reason": "x"}, headers=analyst_headers)
    assert r.status_code == 409 and r.json()["error"]["details"]["reason"] == "invalid_status_transition"

    # pending -> spoken directly; invalid duration rejected, no state change
    b2 = _make(client, analyst_headers, text="播报二")
    r = client.post(B + f"/{b2['id']}/ack", json={"status": "spoken", "duration_seconds": -1}, headers=analyst_headers)
    assert r.status_code == 422
    r = client.post(B + f"/{b2['id']}/ack", json={"status": "spoken", "duration_seconds": "long"}, headers=analyst_headers)
    assert r.status_code == 422
    assert client.get(B + f"/{b2['id']}", headers=viewer_headers).json()["status"] == "pending"
    r = client.post(B + f"/{b2['id']}/ack", json={"status": "spoken"}, headers=analyst_headers)
    assert r.status_code == 200 and r.json()["status"] == "spoken" and r.json()["duration_seconds"] is None

    # pending -> suppressed via ack with reason
    b3 = _make(client, analyst_headers, text="播报三")
    r = client.post(B + f"/{b3['id']}/ack", json={"status": "suppressed", "reason": "no_display"}, headers=analyst_headers)
    assert r.status_code == 200 and r.json()["status"] == "suppressed" and r.json()["suppressed_reason"] == "no_display"

    # invalid ack status
    b4 = _make(client, analyst_headers, text="播报四")
    r = client.post(B + f"/{b4['id']}/ack", json={"status": "bogus"}, headers=analyst_headers)
    assert r.status_code == 422
    r = client.post(B + f"/{b4['id']}/ack", json={}, headers=analyst_headers)
    assert r.status_code == 422
    r = client.post(B + f"/{b4['id']}/ack", json={"status": "spoken", "duration_seconds": 100000}, headers=analyst_headers)
    assert r.status_code == 422
    assert client.get(B + f"/{b4['id']}", headers=viewer_headers).json()["status"] == "pending"

    # suppress: queued -> suppressed default reason manual; pending -> suppressed with custom reason
    r = client.post(B + f"/{b4['id']}/ack", json={"status": "queued"}, headers=analyst_headers)
    assert r.status_code == 200
    r = client.post(B + f"/{b4['id']}/suppress", headers=analyst_headers)
    assert r.status_code == 200 and r.json()["status"] == "suppressed" and r.json()["suppressed_reason"] == "manual"
    b5 = _make(client, admin_headers, text="播报五")
    r = client.post(B + f"/{b5['id']}/suppress", json={"reason": "operator"}, headers=admin_headers)
    assert r.status_code == 200 and r.json()["suppressed_reason"] == "operator"
    # already suppressed -> 409
    r = client.post(B + f"/{b5['id']}/suppress", headers=admin_headers)
    assert r.status_code == 409 and r.json()["error"]["details"]["reason"] == "invalid_status_transition"
    # viewer cannot ack/suppress
    assert client.post(B + f"/{b5['id']}/ack", json={"status": "queued"}, headers=viewer_headers).status_code == 403
    assert client.post(B + f"/{b5['id']}/suppress", headers=viewer_headers).status_code == 403

    # 404s
    r = client.post(B + "/999999/suppress", headers=analyst_headers)
    assert r.status_code == 404
    r = client.post(B + "/999999/replay", headers=analyst_headers)
    assert r.status_code == 404
    r = client.post(B + "/999999/ack", json={"status": "queued"}, headers=analyst_headers)
    assert r.status_code == 404

    # WS broadcast.updated for b1: exactly queued then spoken (failed transitions publish nothing)
    wait_until(lambda: len([e for e in updated_ev if e["data"]["id"] == b1["id"]]) >= 2)
    sts = [e["data"]["status"] for e in updated_ev if e["data"]["id"] == b1["id"]]
    assert sts == ["queued", "spoken"]
    for e in updated_ev:
        assert set(e["data"]) == {"id", "broadcast_uid", "text", "tts_text", "priority", "mode", "status", "created_at"}
        assert e["topic"] == "broadcasts"

    # audit
    acts = _all_audit_actions()
    assert acts.count("broadcast.create") == 5
    assert "broadcast.ack" in acts and "broadcast.suppress" in acts


def test_broadcast_replay(client, analyst_headers, admin_headers, viewer_headers):
    created_ev = _collect("broadcast.created")
    db = SessionLocal()
    try:
        a = _make_alert(db)
    finally:
        db.close()
    orig = _make(client, analyst_headers, text="原始播报", tts_text="原始语音", priority="high", mode="tts",
                 broadcast_type="system", template="custom", source="manual", ref_type="alert", ref_id=a.id)
    client.post(B + f"/{orig['id']}/ack", json={"status": "spoken"}, headers=analyst_headers)

    r = client.post(B + f"/{orig['id']}/replay", headers=analyst_headers)
    assert r.status_code == 201, r.text
    rep = r.json()
    assert rep["id"] != orig["id"] and rep["broadcast_uid"] != orig["broadcast_uid"]
    assert rep["status"] == "pending" and rep["source"] == f"replay:{orig['broadcast_uid']}"
    assert rep["text"] == orig["text"] and rep["tts_text"] == orig["tts_text"]
    assert rep["priority"] == "high" and rep["mode"] == "tts" and rep["broadcast_type"] == "system"
    assert rep["template"] == "custom" and rep["ref_type"] == "alert" and rep["ref_id"] == str(a.id)
    assert rep["spoken_at"] is None and rep["suppressed_reason"] is None and rep["duration_seconds"] is None
    assert rep["created_by"] == orig["created_by"]
    # original untouched
    r = client.get(B + f"/{orig['id']}", headers=viewer_headers)
    assert r.json()["status"] == "spoken"
    # ws + queue
    wait_until(lambda: any(e["data"]["id"] == rep["id"] for e in created_ev))
    assert rep["id"] in {x["id"] for x in client.get(B + "/queue", headers=viewer_headers).json()["items"]}

    # replay of a replay chains the source
    r2 = client.post(B + f"/{rep['id']}/replay", headers=analyst_headers)
    assert r2.status_code == 201 and r2.json()["source"] == f"replay:{rep['broadcast_uid']}"
    # viewer forbidden
    assert client.post(B + f"/{orig['id']}/replay", headers=viewer_headers).status_code == 403
    # delayed expiry window is fresh (not expired immediately)
    rep_sched = datetime.fromisoformat(rep["scheduled_at"].replace("Z", "+00:00"))
    rep_exp = datetime.fromisoformat(rep["expires_at"].replace("Z", "+00:00"))
    assert 590 <= (rep_exp - rep_sched).total_seconds() <= 605

    acts = _all_audit_actions()
    assert acts.count("broadcast.replay") == 2 and "broadcast.ack" in acts and "broadcast.create" in acts


def test_broadcast_queue_ordering_and_filtering(client, viewer_headers, analyst_headers, db_session):
    now = utcnow()
    db = SessionLocal()
    try:
        def _row(tag, status, priority, created_delta, scheduled_at="default", expires_at="default"):
            b = Broadcast(
                broadcast_uid="BC-Q-" + tag + "-" + uuid.uuid4().hex[:6], broadcast_type="manual",
                text="queue-" + tag, priority=priority, mode="tts", status=status,
                scheduled_at=(now + timedelta(minutes=created_delta)) if scheduled_at == "default" else scheduled_at,
                expires_at=(now + timedelta(minutes=10)) if expires_at == "default" else expires_at,
                created_at=now + timedelta(minutes=created_delta),
            )
            db.add(b)
            db.flush()
            return b.id
        urgent_old = _row("urgent-old", "pending", "urgent", -10)
        high = _row("high", "pending", "high", -9)
        normal_first = _row("normal-1", "queued", "normal", -8)
        low = _row("low", "pending", "low", -7)
        normal_second = _row("normal-2", "pending", "normal", -6)
        no_expiry = _row("no-expiry", "pending", "urgent", -4, scheduled_at=None, expires_at=None)
        expired = _row("expired", "pending", "urgent", -5, expires_at=now - timedelta(minutes=1))
        future = _row("future", "pending", "urgent", -5, scheduled_at=now + timedelta(minutes=10))
        spoken = _row("spoken", "spoken", "urgent", -5)
        suppressed = _row("suppressed", "suppressed", "urgent", -5)
        db.commit()
    finally:
        db.close()

    r = client.get(B + "/queue", headers=viewer_headers)
    assert r.status_code == 200
    q = r.json()
    assert set(q) == {"items", "total", "server_time"} and q["server_time"].endswith("Z")
    ids = [x["id"] for x in q["items"]]
    assert ids == [urgent_old, no_expiry, high, normal_first, normal_second, low]
    assert q["total"] == 6
    for excluded in (expired, future, spoken, suppressed):
        assert excluded not in ids

    # state changes reflect immediately in the queue
    r = client.post(B + f"/{urgent_old}/ack", json={"status": "queued"}, headers=analyst_headers)
    assert r.status_code == 200
    r = client.get(B + "/queue", headers=viewer_headers)
    ids = [x["id"] for x in r.json()["items"]]
    assert urgent_old in ids and ids.index(urgent_old) < ids.index(high)
    r = client.post(B + f"/{urgent_old}/ack", json={"status": "spoken"}, headers=analyst_headers)
    assert r.status_code == 200
    r = client.post(B + f"/{high}/suppress", headers=analyst_headers)
    assert r.status_code == 200
    r = client.get(B + "/queue", headers=viewer_headers)
    ids = [x["id"] for x in r.json()["items"]]
    assert ids == [no_expiry, normal_first, normal_second, low] and r.json()["total"] == 4
    # fixed path /queue is not swallowed by /{id}
    assert client.get(B + "/queue", headers=viewer_headers).status_code == 200


def test_auto_broadcast_chinese_sanitizes_emoji_and_english_tags(db_session):
    from app.domains.notifications.service import SEVERITY_ZH, sanitize_speech_text

    assert SEVERITY_ZH["critical"] == "严重" and SEVERITY_ZH["high"] == "高危"
    assert sanitize_speech_text("[IDS] 🚨 SSH 暴力破解 🔥") == "SSH 暴力破解"
    assert sanitize_speech_text("【AV】恶意文件 **木马** ✅") == "恶意文件 木马"
    assert sanitize_speech_text("⚠️ 高风险告警 ❗") == "高风险告警"
    db = SessionLocal()
    try:
        alert = _make_alert(db, severity="critical", title="[IDS] 🚨 勒索软件外联 🔥", src_ip="198.51.100.7", dst_ip="203.0.113.10")
        b = nsvc.maybe_auto_broadcast(db, "alert.created", {"id": alert.id})
        assert b is not None
        assert b.text == "发现严重告警：勒索软件外联，来源地址 198.51.100.7，目的地址 203.0.113.10"
        assert b.tts_text == b.text
        assert "critical" not in b.text.lower() and "🚨" not in b.text and "[" not in b.text
        assert b.tts_text and all(ord(ch) < 0x1F000 for ch in b.tts_text)
    finally:
        db.close()


def test_auto_broadcast_on_alert_and_incident_events(client, db_session):
    created_ev = _collect("broadcast.created")
    db = SessionLocal()
    try:
        a_crit = _make_alert(db, severity="critical", title="勒索软件外联")
        a_high = _make_alert(db, severity="high", title="SSH 暴力破解", src_ip="198.51.100.8", dst_ip="203.0.113.11")
        a_med = _make_alert(db, severity="medium", title="可疑扫描")
        a_low = _make_alert(db, severity="low", title="低危告警")
    finally:
        db.close()

    event_bus.emit("alert.created", {"id": a_crit.id})
    db = SessionLocal()
    try:
        rows = db.scalars(select(Broadcast).order_by(Broadcast.id.asc())).all()
        assert len(rows) == 1
        b = rows[0]
        assert b.source == "auto:alert.created" and b.broadcast_type == "alert"
        assert b.priority == "urgent" and b.status == "pending" and b.ref_type == "alert" and b.ref_id == str(a_crit.id)
        assert b.mode == "tts" and b.tts_text == b.text and b.template == "auto" and b.created_by is None
        assert b.text == "发现严重告警：勒索软件外联，来源地址 198.51.100.7，目的地址 203.0.113.10"
        crit_id = b.id
    finally:
        db.close()
    wait_until(lambda: any(e["data"]["id"] == crit_id for e in created_ev))
    ev = [e for e in created_ev if e["data"]["id"] == crit_id][0]
    assert ev["topic"] == "broadcasts" and ev["data"]["priority"] == "urgent" and ev["data"]["status"] == "pending"

    # duplicate within 60s -> deduped
    event_bus.emit("alert.created", {"id": a_crit.id})
    # high -> priority high
    event_bus.emit("alert.created", {"id": a_high.id})
    # medium/low -> nothing
    event_bus.emit("alert.created", {"id": a_med.id})
    event_bus.emit("alert.created", {"id": a_low.id})
    # incidents
    db = SessionLocal()
    try:
        i_high = _make_incident(db, severity="high", title="横向移动")
        i_crit = _make_incident(db, severity="critical", title="数据外泄")
        i_med = _make_incident(db, severity="medium", title="可疑事件")
    finally:
        db.close()
    event_bus.emit("incident.created", {"id": i_high.id})
    event_bus.emit("incident.created", {"id": i_crit.id})
    event_bus.emit("incident.created", {"id": i_med.id})
    event_bus.emit("incident.created", {"id": i_high.id})  # dedup

    db = SessionLocal()
    try:
        rows = db.scalars(select(Broadcast).order_by(Broadcast.id.asc())).all()
        assert len(rows) == 4
        by_ref = {(x.ref_type, x.ref_id): x for x in rows}
        assert set(by_ref) == {("alert", str(a_crit.id)), ("alert", str(a_high.id)), ("incident", str(i_high.id)), ("incident", str(i_crit.id))}
        hb = by_ref[("alert", str(a_high.id))]
        assert hb.source == "auto:alert.created" and hb.broadcast_type == "alert" and hb.priority == "high"
        assert hb.text == "发现高危告警：SSH 暴力破解，来源地址 198.51.100.8，目的地址 203.0.113.11"
        ih = by_ref[("incident", str(i_high.id))]
        assert ih.source == "auto:incident.created" and ih.broadcast_type == "incident" and ih.priority == "high"
        assert ih.text == "发现高危安全事件：横向移动，来源地址 198.51.100.9，目的地址 10.0.0.5"
        ic = by_ref[("incident", str(i_crit.id))]
        assert ic.priority == "urgent" and ic.broadcast_type == "incident"
        assert ic.text == "发现严重安全事件：数据外泄，来源地址 198.51.100.9，目的地址 10.0.0.5"
        assert all(x.created_by is None and x.template == "auto" for x in rows)
    finally:
        db.close()

    # after the 60s window a re-emit creates a new broadcast
    db = SessionLocal()
    try:
        for x in db.scalars(select(Broadcast)).all():
            x.created_at = utcnow() - timedelta(seconds=120)
        db.commit()
    finally:
        db.close()
    event_bus.emit("alert.created", {"id": a_crit.id})
    db = SessionLocal()
    try:
        assert db.scalar(select(func.count()).select_from(Broadcast)) == 5
    finally:
        db.close()

    # audit rows written as system actor for automatic broadcasts
    db = SessionLocal()
    try:
        rows = db.scalars(select(AuditLog).where(AuditLog.action == "broadcast.create").order_by(AuditLog.id.asc())).all()
        assert len(rows) == 5
        assert all(x.actor_type == "system" for x in rows)
    finally:
        db.close()


def test_broadcast_quiet_hours_and_tts_setting(client, analyst_headers, viewer_headers):
    # default: quiet hours disabled -> pending
    b = _make(client, analyst_headers, text="默认不静音")
    assert b["status"] == "pending"

    # enabled quiet hours covering now, only urgent may pass
    _settings([("broadcast.quiet_hours", _quiet_now(allow="urgent", enabled=True))])
    b_n = _make(client, analyst_headers, text="静音时段普通播报", priority="normal")
    assert b_n["status"] == "suppressed" and b_n["suppressed_reason"] == "quiet_hours"
    b_h = _make(client, analyst_headers, text="静音时段高优先级", priority="high")
    assert b_h["status"] == "suppressed" and b_h["suppressed_reason"] == "quiet_hours"
    b_l = _make(client, analyst_headers, text="静音时段低优先级", priority="low")
    assert b_l["status"] == "suppressed"
    b_u = _make(client, analyst_headers, text="静音时段紧急播报", priority="urgent")
    assert b_u["status"] == "pending" and b_u["suppressed_reason"] is None

    # allow high -> high and urgent pass, normal suppressed
    _settings([("broadcast.quiet_hours", _quiet_now(allow="high", enabled=True))])
    assert _make(client, analyst_headers, text="高优先级放行", priority="high")["status"] == "pending"
    assert _make(client, analyst_headers, text="正常仍静音", priority="normal")["status"] == "suppressed"

    # allow_priority null -> everything suppressed
    _settings([("broadcast.quiet_hours", _quiet_now(allow=None, enabled=True))])
    b = _make(client, analyst_headers, text="无放行紧急", priority="urgent")
    assert b["status"] == "suppressed" and b["suppressed_reason"] == "quiet_hours"

    # disabled -> pending even inside the window
    _settings([("broadcast.quiet_hours", _quiet_now(allow=None, enabled=False))])
    assert _make(client, analyst_headers, text="关闭静音", priority="normal")["status"] == "pending"

    # suppressed broadcasts never appear in the queue
    r = client.get(B + "/queue", headers=viewer_headers)
    texts = [x["text"] for x in r.json()["items"]]
    assert "静音时段普通播报" not in texts and "静音时段高优先级" not in texts
    assert "静音时段紧急播报" in texts and "默认不静音" in texts

    # auto broadcasts obey quiet hours too (high suppressed, critical/urgent passes)
    _settings([("broadcast.quiet_hours", _quiet_now(allow="urgent", enabled=True))])
    db = SessionLocal()
    try:
        a_high = _make_alert(db, severity="high", title="静音期高危告警")
        a_crit = _make_alert(db, severity="critical", title="静音期严重告警")
    finally:
        db.close()
    event_bus.emit("alert.created", {"id": a_high.id})
    event_bus.emit("alert.created", {"id": a_crit.id})
    db = SessionLocal()
    try:
        by_ref = {x.ref_id: x for x in db.scalars(select(Broadcast).where(Broadcast.source == "auto:alert.created")).all()}
        assert by_ref[str(a_high.id)].status == "suppressed" and by_ref[str(a_high.id)].suppressed_reason == "quiet_hours"
        assert by_ref[str(a_crit.id)].status == "pending"
    finally:
        db.close()

    # broadcast.tts_enabled=False -> automatic broadcasts use text mode without tts_text
    _settings([("broadcast.quiet_hours", _quiet_now(allow="urgent", enabled=False)),
               ("broadcast.tts_enabled", False)])
    db = SessionLocal()
    try:
        a_text = _make_alert(db, severity="high", title="纯文本播报")
    finally:
        db.close()
    event_bus.emit("alert.created", {"id": a_text.id})
    db = SessionLocal()
    try:
        auto = db.scalars(select(Broadcast).where(Broadcast.ref_type == "alert", Broadcast.ref_id == str(a_text.id))).one()
        assert auto.mode == "text" and auto.tts_text is None and auto.status == "pending"
        assert auto.text == "发现高危告警：纯文本播报，来源地址 198.51.100.7，目的地址 203.0.113.10"
    finally:
        db.close()
    # manual broadcasts keep explicit mode regardless of tts setting
    m = _make(client, analyst_headers, text="手动语音仍可", mode="tts", tts_text="手动语音仍可")
    assert m["mode"] == "tts" and m["tts_text"] == "手动语音仍可"


def test_broadcast_queue_expires_stale_rows_on_read(client, viewer_headers, db_session):
    """A queue read quickly drains overdue pending/queued rows instead of
    leaving thousands of stale rows for the 60s scheduler job to expire."""
    now = utcnow()
    db = SessionLocal()
    stale_ids = []
    try:
        for i in range(3):
            b = Broadcast(
                broadcast_uid=f"BC-STALE-{i}-{uuid.uuid4().hex[:6]}", broadcast_type="manual",
                text=f"stale-{i}", priority="urgent", mode="tts", status="pending",
                scheduled_at=now - timedelta(minutes=10),
                expires_at=now - timedelta(minutes=1),
                created_at=now - timedelta(minutes=10),
            )
            db.add(b)
            db.flush()
            stale_ids.append(b.id)
        fresh = Broadcast(
            broadcast_uid="BC-FRESH-" + uuid.uuid4().hex[:6], broadcast_type="manual",
            text="fresh", priority="normal", mode="tts", status="pending",
            scheduled_at=now, expires_at=now + timedelta(minutes=10), created_at=now,
        )
        db.add(fresh)
        db.flush()
        fresh_id = fresh.id
        db.commit()
    finally:
        db.close()

    r = client.get(B + "/queue", headers=viewer_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    ids = {x["id"] for x in body["items"]}
    assert fresh_id in ids and not (set(stale_ids) & ids)
    db = SessionLocal()
    try:
        for sid in stale_ids:
            assert db.get(Broadcast, sid).status == "expired"
        assert db.get(Broadcast, fresh_id).status == "pending"
    finally:
        db.close()


def test_broadcast_expire_job(client, analyst_headers, viewer_headers, db_session):
    updated_ev = _collect("broadcast.updated")
    now = utcnow()
    db = SessionLocal()
    try:
        def _row(tag, status, expires_at, scheduled_at=None):
            b = Broadcast(
                broadcast_uid="BC-EXP-" + tag + "-" + uuid.uuid4().hex[:6], broadcast_type="manual",
                text="exp-" + tag, priority="normal", mode="tts", status=status,
                scheduled_at=scheduled_at if scheduled_at is not None else now - timedelta(hours=1),
                expires_at=expires_at, created_at=now - timedelta(hours=2),
            )
            db.add(b)
            db.flush()
            return b.id
        p_id = _row("pending", "pending", now - timedelta(seconds=5))
        q_id = _row("queued", "queued", now - timedelta(seconds=5))
        future_id = _row("future", "pending", now + timedelta(minutes=5))
        queued_future_id = _row("queued-future", "queued", now + timedelta(minutes=5))
        spoken_id = _row("spoken", "spoken", now - timedelta(seconds=5))
        supp_id = _row("suppressed", "suppressed", now - timedelta(seconds=5))
        exp_id = _row("already", "expired", now - timedelta(seconds=5))
        db.commit()
    finally:
        db.close()

    n = nsvc.expire_broadcasts(now=now)
    assert n == 2
    db = SessionLocal()
    try:
        assert db.get(Broadcast, p_id).status == "expired"
        assert db.get(Broadcast, q_id).status == "expired"
        assert db.get(Broadcast, future_id).status == "pending"
        assert db.get(Broadcast, queued_future_id).status == "queued"
        assert db.get(Broadcast, spoken_id).status == "spoken"
        assert db.get(Broadcast, supp_id).status == "suppressed"
        assert db.get(Broadcast, exp_id).status == "expired"
    finally:
        db.close()
    wait_until(lambda: {e["data"]["id"] for e in updated_ev} >= {p_id, q_id})
    exp_events = [e for e in updated_ev if e["data"]["id"] in (p_id, q_id)]
    assert all(e["data"]["status"] == "expired" and e["topic"] == "broadcasts" for e in exp_events)
    assert not any(e["data"]["id"] in (future_id, queued_future_id, spoken_id, supp_id) for e in updated_ev)
    # second run is a no-op
    assert nsvc.expire_broadcasts(now=now) == 0

    # queue excludes expired rows
    r = client.get(B + "/queue", headers=viewer_headers)
    ids = {x["id"] for x in r.json()["items"]}
    assert p_id not in ids and q_id not in ids
    assert future_id in ids and queued_future_id in ids
    assert spoken_id not in ids and supp_id not in ids

    # API-created broadcast whose expiry is already in the past -> expired by the job
    past = utcnow() - timedelta(hours=1)
    b = _make(client, analyst_headers, text="已过期播报", scheduled_at=to_iso(past),
              expires_at=to_iso(past + timedelta(minutes=10)))
    assert b["status"] == "pending"
    assert nsvc.expire_broadcasts() >= 1
    r = client.get(B + f"/{b['id']}", headers=analyst_headers)
    assert r.json()["status"] == "expired"
    # expired broadcast cannot be acked or suppressed
    r = client.post(B + f"/{b['id']}/ack", json={"status": "queued"}, headers=analyst_headers)
    assert r.status_code == 409 and r.json()["error"]["details"]["reason"] == "invalid_status_transition"
    r = client.post(B + f"/{b['id']}/suppress", headers=analyst_headers)
    assert r.status_code == 409
    # but can be replayed
    r = client.post(B + f"/{b['id']}/replay", headers=analyst_headers)
    assert r.status_code == 201 and r.json()["status"] == "pending"
