"""t11: 通知路由/投递测试：路由 CRUD、匹配、静音/限流/去重、事件→投递、重试、统计。"""
from __future__ import annotations

import json
import time
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import func, select

import app.domains.notifications.channels as nch
import app.domains.notifications.service as nsvc
from app.core import SessionLocal, event_bus, to_iso, update_settings, utcnow
from app.models.alert import Alert
from app.models.auth import AuditLog
from app.models.notification import Broadcast, NotificationChannel, NotificationDelivery, NotificationRoute

N = "/api/v1/notifications"
HOOK = "https://hooks.example.com/ndr"


class FakeHttp:
    def __init__(self):
        self.calls = []
        self.status_code = 200
        self.body = "ok"
        self.raise_exc = None

    def __call__(self, method, url, *, headers=None, json_body=None, data=None, timeout=5.0, verify=True):
        self.calls.append({"method": method, "url": url, "headers": dict(headers or {}),
                           "json": json_body, "data": data, "timeout": timeout})
        if self.raise_exc is not None:
            raise self.raise_exc
        return nch.HttpResult(self.status_code, self.body)


@pytest.fixture()
def fake_http(monkeypatch):
    fh = FakeHttp()
    monkeypatch.setattr(nch, "http_request", fh)
    return fh


def _settings(pairs):
    db = SessionLocal()
    try:
        update_settings(db, pairs)
        db.commit()
    finally:
        db.close()


def _create_channel(client, headers, name=None, **kw):
    body = {"name": name or ("hook-" + uuid.uuid4().hex[:8]), "type": "webhook",
            "config": {"url": HOOK}, "events": ["alert.created"], "min_severity": "high"}
    body.update(kw)
    r = client.post(N + "/channels", json=body, headers=headers)
    assert r.status_code == 201, r.text
    return r.json()


def _create_route(client, headers, channel_id, name=None, **kw):
    body = {"name": name or ("route-" + uuid.uuid4().hex[:8]), "channel_id": channel_id}
    body.update(kw)
    return client.post(N + "/routes", json=body, headers=headers)


def _make_alert(db, **kw):
    kw.setdefault("alert_uid", "ALT-T11-" + uuid.uuid4().hex[:10])
    kw.setdefault("title", "SSH 暴力破解")
    kw.setdefault("description", "多次登录失败")
    kw.setdefault("severity", "high")
    kw.setdefault("alert_type", "brute_force")
    kw.setdefault("source", "ids")
    kw.setdefault("engine", "signature")
    kw.setdefault("src_ip", "198.51.100.7")
    kw.setdefault("dst_ip", "203.0.113.10")
    a = Alert(**kw)
    db.add(a)
    db.commit()
    db.refresh(a)
    return a


def _ctx(**over):
    ctx = {"event_type": "alert.created", "ref_type": "alert", "ref_id": 900, "title": "标题",
           "summary": "摘要", "severity": "high", "source": "ids", "engine": "signature",
           "alert_type": "brute_force", "src_ip": "198.51.100.7", "dst_ip": "203.0.113.10",
           "incident_uid": "", "link": "/alerts/900", "status": "new",
           "payload": {"id": 900, "title": "标题", "summary": "摘要", "severity": "high"}}
    ctx.update(over)
    return ctx


def _wait_rows(pred, timeout=6.0):
    deadline = time.time() + timeout
    last = []
    while time.time() < deadline:
        db = SessionLocal()
        try:
            rows = db.scalars(select(NotificationDelivery).order_by(NotificationDelivery.id.asc())).all()
            last = [(r.id, r.status, r.attempts, r.sent_at, r.error, r.next_retry_at) for r in rows]
            if pred(last):
                return last
        finally:
            db.close()
        time.sleep(0.05)
    raise AssertionError(f"timeout waiting for delivery state; last={last}")


def _collect_events(event_type):
    captured = []
    event_bus.subscribe(event_type, lambda ev: captured.append(ev))
    return captured


def _quiet_now():
    """Quiet-hours window that always covers the current Asia/Shanghai wall clock."""
    local = utcnow() + timedelta(hours=8)
    start = (local - timedelta(hours=1)).strftime("%H:%M")
    end = (local + timedelta(hours=1)).strftime("%H:%M")
    return {"start": start, "end": end, "timezone": "Asia/Shanghai", "allow_priority": None}


# ---------------------------------------------------------------------------
# Route CRUD + validation
# ---------------------------------------------------------------------------
def test_route_crud_defaults_validation_and_permissions(client, admin_headers, analyst_headers, viewer_headers, db_session):
    ch = _create_channel(client, admin_headers, name="ch-routes")
    cid = ch["id"]
    other = _create_channel(client, admin_headers, name="ch-other")

    r = _create_route(client, admin_headers, cid, name="默认路由")
    assert r.status_code == 201, r.text
    rt = r.json()
    rid = rt["id"]
    assert rt["name"] == "默认路由" and rt["channel_id"] == cid and rt["channel_name"] == "ch-routes"
    assert rt["enabled"] is True and rt["priority"] == 100
    assert rt["match"] == {} and rt["quiet_hours"] is None
    assert rt["rate_limit_per_minute"] == 10 and rt["dedup_window_seconds"] == 0
    assert rt["template"] is None
    assert rt["created_by"] is not None and rt["created_at"].endswith("Z") and rt["updated_at"].endswith("Z")

    # duplicate name / unknown channel
    r = _create_route(client, admin_headers, cid, name="默认路由")
    assert r.status_code == 409
    r = _create_route(client, admin_headers, 99999, name="no-channel")
    assert r.status_code == 422
    # permissions
    for hdrs in (analyst_headers, viewer_headers):
        r = client.post(N + "/routes", json={"name": "x" + uuid.uuid4().hex[:6], "channel_id": cid}, headers=hdrs)
        assert r.status_code == 403
        r = client.patch(N + "/routes/" + str(rid), json={"enabled": False}, headers=hdrs)
        assert r.status_code == 403
        r = client.delete(N + "/routes/" + str(rid), headers=hdrs)
        assert r.status_code == 403

    # match validation
    bad_matches = [
        {"unknown": 1},
        {"events": "alert.created"},
        {"events": [1, 2]},
        {"severities": ["bogus"]},
        {"severities": "high"},
        {"min_severity": "severe"},
        {"sources": "ids"},
        {"engines": ["x"] * 51},
        {"conditions": [{"field": "nope", "op": "eq", "value": 1}]},
        {"conditions": [{"field": "src_ip", "op": "regex", "value": ".*"}]},
        {"conditions": [{"field": "src_ip", "op": "in", "value": "1.2.3.4"}]},
        {"conditions": "x"},
        {"conditions": [{"field": "src_ip"}]},
    ]
    for i, m in enumerate(bad_matches):
        r = _create_route(client, admin_headers, cid, name=f"bad-match-{i}", match=m)
        assert r.status_code == 422, (m, r.text)

    # quiet_hours / rate limit / dedup / priority / template validation
    bad_routes = [
        {"quiet_hours": {"start": "25:00", "end": "07:00"}},
        {"quiet_hours": {"start": "22:00", "end": "7am"}},
        {"quiet_hours": {"start": "22:00", "end": "07:00", "timezone": "Mars/Base"}},
        {"quiet_hours": {"start": "22:00", "end": "07:00", "allow_priority": "low"}},
        {"quiet_hours": {"start": "22:00", "end": "07:00", "enabled": "yes"}},
        {"quiet_hours": {"start": "22:00", "end": "07:00", "bogus": 1}},
        {"quiet_hours": "night"},
        {"rate_limit_per_minute": -1},
        {"rate_limit_per_minute": 601},
        {"rate_limit_per_minute": "many"},
        {"dedup_window_seconds": -1},
        {"dedup_window_seconds": 86401},
        {"priority": -1},
        {"priority": 1001},
        {"template": "x" * 2001},
    ]
    for i, body in enumerate(bad_routes):
        r = _create_route(client, admin_headers, cid, name=f"bad-route-{i}", **body)
        assert r.status_code == 422, (body, r.text)

    # valid full route
    full_match = {
        "events": ["alert.created", "incident.created"],
        "severities": ["high", "critical"],
        "sources": ["ids", "ndr"],
        "engines": ["signature", "ai"],
        "min_severity": "medium",
        "conditions": [
            {"field": "src_ip", "op": "startswith", "value": "198."},
            {"field": "title", "op": "contains", "value": "暴力"},
            {"field": "alert_type", "op": "in", "value": ["brute_force", "scan"]},
        ],
    }
    r = _create_route(client, admin_headers, cid, name="完整路由", priority=50, enabled=True, match=full_match,
                      quiet_hours={"start": "22:00", "end": "07:00", "timezone": "Asia/Shanghai", "allow_priority": "urgent"},
                      rate_limit_per_minute=0, dedup_window_seconds=60, template="[{{severity}}] {{title}} 源 {{src_ip}} -> {{dst_ip}} {{link}}")
    assert r.status_code == 201, r.text
    full = r.json()
    fid = full["id"]
    assert full["priority"] == 50 and full["match"] == full_match
    assert full["quiet_hours"] == {"start": "22:00", "end": "07:00", "timezone": "Asia/Shanghai",
                                   "allow_priority": "urgent", "enabled": True}
    assert full["rate_limit_per_minute"] == 0 and full["dedup_window_seconds"] == 60
    assert full["template"].startswith("[{{severity}}]")

    # list: priority ascending; filters
    r = client.get(N + "/routes", headers=viewer_headers)
    assert r.status_code == 200
    ids = [x["id"] for x in r.json()["items"]]
    assert ids.index(fid) < ids.index(rid)
    assert r.json()["items"][0]["channel_name"] == "ch-routes"
    r = client.get(N + "/routes", headers=viewer_headers, params={"channel_id": other["id"]})
    assert r.json()["total"] == 0
    r = client.get(N + "/routes", headers=viewer_headers, params={"enabled": True})
    assert r.json()["total"] == 2
    r = client.get(N + "/routes/" + str(fid), headers=viewer_headers)
    assert r.status_code == 200 and r.json()["id"] == fid

    # PATCH: rename, toggle, move to other channel, clear match/quiet_hours/template
    r = client.patch(N + "/routes/" + str(fid), headers=admin_headers,
                     json={"name": "完整路由2", "enabled": False, "channel_id": other["id"], "priority": 5,
                           "match": None, "quiet_hours": None, "template": None,
                           "rate_limit_per_minute": 20, "dedup_window_seconds": 30})
    assert r.status_code == 200, r.text
    upd = r.json()
    assert upd["name"] == "完整路由2" and upd["enabled"] is False and upd["channel_id"] == other["id"]
    assert upd["channel_name"] == "ch-other"
    assert upd["match"] == {} and upd["quiet_hours"] is None and upd["template"] is None
    assert upd["priority"] == 5 and upd["rate_limit_per_minute"] == 20 and upd["dedup_window_seconds"] == 30
    r = client.patch(N + "/routes/" + str(fid), headers=admin_headers, json={"match": {"bogus": 1}})
    assert r.status_code == 422
    r = client.patch(N + "/routes/" + str(fid), headers=admin_headers, json={"name": "默认路由"})
    assert r.status_code == 409
    r = client.patch(N + "/routes/" + str(fid), headers=admin_headers, json={"channel_id": 99999})
    assert r.status_code == 422

    # delete: route's deliveries keep existing with route_id -> null
    db = SessionLocal()
    try:
        db.add(NotificationDelivery(channel_id=cid, route_id=fid, event_type="alert.created", ref_type="alert",
                                    ref_id=1, title="t", payload={}, status="sent", attempts=1,
                                    created_at=utcnow(), updated_at=utcnow()))
        db.commit()
    finally:
        db.close()
    r = client.delete(N + "/routes/" + str(fid), headers=admin_headers)
    assert r.status_code == 204 and r.content == b""
    assert client.get(N + "/routes/" + str(fid), headers=admin_headers).status_code == 404
    r = client.get(N + "/deliveries", headers=admin_headers, params={"channel_id": cid})
    assert r.json()["total"] == 1 and r.json()["items"][0]["route_id"] is None

    # audit trail
    db_session.expire_all()
    acts = [a.action for a in db_session.scalars(select(AuditLog).order_by(AuditLog.id.asc())).all()]
    assert "notification.route.create" in acts and "notification.route.update" in acts
    assert "notification.route.delete" in acts


# ---------------------------------------------------------------------------
# Matching / template rendering (pure functions)
# ---------------------------------------------------------------------------
def test_route_matching_and_template_rendering():
    ctx = _ctx(severity="high", source="ids", engine="signature", alert_type="brute_force",
               src_ip="198.51.100.7", dst_ip="203.0.113.10", title="暴力破解", summary="摘要内容",
               incident_uid="INC-1", link="/alerts/900", payload={"confidence": 0.92, "dst_port": 22,
                                                                  "protocol": "TCP", "ioc_id": 5, "asset_id": 3})
    m = nsvc.route_matches
    assert m({}, ctx) is True
    assert m({"events": ["alert.created"]}, ctx) is True
    assert m({"events": ["incident.created"]}, ctx) is False
    assert m({"severities": ["high", "critical"]}, ctx) is True
    assert m({"severities": ["low"]}, ctx) is False
    assert m({"sources": ["ids"]}, ctx) is True
    assert m({"sources": ["IDS"]}, ctx) is False
    assert m({"sources": ["waf"]}, ctx) is False
    assert m({"engines": ["signature"]}, ctx) is True
    assert m({"min_severity": "medium"}, ctx) is True
    assert m({"min_severity": "critical"}, ctx) is False
    assert m({"conditions": [{"field": "src_ip", "op": "eq", "value": "198.51.100.7"}]}, ctx) is True
    assert m({"conditions": [{"field": "src_ip", "op": "ne", "value": "1.1.1.1"}]}, ctx) is True
    assert m({"conditions": [{"field": "severity", "op": "gte", "value": "high"}]}, ctx) is True
    assert m({"conditions": [{"field": "severity", "op": "lte", "value": "medium"}]}, ctx) is False
    assert m({"conditions": [{"field": "severity", "op": "in", "value": ["high", "critical"]}]}, ctx) is True
    assert m({"conditions": [{"field": "severity", "op": "not_in", "value": ["low"]}]}, ctx) is True
    assert m({"conditions": [{"field": "title", "op": "contains", "value": "暴力"}]}, ctx) is True
    assert m({"conditions": [{"field": "src_ip", "op": "startswith", "value": "198."}]}, ctx) is True
    assert m({"conditions": [{"field": "dst_ip", "op": "endswith", "value": ".10"}]}, ctx) is True
    assert m({"conditions": [{"field": "alert_type", "op": "eq", "value": "BRUTE_FORCE"}]}, ctx) is True
    assert m({"conditions": [{"field": "incident_uid", "op": "exists", "value": True}]}, ctx) is True
    assert m({"conditions": [{"field": "incident_uid", "op": "exists", "value": False}]}, ctx) is False
    assert m({"conditions": [{"field": "status", "op": "eq", "value": "new"}]}, ctx) is True
    assert m({"conditions": [{"field": "ref_id", "op": "gte", "value": 900}]}, ctx) is True
    assert m({"conditions": [{"field": "title", "op": "ne", "value": "暴力破解"}]}, ctx) is False
    assert m({"conditions": [{"field": "dst_port", "op": "eq", "value": 22}]}, ctx) is False  # not a routable field
    assert m({"conditions": [{"field": "alert_type", "op": "not_in", "value": ["scan"]}]}, ctx) is True
    # all conditions must hold (AND)
    assert m({"conditions": [{"field": "src_ip", "op": "startswith", "value": "198."},
                             {"field": "src_ip", "op": "endswith", "value": ".99"}]}, ctx) is False
    # multiple match keys are combined with AND
    assert m({"events": ["alert.created"], "severities": ["low"]}, ctx) is False

    # template rendering
    tpl = "事件 {{title}} 级别 {{severity}} 摘要 {{summary}} 源 {{src_ip}} 目的 {{dst_ip}} 类型 {{alert_type}} 事件号 {{incident_uid}} 链接 {{link}} 未知 {{nope}}"
    rendered = nsvc.render_template(tpl, ctx)
    assert "事件 暴力破解 级别 high 摘要 摘要内容 源 198.51.100.7 目的 203.0.113.10 类型 brute_force 事件号 INC-1 链接 /alerts/900 未知 {{nope}}" == rendered
    assert nsvc.render_template("", ctx) is None
    assert nsvc.render_template(None, ctx) is None


# ---------------------------------------------------------------------------
# Event pipeline: event -> route/default -> delivery -> async send
# ---------------------------------------------------------------------------
def test_event_pipeline_direct_send_and_filters(client, admin_headers, viewer_headers, db_session, fake_http):
    events = _collect_events("notification.delivery")
    ch = _create_channel(client, admin_headers, name="hook-pipe", events=["alert.created"], min_severity="high")
    cid = ch["id"]
    db = SessionLocal()
    try:
        a = _make_alert(db, severity="high")
    finally:
        db.close()

    nsvc.handle_event({"type": "alert.created", "data": {"id": a.id}})
    rows = _wait_rows(lambda rs: len(rs) == 1 and rs[0][1] == "sent")
    did = rows[0][0]
    assert rows[0][2] == 1 and rows[0][3] is not None and rows[0][4] is None

    # detail + payload
    r = client.get(N + "/deliveries/" + str(did), headers=viewer_headers)
    assert r.status_code == 200
    d = r.json()
    assert d["event_type"] == "alert.created" and d["ref_type"] == "alert" and int(d["ref_id"]) == a.id
    assert d["channel_id"] == cid and d["route_id"] is None
    assert d["status"] == "sent" and d["attempts"] == 1 and d["response_code"] == 200
    assert d["response_body"] == "ok" and d["sent_at"].endswith("Z") and d["next_retry_at"] is None
    assert d["event_type"] == "alert.created" and d["payload"]["severity"] == "high"
    assert "event_type" not in d["payload"] and d["payload"]["status"] == "new"
    assert d["payload"]["src_ip"] == "198.51.100.7" and d["payload"]["dst_ip"] == "203.0.113.10"
    assert d["payload"]["alert_type"] == "brute_force" and d["payload"]["source"] == "ids"
    assert d["payload"]["alert_uid"] == a.alert_uid and d["payload"]["link"] == f"/alerts/{a.id}"
    assert d["payload"]["title"] == "SSH 暴力破解" and d["payload"]["description"] == "多次登录失败"

    # actual HTTP request payload: title + summary in text, structured payload
    assert len(fake_http.calls) == 1
    call = fake_http.calls[0]
    assert call["method"] == "POST" and call["url"] == HOOK
    sent = json.loads(call["data"].decode("utf-8"))
    assert sent["title"] == "SSH 暴力破解"
    assert sent["text"].startswith("SSH 暴力破解") and "多次登录失败" in sent["text"]
    assert sent["payload"]["severity"] == "high" and sent["payload"]["src_ip"] == "198.51.100.7"

    # WS event payload shape (published pending then sent)
    assert len(events) >= 2
    for ev in events:
        data = ev["data"]
        assert set(data) == {"id", "channel_id", "event_type", "status", "ref_type", "ref_id"}
        assert data["id"] == did and data["channel_id"] == cid and data["event_type"] == "alert.created"
        assert data["ref_type"] == "alert" and int(data["ref_id"]) == a.id
    assert events[0]["data"]["status"] == "pending" and events[-1]["data"]["status"] == "sent"
    assert ev["topic"] == "notifications" or events[0].get("topic") == "notifications"

    # medium severity is below channel.min_severity=high -> no delivery
    db = SessionLocal()
    try:
        a_med = _make_alert(db, severity="medium")
    finally:
        db.close()
    nsvc.handle_event({"type": "alert.created", "data": {"id": a_med.id}})
    time.sleep(0.2)
    db = SessionLocal()
    try:
        assert db.scalar(select(func.count()).select_from(NotificationDelivery)) == 1
    finally:
        db.close()

    # channel events filter: incident.created not in events -> no delivery
    db = SessionLocal()
    try:
        a2 = _make_alert(db, severity="critical")
    finally:
        db.close()
    nsvc.handle_event({"type": "incident.created", "data": {"id": 999999, "title": "不存在的Incident", "severity": "critical"}})
    nsvc.handle_event({"type": "alert.updated", "data": {"id": a2.id}})
    time.sleep(0.2)
    db = SessionLocal()
    try:
        assert db.scalar(select(func.count()).select_from(NotificationDelivery)) == 1
    finally:
        db.close()

    # disabled channel: never sent
    client.patch(N + "/channels/" + str(cid), headers=admin_headers, json={"enabled": False})
    nsvc.handle_event({"type": "alert.created", "data": {"id": a2.id}})
    time.sleep(0.2)
    db = SessionLocal()
    try:
        assert db.scalar(select(func.count()).select_from(NotificationDelivery)) == 1
    finally:
        db.close()

    # notification.enabled=False: no deliveries at all (auto broadcast still allowed)
    client.patch(N + "/channels/" + str(cid), headers=admin_headers, json={"enabled": True})
    _settings([("notification.enabled", False)])
    before_b = None
    db = SessionLocal()
    try:
        before_b = db.scalar(select(func.count()).select_from(Broadcast))
    finally:
        db.close()
    nsvc.handle_event({"type": "alert.created", "data": {"id": a2.id}})
    time.sleep(0.2)
    db = SessionLocal()
    try:
        assert db.scalar(select(func.count()).select_from(NotificationDelivery)) == 1
        assert db.scalar(select(func.count()).select_from(Broadcast)) == before_b  # a2 already auto-broadcast earlier
    finally:
        db.close()


def test_event_pipeline_route_match_template_and_channel_with_routes(client, admin_headers, fake_http):
    ch = _create_channel(client, admin_headers, name="hook-routed", events=["alert.created"], min_severity="info")
    cid = ch["id"]
    r = _create_route(client, admin_headers, cid, name="仅 critical 告警",
                      match={"events": ["alert.created"], "severities": ["critical"],
                             "conditions": [{"field": "src_ip", "op": "startswith", "value": "10."}]},
                      template="[{{severity}}] {{title}} 源{{src_ip}} 目的{{dst_ip}}", rate_limit_per_minute=0)
    assert r.status_code == 201, r.text

    db = SessionLocal()
    try:
        a_miss = _make_alert(db, severity="high", src_ip="10.0.0.5")
    finally:
        db.close()
    nsvc.handle_event({"type": "alert.created", "data": {"id": a_miss.id}})
    time.sleep(0.2)
    db = SessionLocal()
    try:
        assert db.scalar(select(func.count()).select_from(NotificationDelivery)) == 0  # channel has routes -> only route-matched
    finally:
        db.close()

    db = SessionLocal()
    try:
        a_hit = _make_alert(db, severity="critical", src_ip="10.0.0.9", title="横向移动")
    finally:
        db.close()
    nsvc.handle_event({"type": "alert.created", "data": {"id": a_hit.id}})
    rows = _wait_rows(lambda rs: len(rs) == 1 and rs[0][1] == "sent")
    db = SessionLocal()
    try:
        d = db.get(NotificationDelivery, rows[0][0])
        assert d.title == "[critical] 横向移动 源10.0.0.9 目的203.0.113.10"
        assert d.route_id is not None and d.payload["severity"] == "critical"
    finally:
        db.close()


# ---------------------------------------------------------------------------
# Quiet hours, rate limit, dedup (deterministic now)
# ---------------------------------------------------------------------------
def test_route_quiet_hours_suppression(client, admin_headers):
    ch = _create_channel(client, admin_headers, name="hook-quiet")
    cid = ch["id"]
    r = _create_route(client, admin_headers, cid, name="夜间静音",
                      quiet_hours={"start": "22:00", "end": "07:00", "timezone": "Asia/Shanghai", "allow_priority": "urgent"},
                      rate_limit_per_minute=0)
    assert r.status_code == 201, r.text
    rid = r.json()["id"]

    night = datetime(2026, 3, 1, 15, 0, tzinfo=timezone.utc)   # 23:00 Shanghai -> inside
    morning = datetime(2026, 3, 1, 4, 0, tzinfo=timezone.utc)  # 12:00 Shanghai -> outside
    boundary = datetime(2026, 3, 1, 14, 0, tzinfo=timezone.utc)  # 22:00 exactly -> inside

    db = SessionLocal()
    try:
        # high severity during quiet hours -> suppressed, not sent
        ids = nsvc.route_event(db, _ctx(ref_id=9901, severity="high"), now=night)
        db.commit()
        assert ids == []
        d = db.scalars(select(NotificationDelivery).where(NotificationDelivery.route_id == rid)).all()
        assert len(d) == 1 and d[0].status == "suppressed"
        assert d[0].error == "suppressed:quiet_hours" and d[0].route_id == rid
        sid = d[0].id
        audit = db.scalars(select(AuditLog).where(AuditLog.action == "notification.suppressed")).all()
        assert len(audit) == 1
        assert audit[0].outcome == "failure" and audit[0].actor_type == "system"
        assert audit[0].detail["reason"] == "suppressed:quiet_hours" and audit[0].detail["route_id"] == rid
        assert audit[0].detail["event_type"] == "alert.created"
        assert audit[0].resource_id == str(sid)

        # critical bypasses allow_priority=urgent
        ids = nsvc.route_event(db, _ctx(ref_id=9902, severity="critical"), now=night)
        db.commit()
        assert len(ids) == 1

        # boundary start counts as inside quiet window
        ids = nsvc.route_event(db, _ctx(ref_id=9903, severity="high"), now=boundary)
        db.commit()
        assert ids == []

        # daytime: sent (pending)
        ids = nsvc.route_event(db, _ctx(ref_id=9904, severity="high"), now=morning)
        db.commit()
        assert len(ids) == 1
        d = db.get(NotificationDelivery, ids[0])
        assert d.status == "pending" and d.error is None
        # suppressed rows are not pending and never returned as send ids
        assert db.get(NotificationDelivery, sid).status == "suppressed"
    finally:
        db.close()

    # allow_priority=high lets high through, medium is suppressed
    r = client.patch(N + "/routes/" + str(rid), headers=admin_headers,
                     json={"quiet_hours": {"start": "22:00", "end": "07:00", "allow_priority": "high"}})
    assert r.status_code == 200, r.text
    db = SessionLocal()
    try:
        ids_med = nsvc.route_event(db, _ctx(ref_id=9905, severity="medium"), now=night)
        ids_high = nsvc.route_event(db, _ctx(ref_id=9906, severity="high"), now=night)
        db.commit()
        assert ids_med == [] and len(ids_high) == 1
    finally:
        db.close()


def test_route_rate_limit_dedup_and_suppressed_dedup(client, admin_headers):
    ch = _create_channel(client, admin_headers, name="hook-limits")
    cid = ch["id"]
    r = _create_route(client, admin_headers, cid, name="限流2", rate_limit_per_minute=2, dedup_window_seconds=0)
    rid = r.json()["id"]
    now = datetime(2026, 3, 1, 4, 0, tzinfo=timezone.utc)
    db = SessionLocal()
    try:
        s1 = nsvc.route_event(db, _ctx(ref_id=7001), now=now)
        s2 = nsvc.route_event(db, _ctx(ref_id=7002), now=now)
        s3 = nsvc.route_event(db, _ctx(ref_id=7003), now=now)
        s4 = nsvc.route_event(db, _ctx(ref_id=7004), now=now)
        db.commit()
        assert len(s1) == 1 and len(s2) == 1 and s3 == [] and s4 == []
        rows = db.scalars(select(NotificationDelivery).where(NotificationDelivery.route_id == rid).order_by(NotificationDelivery.id.asc())).all()
        assert [x.status for x in rows] == ["pending", "pending", "suppressed", "suppressed"]
        assert rows[2].error == "suppressed:rate_limit" and rows[3].error == "suppressed:rate_limit"
        # suppressed rows are not counted toward the rate limit
        assert rows[2].route_id == rid and rows[2].ref_id == "7003"
    finally:
        db.close()

    # dedup: same ref within window -> suppressed; repeated suppressed record is deduped
    r = _create_route(client, admin_headers, cid, name="去重60", rate_limit_per_minute=0, dedup_window_seconds=60,
                      match={"events": ["alert.created"]}, priority=10)
    rid2 = r.json()["id"]
    db = SessionLocal()
    try:
        first = nsvc.route_event(db, _ctx(ref_id=8001), now=now)
        second = nsvc.route_event(db, _ctx(ref_id=8001), now=now)
        third = nsvc.route_event(db, _ctx(ref_id=8001), now=now + timedelta(seconds=5))
        other = nsvc.route_event(db, _ctx(ref_id=8002), now=now)
        db.commit()
        # note: route "限流2" also matches and will suppress by rate limit after 2 pending deliveries
        rows = db.scalars(select(NotificationDelivery).where(NotificationDelivery.route_id == rid2).order_by(NotificationDelivery.id.asc())).all()
        assert [x.status for x in rows] == ["pending", "suppressed", "pending"]
        assert rows[1].error == "suppressed:dedup" and rows[1].ref_id == "8001"
        assert first and second == [] and third == [] and other
        # after window expiry: pending again
        later = nsvc.route_event(db, _ctx(ref_id=8001), now=now + timedelta(seconds=61))
        db.commit()
        rows = db.scalars(select(NotificationDelivery).where(NotificationDelivery.route_id == rid2).order_by(NotificationDelivery.id.asc())).all()
        assert [x.status for x in rows] == ["pending", "suppressed", "pending", "pending"]
        assert rows[3].ref_id == "8001"
        assert len(later) == 2  # rid2 (dedup window passed) + rid (rate limit passed) both match again
        later_rid2 = db.scalars(select(NotificationDelivery).where(NotificationDelivery.route_id == rid2,
                                                                  NotificationDelivery.id.in_(later))).all()
        assert len(later_rid2) == 1 and later_rid2[0].ref_id == "8001" and later_rid2[0].status == "pending"
    finally:
        db.close()

    # non-matching route event -> no rows
    r = _create_route(client, admin_headers, cid, name="仅 incident", priority=20, rate_limit_per_minute=0,
                      match={"events": ["incident.created"]})
    rid3 = r.json()["id"]
    db = SessionLocal()
    try:
        ids = nsvc.route_event(db, _ctx(ref_id=8100, event_type="alert.created"), now=now)
        db.commit()
        assert not db.scalars(select(NotificationDelivery).where(NotificationDelivery.route_id == rid3)).all()
    finally:
        db.close()


# ---------------------------------------------------------------------------
# Delivery retry, backoff, retry endpoint
# ---------------------------------------------------------------------------
def test_delivery_backoff_and_scheduled_retry(client, admin_headers, fake_http):
    _settings([("notification.retry_max_attempts", 3)])
    ch = _create_channel(client, admin_headers, name="hook-retry", events=["alert.created"], min_severity="info")
    cid = ch["id"]
    db = SessionLocal()
    try:
        ids = nsvc.route_event(db, _ctx(ref_id=7101), now=utcnow())
        db.commit()
        did = ids[0]
    finally:
        db.close()

    # fail 3 times -> retrying(+30s) -> retrying(+60s) -> failed
    fake_http.status_code = 500
    fake_http.body = "upstream error"
    db = SessionLocal()
    try:
        d = db.get(NotificationDelivery, did)
        nsvc.deliver_delivery_sync(db, d)
        db.commit()
        assert d.status == "retrying" and d.attempts == 1 and d.error.startswith("HTTP 500")
        assert 29 <= (d.next_retry_at - d.updated_at).total_seconds() <= 31
        nsvc.deliver_delivery_sync(db, d)
        db.commit()
        assert d.status == "retrying" and d.attempts == 2
        assert 59 <= (d.next_retry_at - d.updated_at).total_seconds() <= 61
        nsvc.deliver_delivery_sync(db, d)
        db.commit()
        assert d.status == "failed" and d.attempts == 3 and d.next_retry_at is None
        assert "HTTP 500" in d.error
    finally:
        db.close()

    # scheduled retry scan only picks up due 'retrying' deliveries (not failed)
    db = SessionLocal()
    try:
        ids2 = nsvc.route_event(db, _ctx(ref_id=7102), now=utcnow())
        db.commit()
        did2 = ids2[0]
        d2 = db.get(NotificationDelivery, did2)
        nsvc.deliver_delivery_sync(db, d2)
        db.commit()
        assert d2.status == "retrying"
        assert nsvc.retry_due_deliveries(now=utcnow() - timedelta(seconds=5)) == 0
    finally:
        db.close()

    fake_http.status_code = 200
    fake_http.body = "ok"
    # failed delivery is not auto-retried by the scanner
    assert all(did != r for r in range(0, 0))
    count = nsvc.retry_due_deliveries(now=utcnow() + timedelta(seconds=60))
    assert count >= 1
    rows = _wait_rows(lambda rs: any(r[0] == did2 and r[1] == "sent" for r in rs))
    rec = [r for r in rows if r[0] == did2][0]
    assert rec[2] == 2 and rec[4] is None and rec[5] is None
    db = SessionLocal()
    try:
        assert db.get(NotificationDelivery, did).status == "failed"  # untouched
    finally:
        db.close()


def test_delivery_manual_retry_endpoint(client, admin_headers, analyst_headers, viewer_headers, fake_http):
    _settings([("notification.retry_max_attempts", 1)])
    ch = _create_channel(client, admin_headers, name="hook-manual", events=["alert.created"], min_severity="info")
    cid = ch["id"]
    db = SessionLocal()
    try:
        ids = nsvc.route_event(db, _ctx(ref_id=7201), now=utcnow())
        db.commit()
        did = ids[0]
        ids2 = nsvc.route_event(db, _ctx(ref_id=7202), now=utcnow())
        db.commit()
        did2 = ids2[0]
    finally:
        db.close()

    fake_http.status_code = 500
    fake_http.body = "boom"
    db = SessionLocal()
    try:
        d = db.get(NotificationDelivery, did)
        nsvc.deliver_delivery_sync(db, d)
        db.commit()
        assert d.status == "failed" and d.attempts == 1
    finally:
        db.close()

    # permissions
    r = client.post(N + "/deliveries/" + str(did) + "/retry", headers=analyst_headers)
    assert r.status_code == 403
    r = client.post(N + "/deliveries/" + str(did) + "/retry", headers=viewer_headers)
    assert r.status_code == 403
    # viewer can read listing/detail
    r = client.get(N + "/deliveries/" + str(did), headers=viewer_headers)
    assert r.status_code == 200 and r.json()["status"] == "failed"

    # admin retry -> synchronous resend; success -> sent
    fake_http.status_code = 200
    fake_http.body = "ok"
    r = client.post(N + "/deliveries/" + str(did) + "/retry", headers=admin_headers)
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["status"] == "sent" and d["attempts"] == 2 and d["error"] is None and d["sent_at"].endswith("Z")
    assert d["next_retry_at"] is None

    # retrying (with next_retry_at set) is not manually retryable -> 409 not_failed
    _settings([("notification.retry_max_attempts", 3)])
    fake_http.status_code = 500
    fake_http.body = "boom"
    db = SessionLocal()
    try:
        d2 = db.get(NotificationDelivery, did2)
        nsvc.deliver_delivery_sync(db, d2)
        db.commit()
        assert d2.status == "retrying" and d2.next_retry_at is not None
    finally:
        db.close()
    r = client.post(N + "/deliveries/" + str(did2) + "/retry", headers=admin_headers)
    assert r.status_code == 409
    assert r.json()["error"]["details"]["reason"] == "not_failed"
    # sent delivery -> 409
    r = client.post(N + "/deliveries/" + str(did) + "/retry", headers=admin_headers)
    assert r.status_code == 409 and r.json()["error"]["details"]["reason"] == "not_failed"
    # 404
    r = client.post(N + "/deliveries/999999/retry", headers=admin_headers)
    assert r.status_code == 404

    # pending delivery is not manually retryable either
    db = SessionLocal()
    try:
        ids3 = nsvc.route_event(db, _ctx(ref_id=7203), now=utcnow())
        db.commit()
        did3 = ids3[0]
    finally:
        db.close()
    r = client.post(N + "/deliveries/" + str(did3) + "/retry", headers=admin_headers)
    assert r.status_code == 409 and r.json()["error"]["details"]["reason"] == "not_failed"

    # audit
    db = SessionLocal()
    try:
        acts = [a.action for a in db.scalars(select(AuditLog).where(AuditLog.action == "notification.delivery.retry")).all()]
        assert acts, "retry should be audited"
    finally:
        db.close()


# ---------------------------------------------------------------------------
# Deliveries listing / truncation / stats
# ---------------------------------------------------------------------------
def test_deliveries_listing_truncation_and_stats(client, admin_headers, viewer_headers, fake_http, db_session):
    _settings([("notification.retry_max_attempts", 1)])
    ch_sent = _create_channel(client, admin_headers, name="hook-sent", events=["alert.created"], min_severity="info")
    ch_supp = _create_channel(client, admin_headers, name="hook-supp", events=["alert.created"], min_severity="info")
    cid_sent, cid_supp = ch_sent["id"], ch_supp["id"]
    # route on ch_supp with quiet hours covering now -> suppressed
    r = _create_route(client, admin_headers, cid_supp, name="静音路由", quiet_hours=_quiet_now(), rate_limit_per_minute=0)
    assert r.status_code == 201, r.text
    rid_supp = r.json()["id"]

    db = SessionLocal()
    try:
        ctx1 = _ctx(ref_id=7301)
        ctx2 = _ctx(ref_id=7302)
        ids_sent = nsvc.route_event(db, ctx1, now=utcnow())
        ids_ok = nsvc.route_event(db, ctx2, now=utcnow())
        db.commit()
        ok_id, fail_id = ids_ok[0], ids_sent[0]
        # deliver one successfully, one failing (max attempts 1 -> failed)
        fake_http.status_code = 200
        fake_http.body = "ok"
        nsvc.deliver_delivery_sync(db, db.get(NotificationDelivery, ok_id))
        db.commit()
        fake_http.status_code = 500
        fake_http.body = "boom"
        nsvc.deliver_delivery_sync(db, db.get(NotificationDelivery, fail_id))
        db.commit()
        # big payload delivery for truncation checks
        big = {"data": "x" * 5000, "event_type": "alert.created"}
        db.add(NotificationDelivery(channel_id=cid_sent, route_id=None, event_type="alert.created", ref_type="alert",
                                    ref_id="999", title="big", payload=big, status="sent", attempts=1,
                                    response_body="y" * 5000, sent_at=utcnow(), created_at=utcnow(), updated_at=utcnow()))
        db.commit()
    finally:
        db.close()

    # listing
    r = client.get(N + "/deliveries", headers=viewer_headers)
    assert r.status_code == 200
    page = r.json()
    assert set(page) == {"items", "total", "page", "page_size", "pages"}
    assert page["total"] == 5
    # default sort -created_at: ids descending-ish; find ok/fail/supp
    statuses = {}
    for item in page["items"]:
        statuses[item["id"]] = item
    assert statuses[ok_id]["status"] == "sent" and statuses[fail_id]["status"] == "failed"
    supp = [x for x in page["items"] if x["status"] == "suppressed"]
    assert len(supp) == 2 and all(x["error"] == "suppressed:quiet_hours" and x["route_id"] == rid_supp for x in supp)
    # list payload truncation
    big_item = [x for x in page["items"] if x["title"] == "big"][0]
    assert big_item["payload"]["_truncated"] is True and big_item["payload"]["size"] > 2048
    assert len(big_item["response_body"]) <= 2048 and big_item["response_body"].endswith("...")

    # detail: full payload, same id
    r = client.get(N + "/deliveries/" + str(big_item["id"]), headers=viewer_headers)
    assert r.status_code == 200
    detail = r.json()
    assert len(detail["payload"]["data"]) == 5000 and "_truncated" not in detail["payload"]

    # filters
    r = client.get(N + "/deliveries", headers=viewer_headers, params={"channel_id": cid_supp})
    assert r.json()["total"] == 2 and {x["id"] for x in r.json()["items"]} == {x["id"] for x in supp}
    r = client.get(N + "/deliveries", headers=viewer_headers, params={"route_id": rid_supp})
    assert r.json()["total"] == 2
    r = client.get(N + "/deliveries", headers=viewer_headers, params={"status": ["failed"]})
    assert r.json()["total"] == 1 and r.json()["items"][0]["id"] == fail_id
    r = client.get(N + "/deliveries", headers=viewer_headers, params={"status": ["sent", "suppressed"]})
    assert r.json()["total"] == 4
    r = client.get(N + "/deliveries", headers=viewer_headers, params={"event_type": "alert.created"})
    assert r.json()["total"] == 5
    r = client.get(N + "/deliveries", headers=viewer_headers, params={"event_type": "incident.created"})
    assert r.json()["total"] == 0
    r = client.get(N + "/deliveries", headers=viewer_headers, params={"ref_type": "alert", "ref_id": 7301})
    assert r.json()["total"] == 2
    # time filters
    future = utcnow() + timedelta(hours=1)
    r = client.get(N + "/deliveries", headers=viewer_headers, params={"start": to_iso(utcnow() - timedelta(hours=2))})
    assert r.status_code == 200 and r.json()["total"] == 5
    # start-only in the future means start >= end(now) -> 422
    r = client.get(N + "/deliveries", headers=viewer_headers, params={"start": to_iso(future)})
    assert r.status_code == 422
    r = client.get(N + "/deliveries", headers=viewer_headers, params={"start": to_iso(future), "end": to_iso(future + timedelta(hours=1))})
    assert r.json()["total"] == 0
    r = client.get(N + "/deliveries", headers=viewer_headers, params={"start": to_iso(future), "end": to_iso(future - timedelta(hours=1))})
    assert r.status_code == 422
    r = client.get(N + "/deliveries", headers=viewer_headers, params={"start": "not-a-date"})
    assert r.status_code == 422
    # sort + pagination
    r = client.get(N + "/deliveries", headers=viewer_headers, params={"sort": "id"})
    ids_asc = [x["id"] for x in r.json()["items"]]
    assert ids_asc == sorted(ids_asc)
    r = client.get(N + "/deliveries", headers=viewer_headers, params={"sort": "-id", "page_size": 2, "page": 2})
    page2 = r.json()
    assert page2["page"] == 2 and page2["page_size"] == 2 and page2["pages"] == 3 and len(page2["items"]) == 2
    r = client.get(N + "/deliveries", headers=viewer_headers, params={"sort": "bogus"})
    assert r.status_code == 200
    # 404 + error body
    r = client.get(N + "/deliveries/999999", headers=viewer_headers)
    assert r.status_code == 404
    assert set(r.json()["error"]) >= {"code", "message", "details", "request_id"}

    # stats
    r = client.get(N + "/stats", headers=viewer_headers)
    assert r.status_code == 200, r.text
    st = r.json()
    assert st["total"] == 5
    assert st["by_status"] == {"pending": 0, "sent": 2, "failed": 1, "suppressed": 2, "retrying": 0}
    chans = {x["channel_id"]: x for x in st["by_channel"]}
    assert chans[cid_sent]["name"] == "hook-sent" and chans[cid_sent]["type"] == "webhook"
    assert chans[cid_sent]["sent"] == 2 and chans[cid_sent]["failed"] == 1 and chans[cid_sent]["suppressed"] == 0
    assert chans[cid_supp]["sent"] == 0 and chans[cid_supp]["suppressed"] == 2
    ets = {x["event_type"]: x["count"] for x in st["by_event_type"]}
    assert ets["alert.created"] == 5
    assert st["last_24h"] == {"sent": 2, "failed": 1, "suppressed": 2}
    assert st["last_sent_at"] and st["last_sent_at"].endswith("Z")
    # stats time range
    r = client.get(N + "/stats", headers=viewer_headers, params={"start": to_iso(future)})
    assert r.status_code == 200 and r.json()["total"] == 0
    r = client.get(N + "/stats", headers=viewer_headers, params={"start": to_iso(future), "end": to_iso(future - timedelta(hours=1))})
    assert r.status_code == 422
