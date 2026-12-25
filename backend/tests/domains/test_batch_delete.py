"""Batch-delete endpoints across list resources: transaction, RBAC, reference protection and audit."""
from __future__ import annotations

from sqlalchemy import select

from app.core import utcnow
from app.domains.capture import service as capture_service, storage
from app.models.ai import AiInsight, AiReport
from app.models.alert import Alert
from app.models.asset import Asset
from app.models.incident import Incident
from app.models.log import LogEntry, LogSource
from app.models.network import StaticRoute
from app.models.notification import NotificationChannel, NotificationRoute
from app.models.response import FirewallDevice, ResponseAction, ResponsePolicy
from app.models.system import GeoIpRecord
from app.models.traffic import CaptureTask, PcapFile


def _mk_asset(db, ip: str, **kw):
    now = utcnow()
    a = Asset(ip=ip, is_internal=ip.startswith("10."), status="confirmed", first_seen=now, last_seen=now, **kw)
    db.add(a)
    db.commit()
    db.refresh(a)
    return a


def test_assets_batch_delete_rbac_missing_and_audit(client, admin_headers, analyst_headers, viewer_headers, db_session):
    a1 = _mk_asset(db_session, "10.9.0.1", hostname="n1")
    a2 = _mk_asset(db_session, "10.9.0.2", hostname="n2")
    a3 = _mk_asset(db_session, "10.9.0.3", hostname="n3")
    inc = Incident(incident_uid="INC-BD-1", title="batch", severity="high", status="open", affected_asset_ids=[a1.id])
    db_session.add(inc)
    db_session.commit()
    db_session.add(Alert(alert_uid="bd-alert-1", title="ref", severity="high", asset_id=a1.id))
    db_session.commit()
    url = "/api/v1/assets/batch-delete"
    assert client.post(url, headers=viewer_headers, json={"ids": [a1.id]}).status_code == 403
    assert client.post(url, headers=analyst_headers, json={"ids": [a1.id]}).status_code == 403
    assert client.post(url, headers=admin_headers, json={"ids": []}).status_code == 422
    assert client.post(url, headers=admin_headers, json={"ids": [0]}).status_code == 422
    r = client.post(url, headers=admin_headers, json={"ids": [a1.id, a2.id, 999999, a2.id]})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["deleted"] == 2 and set(body["deleted_ids"]) == {a1.id, a2.id} and body["missing_ids"] == [999999]
    a1_id, a2_id, a3_id = a1.id, a2.id, a3.id
    db_session.expire_all()
    remaining = set(db_session.scalars(select(Asset.id)).all())
    assert a1_id not in remaining and a2_id not in remaining and a3_id in remaining
    alert = db_session.scalar(select(Alert).where(Alert.alert_uid == "bd-alert-1"))
    assert alert is not None and alert.asset_id is None
    inc_row = db_session.get(Incident, inc.id)
    assert inc_row is not None and a1_id not in (inc_row.affected_asset_ids or [])
    logs = client.get("/api/v1/audit-logs?action=asset.batch_delete", headers=admin_headers).json()
    assert logs["total"] == 1


def test_reports_and_insights_batch_delete(client, admin_headers, analyst_headers, viewer_headers, db_session):
    now = utcnow()
    r1 = AiReport(report_uid="RPT-BD-1", title="r1", report_type="daily", format="markdown", status="ready")
    r2 = AiReport(report_uid="RPT-BD-2", title="r2", report_type="daily", format="markdown", status="ready")
    r3 = AiReport(report_uid="RPT-BD-3", title="r3", report_type="daily", format="markdown", status="ready")
    i1 = AiInsight(insight_uid="INS-BD-1", kind="summary", ref_type="alert", ref_id="1", verdict="suspicious", confidence=0.5, summary="s1", created_at=now)
    i2 = AiInsight(insight_uid="INS-BD-2", kind="summary", ref_type="alert", ref_id="2", verdict="suspicious", confidence=0.5, summary="s2", created_at=now)
    db_session.add_all([r1, r2, r3, i1, i2])
    db_session.commit()
    assert client.post("/api/v1/ai/reports/batch-delete", headers=viewer_headers, json={"ids": [r1.id]}).status_code == 403
    assert client.post("/api/v1/ai/insights/batch-delete", headers=viewer_headers, json={"ids": [i1.id]}).status_code == 403
    rr = client.post("/api/v1/ai/reports/batch-delete", headers=analyst_headers, json={"ids": [r1.id, r2.id, 99999]})
    assert rr.status_code == 200, rr.text
    b = rr.json()
    assert b["deleted"] == 2 and set(b["deleted_ids"]) == {r1.id, r2.id} and b["missing_ids"] == [99999]
    r1_id, r3_id = r1.id, r3.id
    db_session.expire_all()
    remaining = set(db_session.scalars(select(AiReport.id)).all())
    assert r1_id not in remaining and r3_id in remaining
    ri = client.post("/api/v1/ai/insights/batch-delete", headers=analyst_headers, json={"ids": [i1.id, i2.id]})
    assert ri.status_code == 200 and ri.json()["deleted"] == 2
    i1_id = i1.id
    db_session.expire_all()
    assert i1_id not in set(db_session.scalars(select(AiInsight.id)).all())
    pass


def test_capture_tasks_and_pcaps_batch_delete_with_skip(client, analyst_headers, viewer_headers, db_session, monkeypatch, tmp_path):
    monkeypatch.setattr(capture_service.settings, "data_dir", str(tmp_path))
    t1 = CaptureTask(name="bd-task-1", mode="replay", status="completed")
    t2 = CaptureTask(name="bd-task-2", mode="replay", status="completed")
    busy = CaptureTask(name="bd-task-busy", mode="replay", status="running")
    db_session.add_all([t1, t2, busy])
    db_session.commit()
    assert client.post("/api/v1/capture/tasks/batch-delete", headers=viewer_headers, json={"ids": [t1.id]}).status_code == 403
    r = client.post("/api/v1/capture/tasks/batch-delete", headers=analyst_headers, json={"ids": [t1.id, t2.id, busy.id, 99999]})
    assert r.status_code == 200, r.text
    b = r.json()
    assert b["deleted"] == 2 and set(b["deleted_ids"]) == {t1.id, t2.id}
    assert b["missing_ids"] == [99999] and len(b["skipped"]) == 1 and b["skipped"][0]["id"] == busy.id
    t1_id, busy_id = t1.id, busy.id
    db_session.expire_all()
    remaining = set(db_session.scalars(select(CaptureTask.id)).all())
    assert t1_id not in remaining and busy_id in remaining

    rel1, _, _ = storage.store_pcap_slice(b"bd-pcap-1", label="bd1")
    rel2, _, _ = storage.store_pcap_slice(b"bd-pcap-2", label="bd2")
    p1 = PcapFile(filename="bd1.pcap", storage_path=rel1, size_bytes=10, source="slice")
    p2 = PcapFile(filename="bd2.pcap", storage_path=rel2, size_bytes=10, source="slice")
    db_session.add_all([p1, p2])
    db_session.commit()
    db_session.add(Alert(alert_uid="bd-pcap-ref", title="ref", severity="low", pcap_file_id=p1.id))
    db_session.commit()
    try:
        rp = client.post("/api/v1/capture/pcaps/batch-delete", headers=analyst_headers, json={"ids": [p1.id, p2.id]})
        assert rp.status_code == 200, rp.text
        bp = rp.json()
        assert bp["deleted"] == 1 and bp["deleted_ids"] == [p2.id] and len(bp["skipped"]) == 1 and bp["skipped"][0]["id"] == p1.id
        assert storage.stored_file_exists(rel1) and not storage.stored_file_exists(rel2)
    finally:
        storage.delete_stored_file(rel1)
        storage.delete_stored_file(rel2)


def test_logs_sources_and_notifications_batch_delete(client, admin_headers, analyst_headers, db_session):
    s1 = LogSource(name="bd-src-1", source_type="syslog_udp", format="syslog", enabled=False)
    s2 = LogSource(name="bd-src-2", source_type="syslog_udp", format="syslog", enabled=False)
    s3 = LogSource(name="bd-src-3", source_type="syslog_udp", format="syslog", enabled=False)
    db_session.add_all([s1, s2, s3])
    db_session.commit()
    db_session.add(LogEntry(source_id=s1.id, event_time=utcnow().replace(tzinfo=None), message="x", severity="info"))
    db_session.commit()
    assert client.post("/api/v1/logs/sources/batch-delete", headers=analyst_headers, json={"ids": [s1.id]}).status_code == 403
    r = client.post("/api/v1/logs/sources/batch-delete", headers=admin_headers, json={"ids": [s1.id, s2.id]})
    assert r.status_code == 200, r.text
    assert r.json()["deleted"] == 2 and r.json()["deleted_entries"] == 1
    s1_id, s3_id = s1.id, s3.id
    db_session.expire_all()
    remaining = set(db_session.scalars(select(LogSource.id)).all())
    assert s1_id not in remaining and s3_id in remaining

    ch1 = NotificationChannel(name="bd-ch-1", type="webhook", config={})
    ch2 = NotificationChannel(name="bd-ch-2", type="webhook", config={})
    db_session.add_all([ch1, ch2])
    db_session.commit()
    rt1 = NotificationRoute(name="bd-rt-1", channel_id=ch1.id)
    rt2 = NotificationRoute(name="bd-rt-2", channel_id=ch2.id)
    db_session.add_all([rt1, rt2])
    db_session.commit()
    r = client.post("/api/v1/notifications/channels/batch-delete", headers=admin_headers, json={"ids": [ch1.id]})
    assert r.status_code == 200 and r.json()["deleted"] == 1
    r = client.post("/api/v1/notifications/routes/batch-delete", headers=admin_headers, json={"ids": [rt2.id]})
    assert r.status_code == 200 and r.json()["deleted"] == 1
    ch1_id, rt2_id = ch1.id, rt2.id
    db_session.expire_all()
    assert ch1_id not in set(db_session.scalars(select(NotificationChannel.id)).all())
    assert rt2_id not in set(db_session.scalars(select(NotificationRoute.id)).all())


def test_response_and_network_geoip_batch_delete(client, admin_headers, analyst_headers, db_session):
    dev = FirewallDevice(name="bd-fw", vendor="huawei_usg", adapter_type="rest", mode="simulated")
    db_session.add(dev)
    db_session.commit()
    pol = ResponsePolicy(name="bd-pol", action_type="block_ip", device_id=dev.id, mode="dry_run")
    db_session.add(pol)
    db_session.commit()
    r = client.post("/api/v1/response/firewalls/batch-delete", headers=admin_headers, json={"ids": [dev.id]})
    assert r.status_code == 200 and r.json()["deleted"] == 0 and len(r.json()["skipped"]) == 1
    act = ResponseAction(action_uid="ACT-BD-1", policy_id=pol.id, action_type="block_ip", target_type="ip", target_value="203.0.113.9", status="pending_approval")
    db_session.add(act)
    db_session.commit()
    rp = client.post("/api/v1/response/policies/batch-delete", headers=admin_headers, json={"ids": [pol.id]})
    assert rp.status_code == 200 and rp.json()["deleted"] == 0 and len(rp.json()["skipped"]) == 1
    assert client.post("/api/v1/response/policies/batch-delete", headers=analyst_headers, json={"ids": [pol.id]}).status_code == 403

    route1 = StaticRoute(destination="10.50.0.0", prefix_len=16, gateway="10.50.0.1", interface="eth0", metric=100, enabled=True)
    route2 = StaticRoute(destination="10.51.0.0", prefix_len=16, gateway="10.51.0.1", interface="eth0", metric=100, enabled=True)
    db_session.add_all([route1, route2])
    db_session.commit()
    rn = client.post("/api/v1/network/routes/batch-delete", headers=admin_headers, json={"ids": [route1.id, route2.id]})
    assert rn.status_code == 200 and rn.json()["deleted"] == 2
    route1_id = route1.id
    db_session.expire_all()
    assert route1_id not in set(db_session.scalars(select(StaticRoute.id)).all())

    g1 = GeoIpRecord(cidr="198.51.100.0/24", country_code="US", country_name="United States", source="manual")
    g2 = GeoIpRecord(cidr="203.0.113.0/24", country_code="JP", country_name="Japan", source="manual")
    db_session.add_all([g1, g2])
    db_session.commit()
    rg = client.post("/api/v1/system/geoip/records/batch-delete", headers=admin_headers, json={"ids": [g1.id, 99999]})
    assert rg.status_code == 200, rg.text
    assert rg.json()["deleted"] == 1 and rg.json()["missing_ids"] == [99999]
    g1_id, g2_id = g1.id, g2.id
    db_session.expire_all()
    remaining = set(db_session.scalars(select(GeoIpRecord.id)).all())
    assert g1_id not in remaining and g2_id in remaining


def test_alerts_batch_delete_admin_only_and_incident_detach(client, admin_headers, analyst_headers, db_session):
    inc = Incident(incident_uid="INC-AL-BD", title="inc", severity="high", status="open")
    db_session.add(inc)
    db_session.commit()
    a1 = Alert(alert_uid="bd-alert-a1", title="a1", severity="high", incident_id=inc.id)
    a2 = Alert(alert_uid="bd-alert-a2", title="a2", severity="high")
    db_session.add_all([a1, a2])
    db_session.commit()
    assert client.post("/api/v1/alerts/batch-delete", headers=analyst_headers, json={"ids": [a1.id]}).status_code == 403
    r = client.post("/api/v1/alerts/batch-delete", headers=admin_headers, json={"ids": [a1.id, a2.id, 99999]})
    assert r.status_code == 200, r.text
    b = r.json()
    assert b["deleted"] == 2 and set(b["deleted_ids"]) == {a1.id, a2.id} and b["missing_ids"] == [99999]
    a1_id, a2_id = a1.id, a2.id
    db_session.expire_all()
    remaining = set(db_session.scalars(select(Alert.id)).all())
    assert a1_id not in remaining and a2_id not in remaining


def test_incidents_and_detection_signature_batch_delete(client, admin_headers, analyst_headers, viewer_headers, db_session):
    from app.models.alert import Alert
    from app.models.incident import IncidentTimeline
    from app.models.signature import AppSignature, AvSignature, IdsRule

    inc = Incident(incident_uid="INC-BD-2", title="inc2", severity="high", status="open")
    db_session.add(inc)
    db_session.commit()
    a = Alert(alert_uid="bd-inc-alert", title="a", severity="high", incident_id=inc.id)
    db_session.add(a)
    db_session.add(IncidentTimeline(incident_id=inc.id, event_type="note", title="t", description="d"))
    db_session.commit()
    assert client.post("/api/v1/incidents/batch-delete", headers=analyst_headers, json={"ids": [inc.id]}).status_code == 403
    r = client.post("/api/v1/incidents/batch-delete", headers=admin_headers, json={"ids": [inc.id, 99999]})
    assert r.status_code == 200, r.text
    b = r.json()
    assert b["deleted"] == 1 and b["deleted_ids"] == [inc.id] and b["missing_ids"] == [99999]
    assert b["deleted_entries"] == 1
    inc_id = inc.id
    a_id = a.id
    db_session.expire_all()
    assert db_session.get(Incident, inc_id) is None
    alert = db_session.get(Alert, a_id)
    assert alert is not None and alert.incident_id is None
    assert not db_session.scalars(select(IncidentTimeline.id).where(IncidentTimeline.incident_id == inc_id)).all()

    custom = IdsRule(sid="900001", name="custom rule", pattern="foo", is_builtin=False)
    builtin = IdsRule(sid="900002", name="builtin rule", pattern="bar", is_builtin=True)
    db_session.add_all([custom, builtin])
    db_session.commit()
    assert client.post("/api/v1/detection/ids-rules/batch-delete", headers=viewer_headers, json={"ids": [custom.id]}).status_code == 403
    rd = client.post("/api/v1/detection/ids-rules/batch-delete", headers=analyst_headers, json={"ids": [custom.id, builtin.id, 99999]})
    assert rd.status_code == 200, rd.text
    bd = rd.json()
    assert bd["deleted"] == 1 and bd["deleted_ids"] == [custom.id] and len(bd["skipped"]) == 1 and bd["missing_ids"] == [99999]
    custom_id, builtin_id = custom.id, builtin.id
    db_session.expire_all()
    assert db_session.get(IdsRule, custom_id) is None and db_session.get(IdsRule, builtin_id) is not None

    av = AvSignature(signature_id="AV-900001", name="custom-av", pattern="evil", is_builtin=False)
    av_builtin = AvSignature(signature_id="AV-900002", name="builtin-av", pattern="evil2", is_builtin=True)
    app_sig = AppSignature(app_id="APP-900001", name="custom-app", is_builtin=False)
    app_builtin = AppSignature(app_id="APP-900002", name="builtin-app", is_builtin=True)
    db_session.add_all([av, av_builtin, app_sig, app_builtin])
    db_session.commit()
    ra = client.post("/api/v1/detection/av-signatures/batch-delete", headers=analyst_headers, json={"ids": [av.id, av_builtin.id]})
    assert ra.status_code == 200 and ra.json()["deleted"] == 1 and len(ra.json()["skipped"]) == 1
    rp = client.post("/api/v1/detection/app-signatures/batch-delete", headers=analyst_headers, json={"ids": [app_sig.id, app_builtin.id]})
    assert rp.status_code == 200 and rp.json()["deleted"] == 1 and len(rp.json()["skipped"]) == 1


def test_ai_intel_providers_and_users_batch_delete(client, admin_headers, analyst_headers, viewer_headers, db_session):
    from app.domains.ai import provider_service
    from app.models.ai import AiProvider
    from app.models.auth import User
    from app.models.intel import IocSource, IntelProvider

    p1 = AiProvider(name="bd-ai-1", provider_type="local", enabled=True, is_default=True)
    p2 = AiProvider(name="bd-ai-2", provider_type="local", enabled=False, is_default=False)
    db_session.add_all([p1, p2])
    db_session.commit()
    assert client.post("/api/v1/ai/providers/batch-delete", headers=analyst_headers, json={"ids": [p1.id]}).status_code == 403
    r = client.post("/api/v1/ai/providers/batch-delete", headers=admin_headers, json={"ids": [p1.id, p2.id, 99999]})
    assert r.status_code == 200, r.text
    assert r.json()["deleted"] == 2 and r.json()["missing_ids"] == [99999]
    assert not db_session.scalars(select(AiProvider.id).where(AiProvider.id.in_([p1.id, p2.id]))).all()

    ip1 = IntelProvider(name="bd-intel-1", provider="generic")
    ip2 = IntelProvider(name="bd-intel-2", provider="generic")
    src_custom = IocSource(name="bd-src-custom", kind="custom", url="https://example.test/ioc.txt")
    src_builtin = IocSource(name="bd-src-builtin", kind="builtin", url="https://example.test/builtin.txt")
    db_session.add_all([ip1, ip2, src_custom, src_builtin])
    db_session.commit()
    assert client.post("/api/v1/intel/providers/batch-delete", headers=analyst_headers, json={"ids": [ip1.id]}).status_code == 403
    ri = client.post("/api/v1/intel/providers/batch-delete", headers=admin_headers, json={"ids": [ip1.id, ip2.id]})
    assert ri.status_code == 200 and ri.json()["deleted"] == 2
    rs = client.post("/api/v1/intel/ioc-sources/batch-delete", headers=admin_headers, json={"ids": [src_custom.id, src_builtin.id]})
    assert rs.status_code == 200, rs.text
    assert rs.json()["deleted"] == 1 and len(rs.json()["skipped"]) == 1
    assert db_session.get(IocSource, src_builtin.id) is not None

    now = utcnow()
    me = db_session.scalar(select(User).where(User.username == "t_admin"))
    u1 = User(username="bd-user-1", password_hash="x", role="viewer", is_active=True, created_at=now, updated_at=now)
    u2 = User(username="bd-user-2", password_hash="x", role="analyst", is_active=True, created_at=now, updated_at=now)
    db_session.add_all([u1, u2])
    db_session.commit()
    ru = client.post("/api/v1/users/batch-delete", headers=admin_headers, json={"ids": [u1.id, u2.id, me.id]})
    assert ru.status_code == 200, ru.text
    bu = ru.json()
    assert bu["deleted"] == 2 and len(bu["skipped"]) == 1 and bu["skipped"][0]["reason"] == "self_delete"
    u1_id = u1.id
    db_session.expire_all()
    assert db_session.get(User, u1_id).is_active is False


def test_alerts_export_detail_columns_and_filters(client, viewer_headers, analyst_headers, admin_headers, db_session):
    from app.models.alert import Alert
    from app.models.auth import AuditLog

    a1 = Alert(
        alert_uid="AL-EXPORT-1", title="SQL 注入攻击", description="检测到 union select",
        severity="high", confidence=87.5, status="new", source="ids", engine="ids",
        alert_type="sql_injection", rule_id="42", rule_sid="200001",
        src_ip="198.51.100.10", src_port=51515, dst_ip="203.0.113.20", dst_port=8080,
        protocol="TCP", app_protocol="HTTP", mitre_tactic="initial-access",
        mitre_technique="T1190", kill_chain_phase="initial_access", hit_count=3,
        first_seen=utcnow(), last_seen=utcnow(),
        evidence={"rule_name": "SQL 注入检测", "matched_field": "uri"}, tags=["web", "sqli"],
    )
    a2 = Alert(
        alert_uid="AL-EXPORT-2", title="端口扫描", severity="low", confidence=30.0,
        status="closed", source="anomaly", engine="behavior", alert_type="scan",
        src_ip="198.51.100.11", dst_ip="203.0.113.21", first_seen=utcnow(), last_seen=utcnow(),
    )
    db_session.add_all([a1, a2])
    db_session.commit()
    r = client.get("/api/v1/alerts/export", params={"format": "csv", "severity": "high"}, headers=viewer_headers)
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/csv")
    assert r.headers["x-export-rows"] == "1"
    text = r.content.decode("utf-8-sig")
    header = text.splitlines()[0]
    for col in ("告警编号", "标题", "告警类型", "严重等级", "告警置信度(%)", "触发规则", "源地址", "目的地址", "规则SID", "证据摘要"):
        assert col in header, col
    assert "AL-EXPORT-1" in text and "AL-EXPORT-2" not in text
    assert "SQL 注入检测" in text and "198.51.100.10" in text and "203.0.113.20" in text
    assert "高危" in text and "87.5" in text
    rj = client.get("/api/v1/alerts/export", params={"format": "json"}, headers=viewer_headers)
    assert rj.status_code == 200
    items = rj.json()
    assert len(items) == 2
    row = next(x for x in items if x["alert_uid"] == "AL-EXPORT-1")
    assert row["rule_name"] == "SQL 注入检测" and row["trigger_rule"] == "SQL 注入检测 · SID 200001"
    assert row["severity_label"] == "高危" and row["status_label"] == "新建"
    assert "evidence" in row and row["evidence"]["matched_field"] == "uri"
    logs = client.get("/api/v1/audit-logs?action=alert.export", headers=admin_headers).json()
    assert logs["total"] >= 1
    assert client.get("/api/v1/alerts/export?format=xml", headers=viewer_headers).status_code == 422


def test_alert_list_includes_rule_name_and_alert_stats_default_cache(client, viewer_headers, db_session, monkeypatch):
    from app.domains.incidents import service as incident_service
    from app.models.alert import Alert

    monkeypatch.setenv("NDR_ALERT_STATS_CACHE_TTL", "60")
    incident_service._ALERT_STATS_CACHE.clear()
    db_session.add(Alert(
        alert_uid="AL-RULE-NAME", title="暴力破解", severity="high", confidence=70.0,
        status="new", source="ids", engine="ids", alert_type="brute_force",
        rule_sid="300001", src_ip="198.51.100.50", dst_ip="203.0.113.50",
        first_seen=utcnow(), last_seen=utcnow(), evidence={"rule_name": "SSH 暴力破解检测"},
    ))
    db_session.commit()
    items = client.get("/api/v1/alerts", params={"q": "暴力破解"}, headers=viewer_headers).json()["items"]
    assert items and items[0]["rule_name"] == "SSH 暴力破解检测"
    r1 = client.get("/api/v1/alerts/stats", headers=viewer_headers).json()
    db_session.add(Alert(
        alert_uid="AL-STATS-NEW", title="新告警", severity="critical", confidence=90.0,
        status="new", source="ids", engine="ids", alert_type="malware",
        first_seen=utcnow(), last_seen=utcnow(),
    ))
    db_session.commit()
    r2 = client.get("/api/v1/alerts/stats", headers=viewer_headers).json()
    assert r2["total"] == r1["total"] + 1 and r2["by_severity"]["critical"] == r1["by_severity"]["critical"] + 1
