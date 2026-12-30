"""r18 regression tests: event-queue coalescing, broadcast storm control,
IDS sticky-buffer precision, correlation gate, flow list filtered count,
parallel scope=all search, external direction and AI no-question replies."""
from __future__ import annotations

import json
import threading
import time
import uuid
from datetime import timedelta
from types import SimpleNamespace

import pytest
from sqlalchemy import func, insert, select
from sqlalchemy.exc import OperationalError

import app.domains.notifications.service as nsvc
from app.core import SessionLocal, event_bus, to_iso, update_settings, utcnow
from app.domains.ai import local_engine
from app.domains.capture import analyzer as capture_analyzer
from app.domains.capture import service as capture_service
from app.domains.detection import ids_engine
from app.domains.incidents import rules as rules_mod
from app.domains.incidents import service as incidents_service
from app.domains.notifications import service as _  # noqa: F401
from app.domains.search import service as search
from app.domains.signatures import adapters
from app.models.alert import Alert
from app.models.incident import CorrelationRule, Incident
from app.models.notification import Broadcast
from app.models.traffic import Flow
from app.models.auth import User
from app.core.security import create_access_token


# ---------------------------------------------------------------------------
# 1. Direction classification: public-to-public is external (not "unknown")
# ---------------------------------------------------------------------------


def test_public_to_public_direction_is_external():
    assert capture_analyzer.classify_direction("8.8.8.8", "1.1.1.1") == "external"
    # Allowlisted public documentation IPs exercise the public-to-public branch.
    assert capture_analyzer.classify_direction("45.9.148.1", "185.220.101.1") == "external"
    assert capture_analyzer.classify_direction("10.0.0.1", "10.0.0.2") == "internal"
    assert capture_analyzer.classify_direction("10.0.0.1", "8.8.8.8") == "outbound"
    assert capture_analyzer.classify_direction("8.8.8.8", "10.0.0.1") == "inbound"
    assert capture_analyzer.classify_direction(None, "1.1.1.1") == "unknown"


# ---------------------------------------------------------------------------
# 2. IDS sticky buffers: "agent" in http.user_agent does not match headers
# ---------------------------------------------------------------------------


def _flow_with_http(http: dict) -> SimpleNamespace:
    return SimpleNamespace(
        id=1, flow_key="k", probe_id=None, src_ip="192.0.2.10", src_port=40000,
        dst_ip="192.0.2.20", dst_port=80, protocol="TCP", app_protocol="HTTP",
        direction="external", pcap_file_id=None, src_asset_id=None, dst_asset_id=None,
        asset_id=None, http=http, meta={},
    )


def test_trimmed_et_rule_with_user_agent_buffer_does_not_match_headers():
    line = (
        'alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"ET USER_AGENTS Suspicious User Agent (agent)"; '
        'http.user_agent; content:"agent"; nocase; classtype:trojan-activity; sid:2001891; rev:25;)'
    )
    result, info = adapters._convert_one_suricata_rule(line)
    assert result is not None, info
    rule = SimpleNamespace(**result["rule"])
    assert rule.match.get("buffers") == ["http.user_agent"]
    # Mozilla UA contains "agent" only in the header NAME, not the UA value.
    http_clean = {"request": {"method": "GET", "uri": "/x", "host": "a.example",
                              "headers": {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"}}}
    ctx = ids_engine.build_context(flow=_flow_with_http(http_clean))
    assert ids_engine.scan_rules([rule], ctx) == []
    # Actual agent token in the UA value still fires.
    http_hit = {"request": {"method": "GET", "uri": "/x", "host": "a.example",
                            "headers": {"User-Agent": "python-requests/2.0 agent/1.0"}}}
    ctx2 = ids_engine.build_context(flow=_flow_with_http(http_hit))
    hits = ids_engine.scan_rules([rule], ctx2)
    assert len(hits) == 1 and hits[0].rule.sid == "et2001891"


def test_headers_rule_without_buffers_still_scans_all_http_parts():
    rule = SimpleNamespace(
        sid="r18-plain", name="plain", severity="low", protocol="http",
        pattern_type="contains", pattern="user-agent: evil", match={},
        is_builtin=False, enabled=True, category="test", alert_type="test",
        confidence=50, tags=[], references=[],
    )
    http = {"request": {"method": "GET", "uri": "/x", "host": "a.example",
                        "headers": {"User-Agent": "evil"}}}
    ctx = ids_engine.build_context(flow=_flow_with_http(http))
    assert len(ids_engine.scan_rules([rule], ctx)) == 1


# ---------------------------------------------------------------------------
# 3. Correlation gate: below-threshold alert skips full scan, existing merges
# ---------------------------------------------------------------------------


def _mk_rule(db, *, name=None, min_alerts=2):
    rule = CorrelationRule(
        name=name or ("r18-rule-" + uuid.uuid4().hex[:8]), enabled=True, priority=1,
        conditions={"operator": "and", "items": [{"field": "alert_type", "op": "eq", "value": "r18_probe"}]},
        group_by=["dst_ip"], window_seconds=600, min_alerts=min_alerts, severity="high",
        attack_type="r18", mitre_stages=[], is_builtin=False,
    )
    db.add(rule)
    db.commit()
    db.refresh(rule)
    return rule


def _mk_alert(db, *, dst_ip="10.18.0.5", alert_type="r18_probe"):
    now = utcnow()
    row = Alert(
        alert_uid="AL-R18-" + uuid.uuid4().hex[:12].upper(), title="r18 alert",
        severity="high", status="new", source="ids", engine="ids", alert_type=alert_type,
        src_ip="10.18.0.1", dst_ip=dst_ip, first_seen=now, last_seen=now,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


def test_correlation_gate_skips_when_cluster_below_threshold(clean_db):
    db = SessionLocal()
    try:
        rule = _mk_rule(db)
        alert = _mk_alert(db)
        now = utcnow()
        assert incidents_service._correlation_gate(db, rule, alert, now) is False
        # Second alert in the same group reaches min_alerts=2 -> proceed.
        _mk_alert(db)
        assert incidents_service._correlation_gate(db, rule, alert, now) is True
    finally:
        db.close()


def test_correlation_gate_passes_when_open_incident_exists(clean_db):
    db = SessionLocal()
    try:
        rule = _mk_rule(db)
        alert = _mk_alert(db)
        now = utcnow()
        group_key = rules_mod.compute_group_key(rule, alert)
        db.add(Incident(
            incident_uid="INC-R18-" + uuid.uuid4().hex[:10], title="existing", status="open",
            severity="high", first_seen=now - timedelta(seconds=30), last_seen=now,
            kill_chain_phases=[], mitre_tactics=[], affected_asset_ids=[], tags=[],
            extra={"correlation_rule_id": rule.id, "group_key": group_key},
        ))
        db.commit()
        assert incidents_service._correlation_gate(db, rule, alert, now) is True
    finally:
        db.close()


def test_correlate_rule_still_creates_incident_from_alert_event(clean_db):
    db = SessionLocal()
    try:
        rule = _mk_rule(db)
        a1 = _mk_alert(db)
        a2 = _mk_alert(db)
        now = utcnow()
        incidents_service.handle_alert_event({"type": "alert.created", "data": {"id": a1.id}})
        incidents_service.handle_alert_event({"type": "alert.created", "data": {"id": a2.id}})
        db.expire_all()
        linked = db.scalars(select(Alert).where(Alert.id.in_([a1.id, a2.id]))).all()
        assert all(a.incident_id is not None for a in linked)
        assert linked[0].incident_id == linked[1].incident_id
    finally:
        db.close()


# ---------------------------------------------------------------------------
# 4. Broadcast storm control: per-minute cap + same-title collapse
# ---------------------------------------------------------------------------


def _setting(pairs):
    db = SessionLocal()
    try:
        update_settings(db, pairs)
        db.commit()
    finally:
        db.close()


def _alert(db, *, title="SSH 暴力破解", severity="high", src="198.51.100.7", dst="203.0.113.10"):
    now = utcnow()
    row = Alert(
        alert_uid="AL-R18B-" + uuid.uuid4().hex[:10], title=title, severity=severity,
        status="new", source="ids", engine="ids", alert_type="brute_force",
        src_ip=src, dst_ip=dst, first_seen=now, last_seen=now,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


def test_auto_broadcast_rate_cap_and_same_title_collapse(clean_db):
    _setting([("broadcast.auto_max_per_minute", 3)])
    db = SessionLocal()
    try:
        # Different titles, different IPs -> capped at 3 per minute.
        created = 0
        for i in range(6):
            a = _alert(db, title=f"独立标题 {i}", src=f"198.51.100.{10 + i}")
            b = nsvc.maybe_auto_broadcast(db, "alert.created", {"id": a.id})
            if b is not None:
                created += 1
        assert created == 3
    finally:
        db.close()

    _setting([("broadcast.auto_max_per_minute", 0)])
    db = SessionLocal()
    try:
        # Same title within 60s collapses to one broadcast even with unique IPs.
        a = _alert(db, title="重复标题告警", src="198.51.100.200")
        assert nsvc.maybe_auto_broadcast(db, "alert.created", {"id": a.id}) is not None
        a2 = _alert(db, title="重复标题告警", src="198.51.100.201")
        assert nsvc.maybe_auto_broadcast(db, "alert.created", {"id": a2.id}) is None
    finally:
        db.close()


# ---------------------------------------------------------------------------
# 5. Flow list bounded count honours filters
# ---------------------------------------------------------------------------


def test_flows_list_bounded_count_respects_filters(client, db_session, viewer_headers, monkeypatch):
    from app.domains.capture import router as capture_router
    from app.domains.capture import schemas as capture_schemas

    now = utcnow()
    rows = [
        Flow(
            flow_key=f"r18-f-{i}", src_ip="10.18.1.1", src_port=40000 + i,
            dst_ip="10.18.2.2" if i % 2 == 0 else "10.18.2.3", dst_port=443,
            protocol="TCP", app_protocol="TLS" if i % 2 == 0 else "HTTP",
            direction="internal", start_time=now - timedelta(seconds=i), bytes_total=100,
        )
        for i in range(6)
    ]
    db_session.add_all(rows)
    db_session.commit()
    # 3 TLS + 3 HTTP; cap 4 means the filtered TLS set (3) fits under the cap
    # and must report an exact total, not a lower bound derived from all rows.
    monkeypatch.setattr(capture_router, "_FLOW_LIST_COUNT_CAP", 4)
    params_tls = {
        "app_protocol": "TLS",
        "start": to_iso(now - timedelta(hours=1)),
        "end": to_iso(now + timedelta(seconds=1)),
    }
    r = client.get("/api/v1/capture/flows", params=params_tls, headers=viewer_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert len(body["items"]) == 3
    assert body["total"] == 3, "filtered count must not count unrelated flows"
    assert not body.get("total_is_lower_bound")
    r_all = client.get(
        "/api/v1/capture/flows",
        params={"start": params_tls["start"], "end": params_tls["end"]},
        headers=viewer_headers,
    )
    body_all = r_all.json()
    assert body_all["total"] == 5 and body_all.get("total_is_lower_bound") is True


# ---------------------------------------------------------------------------
# 6. Parallel scope=all search stays correct and degrades per-group
# ---------------------------------------------------------------------------


def test_search_all_parallel_and_sequential_agree(client, db_session, viewer_headers, monkeypatch):
    now = utcnow()
    db_session.add_all([
        Flow(flow_key="r18-p1", src_ip="10.19.0.1", src_port=1000, dst_ip="10.19.0.2", dst_port=80,
             protocol="TCP", app_protocol="HTTP", direction="internal", start_time=now - timedelta(minutes=1),
             bytes_total=50, meta={}),
        Flow(flow_key="r18-p2", src_ip="10.19.0.1", src_port=1001, dst_ip="10.19.0.3", dst_port=443,
             protocol="TCP", app_protocol="TLS", direction="external", start_time=now - timedelta(minutes=2),
             bytes_total=70, meta={}),
    ])
    db_session.commit()
    params = {"scope": "all", "q": "10.19.0", "start": to_iso(now - timedelta(hours=1)), "end": to_iso(now + timedelta(seconds=1)), "per_group": 5}
    monkeypatch.setattr(search, "SEARCH_PARALLEL_ENABLED", True)
    r_par = client.get("/api/v1/search", params=params, headers=viewer_headers)
    assert r_par.status_code == 200, r_par.text
    body_par = r_par.json()
    monkeypatch.setattr(search, "SEARCH_PARALLEL_ENABLED", False)
    r_seq = client.get("/api/v1/search", params=params, headers=viewer_headers)
    body_seq = r_seq.json()
    assert body_par["total"] == body_seq["total"] == 2
    assert body_par["groups"]["flows"]["total"] == body_seq["groups"]["flows"]["total"] == 2
    assert body_par["degraded"] is False and body_seq["degraded"] is False


# ---------------------------------------------------------------------------
# 7. AI local fallback replies never ask the user follow-up questions
# ---------------------------------------------------------------------------


def test_local_chat_reply_does_not_ask_questions():
    text = local_engine.local_chat_reply("请分析一下当前网络风险", None)
    assert "你的问题" not in text
    assert "？" not in text
    assert "已确认事实" in text and "不确定项/缺失字段" in text and "建议下一步核查" in text
    ctx = {"ref_type": "alert", "title": "SSH 暴力破解", "severity": "high", "alert_type": "brute_force",
           "src_ip": "198.51.100.7", "dst_ip": "203.0.113.10"}
    text2 = local_engine.local_chat_reply("该怎么处置", ctx)
    assert "关联上下文摘要" in text2
    assert "？" not in text2


# ---------------------------------------------------------------------------
# 8. ET converter-state migration: old sticky-buffer-less IPS package forces refresh
# ---------------------------------------------------------------------------


def test_et_converter_migration_marks_old_source_due(clean_db):
    from app.domains.signatures import adapters, upgrade_service
    from app.models.signature import SignaturePackage, UpgradeSource

    db = SessionLocal()
    try:
        active = SignaturePackage(
            kind="ips", version="etopen-old", status="active", source="upgrade",
            checksum_sha256="0" * 64, file_path="x", rule_count=1,
            manifest={"rules": [{"sid": "et2001891", "match": {"case_sensitive": True}, "pattern": "agent"}]},
            activated_at=utcnow(),
        )
        db.add(active)
        src = UpgradeSource(
            name="et-r18-" + uuid.uuid4().hex[:6], kind="ips", url=adapters.ET_OPEN_URL,
            enabled=True, auto_update=True, interval_minutes=360, auth_type="none",
            verify_tls=True, last_checked_at=utcnow(), last_status="ok",
        )
        db.add(src)
        db.commit()
        res = upgrade_service.migrate_et_converter_state(db)
        assert res["changed"] is True
        assert src.id in res["forced_sources"]
        db.expire_all()
        due = db.get(UpgradeSource, src.id)
        assert due.last_checked_at is None and due.last_status is None
        # second run is a no-op once the converter version marker is stored
        again = upgrade_service.migrate_et_converter_state(db)
        assert again == {"changed": False, "forced_sources": []}
    finally:
        db.close()


# ---------------------------------------------------------------------------
# 7. v2.0.19: flows list count is a single bounded subquery with ORDER BY kept
#    and degrades to the lower bound instead of failing on count timeout.
# ---------------------------------------------------------------------------


def test_flows_list_count_is_single_ordered_bounded_subquery(client, db_session, viewer_headers, monkeypatch):
    from sqlalchemy.orm import Session
    from app.domains.capture import router as capture_router

    now = utcnow()
    db_session.add_all([
        Flow(flow_key=f"r19-f-{i}", src_ip="10.20.1.1", src_port=41000 + i, dst_ip="10.20.1.2", dst_port=443,
             protocol="TCP", app_protocol="TLS", direction="external",
             start_time=now - timedelta(seconds=i), bytes_total=100)
        for i in range(5)
    ])
    db_session.commit()
    monkeypatch.setattr(capture_router, "_FLOW_LIST_COUNT_CAP", 100)

    statements: list[str] = []
    original_scalar = Session.scalar

    def recording_scalar(self, statement, *args, **kwargs):
        try:
            statements.append(str(statement.compile(dialect=self.get_bind().dialect)))
        except Exception:  # noqa: BLE001
            statements.append(str(statement))
        return original_scalar(self, statement, *args, **kwargs)

    monkeypatch.setattr(Session, "scalar", recording_scalar)
    params = {"start": to_iso(now - timedelta(hours=1)), "end": to_iso(now + timedelta(seconds=5))}
    r = client.get("/api/v1/capture/flows", params=params, headers=viewer_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["total"] == 5
    assert not body.get("total_is_lower_bound")
    count_sql = [s for s in statements if "count(" in s.lower() and "flows" in s.lower()]
    assert len(count_sql) == 1, count_sql
    assert "ORDER BY flows.start_time DESC" in count_sql[0]
    assert "LIMIT" in count_sql[0].upper()


def test_flows_list_count_timeout_degrades_to_lower_bound(client, db_session, viewer_headers, monkeypatch):
    from sqlalchemy.orm import Session
    from app.domains.capture import router as capture_router

    now = utcnow()
    db_session.add(Flow(flow_key="r19-to-1", src_ip="10.20.2.1", src_port=42000, dst_ip="10.20.2.2", dst_port=80,
                        protocol="TCP", app_protocol="HTTP", direction="internal", start_time=now - timedelta(seconds=1)))
    db_session.commit()
    monkeypatch.setattr(capture_router, "_FLOW_LIST_COUNT_CAP", 10)
    original_scalar = Session.scalar

    def failing_count_scalar(self, statement, *args, **kwargs):
        text_sql = str(statement).lower()
        if "count(" in text_sql and "flows" in text_sql:
            raise OperationalError("SELECT count(*)", {}, Exception("canceling statement due to statement timeout"))
        return original_scalar(self, statement, *args, **kwargs)

    monkeypatch.setattr(Session, "scalar", failing_count_scalar)
    params = {"start": to_iso(now - timedelta(hours=1)), "end": to_iso(now + timedelta(seconds=5))}
    r = client.get("/api/v1/capture/flows", params=params, headers=viewer_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert len(body["items"]) == 1
    assert body["total"] == 11
    assert body.get("total_is_lower_bound") is True


# ---------------------------------------------------------------------------
# 8. v2.0.19: stale running upgrade history is recovered
# ---------------------------------------------------------------------------


def test_recover_stale_upgrade_jobs_unblocks_auto_upgrade(clean_db, monkeypatch):
    from app.domains.signatures import upgrade_service
    from app.models.signature import UpgradeHistory, UpgradeSource

    db = SessionLocal()
    try:
        src = UpgradeSource(
            name="et-stale-" + uuid.uuid4().hex[:6], kind="ips", url="https://example.invalid/et.rules.tar.gz",
            enabled=True, auto_update=True, interval_minutes=360, auth_type="none", verify_tls=True,
            last_checked_at=None, last_status=None,
        )
        db.add(src)
        db.flush()
        # A recent running job (5 min) is not stale at the 30 min threshold.
        fresh = UpgradeHistory(
            source_id=src.id, kind="app", action="download", status="running",
            message="升级任务已启动", detail={"auto": True}, triggered_by="system:auto",
            started_at=utcnow() - timedelta(minutes=5), finished_at=None,
        )
        db.add(fresh)
        db.commit()
        assert upgrade_service.recover_stale_upgrade_jobs(db, max_age_seconds=1800) == []
        db.expire_all()
        assert db.get(UpgradeHistory, fresh.id).status == "running"

        # A two-hour-old running job (worker thread lost on restart) is failed.
        hist = UpgradeHistory(
            source_id=src.id, kind="app", action="download", status="running",
            message="升级任务已启动", detail={"auto": True}, triggered_by="system:auto",
            started_at=utcnow() - timedelta(hours=2), finished_at=None,
        )
        db.add(hist)
        db.commit()
        recovered = upgrade_service.recover_stale_upgrade_jobs(db, max_age_seconds=1800)
        assert recovered == [hist.id]
        db.expire_all()
        row = db.get(UpgradeHistory, hist.id)
        assert row.status == "failed" and row.finished_at is not None
        assert (row.detail or {}).get("recovered_stale") is True

        # At startup (max_age=0) any pending/running row is recovered, including
        # the 5-minute row created above that no live thread can own.
        recovered2 = upgrade_service.recover_stale_upgrade_jobs(db, max_age_seconds=0)
        assert recovered2 == [fresh.id]
    finally:
        db.close()


# ---------------------------------------------------------------------------
# 9. v2.0.19: storage guard short-circuits pcap refs when no pcap rows exist
# ---------------------------------------------------------------------------


def test_storage_guard_pcap_refs_short_circuits_without_pcap_rows(clean_db):
    from app.domains.storage_guard import service as guard
    from app.models.traffic import PcapFile

    db = SessionLocal()
    try:
        # No PCAP rows: `_pcap_refs` must short-circuit without scanning alerts.
        assert guard._pcap_refs(db) == (set(), set())
        db.add(PcapFile(filename="x.pcap", storage_path="pcap/x.pcap", size_bytes=1, source="slice",
                        created_at=utcnow() - timedelta(days=1)))
        db.commit()
        assert guard._pcap_refs(db) == (set(), set())
    finally:
        db.close()
