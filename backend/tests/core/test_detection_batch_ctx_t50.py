"""t50: one detached IDS rule snapshot reused across the IDS phases of a batch."""
from __future__ import annotations

import uuid

from sqlalchemy import select, update

from app.core import SessionLocal, utcnow
from app.core.settings_service import get_setting
from app.domains.detection import orchestrator
from app.domains.detection import service as detection_service
from app.models.alert import Alert
from app.models.signature import IdsRule
from app.models.system import SystemSetting
from app.models.traffic import DnsRecord, Flow, TlsSession


def _set_engines(db, **changes):
    cfg = dict(get_setting(db, "detection.engines", {}))
    row = db.scalar(select(SystemSetting).where(SystemSetting.key == "detection.engines"))
    assert row is not None
    row.value = {**cfg, **changes}
    db.commit()


def _setup_rules(db):
    db.execute(update(IdsRule).values(enabled=False))
    for sid, protocol, pattern in (
        ("T50HTTP0001", "http", "T50HTTPMARK"),
        ("T50DNS0001", "dns", "t50dns.example"),
        ("T50TLS0001", "tls", "t50-tls.example"),
    ):
        db.add(IdsRule(
            sid=sid, name="t50 " + protocol, description="t50 snapshot rule",
            protocol=protocol, pattern_type="contains", pattern=pattern, match={},
            alert_type="t50_"+protocol+"_probe", category="generic", severity="medium",
            enabled=True, is_builtin=False, source="custom", tags=["t50"],
        ))
    _set_engines(db, ids=True, app=False, av=False)


def _new_flow(db, uri, *, src="192.0.2.50", dst="198.51.100.50"):
    flow = Flow(
        flow_key="t50-" + uuid.uuid4().hex,
        src_ip=src, src_port=42050, dst_ip=dst, dst_port=8080,
        protocol="TCP", app_protocol="HTTP", direction="outbound", start_time=utcnow(),
        http={"host": "t50-flow.invalid", "request": {
            "method": "GET", "uri": uri, "host": "t50-flow.invalid", "headers": {}}},
        meta={},
    )
    db.add(flow)
    db.flush()
    return flow


def _dispatch_events(flow_id, dns_id=None, tls_id=None):
    events = [{"type": "flow.created", "data": {"flow_id": flow_id}}]
    if dns_id is not None:
        events.append({"type": "dns.created", "data": {"dns_record_id": dns_id}})
    if tls_id is not None:
        events.append({"type": "tls.created", "data": {"tls_session_id": tls_id}})
    orchestrator._dispatch_batch(events)


def test_one_detached_ids_context_is_reused_across_flow_dns_tls_phases(clean_db, monkeypatch):
    with SessionLocal() as db:
        _setup_rules(db)
        flow = _new_flow(db, "/t50/T50HTTPMARK")
        flow_id = int(flow.id)
        dns = DnsRecord(
            flow_id=flow_id, query_time=utcnow(), src_ip=flow.src_ip, dst_ip="198.51.100.53",
            query_name="t50dns.example", answers=["198.51.100.53"],
        )
        tls = TlsSession(
            flow_id=flow_id, src_ip=flow.src_ip, dst_ip="198.51.100.51",
            sni="t50-tls.example",
        )
        db.add_all([dns, tls])
        db.commit()
        dns_id, tls_id = int(dns.id), int(tls.id)

    original_prepare = detection_service.prepare_batch_context
    original_run = detection_service.run_ids
    prepared_ids = []
    used_contexts = []

    def spy_prepare(db, **kwargs):
        ctx = original_prepare(db, **kwargs)
        if kwargs.get("ids"):
            prepared_ids.append(ctx)
        return ctx

    def spy_run(db, **kwargs):
        result = original_run(db, **kwargs)
        ctx = kwargs.get("batch_context")
        if ctx is not None:
            used_contexts.append(ctx)
        return result

    monkeypatch.setattr(detection_service, "prepare_batch_context", spy_prepare)
    monkeypatch.setattr(detection_service, "run_ids", spy_run)
    _dispatch_events(flow_id, dns_id, tls_id)

    assert len(prepared_ids) == 1, "flow, DNS and TLS phases must share one IDS rules read"
    ctx = prepared_ids[0]
    assert len(used_contexts) == 3 and all(item is ctx for item in used_contexts)
    assert len(ctx.ids_rules) == 3 and len(ctx.ids_prepared) == 3
    assert all(not hasattr(rule, "_sa_instance_state") for rule in ctx.ids_rules)
    assert [rule.sid for rule in ctx.ids_rules] == ["T50DNS0001", "T50HTTP0001", "T50TLS0001"]
    with SessionLocal() as check:
        alerts = check.scalars(
            select(Alert).where(Alert.source == "ids", Alert.flow_id == flow_id)
        ).all()
        assert {a.rule_sid for a in alerts} == {"T50HTTP0001", "T50DNS0001", "T50TLS0001"}
        assert len(alerts) == 3, "the same flow-scoped dedup keys must merge across phases"
        assert {a.rule_id for a in alerts} == {str(r.id) for r in ctx.ids_rules}
        assert all("t50 snapshot rule" == a.description.split("（")[0] for a in alerts)


def test_next_drained_batch_reloads_changed_ids_rule(clean_db, monkeypatch):
    with SessionLocal() as db:
        _setup_rules(db)
        f1 = _new_flow(db, "/t50/T50HTTPMARK", src="192.0.2.50")
        f1_id = int(f1.id)
        db.commit()
    original_prepare = detection_service.prepare_batch_context
    prepared_ids = []

    def spy_prepare(db, **kwargs):
        ctx = original_prepare(db, **kwargs)
        if kwargs.get("ids"):
            prepared_ids.append(ctx)
        return ctx

    monkeypatch.setattr(detection_service, "prepare_batch_context", spy_prepare)
    _dispatch_events(f1_id)
    assert len(prepared_ids) == 1
    with SessionLocal() as db:
        alerts = db.scalars(select(Alert).where(Alert.flow_id == f1_id, Alert.source == "ids")).all()
        assert [a.rule_sid for a in alerts] == ["T50HTTP0001"]
        rule = db.scalar(select(IdsRule).where(IdsRule.sid == "T50HTTP0001"))
        rule.pattern = "T50NEWMARK"
        db.commit()
        f2 = _new_flow(db, "/t50/T50NEWMARK", src="192.0.2.51")
        f2_id = int(f2.id)
        db.commit()
    _dispatch_events(f2_id)
    assert len(prepared_ids) == 2 and prepared_ids[0] is not prepared_ids[1]
    assert prepared_ids[1].ids_rules[1].pattern == "T50NEWMARK"
    with SessionLocal() as check:
        alerts2 = check.scalars(select(Alert).where(Alert.flow_id == f2_id, Alert.source == "ids")).all()
        assert [a.rule_sid for a in alerts2] == ["T50HTTP0001"]
        assert len(check.scalars(select(Alert).where(Alert.flow_id == f1_id, Alert.source == "ids")).all()) == 1


def test_ids_snapshot_remains_usable_after_preparing_session_closed(clean_db):
    with SessionLocal() as db:
        _setup_rules(db)
        flow = _new_flow(db, "/t50/T50HTTPMARK")
        flow_id = int(flow.id)
        db.commit()
    with SessionLocal() as prep:
        ctx = detection_service.prepare_batch_context(prep, ids=True)
    assert all(not hasattr(rule, "_sa_instance_state") for rule in ctx.ids_rules)
    with SessionLocal() as db:
        flow = db.get(Flow, flow_id)
        matches, created, updated = detection_service.run_ids(db, flow=flow, batch_context=ctx)
        assert len(matches) == 1 and created == 1 and updated == 0
        assert matches[0].rule is ctx.ids_rules[1]
        db.commit()
    with SessionLocal() as check:
        alert = check.scalar(select(Alert).where(Alert.flow_id == flow_id, Alert.source == "ids"))
        assert alert is not None and alert.rule_sid == "T50HTTP0001"
        assert alert.rule_id == str(ctx.ids_rules[1].id)
        assert alert.tags == ["t50", "ids", "generic"]


def test_failed_flow_ids_batch_discards_context_and_fallback_gets_fresh_one(clean_db, monkeypatch):
    with SessionLocal() as db:
        _setup_rules(db)
        flow = _new_flow(db, "/t50/T50HTTPMARK")
        flow_id = int(flow.id)
        db.commit()
    original_prepare = detection_service.prepare_batch_context
    original_batch = orchestrator._flow_ids_batch_once
    original_run = detection_service.run_ids
    prepared_ids = []
    batch_calls = []
    run_contexts = []

    def spy_prepare(db, **kwargs):
        ctx = original_prepare(db, **kwargs)
        if kwargs.get("ids"):
            prepared_ids.append(ctx)
        return ctx

    def failing_once(datas, batch_context=None):
        batch_calls.append(batch_context)
        raise RuntimeError("t50 simulated batch failure after context preparation")

    def spy_run(db, **kwargs):
        run_contexts.append(kwargs.get("batch_context"))
        return original_run(db, **kwargs)

    monkeypatch.setattr(detection_service, "prepare_batch_context", spy_prepare)
    monkeypatch.setattr(orchestrator, "_flow_ids_batch_once", failing_once)
    monkeypatch.setattr(detection_service, "run_ids", spy_run)
    _dispatch_events(flow_id)
    assert len(batch_calls) == 1 and batch_calls[0] is prepared_ids[0]
    # Fallback uses the normal single-event path (batch_context=None), which
    # queries enabled rules directly rather than reusing the discarded snapshot.
    assert run_contexts == [None]
    with SessionLocal() as check:
        alerts = check.scalars(select(Alert).where(Alert.flow_id == flow_id, Alert.source == "ids")).all()
        assert [a.rule_sid for a in alerts] == ["T50HTTP0001"]
