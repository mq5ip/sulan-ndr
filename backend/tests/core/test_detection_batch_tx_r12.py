"""r12: one group-commit transaction per drained detection batch.

Covers the five-phase batch (flow IDS, app identification, DNS IDS, TLS IDS,
file AV): a single commit + shared flow prefetch in the happy path, phase
isolation through SAVEPOINTs on non-lock failure, per-event replay after a
commit failure, and lock retry with prior-phase commit.
"""
from __future__ import annotations

import hashlib
import os
import tempfile
import uuid
from pathlib import Path

from sqlalchemy import event, select, update
from sqlalchemy.orm import Session

from app.core import SessionLocal, utcnow
from app.core.settings_service import get_setting
from app.domains.detection import orchestrator
from app.models.alert import Alert
from app.models.signature import AppSignature, AvSignature, IdsRule
from app.models.system import SystemSetting
from app.models.traffic import DnsRecord, Flow, RecoveredFile, TlsSession


def _set_engines(db, **changes):
    cfg = dict(get_setting(db, "detection.engines", {}))
    row = db.scalar(select(SystemSetting).where(SystemSetting.key == "detection.engines"))
    assert row is not None
    row.value = {**cfg, **changes}
    db.commit()


def _setup(db, monkeypatch):
    db.execute(update(IdsRule).values(enabled=False))
    db.execute(update(AppSignature).values(enabled=False))
    db.execute(update(AvSignature).values(enabled=False))
    for sid, protocol, pattern in (
        ("T12HTTP0001", "http", "R12HTTPMARK"),
        ("T12DNS0001", "dns", "r12dns.example"),
        ("T12TLS0001", "tls", "r12-tls.example"),
    ):
        db.add(IdsRule(
            sid=sid, name="r12 " + protocol, description="r12 tx rule",
            protocol=protocol, pattern_type="contains", pattern=pattern, match={},
            alert_type="r12_" + protocol + "_probe", category="generic", severity="high",
            enabled=True, is_builtin=False, source="custom", tags=["r12"],
        ))
    db.add(AppSignature(
        app_id="r12-batch-app", name="r12 batch app", protocol="http", enabled=True,
        is_builtin=False, source="custom", confidence=90.0, category="web",
        match={"protocols": ["http"], "http_hosts": ["r12-app.invalid"]},
    ))
    db.add(AvSignature(
        signature_id="T12AV0001", name="r12 av", description="r12 av marker",
        match_type="string", pattern="R12_AV_MARKER", pattern_encoding="ascii",
        file_types=["bin", "dat"], enabled=True, severity="high",
        alert_type="malware", malware_family="r12-test", is_builtin=False, source="custom",
    ))
    _set_engines(db, ids=True, app=True, av=True)


def _new_flow(db, uri="/r12/R12HTTPMARK"):
    flow = Flow(
        flow_key="r12-" + uuid.uuid4().hex,
        src_ip="192.0.2.12", src_port=42120, dst_ip="198.51.100.12", dst_port=8080,
        protocol="TCP", app_protocol="HTTP", direction="outbound", start_time=utcnow(),
        http={"host": "r12-app.invalid", "request": {
            "method": "GET", "uri": uri, "host": "r12-app.invalid",
            "headers": {"user-agent": "r12-agent/1.0"}}},
        meta={"r12": "keep"},
    )
    db.add(flow)
    db.flush()
    return int(flow.id)


def _setup_events(db, monkeypatch):
    _setup(db, monkeypatch)
    flow_id = _new_flow(db)
    dns = DnsRecord(
        flow_id=flow_id, query_time=utcnow(), src_ip="192.0.2.12", dst_ip="198.51.100.53",
        query_name="r12dns.example", answers=["198.51.100.53"],
    )
    tls = TlsSession(flow_id=flow_id, src_ip="192.0.2.12", dst_ip="198.51.100.51", sni="r12-tls.example")
    root = Path(os.environ.get("NDR_TEST_TMP_ROOT") or tempfile.gettempdir()) / ("ndr-r12-sample-" + uuid.uuid4().hex)
    root.mkdir(parents=True, exist_ok=False)
    sample = root / "r12-sample.bin"
    sample.write_bytes(b"\x00\x01R12_AV_MARKER\x00tail")
    raw = sample.read_bytes()
    rec = RecoveredFile(
        flow_id=flow_id, filename="r12-sample.bin", storage_path=str(sample),
        size_bytes=len(raw), md5=hashlib.md5(raw).hexdigest(),
        sha1=hashlib.sha1(raw).hexdigest(), sha256=hashlib.sha256(raw).hexdigest(),
        file_type="bin", source_protocol="HTTP", direction="download",
        source_ip="192.0.2.12", dest_ip="198.51.100.51",
    )
    db.add_all([dns, tls, rec])
    db.commit()
    events = [
        {"type": "flow.created", "data": {"flow_id": flow_id}},
        {"type": "dns.created", "data": {"dns_record_id": int(dns.id)}},
        {"type": "tls.created", "data": {"tls_session_id": int(tls.id)}},
        {"type": "file.recovered", "data": {"file_id": int(rec.id)}},
    ]
    return flow_id, int(dns.id), int(tls.id), int(rec.id), events


def _count_commits():
    commits = []

    def after_commit(session):
        if session.in_nested_transaction():
            return  # SAVEPOINT release is not a durable commit
        commits.append(1)

    event.listen(Session, "after_commit", after_commit)
    return commits, lambda: event.remove(Session, "after_commit", after_commit)


def test_five_phases_commit_once_and_share_one_prefetch(clean_db, monkeypatch):
    with SessionLocal() as db:
        flow_id, dns_id, tls_id, rec_id, events = _setup_events(db, monkeypatch)
    published = []
    monkeypatch.setattr(
        orchestrator.event_bus, "publish",
        lambda event_type, data=None, topic=None: published.append(
            {"type": event_type, "data": data or {}, "topic": topic}
        ),
    )
    commits, remove = _count_commits()
    try:
        orchestrator._dispatch_batch(events)
    finally:
        remove()

    assert len(commits) == 1, "all five detection phases must share one commit"
    stats = orchestrator._last_batch_stats
    assert stats["commits"] == 1 and stats["commit_failures"] == 0
    assert stats["savepoints"] == 5
    assert stats["prefetch_loads"] == 1 and stats["prefetch_reused"] == 1
    assert stats["fallbacks"] == {}
    assert stats["events"]["input_events"] == 4
    for key in ("ids_context", "prefetch", "flow_ids", "app_identify", "app_persist",
                "dns_ids", "tls_ids", "file_av", "commit"):
        assert stats["ms"].get(key, 0.0) >= 0.0

    with SessionLocal() as check:
        alerts = check.scalars(select(Alert).order_by(Alert.id)).all()
        by_source = {(a.source, a.rule_sid, a.alert_type) for a in alerts}
        assert ("ids", "T12HTTP0001", "r12_http_probe") in by_source
        assert ("ids", "T12DNS0001", "r12_dns_probe") in by_source
        assert ("ids", "T12TLS0001", "r12_tls_probe") in by_source
        assert any(a.source == "av" and a.alert_type == "malware" for a in alerts)
        assert not any(a.rule_sid == "T12HTTP0001" and a.flow_id != flow_id for a in alerts)
        flow = check.get(Flow, flow_id)
        assert flow.meta.get("r12") == "keep"
        ident = flow.meta.get("app_identification") or {}
        assert ident.get("status") == "matched"
        assert any(m.get("app_id") == "r12-batch-app" for m in ident.get("matches", []))
        rec = check.get(RecoveredFile, rec_id)
        assert rec.av_signature == "T12AV0001"
        assert rec.av_verdict == "malicious"
        alert_events = [e for e in published if e["type"] == "alert.created"]
        assert len(alert_events) == 4
        published_ids = {e["data"].get("id") for e in alert_events}
        assert published_ids == {a.id for a in alerts}
        published_sids = {a.rule_sid for a in alerts if a.id in published_ids and a.rule_sid}
        assert published_sids == {"T12HTTP0001", "T12DNS0001", "T12TLS0001"}


def test_dns_batch_failure_rolls_back_only_dns_savepoint_and_replays(clean_db, monkeypatch):
    with SessionLocal() as db:
        flow_id, dns_id, tls_id, rec_id, events = _setup_events(db, monkeypatch)
        # Second DNS event (same flow) is exercised too: one DNS event rolled
        # back inside the savepoint would still leave the first one's alert.
        dns2 = DnsRecord(
            flow_id=flow_id, query_time=utcnow(), src_ip="192.0.2.12", dst_ip="198.51.100.53",
            query_name="r12dns.example", answers=["198.51.100.53"],
        )
        db.add(dns2)
        db.commit()
        dns2_id = int(dns2.id)
        events = events[:1] + [
            {"type": "dns.created", "data": {"dns_record_id": dns_id}},
            {"type": "dns.created", "data": {"dns_record_id": dns2_id}},
            events[2], events[3],
        ]
    published = []
    monkeypatch.setattr(
        orchestrator.event_bus, "publish",
        lambda event_type, data=None, topic=None: published.append(
            {"type": event_type, "data": data or {}, "topic": topic}
        ),
    )
    original = orchestrator._dns_ids_in_session
    calls = {"n": 0}
    fallback_saw = []

    def flaky(db_, data, batch_context=None):
        calls["n"] += 1
        if calls["n"] == 2:
            # Batch call #2 happens after DNS event #1 already wrote its alert
            # in the DNS savepoint.  Raising here must roll that write back.
            raise RuntimeError("injected dns batch failure")
        if batch_context is None:
            # Per-event fallback runs in its own Session: the flow IDS/app
            # phases must already be committed and visible here.
            with SessionLocal() as observer:
                fallback_saw.append(len(
                    observer.scalars(select(Alert).where(Alert.rule_sid == "T12HTTP0001")).all()
                ))
                flow = observer.get(Flow, flow_id)
                fallback_saw.append(bool((flow.meta.get("app_identification") or {}).get("status")))
        return original(db_, data, batch_context=batch_context)

    monkeypatch.setattr(orchestrator, "_dns_ids_in_session", flaky)
    commits, remove = _count_commits()
    try:
        orchestrator._dispatch_batch(events)
    finally:
        remove()

    assert calls["n"] == 2 + 2, "two DNS batch calls (second fails after the first wrote) + two per-event fallbacks"
    assert fallback_saw == [1, True, 1, True], "flow IDS + app annotation must be committed before fallback"
    stats = orchestrator._last_batch_stats
    assert stats["fallbacks"] == {"dns_ids": 2}
    assert stats["commit_failures"] == 0
    assert stats["commits"] == 2, "flow/apps committed before fallback, remaining phases at the end"
    # 2 batch commits + 2 independent commits from the per-event DNS fallback sessions
    assert len(commits) == 2 + 2
    assert stats["savepoints"] == 5  # flow ids, apps, failed dns, tls, file av

    with SessionLocal() as check:
        alerts = check.scalars(select(Alert)).all()
        dns_alerts = [a for a in alerts if a.rule_sid == "T12DNS0001"]
        # Same flow + same rule deduplicates into one alert. It is first
        # created by the flow phase (which scans the flow's related DNS/TLS
        # records), then hit twice by the two per-event DNS fallbacks:
        # hit_count = 1 + 2 = 3. If the rolled-back DNS attempt leaked, it
        # would be 4; if the flow phase had not committed it, 2.
        assert len(dns_alerts) == 1 and dns_alerts[0].hit_count == 3
        assert len([a for a in alerts if a.rule_sid == "T12HTTP0001"]) == 1
        assert len([a for a in alerts if a.rule_sid == "T12TLS0001"]) == 1
        assert any(a.source == "av" for a in alerts)
        flow = check.get(Flow, flow_id)
        assert (flow.meta.get("app_identification") or {}).get("status") == "matched"
    dns_alert_ids = {a.id for a in alerts if a.rule_sid == "T12DNS0001"}
    dns_events = [e for e in published if e["type"] == "alert.created" and e["data"].get("id") in dns_alert_ids]
    assert len(dns_events) == 1, "the rolled-back savepoint alert must not be announced; only the fallback creation is"
    dns_updates = [e for e in published if e["type"] == "alert.updated" and e["data"].get("id") in dns_alert_ids]
    assert len(dns_updates) == 2, "only the two committed DNS fallback hits are announced; the rolled-back hit is not"


def test_commit_failure_rolls_back_and_replays_every_staged_phase(clean_db, monkeypatch):
    with SessionLocal() as db:
        flow_id, dns_id, tls_id, rec_id, events = _setup_events(db, monkeypatch)
    published = []
    monkeypatch.setattr(
        orchestrator.event_bus, "publish",
        lambda event_type, data=None, topic=None: published.append(
            {"type": event_type, "data": data or {}, "topic": topic}
        ),
    )
    state = {"failed": 0}

    def fail_first_commit(session):
        if state["failed"] == 0 and not session.in_nested_transaction():
            state["failed"] += 1
            raise RuntimeError("injected commit failure")

    event.listen(Session, "before_commit", fail_first_commit)
    commits, remove = _count_commits()
    try:
        orchestrator._dispatch_batch(events)
    finally:
        remove()
        event.remove(Session, "before_commit", fail_first_commit)

    stats = orchestrator._last_batch_stats
    assert stats["commit_failures"] == 1
    assert stats["commits"] == 0, "the batch transaction itself never committed"
    assert stats["fallbacks"] == {"flow_ids": 1, "dns_ids": 1, "tls_ids": 1, "file_av": 1}
    assert len(commits) >= 4, "each replayed event commits through its original handler"

    with SessionLocal() as check:
        alerts = check.scalars(select(Alert)).all()
        sids = sorted(a.rule_sid for a in alerts if a.rule_sid)
        assert sids == ["T12DNS0001", "T12HTTP0001", "T12TLS0001"], "exactly one alert per rule"
        assert len([a for a in alerts if a.source == "av"]) == 1
        flow = check.get(Flow, flow_id)
        assert flow.meta.get("r12") == "keep"
        assert (flow.meta.get("app_identification") or {}).get("status") == "matched"
        rec = check.get(RecoveredFile, rec_id)
        assert rec.av_signature == "T12AV0001"
    alert_events = [e for e in published if e["type"] == "alert.created"]
    assert len(alert_events) == 4
    assert len({e["data"].get("id") for e in alert_events}) == 4
    with SessionLocal() as check:
        assert {e["data"].get("id") for e in alert_events} == {a.id for a in check.scalars(select(Alert)).all()}


def test_lock_error_after_flow_ids_commits_prior_phase_and_retries(clean_db, monkeypatch):
    with SessionLocal() as db:
        _setup(db, monkeypatch)
        flow_id = _new_flow(db)
        dns = DnsRecord(
            flow_id=flow_id, query_time=utcnow(), src_ip="192.0.2.12", dst_ip="198.51.100.53",
            query_name="r12dns.example", answers=["198.51.100.53"],
        )
        db.add(dns)
        db.commit()
        dns_id = int(dns.id)
        events = [
            {"type": "flow.created", "data": {"flow_id": flow_id}},
            {"type": "dns.created", "data": {"dns_record_id": dns_id}},
        ]
    published = []
    monkeypatch.setattr(
        orchestrator.event_bus, "publish",
        lambda event_type, data=None, topic=None: published.append(
            {"type": event_type, "data": data or {}, "topic": topic}
        ),
    )

    class _LockError(Exception):
        pass

    original_is_locked = orchestrator.is_locked_error
    monkeypatch.setattr(
        orchestrator, "is_locked_error",
        lambda exc: isinstance(exc, _LockError) or original_is_locked(exc),
    )
    original_apps = orchestrator._flow_apps_batch_once
    apps_calls = {"n": 0}

    def flaky_apps(datas):
        apps_calls["n"] += 1
        if apps_calls["n"] == 1:
            raise _LockError("injected transient lock on app identification")
        return original_apps(datas)

    monkeypatch.setattr(orchestrator, "_flow_apps_batch_once", flaky_apps)
    sleeps = []
    monkeypatch.setattr(orchestrator.time, "sleep", lambda seconds: sleeps.append(seconds))
    commits, remove = _count_commits()
    try:
        orchestrator._dispatch_batch(events)
    finally:
        remove()

    assert apps_calls["n"] == 2, "lock error must retry the app phase in a fresh savepoint"
    assert sleeps == [orchestrator._LOCK_RETRY_BASE_DELAY]
    stats = orchestrator._last_batch_stats
    assert stats["fallbacks"] == {}
    assert stats["commit_failures"] == 0
    assert stats["commits"] == 2, "staged flow IDS committed before sleeping; final commit after retry"
    assert len(commits) == 2
    assert stats["savepoints"] == 4  # flow ids, failed apps attempt, apps retry, dns

    with SessionLocal() as check:
        alerts = check.scalars(select(Alert)).all()
        assert sorted(a.rule_sid for a in alerts) == ["T12DNS0001", "T12HTTP0001"]
        flow = check.get(Flow, flow_id)
        assert (flow.meta.get("app_identification") or {}).get("status") == "matched"
    alert_events = [e for e in published if e["type"] == "alert.created"]
    assert len(alert_events) == 2
