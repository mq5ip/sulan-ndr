"""t18 regression tests: background detection/correlation writes retry or isolate locks."""
from __future__ import annotations

import logging
import threading
import uuid
from datetime import timedelta

from sqlalchemy import event, update
from sqlalchemy.exc import OperationalError
from psycopg.errors import DeadlockDetected
from sqlalchemy.orm import Session as SASession

from app.core import utcnow
from app.domains.detection import orchestrator
from app.domains.incidents import service as incidents_service
from app.models import Alert, CorrelationRule, Flow


def _lock_error() -> OperationalError:
    return OperationalError("UPDATE flows SET metadata ...", {}, DeadlockDetected("deadlock detected"))


def _flow(db) -> int:
    now = utcnow()
    row = Flow(
        flow_key=uuid.uuid4().hex, src_ip="10.18.0.1", dst_ip="10.18.0.2", src_port=50000,
        dst_port=443, protocol="TCP", app_protocol="TLS", direction="outbound",
        packets_total=3, bytes_total=300, start_time=now - timedelta(seconds=5),
        end_time=now - timedelta(seconds=2),
    )
    db.add(row)
    db.commit()
    return int(row.id)


def test_flow_event_retries_ids_and_app_identification_on_fresh_sessions(db_session, monkeypatch):
    flow_id = _flow(db_session)
    monkeypatch.setattr(orchestrator.time, "sleep", lambda _s: None)
    calls = {"ids": 0, "apps": 0}
    sessions: dict[str, list] = {"ids": [], "apps": []}

    def fake_run_ids(db, **kwargs):
        calls["ids"] += 1
        sessions["ids"].append(db)
        if calls["ids"] <= 2:
            raise _lock_error()
        return None, 1, 0

    def fake_identify_apps(db, **kwargs):
        calls["apps"] += 1
        sessions["apps"].append(db)
        if calls["apps"] == 1:
            raise _lock_error()
        return {"matched_count": 1, "primary": {"app_id": 7}}

    monkeypatch.setattr(orchestrator.detection_service, "run_ids", fake_run_ids)
    monkeypatch.setattr(orchestrator.detection_service, "identify_apps", fake_identify_apps)
    orchestrator._handle_flow_event({"type": "flow.created", "data": {"flow_id": flow_id}})
    assert calls == {"ids": 3, "apps": 2}
    # every attempt opened a fresh session (rolled back ones are not reused)
    assert len({id(s) for s in sessions["ids"] + sessions["apps"]}) == 5


def test_flow_event_non_lock_failure_is_not_retried_and_app_failure_keeps_ids(db_session, monkeypatch):
    flow_id = _flow(db_session)
    monkeypatch.setattr(orchestrator.time, "sleep", lambda _s: None)
    calls = {"ids": 0, "apps": 0}

    def fake_run_ids(db, **kwargs):
        calls["ids"] += 1
        return None, 2, 0

    def fake_identify_apps(db, **kwargs):
        calls["apps"] += 1
        raise ValueError("bad app payload")

    monkeypatch.setattr(orchestrator.detection_service, "run_ids", fake_run_ids)
    monkeypatch.setattr(orchestrator.detection_service, "identify_apps", fake_identify_apps)
    orchestrator._handle_flow_event({"type": "flow.created", "data": {"flow_id": flow_id}})
    assert calls == {"ids": 1, "apps": 1}


def test_flow_event_gives_up_after_bounded_lock_attempts_without_raising(db_session, monkeypatch):
    flow_id = _flow(db_session)
    monkeypatch.setattr(orchestrator.time, "sleep", lambda _s: None)
    calls = {"ids": 0, "apps": 0}

    def fake_run_ids(db, **kwargs):
        calls["ids"] += 1
        raise _lock_error()

    def fake_identify_apps(db, **kwargs):
        calls["apps"] += 1
        return {"matched_count": 1}

    monkeypatch.setattr(orchestrator.detection_service, "run_ids", fake_run_ids)
    monkeypatch.setattr(orchestrator.detection_service, "identify_apps", fake_identify_apps)
    orchestrator._handle_flow_event({"type": "flow.created", "data": {"flow_id": flow_id}})
    assert calls == {"ids": orchestrator._LOCK_RETRY_ATTEMPTS, "apps": 0}


def _disable_builtin_rules(db) -> None:
    db.execute(update(CorrelationRule).values(enabled=False))
    db.commit()


def _rule(db, name: str, *, enabled: bool = True, priority: int = 100) -> int:
    row = CorrelationRule(
        name=name, enabled=enabled, priority=priority, conditions={}, group_by=["dst_ip"],
        window_seconds=600, min_alerts=1,
    )
    db.add(row)
    db.commit()
    return int(row.id)


def _alert(db) -> int:
    now = utcnow()
    row = Alert(
        alert_uid="AL-" + uuid.uuid4().hex[:10].upper(), title="t18 lock isolation",
        severity="medium", status="new", source="ids", engine="signature", alert_type="scan",
        first_seen=now - timedelta(seconds=10), last_seen=now, src_ip="10.18.0.9", dst_ip="10.18.0.8",
    )
    db.add(row)
    db.commit()
    return int(row.id)


def test_sweep_rules_commits_each_rule_separately_and_one_failure_does_not_stop_rest(db_session, monkeypatch, caplog):
    caplog.set_level(logging.ERROR)
    _disable_builtin_rules(db_session)
    _rule(db_session, "t18-a", priority=1)
    _rule(db_session, "t18-b", priority=2)
    _rule(db_session, "t18-disabled", enabled=False, priority=3)
    names: list[str] = []
    sessions: list = []

    def fake_correlate(db, rule, **kwargs):
        names.append(rule.name)
        sessions.append(db)
        if rule.name == "t18-a":
            raise RuntimeError("rule a boom")
        return {"created": 0}

    monkeypatch.setattr(incidents_service, "_correlate_rule", fake_correlate)
    commits = {"n": 0}
    owner_thread = threading.get_ident()

    def _after_commit(session):
        if threading.get_ident() != owner_thread:
            return
        commits["n"] += 1

    event.listen(SASession, "after_commit", _after_commit)
    try:
        incidents_service.sweep_rules()
    finally:
        event.remove(SASession, "after_commit", _after_commit)
    assert names == ["t18-a", "t18-b"], caplog.text
    assert len(sessions) == 2 and sessions[0] is not sessions[1]
    # 1 read transaction (rule ids) + 1 commit for the surviving rule = 2.
    # Rule a raised and rolled back; the old one-session sweep would commit
    # everything at once (or lose b to a's failure) -> 1 commit.
    assert commits["n"] == 2


def test_alert_event_correlation_uses_one_short_transaction_per_rule(db_session, monkeypatch):
    alert_id = _alert(db_session)
    _disable_builtin_rules(db_session)
    _rule(db_session, "t18-h-a", priority=1)
    _rule(db_session, "t18-h-b", priority=2)
    _rule(db_session, "t18-h-disabled", enabled=False, priority=3)
    names: list[str] = []
    sessions: list = []

    def fake_correlate(db, rule, **kwargs):
        names.append(rule.name)
        sessions.append(db)
        if rule.name == "t18-h-a":
            raise RuntimeError("rule a boom")
        return {"created": 0}

    monkeypatch.setattr(incidents_service, "_correlate_rule", fake_correlate)
    monkeypatch.setattr(incidents_service.rules_mod, "evaluate_conditions", lambda cond, alert: True)
    commits = {"n": 0}
    owner_thread = threading.get_ident()

    def _after_commit(session):
        if threading.get_ident() != owner_thread:
            return
        commits["n"] += 1

    event.listen(SASession, "after_commit", _after_commit)
    try:
        incidents_service.handle_alert_event({"type": "alert.created", "data": {"id": alert_id}})
    finally:
        event.remove(SASession, "after_commit", _after_commit)
    assert names == ["t18-h-a", "t18-h-b"]
    assert len(sessions) == 2 and sessions[0] is not sessions[1]
    # read session commit + rule a (failed, rolled back) + rule b = 2 commits
    # (rollback emits after_rollback, not after_commit).
    assert commits["n"] == 2
