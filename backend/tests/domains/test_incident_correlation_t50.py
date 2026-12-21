"""t50: per-run incident merge prefetch with live same-call retiming semantics."""
from __future__ import annotations

import json
import threading
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import event, func, select, update

from app.core import SessionLocal
from app.core.time import ensure_utc
from app.domains.incidents import service as incidents_service
from app.models.alert import Alert
from app.models.incident import CorrelationRule, Incident


def _mk_rule(db, *, name="t50 correlation rule", window_seconds=60, min_alerts=2):
    db.execute(update(CorrelationRule).values(enabled=False))
    rule = CorrelationRule(
        name=name, enabled=True, priority=1,
        conditions={"operator": "and", "items": [
            {"field": "alert_type", "op": "eq", "value": "t50_event_probe"}]},
        group_by=["dst_ip"], window_seconds=window_seconds, min_alerts=min_alerts,
        severity="high", attack_type="t50_probe", mitre_stages=[], is_builtin=False,
    )
    db.add(rule)
    db.commit()
    db.refresh(rule)
    return rule


def _mk_alerts(db, times, *, dst_ip):
    ids = []
    for ts in times:
        row = Alert(
            alert_uid="AL-T50-" + uuid.uuid4().hex[:18].upper(),
            title="t50 correlation probe", description="t50", severity="high", status="new",
            source="ids", engine="signature", alert_type="t50_event_probe",
            src_ip="192.0.2.50", dst_ip=dst_ip, first_seen=ts, last_seen=ts,
        )
        db.add(row)
        ids.append(row)
    db.commit()
    return [int(row.id) for row in ids]


def _incident_row(*, extra, first_seen, last_seen, status="open"):
    return Incident(
        incident_uid="INC-T50-" + uuid.uuid4().hex[:18].upper(),
        title="t50 incident", status=status, severity="high",
        first_seen=first_seen, last_seen=last_seen,
        kill_chain_phases=[], mitre_tactics=[], affected_asset_ids=[], tags=[], extra=extra,
    )


def _group(dst_ip):
    return json.dumps([dst_ip])


def test_prefetch_is_one_full_incident_read_for_many_groups(clean_db, monkeypatch):
    t0 = datetime(2026, 12, 20, 2, 0, tzinfo=timezone.utc)
    now = t0 + timedelta(seconds=200)
    with SessionLocal() as db:
        rule = _mk_rule(db, window_seconds=60, min_alerts=1)
        rule_id = int(rule.id)
        groups = ["10.50.1.%d" % i for i in range(14)]
        for group in groups:
            _mk_alerts(db, [t0], dst_ip=group)
        # SQL-visible distractors: other rule/group and a resolved incident.
        db.add(_incident_row(
            extra={"correlation_rule_id": rule_id, "group_key": _group("10.50.9.1")},
            first_seen=t0, last_seen=t0))
        db.add(_incident_row(
            extra={"correlation_rule_id": rule_id + 101, "group_key": _group(groups[0])},
            first_seen=t0, last_seen=t0))
        db.add(_incident_row(
            extra={"correlation_rule_id": rule_id, "group_key": _group("10.50.9.2")},
            first_seen=t0, last_seen=t0, status="resolved"))
        db.commit()
        def unexpected_legacy_lookup(*args, **kwargs):
            raise AssertionError("t50 must not query incidents once per target cluster")
        monkeypatch.setattr(incidents_service, "_find_merge_incident", unexpected_legacy_lookup)
        prefetch_statements = []
        bind = db.get_bind()
        owner_thread = threading.get_ident()
        def capture(conn, cursor, statement, parameters, context, executemany):
            if threading.get_ident() != owner_thread:
                return
            if statement.lstrip().startswith("SELECT incidents.id, incidents.incident_uid"):
                prefetch_statements.append(statement)
        event.listen(bind, "before_cursor_execute", capture)
        try:
            result = incidents_service._correlate_rule(db, rule, now=now, lookback_seconds=1000)
        finally:
            event.remove(bind, "before_cursor_execute", capture)
        assert result["scanned"] == 14 and result["matched"] == 14
        assert result["created"] == 14 and result["linked"] == 14
        assert len(result["incidents"]) == 14
        assert len({int(i.id) for i in result["incidents"]}) == 14
        assert len(prefetch_statements) == 1
        assert int(db.scalar(select(func.count()).select_from(Incident)) or 0) == 17  # 14 created + 3 distractors
        for inc in result["incidents"]:
            assert inc.alert_count == 1
            assert db.get(Incident, inc.id) is inc


def test_new_then_merge_same_call_uses_created_incident(clean_db):
    t0 = datetime(2026, 12, 20, 2, 10, tzinfo=timezone.utc)
    now = t0 + timedelta(seconds=200)
    with SessionLocal() as db:
        rule = _mk_rule(db, window_seconds=60, min_alerts=2)
        ids = _mk_alerts(db, [t0 + timedelta(seconds=s) for s in (0, 50, 61, 100)], dst_ip="10.50.2.1")
        result = incidents_service._correlate_rule(db, rule, now=now, lookback_seconds=1000)
        assert result["scanned"] == 4 and result["matched"] == 4
        assert result["created"] == 1 and result["linked"] == 4
        assert len(result["incidents"]) == 2
        first, second = result["incidents"]
        assert int(first.id) == int(second.id)
        db.commit()
        db.expire_all()
        incidents = db.scalars(select(Incident)).all()
        assert len(incidents) == 1
        inc = incidents[0]
        assert int(inc.id) == int(first.id)
        assert inc.alert_count == 4
        assert ensure_utc(inc.first_seen) == t0
        assert ensure_utc(inc.last_seen) == t0 + timedelta(seconds=100)
        for alert_id in ids:
            assert int(db.get(Alert, alert_id).incident_id) == int(inc.id)


def test_recompute_widened_window_is_visible_to_later_cluster(clean_db):
    t0 = datetime(2026, 12, 20, 2, 20, tzinfo=timezone.utc)
    now = t0 + timedelta(seconds=200)
    with SessionLocal() as db:
        rule = _mk_rule(db, window_seconds=60, min_alerts=2)
        rule_id = int(rule.id)
        existing = _incident_row(
            extra={"correlation_rule_id": rule_id, "group_key": _group("10.50.3.1")},
            first_seen=t0 - timedelta(seconds=100), last_seen=t0)
        db.add(existing)
        db.commit()
        existing_id = int(existing.id)
        # First cluster extends last_seen to t0+40; second cluster only fits
        # that widened last_seen + window, not the original prefetched value.
        ids = _mk_alerts(
            db, [t0 + timedelta(seconds=s) for s in (20, 40, 90, 95)], dst_ip="10.50.3.1")
        result = incidents_service._correlate_rule(db, rule, now=now, lookback_seconds=1000)
        assert result["created"] == 0 and result["linked"] == 4
        assert len(result["incidents"]) == 2
        assert all(int(i.id) == existing_id for i in result["incidents"])
        db.commit()
        db.expire_all()
        assert int(db.scalar(select(func.count()).select_from(Incident)) or 0) == 1
        inc = db.get(Incident, existing_id)
        assert inc.alert_count == 4
        # The synthetic old incident had no linked alert of its own; recompute
        # derives the span from the now-attached alerts. Its last_seen still
        # widens from t0 to t0+40 and that live value is read by the next cluster.
        assert ensure_utc(inc.first_seen) == t0 + timedelta(seconds=20)
        assert ensure_utc(inc.last_seen) == t0 + timedelta(seconds=95)
        for alert_id in ids:
            assert int(db.get(Alert, alert_id).incident_id) == existing_id


def test_prefetch_matches_bruteforce_oracle_on_json_types_and_status(clean_db):
    t0 = datetime(2026, 12, 20, 2, 30, tzinfo=timezone.utc)
    group = _group("10.50.4.1")
    with SessionLocal() as db:
        # Leave id=1 alone: JSON true compares equal to integer 1 in Python.
        _mk_rule(db, name="t50 numeric id guard")
        rule = _mk_rule(db, name="t50 numeric id target")
        rule_id = int(rule.id)
        assert rule_id > 1  # exercise numeric JSON equality beyond bool ids
        rows = [
            _incident_row(extra={"correlation_rule_id": rule_id, "group_key": group}, first_seen=t0, last_seen=t0),
            _incident_row(extra={"correlation_rule_id": float(rule_id), "group_key": group}, first_seen=t0, last_seen=t0),
            _incident_row(extra={"correlation_rule_id": str(rule_id), "group_key": group}, first_seen=t0, last_seen=t0),
            _incident_row(extra={"correlation_rule_id": rule_id + 0.5, "group_key": group}, first_seen=t0, last_seen=t0),
            _incident_row(extra={"correlation_rule_id": True, "group_key": group}, first_seen=t0, last_seen=t0),
            _incident_row(extra={"correlation_rule_id": rule_id, "group_key": _group("10.50.4.2")}, first_seen=t0, last_seen=t0),
            _incident_row(extra={"correlation_rule_id": rule_id, "group_key": group}, first_seen=t0, last_seen=t0, status="closed"),
            _incident_row(extra={"correlation_rule_id": rule_id, "group_key": group}, first_seen=t0, last_seen=t0, status="investigating"),
        ]
        db.add_all(rows)
        db.commit()
        row_ids = [int(row.id) for row in rows]
        db.expire_all()
        all_open = db.execute(
            select(Incident).where(Incident.status.in_(("open", "investigating"))).order_by(Incident.id.desc())
        ).scalars().all()
        oracle_ids = []
        for inc in all_open:
            extra = inc.extra if isinstance(inc.extra, dict) else {}
            if extra.get("correlation_rule_id") != rule_id or extra.get("group_key") != group:
                continue
            if ensure_utc(inc.first_seen) is None or ensure_utc(inc.last_seen) is None:
                continue
            oracle_ids.append(int(inc.id))
        by_group = incidents_service._prefetch_merge_incident_index(db, rule, [group])
        assert [int(inc.id) for inc in by_group[group]] == oracle_ids
        # int and equal-valued float reach Python and are accepted; string,
        # fractional number, and bool are excluded by exact Python equality.
        assert oracle_ids == [row_ids[7], row_ids[1], row_ids[0]]
        found = incidents_service._match_merge_incident(
            by_group[group], t0 + timedelta(seconds=60), t0 + timedelta(seconds=61), timedelta(seconds=60))
        assert found is not None and int(found.id) == oracle_ids[0]


def test_use_existing_false_still_creates_without_prefetch(clean_db, monkeypatch):
    t0 = datetime(2026, 12, 20, 2, 40, tzinfo=timezone.utc)
    now = t0 + timedelta(seconds=200)
    with SessionLocal() as db:
        rule = _mk_rule(db, window_seconds=60, min_alerts=2)
        db.add(_incident_row(
            extra={"correlation_rule_id": int(rule.id), "group_key": _group("10.50.5.1")},
            first_seen=t0, last_seen=t0))
        db.commit()
        _mk_alerts(db, [t0, t0 + timedelta(seconds=10)], dst_ip="10.50.5.1")
        def unexpected_prefetch(*args, **kwargs):
            raise AssertionError("use_existing=False must not prefetch merge targets")
        monkeypatch.setattr(incidents_service, "_prefetch_merge_incident_index", unexpected_prefetch)
        result = incidents_service._correlate_rule(
            db, rule, now=now, lookback_seconds=1000, use_existing=False)
        assert result["created"] == 1 and result["linked"] == 2
        assert result["incidents"][0].extra["group_key"] == _group("10.50.5.1")
        assert int(db.scalar(select(func.count()).select_from(Incident)) or 0) == 2
