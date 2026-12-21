"""t44: SQL prefilter regression for incident correlation merge lookup."""
from __future__ import annotations

import json
import threading
import uuid
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from sqlalchemy import event, func, select, update

from app.core.time import utcnow
from app.domains.incidents import rules as rules_mod
from app.domains.incidents import service as incidents_service
from app.models.alert import Alert
from app.models.incident import CorrelationRule, Incident


def _brute_force_oracle(db, rule, group_key, cluster_first, cluster_last, window):
    """Exact pre-t44 lookup, retained independently as the semantic oracle."""
    rows = list(
        db.execute(
            select(Incident)
            .where(Incident.status.in_(("open", "investigating")))
            .order_by(Incident.id.desc())
        ).scalars().all()
    )
    for inc in rows:
        extra = inc.extra if isinstance(inc.extra, dict) else {}
        if extra.get("correlation_rule_id") != rule.id or extra.get("group_key") != group_key:
            continue
        inc_first = incidents_service.ensure_utc(inc.first_seen)
        inc_last = incidents_service.ensure_utc(inc.last_seen)
        if inc_first is None or inc_last is None:
            continue
        if cluster_first <= inc_last + window and cluster_last >= inc_first - window:
            return inc
    return None


def _mk_rule(db, name, **overrides):
    values = dict(
        name=name,
        enabled=True,
        priority=1,
        conditions={
            "operator": "and",
            "items": [{"field": "alert_type", "op": "eq", "value": "t44_event_probe"}],
        },
        group_by=["dst_ip"],
        window_seconds=600,
        min_alerts=2,
        severity="high",
        attack_type="t44_probe",
        mitre_stages=[],
        is_builtin=False,
    )
    values.update(overrides)
    row = CorrelationRule(**values)
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


def _incident_row(*, extra, first_seen, last_seen, status="open", title="t44 incident"):
    return Incident(
        incident_uid="INC-T44-" + uuid.uuid4().hex[:18].upper(),
        title=title,
        status=status,
        severity="high",
        first_seen=first_seen,
        last_seen=last_seen,
        kill_chain_phases=[],
        mitre_tactics=[],
        affected_asset_ids=[],
        tags=[],
        extra=extra,
    )


def _mk_incident(db, *, extra, first_seen, last_seen, status="open", title="t44 incident"):
    row = _incident_row(
        extra=extra, first_seen=first_seen, last_seen=last_seen, status=status, title=title
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


def _mk_alert(db, *, alert_type="t44_event_probe", dst_ip="10.44.10.1", timestamp=None):
    ts = timestamp or utcnow()
    row = Alert(
        alert_uid="AL-T44-" + uuid.uuid4().hex[:18].upper(),
        title="t44 correlation probe",
        description="t44",
        severity="high",
        status="new",
        source="ids",
        engine="signature",
        alert_type=alert_type,
        src_ip="10.44.10.99",
        dst_ip=dst_ip,
        first_seen=ts,
        last_seen=ts,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return int(row.id)


def _measured_lookup(db, rule, group_key, first, last, window):
    """Return the matched id and result-row counts of the narrow candidate SELECT."""
    candidate_counts: list[int] = []
    bind = db.get_bind()
    owner_thread = threading.get_ident()

    def _after_cursor_execute(conn, cursor, statement, parameters, context, executemany):
        if threading.get_ident() != owner_thread:
            return
        if statement.lstrip().startswith(
            "SELECT incidents.id, incidents.extra, incidents.first_seen, incidents.last_seen"
        ):
            candidate_counts.append(int(cursor.rowcount))

    event.listen(bind, "after_cursor_execute", _after_cursor_execute)
    try:
        found = incidents_service._find_merge_incident(db, rule, group_key, first, last, window)
    finally:
        event.remove(bind, "after_cursor_execute", _after_cursor_execute)
    return (int(found.id) if found is not None else None), candidate_counts


def test_sql_prefilter_candidates_stay_constant_with_hundreds_of_distractors(db_session):
    db = db_session
    target_rule = _mk_rule(db, "t44-target-rule", priority=1)
    other_rule = _mk_rule(db, "t44-other-rule", priority=2)
    target_rule_id = int(target_rule.id)
    other_rule_id = int(other_rule.id)
    t0 = datetime(2026, 12, 19, 10, 0, tzinfo=timezone.utc)
    window = timedelta(seconds=60)
    first, last = t0, t0 + timedelta(seconds=10)
    group = json.dumps(["10.44.1.8"])
    target = _mk_incident(
        db,
        extra={"correlation_rule_id": target_rule_id, "group_key": group},
        first_seen=t0 - timedelta(seconds=20),
        last_seen=t0 - timedelta(seconds=10),
        title="t44 true match",
    )
    target_id = int(target.id)

    small: list[Incident] = []
    for i in range(2):
        small.append(_incident_row(
            extra={"correlation_rule_id": other_rule_id, "group_key": group},
            first_seen=t0 - timedelta(seconds=20), last_seen=t0 - timedelta(seconds=10),
        ))
        small.append(_incident_row(
            extra={"correlation_rule_id": target_rule_id, "group_key": json.dumps([f"10.44.8.{i}"])},
            first_seen=t0 - timedelta(seconds=20), last_seen=t0 - timedelta(seconds=10),
        ))
        small.append(_incident_row(
            status="closed",
            extra={"correlation_rule_id": target_rule_id, "group_key": group},
            first_seen=t0 - timedelta(seconds=20), last_seen=t0 - timedelta(seconds=10),
        ))
    db.add_all(small)
    db.commit()
    db.expunge_all()
    open_scope = Incident.status.in_(("open", "investigating"))
    open_small = int(db.scalar(select(func.count()).select_from(Incident).where(open_scope)) or 0)
    closed_small = int(db.scalar(select(func.count()).select_from(Incident).where(Incident.status == "closed")) or 0)
    assert (open_small, closed_small) == (5, 2)

    got_small, small_counts = _measured_lookup(db, target_rule, group, first, last, window)
    assert got_small == target_id
    assert small_counts == [1]
    db.expunge_all()
    oracle_small = _brute_force_oracle(db, target_rule, group, first, last, window)
    assert oracle_small is not None and int(oracle_small.id) == target_id

    # Add hundreds of newer high-id rows.  Two categories remain open (wrong
    # rule or wrong group); the third has both keys right but is closed.
    large: list[Incident] = []
    for i in range(140):
        large.append(_incident_row(
            extra={"correlation_rule_id": other_rule_id, "group_key": group},
            first_seen=t0 - timedelta(seconds=20), last_seen=t0 - timedelta(seconds=10),
        ))
        large.append(_incident_row(
            extra={"correlation_rule_id": target_rule_id, "group_key": json.dumps([f"10.44.9.{i}"])},
            first_seen=t0 - timedelta(seconds=20), last_seen=t0 - timedelta(seconds=10),
        ))
        large.append(_incident_row(
            status="closed",
            extra={"correlation_rule_id": target_rule_id, "group_key": group},
            first_seen=t0 - timedelta(seconds=20), last_seen=t0 - timedelta(seconds=10),
        ))
    db.add_all(large)
    db.commit()
    db.expunge_all()
    open_large = int(db.scalar(select(func.count()).select_from(Incident).where(open_scope)) or 0)
    closed_large = int(db.scalar(select(func.count()).select_from(Incident).where(Incident.status == "closed")) or 0)
    assert open_large == open_small + 280
    assert closed_large == closed_small + 140
    assert open_large + closed_large == 427

    got_large, large_counts = _measured_lookup(db, target_rule, group, first, last, window)
    assert got_large == target_id
    assert large_counts == [1]
    db.expunge_all()
    oracle_large = _brute_force_oracle(db, target_rule, group, first, last, window)
    assert oracle_large is not None and int(oracle_large.id) == target_id
    assert got_small == got_large == int(oracle_small.id) == int(oracle_large.id)


def test_window_boundaries_are_inclusive_on_both_sides_and_match_oracle(db_session):
    db = db_session
    rule = _mk_rule(db, "t44-boundary-rule")
    rule_id = int(rule.id)
    t0 = datetime(2026, 12, 19, 11, 0, tzinfo=timezone.utc)
    window = timedelta(seconds=60)
    first, last = t0, t0 + timedelta(seconds=20)
    micro = timedelta(microseconds=1)
    cases = [
        # name, incident.first_seen, incident.last_seen, expected match
        ("left-inclusive", t0 - timedelta(minutes=2), first - window, True),
        ("right-inclusive", last + window, last + timedelta(minutes=2), True),
        ("left-just-outside", first - window - micro - timedelta(minutes=2), first - window - micro, False),
        ("right-just-outside", last + window + micro, last + window + micro + timedelta(minutes=2), False),
    ]
    for name, inc_first, inc_last, should_match in cases:
        group = name
        row = _mk_incident(
            db,
            extra={"correlation_rule_id": rule_id, "group_key": group},
            first_seen=inc_first, last_seen=inc_last, title="t44 " + name,
        )
        row_id = int(row.id)
        db.expunge_all()
        got = incidents_service._find_merge_incident(db, rule, group, first, last, window)
        got_id = int(got.id) if got is not None else None
        db.expunge_all()
        oracle = _brute_force_oracle(db, rule, group, first, last, window)
        oracle_id = int(oracle.id) if oracle is not None else None
        assert got_id == oracle_id, name
        assert got_id == (row_id if should_match else None), name


def test_python_confirmation_rejects_type_mismatch_missing_null_and_non_dict_extra(db_session):
    db = db_session
    rule = _mk_rule(db, "t44-type-rule")
    rule_id = int(rule.id)
    t0 = datetime(2026, 12, 19, 12, 0, tzinfo=timezone.utc)
    window = timedelta(seconds=60)
    first, last = t0, t0 + timedelta(seconds=10)
    group = json.dumps(["10.44.2.1"])
    earliest_good = _mk_incident(
        db,
        extra={"correlation_rule_id": rule_id, "group_key": group},
        first_seen=t0 - timedelta(seconds=20), last_seen=t0 - timedelta(seconds=10),
        title="t44 earliest true match",
    )
    good_id = int(earliest_good.id)
    invalid = [
        {"correlation_rule_id": str(rule_id), "group_key": group},  # "7" is not 7
        {"group_key": group},
        {"correlation_rule_id": None, "group_key": group},
        {"correlation_rule_id": rule_id},
        {"correlation_rule_id": rule_id, "group_key": None},
        "not-an-object",
    ]
    for extra in invalid:
        db.add(_incident_row(
            extra=extra,
            first_seen=t0 - timedelta(seconds=20), last_seen=t0 - timedelta(seconds=10),
            title="t44 invalid higher id",
        ))
    db.commit()

    # The SQL prefilter returns the string-valued rule id as a candidate; the
    # original Python comparison must still reject it and choose the older row.
    db.expunge_all()
    got = incidents_service._find_merge_incident(db, rule, group, first, last, window)
    assert got is not None and int(got.id) == good_id
    db.expunge_all()
    oracle = _brute_force_oracle(db, rule, group, first, last, window)
    assert oracle is not None and int(oracle.id) == good_id

    # group_key is a str.  A JSON integer with the same decimal digits is a
    # SQL text candidate but must not pass the Python equality check.
    numeric_group = "123"
    numeric_group_row = _mk_incident(
        db,
        extra={"correlation_rule_id": rule_id, "group_key": 123},
        first_seen=t0 - timedelta(seconds=20), last_seen=t0 - timedelta(seconds=10),
        title="t44 numeric group type mismatch",
    )
    assert numeric_group_row.id is not None
    db.expunge_all()
    assert incidents_service._find_merge_incident(db, rule, numeric_group, first, last, window) is None
    db.expunge_all()
    assert _brute_force_oracle(db, rule, numeric_group, first, last, window) is None


def test_id_desc_priority_and_investigating_vs_closed_status(db_session):
    db = db_session
    rule = _mk_rule(db, "t44-order-rule")
    rule_id = int(rule.id)
    t0 = datetime(2026, 12, 19, 13, 0, tzinfo=timezone.utc)
    window = timedelta(seconds=60)
    first, last = t0, t0 + timedelta(seconds=10)
    group = json.dumps(["10.44.3.1"])
    older = _mk_incident(
        db,
        extra={"correlation_rule_id": rule_id, "group_key": group},
        first_seen=t0 - timedelta(seconds=20), last_seen=t0 - timedelta(seconds=10),
        title="t44 older true match",
    )
    older_id = int(older.id)
    db.commit()
    newer = _mk_incident(
        db,
        extra={"correlation_rule_id": rule_id, "group_key": group},
        first_seen=t0 - timedelta(seconds=20), last_seen=t0 - timedelta(seconds=10),
        title="t44 newer true match",
    )
    newer_id = int(newer.id)
    assert newer_id > older_id
    db.expunge_all()
    got = incidents_service._find_merge_incident(db, rule, group, first, last, window)
    assert got is not None and int(got.id) == newer_id
    db.expunge_all()
    oracle = _brute_force_oracle(db, rule, group, first, last, window)
    assert oracle is not None and int(oracle.id) == newer_id

    inv_group = json.dumps(["10.44.3.2"])
    investigating = _mk_incident(
        db,
        status="investigating",
        extra={"correlation_rule_id": rule_id, "group_key": inv_group},
        first_seen=t0 - timedelta(seconds=20), last_seen=t0 - timedelta(seconds=10),
        title="t44 investigating true match",
    )
    db.expunge_all()
    got_inv = incidents_service._find_merge_incident(db, rule, inv_group, first, last, window)
    assert got_inv is not None and int(got_inv.id) == int(investigating.id)
    db.expunge_all()
    oracle_inv = _brute_force_oracle(db, rule, inv_group, first, last, window)
    assert oracle_inv is not None and int(oracle_inv.id) == int(investigating.id)

    closed_group = json.dumps(["10.44.3.3"])
    closed = _mk_incident(
        db,
        status="closed",
        extra={"correlation_rule_id": rule_id, "group_key": closed_group},
        first_seen=t0 - timedelta(seconds=20), last_seen=t0 - timedelta(seconds=10),
        title="t44 closed must not merge",
    )
    assert closed.id is not None
    db.expunge_all()
    assert incidents_service._find_merge_incident(db, rule, closed_group, first, last, window) is None
    db.expunge_all()
    assert _brute_force_oracle(db, rule, closed_group, first, last, window) is None


def test_sql_superset_keeps_python_numeric_equivalence_for_json_float_and_bool(db_session):
    db = db_session
    t0 = datetime(2026, 12, 19, 14, 0, tzinfo=timezone.utc)
    window = timedelta(seconds=60)
    first, last = t0, t0 + timedelta(seconds=10)
    cases = [
        ("float-one", SimpleNamespace(id=1), 1.0, True),
        ("bool-true", SimpleNamespace(id=1), True, True),
        ("bool-false", SimpleNamespace(id=0), False, True),
        ("string-one", SimpleNamespace(id=1), "1", False),
    ]
    for group, rule_alias, rule_value, should_match in cases:
        row = _mk_incident(
            db,
            extra={"correlation_rule_id": rule_value, "group_key": group},
            first_seen=t0 - timedelta(seconds=20), last_seen=t0 - timedelta(seconds=10),
            title="t44 python equality " + group,
        )
        db.expunge_all()
        got = incidents_service._find_merge_incident(db, rule_alias, group, first, last, window)
        got_id = int(got.id) if got is not None else None
        db.expunge_all()
        oracle = _brute_force_oracle(db, rule_alias, group, first, last, window)
        oracle_id = int(oracle.id) if oracle is not None else None
        assert got_id == oracle_id, group
        assert got_id == (int(row.id) if should_match else None), group


def test_alert_created_correlates_merges_existing_and_creates_new_incident(db_session):
    db = db_session
    db.execute(update(CorrelationRule).values(enabled=False))
    db.commit()
    rule = _mk_rule(db, "t44-alert-event-rule", priority=1, min_alerts=2, window_seconds=600)
    rule_id = int(rule.id)
    rule_name = rule.name
    now = utcnow()

    existing_group = json.dumps(["10.44.10.1"])
    existing = _mk_incident(
        db,
        extra={"correlation_rule_id": rule_id, "group_key": existing_group, "auto_created": True},
        first_seen=now - timedelta(seconds=30), last_seen=now - timedelta(seconds=5),
        title="t44 pre-existing open incident",
    )
    existing_id = int(existing.id)

    # One alert is below min_alerts=2, but matching an existing open incident
    # must still merge through the real alert.created handler.
    a1 = _mk_alert(db, dst_ip="10.44.10.1", timestamp=utcnow())
    incidents_service.handle_alert_event({"type": "alert.created", "data": {"id": a1}})
    db.expire_all()
    assert db.get(Alert, a1).incident_id == existing_id
    merged = db.get(Incident, existing_id)
    assert merged is not None and merged.alert_count == 1
    assert int(db.scalar(select(func.count()).select_from(Incident)) or 0) == 1

    a2 = _mk_alert(db, dst_ip="10.44.10.1", timestamp=utcnow())
    incidents_service.handle_alert_event({"type": "alert.created", "data": {"id": a2}})
    db.expire_all()
    assert db.get(Alert, a2).incident_id == existing_id
    merged = db.get(Incident, existing_id)
    assert merged is not None and merged.alert_count == 2
    assert int(db.scalar(select(func.count()).select_from(Incident)) or 0) == 1

    # No existing incident for this group: the first alert stays pending, and
    # the second one reaches min_alerts and creates a new incident.
    new_group = json.dumps(["10.44.10.2"])
    a3 = _mk_alert(db, dst_ip="10.44.10.2", timestamp=utcnow())
    incidents_service.handle_alert_event({"type": "alert.created", "data": {"id": a3}})
    db.expire_all()
    assert db.get(Alert, a3).incident_id is None
    assert int(db.scalar(select(func.count()).select_from(Incident)) or 0) == 1

    a4 = _mk_alert(db, dst_ip="10.44.10.2", timestamp=utcnow())
    incidents_service.handle_alert_event({"type": "alert.created", "data": {"id": a4}})
    db.expire_all()
    third = db.get(Alert, a3)
    fourth = db.get(Alert, a4)
    assert third is not None and fourth is not None
    assert third.incident_id is not None and third.incident_id == fourth.incident_id
    assert third.incident_id != existing_id
    created = db.get(Incident, third.incident_id)
    assert created is not None
    assert created.title.startswith(rule_name)
    assert created.status == "open" and created.alert_count == 2
    assert created.extra.get("correlation_rule_id") == rule_id
    assert created.extra.get("group_key") == new_group
    assert (created.extra.get("group_by") or []) == ["dst_ip"]
    assert int(db.scalar(select(func.count()).select_from(Incident)) or 0) == 2
    # The existing incident is unchanged by the creation in another group.
    merged = db.get(Incident, existing_id)
    assert merged is not None and merged.alert_count == 2
    # Explicit type import sanity: group key helper is the same contract used
    # by correlation for this rule.
    assert rules_mod.compute_group_key(rule, third) == new_group
