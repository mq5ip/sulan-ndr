"""t36: candidate-scoped IOC lookup and batch alert-path regressions."""
from __future__ import annotations

import threading
from datetime import timedelta

from sqlalchemy import event, select

from app.core import utcnow
from app.core.db import SessionLocal, engine
from app.domains.intel import matcher
from app.domains.intel.normalize import normalize_ioc
from app.models import Alert, Flow, Ioc


def _ioc(db, ioc_type: str, value: str, **kw) -> Ioc:
    defaults = dict(
        ioc_type=ioc_type,
        value=value,
        normalized_value=normalize_ioc(ioc_type, value),
        threat_type="c2",
        threat_level="malicious",
        confidence=90.0,
        source="t36-candidate-test",
        is_active=True,
    )
    defaults.update(kw)
    row = Ioc(**defaults)
    db.add(row)
    return row


def _flow(db, *, src: str, dst: str) -> Flow:
    now = utcnow().replace(microsecond=0)
    row = Flow(
        src_ip=src, src_port=40000, dst_ip=dst, dst_port=443,
        protocol="TCP", app_protocol="TLS", direction="outbound",
        start_time=now - timedelta(seconds=10), end_time=now,
        duration_ms=10000.0, packets_fwd=5, packets_rev=5,
        bytes_fwd=600, bytes_rev=900, packets_total=10, bytes_total=1500,
    )
    db.add(row)
    db.commit()
    return row


def _event(flow: Flow) -> dict:
    return {"type": "flow.created", "data": {"flow_id": flow.id}}


def test_load_active_iocs_batch_only_fetches_observed_candidates(clean_db):
    """Unrelated active IOCs are neither returned nor cached; misses stay negative."""
    db = SessionLocal()
    listener = None
    try:
        now = utcnow()
        target = "203.0.113.10"
        expired = "203.0.113.11"
        inactive = "203.0.113.12"
        benign = "203.0.113.99"
        benign_late = "203.0.113.100"
        domain_target = "bad.t36.invalid"
        domain_miss = "clean.t36.invalid"
        hit = _ioc(db, "ip", target)
        _ioc(db, "ip", expired, expires_at=now - timedelta(minutes=5))
        _ioc(db, "ip", inactive, is_active=False)
        _ioc(db, "domain", domain_target)
        # Populate more active addresses than this batch ever mentions.
        unrelated = [f"198.18.{i // 256}.{i % 256}" for i in range(600)]
        db.add_all([_ioc(db, "ip", value) for value in unrelated])
        db.add(_ioc(db, "domain", "unseen.t36.invalid"))
        db.commit()
        captured: list[tuple[str, object]] = []
        owner_thread = threading.get_ident()

        def before_cursor_execute(conn, cursor, statement, parameters, context, executemany):
            if threading.get_ident() != owner_thread:
                return
            if "FROM iocs" in statement:
                captured.append((statement, parameters))

        listener = before_cursor_execute
        event.listen(engine, "before_cursor_execute", listener)
        db.info["_ndr_ioc_batch_cache"] = {}
        first = matcher._load_active_iocs(
            db, "ip", [target, target, expired, inactive, benign, "", None], now
        )
        assert list(first) == [target] and first[target] is hit
        cache = db.info["_ndr_ioc_batch_cache"]
        assert set(cache) == {"ip"}
        ip_cache = cache["ip"]
        assert set(ip_cache) == {target, expired, inactive, benign}
        assert ip_cache[target] is hit
        assert all(ip_cache[v] is None for v in (expired, inactive, benign))
        assert not (set(unrelated) & set(ip_cache))
        assert len(captured) == 1
        sql, params = captured[0]
        assert "iocs.normalized_value IN" in sql
        assert target in str(params) and benign in str(params)
        assert unrelated[0] not in str(params) and unrelated[-1] not in str(params)

        # Only the genuinely new candidate is selected.  Hits and negative
        # entries already in this batch do not trigger another query.
        second = matcher._load_active_iocs(db, "ip", [target, benign, benign_late], now)
        assert list(second) == [target]
        assert set(ip_cache) == {target, expired, inactive, benign, benign_late}
        assert ip_cache[benign_late] is None
        assert len(captured) == 2
        sql, params = captured[1]
        assert benign_late in str(params)
        assert f"'{target}'" not in str(params) and f"'{benign}'" not in str(params)
        third = matcher._load_active_iocs(db, "ip", [target, benign, benign_late], now)
        assert list(third) == [target]
        assert len(captured) == 2

        # Cache partitions are independent by IOC type; unrelated domains are
        # not fetched merely because a domain candidate is observed.
        domains = matcher._load_active_iocs(db, "domain", [domain_target, domain_miss], now)
        assert list(domains) == [domain_target]
        assert set(cache) == {"ip", "domain"}
        assert set(cache["domain"]) == {domain_target, domain_miss}
        assert cache["domain"][domain_miss] is None
        assert "unseen.t36.invalid" not in cache["domain"]
        assert len(captured) == 3
    finally:
        if listener is not None:
            event.remove(engine, "before_cursor_execute", listener)
        db.info.pop("_ndr_ioc_batch_cache", None)
        db.close()


def test_capture_batch_matches_low_rate_and_preserves_alert_path(db_session):
    """A large active IOC set keeps one hit per matching flow/field group."""
    db = db_session
    now = utcnow()
    target_a = "203.0.113.10"
    target_b = "198.51.100.20"
    ioc_a = _ioc(db, "ip", target_a, threat_level="malicious")
    ioc_b = _ioc(db, "ip", target_b, threat_level="suspicious", threat_type="dga")
    ioc_expired = _ioc(db, "ip", "203.0.113.11", expires_at=now - timedelta(minutes=5))
    ioc_inactive = _ioc(db, "ip", "203.0.113.12", is_active=False)
    unrelated = [_ioc(db, "ip", f"198.18.{i // 256}.{i % 256}", threat_level="suspicious") for i in range(600)]
    db.commit()
    f_dst = _flow(db, src="10.0.0.5", dst=target_a)
    f_miss = _flow(db, src="10.0.0.6", dst="192.0.2.44")
    f_both = _flow(db, src=target_a, dst=target_b)
    f_filtered = _flow(db, src="203.0.113.11", dst="203.0.113.12")
    f_src = _flow(db, src=target_a, dst="192.0.2.45")
    matcher._handle_capture_batch(
        [_event(row) for row in (f_dst, f_miss, f_both, f_filtered, f_src)]
    )
    db.expire_all()
    alerts = db.scalars(
        select(Alert).where(Alert.source == "intel").order_by(Alert.id)
    ).all()
    by_key = {a.dedup_key: a for a in alerts}
    expected = {
        f"ioc:{ioc_a.id}:flow:{f_dst.id}": (ioc_a, ["dst_ip"], "high"),
        f"ioc:{ioc_a.id}:flow:{f_both.id}": (ioc_a, ["src_ip"], "high"),
        f"ioc:{ioc_b.id}:flow:{f_both.id}": (ioc_b, ["dst_ip"], "medium"),
        f"ioc:{ioc_a.id}:flow:{f_src.id}": (ioc_a, ["src_ip"], "high"),
    }
    assert set(by_key) == set(expected)
    assert len(alerts) == 4
    for key, (ioc, fields, severity) in expected.items():
        alert = by_key[key]
        assert alert.alert_type == "ioc_match" and alert.engine == "intel"
        assert alert.ioc_id == ioc.id
        assert alert.confidence == 90.0
        assert alert.severity == severity
        assert alert.hit_count == 1
        assert alert.evidence["matched_fields"] == fields
        assert alert.evidence["ioc"]["normalized_value"] == ioc.normalized_value
        assert alert.evidence["entity_id"] == int(key.rsplit(":", 1)[1])
    assert by_key[f"ioc:{ioc_a.id}:flow:{f_dst.id}"].dst_ip == target_a
    assert by_key[f"ioc:{ioc_b.id}:flow:{f_both.id}"].dst_ip == target_b
    assert by_key[f"ioc:{ioc_a.id}:flow:{f_both.id}"].src_ip == target_a
    assert db.get(Ioc, ioc_a.id).hit_count == 3
    assert db.get(Ioc, ioc_b.id).hit_count == 1
    assert db.get(Ioc, ioc_a.id).last_hit_at is not None
    assert db.get(Ioc, ioc_b.id).last_hit_at is not None
    assert db.get(Ioc, ioc_expired.id).hit_count == 0
    assert db.get(Ioc, ioc_inactive.id).hit_count == 0
    assert all(db.get(Ioc, row.id).hit_count == 0 for row in unrelated)


def test_capture_batch_cache_and_new_active_ioc_visible_next_batch(db_session):
    """Negative/hit entries live for one batch only; later DB changes apply."""
    db = db_session
    target = "203.0.113.50"
    fresh = "203.0.113.51"
    old_ioc = _ioc(db, "ip", target)
    db.commit()
    first_flow = _flow(db, src="10.0.0.5", dst=target)
    matcher._handle_capture_batch([_event(first_flow)])
    db.expire_all()
    first = db.scalars(select(Alert).where(Alert.source == "intel")).all()
    assert len(first) == 1 and first[0].ioc_id == old_ioc.id
    assert db.get(Ioc, old_ioc.id).hit_count == 1

    old_ioc.is_active = False
    new_ioc = _ioc(db, "ip", fresh)
    db.commit()
    stale_flow = _flow(db, src="10.0.0.6", dst=target)
    fresh_flow = _flow(db, src="10.0.0.7", dst=fresh)
    matcher._handle_capture_batch([_event(stale_flow), _event(fresh_flow)])
    db.expire_all()
    alerts = db.scalars(select(Alert).where(Alert.source == "intel").order_by(Alert.id)).all()
    assert len(alerts) == 2
    assert alerts[1].ioc_id == new_ioc.id
    assert alerts[1].flow_id == fresh_flow.id
    assert alerts[1].dedup_key == f"ioc:{new_ioc.id}:flow:{fresh_flow.id}"
    assert db.get(Ioc, old_ioc.id).hit_count == 1
    assert db.get(Ioc, new_ioc.id).hit_count == 1
