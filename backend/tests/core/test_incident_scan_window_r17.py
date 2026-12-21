"""r17: scanned counts the limited window before SQL prefilter; candidates stay exact."""
from __future__ import annotations

from datetime import timedelta
from types import SimpleNamespace

from sqlalchemy import insert, select

from app.core import SessionLocal, utcnow
from app.domains.incidents import rules as rules_mod
from app.domains.incidents import service as incidents_service
from app.models.alert import Alert
from app.models.incident import CorrelationRule


def test_scanned_is_full_limited_window_and_prefilter_matches_evaluator(clean_db):
    now = utcnow()
    condition = {
        "operator": "and",
        "items": [
            {"field": "alert_type", "op": "eq", "value": "r17_scan"},
            {"field": "src_ip", "op": "startswith", "value": "10.17."},
        ],
    }
    # 5008 in-window rows: 5000 matching + non-matching rows interleaved.  The
    # LIMIT-5000 window keeps the earliest rows, so the non-matching rows inside
    # that window must be counted in scanned yet never evaluated as candidates.
    rows = []
    total = 5008
    for i in range(total):
        non_match = i in (1, 2500, 5006, 5007)
        rows.append({
            "alert_uid": f"INC-R17-SCAN-{i:05d}",
            "title": f"r17 scan {i}",
            "severity": "low",
            "status": "new",
            "source": "ids",
            "engine": "signature",
            "alert_type": "r17_other" if non_match and i not in (5006, 5007) else "r17_scan",
            "src_ip": "192.0.2.200" if i in (5006, 5007) else "10.17.0.1",
            "dst_ip": "198.51.100.17",
            "first_seen": now - timedelta(seconds=total - i),
            "last_seen": now - timedelta(seconds=total - i),
            "created_at": now - timedelta(seconds=total - i),
            "updated_at": now,
            "evidence": {}, "tags": [], "false_positive": False, "hit_count": 1,
        })
    rule = CorrelationRule(
        name="r17-scan-window", enabled=True, priority=1, conditions=condition,
        group_by=["dst_ip"], window_seconds=60, min_alerts=10**6,
        severity="high", attack_type="r17_scan", mitre_stages=[], is_builtin=False,
    )
    with SessionLocal() as db:
        db.execute(insert(Alert), rows)
        db.commit()
        since = now - timedelta(hours=2)
        limited = (
            incidents_service._alert_lite_select()
            .where(Alert.incident_id.is_(None), Alert.false_positive.is_(False),
                   Alert.last_seen >= since)
            .order_by(Alert.last_seen.asc(), Alert.id.asc())
            .limit(5000)
        )
        all_rows = list(db.execute(limited).all())
        assert len(all_rows) == 5000  # total-window cut, not the 5008-row table
        evaluator_ids = [
            int(a.id) for a in all_rows if rules_mod.evaluate_conditions(condition, a)
        ]
        assert len(evaluator_ids) == 4998
        bounded = limited.subquery()
        sub_model = SimpleNamespace(**{c.name: bounded.c[c.name] for c in incidents_service._ALERT_LITE_COLUMNS})
        prefilter = rules_mod.sql_prefilter(condition, sub_model)
        assert prefilter is not None
        sql_candidates = list(db.execute(
            select(bounded).where(prefilter)
            .order_by(bounded.c.last_seen.asc(), bounded.c.id.asc())
        ).all())
        assert [int(a.id) for a in sql_candidates] == evaluator_ids

        res = incidents_service._correlate_rule(
            db, rule, now=now, lookback_seconds=7200, use_existing=False,
        )
        assert res["scanned"] == 5000
        assert res["matched"] == len(evaluator_ids) == 4998
        assert res["created"] == 0 and res["linked"] == 0 and res["incidents"] == []
        # Below-threshold clusters never trigger writes, so the result is purely
        # a count/evaluation oracle over the same limited window.
        db.rollback()
