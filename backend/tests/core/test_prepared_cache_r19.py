"""r19: xmin/relnode prepared-cache tokens invalidate on every PostgreSQL DML."""
from __future__ import annotations

import pytest
from sqlalchemy import select, text, update

from app.core import SessionLocal
from app.core.settings_service import get_setting
from app.domains.detection import prepared_cache
from app.domains.detection import service as detection_service
from app.models.signature import IdsRule
from app.models.system import SystemSetting


@pytest.fixture(autouse=True)
def _clear_prepared_cache():
    prepared_cache.clear()
    yield
    prepared_cache.clear()


def _seed_rule(db, sid="R19IDS0001", pattern="R19MARK"):
    db.execute(update(IdsRule).values(enabled=False))
    row = db.scalar(select(SystemSetting).where(SystemSetting.key == "detection.engines"))
    assert row is not None
    row.value = {**dict(get_setting(db, "detection.engines", {})), "ids": True}
    db.add(IdsRule(
        sid=sid, name="r19 cache rule", description="r19 cache invalidation",
        protocol="http", pattern_type="contains", pattern=pattern, match={},
        alert_type="r19_cache_probe", category="generic", severity="low",
        enabled=True, is_builtin=False, source="custom", tags=["r19"],
    ))
    db.commit()


def _ids_acquire(db, monkeypatch):
    current = detection_service._load_prepared_kind
    calls = getattr(current, "_r19_calls", None)
    if calls is None:
        calls = []
        original = current

        def spy(inner_db, kind):
            calls.append(kind)
            return original(inner_db, kind)

        spy._r19_calls = calls
        monkeypatch.setattr(detection_service, "_load_prepared_kind", spy)
    ctx = detection_service.prepare_batch_context(db, ids=True, cache=True)
    return ctx, calls


def test_xmin_token_hits_until_dml_then_invalidates_each_operation(clean_db, monkeypatch):
    with SessionLocal() as db:
        _seed_rule(db)
        first, calls = _ids_acquire(db, monkeypatch)
        assert calls == ["ids"]
        token1 = prepared_cache.backend_fingerprint(db, "ids")
        # A second read with no DML is the same token and reuses the payload.
        second, calls = _ids_acquire(db, monkeypatch)
        assert calls == ["ids"]
        assert prepared_cache.backend_fingerprint(db, "ids") == token1
        assert second.ids_rules[0] is first.ids_rules[0]

        # No-op UPDATE of a non-searchable column: new xmin / new row version.
        db.execute(text("UPDATE ids_rules SET description = description WHERE sid = 'R19IDS0001'"))
        db.commit()
        token2 = prepared_cache.backend_fingerprint(db, "ids")
        assert token2 != token1
        third, calls = _ids_acquire(db, monkeypatch)
        assert calls == ["ids", "ids"]
        assert third.ids_rules[0] is not first.ids_rules[0]

        # Content change that does not touch updated_at.
        db.execute(text("UPDATE ids_rules SET pattern = 'R19CHANGED' WHERE sid = 'R19IDS0001'"))
        db.commit()
        token3 = prepared_cache.backend_fingerprint(db, "ids")
        assert token3 != token2
        _, calls = _ids_acquire(db, monkeypatch)
        assert len(calls) == 3

        # INSERT visibility.
        db.add(IdsRule(
            sid="R19IDS0002", name="second", description="x", protocol="http",
            pattern_type="contains", pattern="R19SECOND", match={},
            alert_type="r19_probe", category="generic", severity="low",
            enabled=True, is_builtin=False, source="custom", tags=["r19"],
        ))
        db.commit()
        token4 = prepared_cache.backend_fingerprint(db, "ids")
        assert token4 != token3
        ctx4, calls = _ids_acquire(db, monkeypatch)
        assert len(calls) == 4
        assert {r.sid for r in ctx4.ids_rules} == {"R19IDS0001", "R19IDS0002"}

        # DELETE visibility.
        db.execute(text("DELETE FROM ids_rules WHERE sid = 'R19IDS0002'"))
        db.commit()
        token5 = prepared_cache.backend_fingerprint(db, "ids")
        assert token5 != token4
        _, calls = _ids_acquire(db, monkeypatch)
        assert len(calls) == 5

        # TRUNCATE changes both count and the table storage identity.
        db.execute(text("TRUNCATE ids_rules"))
        db.commit()
        token6 = prepared_cache.backend_fingerprint(db, "ids")
        assert token6 != token5
        ctx6, calls = _ids_acquire(db, monkeypatch)
        assert len(calls) == 6
        assert ctx6.ids_rules == []

        # Recreate visible content; rebuild after the truncate miss.
        _seed_rule(db)
        token7 = prepared_cache.backend_fingerprint(db, "ids")
        assert token7 not in {token1, token2, token3, token4, token5, token6}
        ctx7, calls = _ids_acquire(db, monkeypatch)
        assert len(calls) == 7
        assert len(ctx7.ids_rules) == 1


def test_same_transaction_multiwrite_uses_exact_content_token(clean_db, monkeypatch):
    with SessionLocal() as db:
        _seed_rule(db)
        prepared_cache.clear()
        fp0 = prepared_cache.backend_fingerprint(db, "ids")
        db.execute(text("UPDATE ids_rules SET pattern = 'R19TX_A' WHERE sid = 'R19IDS0001'"))
        fp1 = prepared_cache.backend_fingerprint(db, "ids")
        db.execute(text("UPDATE ids_rules SET pattern = 'R19TX_B' WHERE sid = 'R19IDS0001'"))
        fp2 = prepared_cache.backend_fingerprint(db, "ids")
        # All writes share the same xmin in this transaction; the local-write
        # branch must therefore fall back to exact row content, not xmin alone.
        assert len({fp0, fp1, fp2}) == 3
        ctx, calls = _ids_acquire(db, monkeypatch)
        assert calls == ["ids"]
        assert ctx.ids_rules[0].pattern == "R19TX_B"
        db.rollback()
        # Rolled-back content cannot satisfy a later fresh transaction.
        fp_after = prepared_cache.backend_fingerprint(db, "ids")
        assert fp_after == fp0


def test_vacuum_full_rewrite_invalidates_and_preserves_content(clean_db, monkeypatch):
    with SessionLocal() as db:
        _seed_rule(db)
        token1 = prepared_cache.backend_fingerprint(db, "ids")
        # End the read transaction so VACUUM FULL can take its table lock.
        db.commit()
        with db.get_bind().connect().execution_options(isolation_level="AUTOCOMMIT") as conn:
            conn.exec_driver_sql("VACUUM FULL ids_rules")
        token2 = prepared_cache.backend_fingerprint(db, "ids")
        assert token2 != token1
        ctx, calls = _ids_acquire(db, monkeypatch)
        assert calls == ["ids"]
        assert [r.pattern for r in ctx.ids_rules] == ["R19MARK"]


def test_telemetry_scope_counts_hit_and_rebuild(clean_db, monkeypatch):
    with SessionLocal() as db:
        _seed_rule(db)
        with prepared_cache.capture_telemetry() as t1:
            _ids_acquire(db, monkeypatch)
        assert t1["misses"] == 1 and t1["rebuilds"] == 1 and t1["hits"] == 0
        assert t1["fingerprints"] == 2 and t1["fingerprint_ms"] > 0
        with prepared_cache.capture_telemetry() as t2:
            _ids_acquire(db, monkeypatch)
        assert t2["hits"] == 1 and t2["rebuilds"] == 0 and t2["misses"] == 0
        assert t2["fingerprints"] == 1
