"""t56: bounded prepared-context cache with complete DB content validation."""
from __future__ import annotations

import json
import threading
import uuid
from types import SimpleNamespace

import pytest
from sqlalchemy import event, select, text, update

from app.core import SessionLocal
from app.domains.detection import app_engine, av_engine, ids_engine, prepared_cache
from app.domains.detection import service as detection_service
from app.models.signature import AppSignature, AvSignature, IdsRule
from app.models.system import SystemSetting


@pytest.fixture(autouse=True)
def _clean_prepared_cache_around_test():
    prepared_cache.clear()
    yield
    prepared_cache.clear()


def _spy_builder(monkeypatch):
    original = detection_service._load_prepared_kind
    calls = []

    def spy(db, kind):
        calls.append(kind)
        return original(db, kind)

    monkeypatch.setattr(detection_service, "_load_prepared_kind", spy)
    return calls, original


def _engines(db):
    row = db.scalar(select(SystemSetting).where(SystemSetting.key == "detection.engines"))
    assert row is not None
    return {**detection_service._DEFAULT_ENGINES, **dict(row.value or {})}


def _set_engines(db, **changes):
    row = db.scalar(select(SystemSetting).where(SystemSetting.key == "detection.engines"))
    assert row is not None
    row.value = {**_engines(db), **changes}
    db.commit()


def _ids_rule(sid="T56IDS0001", pattern="T56_IDS_ALPHA"):
    return IdsRule(
        sid=sid, name="t56 ids rule", protocol="http", pattern_type="contains",
        pattern=pattern, match={}, category="generic", severity="medium",
        alert_type="t56_ids_probe", enabled=True, is_builtin=False, source="custom",
    )


def _http_flow(host):
    return SimpleNamespace(
        protocol="TCP", app_protocol="HTTP", dst_port=8080, src_port=50000,
        src_ip="192.0.2.56", dst_ip="192.0.2.57", meta={},
        http={"host": host, "request": {"method": "GET", "uri": "/t56", "host": host, "headers": {}}},
    )


def _av_rule(signature_id="T56AV0001", pattern="T56_AV_ALPHA", **extra):
    return AvSignature(
        signature_id=signature_id, name="t56 av rule", match_type="string",
        pattern=pattern, pattern_encoding="ascii", enabled=True,
        is_builtin=False, source="custom", severity="high", **extra,
    )


def _app_rule(app_id="t56.app.rule", host="t56-first.invalid", **extra):
    return AppSignature(
        app_id=app_id, name="t56 app rule", protocol="http", enabled=True,
        is_builtin=False, source="custom", confidence=87.5, category="web",
        match={"protocols": ["http"], "http_hosts": [host]}, **extra,
    )


def _av_ids(ctx):
    return [sig.signature_id for sig in ctx.av_signatures]


def _scan_av(ctx, data):
    return av_engine.scan_signatures(
        ctx.av_signatures, data=data, hashes={"size": len(data)}, filename="t56-probe.bin"
    )


def _app_ids(ctx, db, host):
    result = detection_service.identify_apps(
        db, flow=_http_flow(host), batch_context=ctx, persist=False
    )
    return [item["app_id"] for item in result["matches"]]


def test_prepared_contexts_are_plain_reused_and_fresh_per_batch(clean_db, monkeypatch):
    calls, _ = _spy_builder(monkeypatch)
    with SessionLocal() as db:
        db.add(_ids_rule())
        db.add(_app_rule())
        db.add(_av_rule())
        db.commit()
        first = detection_service.prepare_batch_context(db, ids=True, app=True, av=True, cache=True)
        assert calls == ["ids", "app", "av"]
        assert first.ids_prepared and first.app_prepared and first.av_signatures
        assert first.app_version
        for row in first.ids_rules + first.app_rules + first.av_signatures:
            assert not hasattr(row, "_sa_instance_state")
        for rule in first.app_prepared:
            assert not hasattr(rule, "_sa_instance_state")
            assert type(rule).__name__ == "PreparedAppRule"
        first.dedup_window_seconds = 777
        first.dedup_window_setting = 777
        first_ids = first.ids_prepared[0]
    with SessionLocal() as db:
        second = detection_service.prepare_batch_context(db, ids=True, app=True, av=True, cache=True)
        assert calls == ["ids", "app", "av"], "a same-content shortest possible batch should only run fingerprints"
        assert second is not first
        assert second.ids_prepared[0] is first_ids, "hit shares the deeply immutable projection without copying"
        assert second.ids_rules is not first.ids_rules and second.ids_prepared is not first.ids_prepared
        assert second.ids_prepared[0].rule.sid == first_ids.rule.sid == "T56IDS0001"
        assert second.dedup_window_seconds is None and second.dedup_window_setting is None
        assert second.engine_config == first.engine_config
        assert [r.sid for r in second.ids_rules] == [r.sid for r in first.ids_rules]
        assert not hasattr(second.av_signatures[0], "_sa_instance_state")
        with pytest.raises(AttributeError):
            first_ids.pattern = "MUTATED"  # type: ignore[misc]
        with pytest.raises((AttributeError, TypeError)):
            first.ids_rules[0].pattern = "MUTATED"  # type: ignore[misc]
        uncached = detection_service.prepare_batch_context(db, ids=True, app=True, av=True)
        assert calls == ["ids", "app", "av"], "direct/fallback calls bypass the cached loader entirely"
        assert uncached is not second and uncached.ids_prepared is not second.ids_prepared
        assert uncached.ids_rules[0] is not second.ids_rules[0]
        assert uncached.ids_prepared[0] is not second.ids_prepared[0]
        with pytest.raises(AttributeError):
            uncached.ids_rules[0].pattern = "MUTATED"  # type: ignore[misc]




def test_caller_mutation_is_rejected_and_cannot_poison_shared_payload(clean_db, monkeypatch):
    calls, _ = _spy_builder(monkeypatch)
    with SessionLocal() as db:
        db.add(_ids_rule())
        db.add(_app_rule())
        db.add(_av_rule())
        db.commit()

    def load(db):
        return detection_service.prepare_batch_context(db, ids=True, app=True, av=True, cache=True)

    with SessionLocal() as db:
        first = load(db)
        assert calls == ["ids", "app", "av"]
        # Every exposed plain-data layer rejects mutation: rows, derived
        # matchers, nested JSON lists and tag tuples. Shared hits can therefore
        # never observe poisoned values from another batch.
        with pytest.raises((AttributeError, TypeError)):
            first.ids_rules[0].pattern = "POISONED_ORIGINAL"  # type: ignore[misc]
        with pytest.raises(AttributeError):
            first.ids_prepared[0].pattern = "POISONED_PREPARED"  # type: ignore[misc]
        with pytest.raises(AttributeError):
            first.ids_prepared[0].pat = "poisoned_prepared"  # type: ignore[misc]
        app_match = first.app_rules[0].match
        assert isinstance(app_match, dict) and app_match["http_hosts"][0] == "t56-first.invalid"
        with pytest.raises(TypeError):
            app_match["http_hosts"][0] = "poison.invalid"  # type: ignore[index]
        with pytest.raises(TypeError):
            app_match["http_hosts"] = ["poison.invalid"]  # type: ignore[index]
        with pytest.raises(TypeError):
            app_match.update({"http_hosts": ["poison.invalid"]})
        with pytest.raises(TypeError):
            app_match |= {"http_hosts": ["poison.invalid"]}
        with pytest.raises(AttributeError):
            first.av_signatures[0].pattern = "POISONED_AV"  # type: ignore[misc]
        with pytest.raises(AttributeError):
            first.av_signatures[0].tags = ["poisoned"]  # type: ignore[misc]
        with pytest.raises(AttributeError):
            del first.av_signatures[0].pattern  # type: ignore[misc]
        assert not hasattr(first.av_signatures[0], "__dict__")

        second = load(db)
        assert calls == ["ids", "app", "av"], "a hit must not rebuild or reuse caller-mutated values"
        assert second is not first
        assert second.ids_rules[0] is first.ids_rules[0]
        assert second.ids_prepared[0] is first.ids_prepared[0]
        assert second.app_rules[0] is first.app_rules[0]
        assert second.av_signatures[0] is first.av_signatures[0]
        assert second.ids_rules[0].pattern == "T56_IDS_ALPHA"
        assert second.ids_prepared[0].pattern == "T56_IDS_ALPHA"
        assert second.ids_prepared[0].pat != "poisoned_prepared"
        assert second.app_rules[0].match == {"protocols": ("http",), "http_hosts": ("t56-first.invalid",)}
        assert isinstance(second.app_rules[0].match, dict)
        assert second.app_rules[0].match["http_hosts"] == ("t56-first.invalid",)
        assert second.av_signatures[0].pattern == "T56_AV_ALPHA"
        assert second.av_signatures[0].tags != ("poisoned",)
        assert _app_ids(second, db, "t56-first.invalid") == ["t56.app.rule"]
        assert _app_ids(second, db, "poison.invalid") == []
        assert [m.signature.signature_id for m in _scan_av(second, b"T56_AV_ALPHA")] == ["T56AV0001"]
        assert _scan_av(second, b"POISONED_AV") == []

        # Each context owns only its outer lists and dedup fields. Clearing
        # them does not affect another batch's fresh containers.
        first.ids_rules.clear()
        first.ids_prepared.clear()
        first.app_rules.clear()
        first.app_prepared.clear()
        first.av_signatures.clear()
        assert first.ids_prepared == [] and second.ids_prepared
        third = load(db)
        assert third.ids_prepared is not first.ids_prepared
        assert third.ids_prepared[0] is second.ids_prepared[0]
        assert third.ids_rules and third.ids_prepared and third.app_rules and third.app_prepared and third.av_signatures
        assert third.ids_prepared[0].pattern == "T56_IDS_ALPHA"
        assert third.av_signatures[0].pattern == "T56_AV_ALPHA"
        assert calls == ["ids", "app", "av"]



def test_regex_scoped_prepared_ids_share_immutable_regex_and_scope(clean_db, monkeypatch):
    calls, _ = _spy_builder(monkeypatch)
    with SessionLocal() as db:
        db.add(IdsRule(
            sid="T56REGEX0001", name="t56 scoped regex", protocol="http", pattern_type="regex",
            pattern=r"/t56", match={"methods": ["GET"], "path": "/t56", "host": "t56-first.invalid"},
            category="generic", severity="medium", alert_type="t56_regex", enabled=True,
            is_builtin=False, source="custom",
        ))
        db.commit()
        first = detection_service.prepare_batch_context(db, ids=True, cache=True)
        assert calls == ["ids"] and len(first.ids_prepared) == 1
        rule = first.ids_prepared[0]
        assert rule.regex is not None and rule.scope_filter is not None
        assert rule.regex.pattern == r"/t56"
        ctx = ids_engine.build_context(flow=_http_flow("t56-first.invalid"))
        assert [m.rule.sid for m in ids_engine.scan_prepared_rules(first.ids_prepared, ctx)] == ["T56REGEX0001"]

        again = detection_service.prepare_batch_context(db, ids=True, cache=True)
        copied = again.ids_prepared[0]
        assert calls == ["ids"], "regex/scope projection is reused from the cache without recompiling"
        assert copied is rule and copied.regex is rule.regex and copied.scope_filter is rule.scope_filter
        assert copied.regex.pattern == r"/t56" and copied.scope_filter is not None
        assert copied.scope_filter == rule.scope_filter
        assert copied.rule is rule.rule and copied.rule.sid == "T56REGEX0001"
        with pytest.raises(AttributeError):
            copied.pattern = "mutated"  # type: ignore[misc]
        with pytest.raises(AttributeError):
            copied.scope_filter.path = "/mutated"  # type: ignore[misc]
        with pytest.raises((AttributeError, TypeError)):
            copied.rule.match["path"] = "/mutated"  # type: ignore[index]
        assert [m.rule.sid for m in ids_engine.scan_prepared_rules(again.ids_prepared, ctx)] == ["T56REGEX0001"]

def test_ids_fingerprint_detects_orm_and_raw_sql_mutations(clean_db, monkeypatch):
    calls, _ = _spy_builder(monkeypatch)
    with SessionLocal() as db:
        db.add(_ids_rule())
        db.commit()

    def load():
        with SessionLocal() as db:
            return detection_service.prepare_batch_context(db, ids=True, cache=True)

    def custom(ctx):
        return next(r for r in ctx.ids_rules if r.sid == "T56IDS0001")

    first = load()
    assert custom(first).pattern == "T56_IDS_ALPHA" and len(calls) == 1
    repeated = load()
    assert custom(repeated) is custom(first), "a hit shares the immutable rule without copying"
    assert custom(repeated).pattern == custom(first).pattern == "T56_IDS_ALPHA" and len(calls) == 1

    # ORM UPDATE.
    with SessionLocal() as db:
        row = db.scalar(select(IdsRule).where(IdsRule.sid == "T56IDS0001"))
        row.pattern = "T56_IDS_BETA"
        db.commit()
    second = load()
    assert custom(second).pattern == "T56_IDS_BETA" and calls.count("ids") == 2

    # Raw SQL UPDATE which deliberately leaves updated_at untouched.
    with SessionLocal() as db:
        before = db.scalar(select(IdsRule.updated_at).where(IdsRule.sid == "T56IDS0001"))
        db.execute(text("UPDATE ids_rules SET pattern = :p WHERE sid = :sid"), {"p": "T56_IDS_RAW_GAMMA", "sid": "T56IDS0001"})
        db.commit()
        after = db.scalar(select(IdsRule.updated_at).where(IdsRule.sid == "T56IDS0001"))
        assert before == after, "this test must exercise an invisible updated_at change"
    third = load()
    assert custom(third).pattern == "T56_IDS_RAW_GAMMA" and calls.count("ids") == 3

    # INSERT one more rule.
    with SessionLocal() as db:
        db.add(_ids_rule("T56IDS0002", "T56_IDS_ADDED"))
        db.commit()
    fourth = load()
    assert {r.sid for r in fourth.ids_rules} >= {"T56IDS0001", "T56IDS0002"}
    assert calls.count("ids") == 4

    # Disable changes selection even though the row still exists.
    with SessionLocal() as db:
        row = db.scalar(select(IdsRule).where(IdsRule.sid == "T56IDS0002"))
        row.enabled = False
        db.commit()
    fifth = load()
    assert "T56IDS0002" not in {r.sid for r in fifth.ids_rules} and calls.count("ids") == 5

    # A raw DELETE removes the remaining custom row.
    with SessionLocal() as db:
        db.execute(text("DELETE FROM ids_rules WHERE sid = :sid"), {"sid": "T56IDS0001"})
        db.commit()
    sixth = load()
    assert "T56IDS0001" not in {r.sid for r in sixth.ids_rules} and calls.count("ids") == 6

    # Engine switch is part of the token; restoring it with unchanged rows is a valid hit.
    with SessionLocal() as db:
        original = _engines(db)
        _set_engines(db, ids=False)
        db.add(_ids_rule("T56IDS0003", "T56_IDS_ADDED_WHILE_DISABLED"))
        db.commit()
    with SessionLocal() as db:
        off = detection_service.prepare_batch_context(db, ids=True, cache=True)
        assert off.ids_rules == [] and off.ids_prepared is None
    with SessionLocal() as db:
        _set_engines(db, **original)
    back = load()
    assert {r.sid for r in back.ids_rules} == {"T56IDS0003"} and back.engine_config["ids"] is True
    assert calls.count("ids") == 7, "the settings row itself changed, so restoring it rebuilds once"


def test_app_fingerprint_covers_conditions_version_and_engine_switch(clean_db, monkeypatch):
    calls, _ = _spy_builder(monkeypatch)
    with SessionLocal() as db:
        db.execute(update(AppSignature).values(enabled=False))
        db.add(_app_rule())
        db.commit()

    def load():
        with SessionLocal() as db:
            ctx = detection_service.prepare_batch_context(db, app=True, cache=True)
            return ctx, _app_ids(ctx, db, "t56-first.invalid"), _app_ids(ctx, db, "t56-second.invalid"), _app_ids(ctx, db, "t56-raw-third.invalid")

    first, first_hits, second_hits, third_hits = load()
    assert first_hits == ["t56.app.rule"] and second_hits == [] and third_hits == []
    assert first.app_version and calls.count("app") == 1
    again = load()
    assert again[0] is not first and again[1] == first_hits and calls.count("app") == 1

    with SessionLocal() as db:
        row = db.scalar(select(AppSignature).where(AppSignature.app_id == "t56.app.rule"))
        row.match = {"protocols": ["http"], "http_hosts": ["t56-second.invalid"]}
        db.commit()
    second, _, second_hits, _ = load()
    assert second_hits == ["t56.app.rule"] and calls.count("app") == 2

    with SessionLocal() as db:
        before = db.scalar(select(AppSignature.updated_at).where(AppSignature.app_id == "t56.app.rule"))
        db.execute(
            text("UPDATE app_signatures SET match = CAST(:m AS json) WHERE app_id = :app_id"),
            {"m": json.dumps({"protocols": ["http"], "http_hosts": ["t56-raw-third.invalid"]}), "app_id": "t56.app.rule"},
        )
        db.commit()
        after = db.scalar(select(AppSignature.updated_at).where(AppSignature.app_id == "t56.app.rule"))
        assert before == after
    third, _, _, third_hits = load()
    assert third_hits == ["t56.app.rule"] and calls.count("app") == 3

    # Version changes must be reflected even when the rules and engine switch do not change.
    with SessionLocal() as db:
        row = db.scalar(select(SystemSetting).where(SystemSetting.key == "signature.app_version"))
        if row is None:
            db.add(SystemSetting(key="signature.app_version", value="7.7.7", category="signature", description="t56 test", is_secret=False))
        else:
            row.value = "7.7.7"
        db.commit()
    versioned, _, _, _ = load()
    assert versioned.app_version == "7.7.7" and calls.count("app") == 4

    with SessionLocal() as db:
        before = db.scalar(select(SystemSetting.updated_at).where(SystemSetting.key == "signature.app_version"))
        db.execute(
            text("UPDATE system_settings SET value = CAST(:v AS json) WHERE key = :key"),
            {"v": json.dumps("8.8.8"), "key": "signature.app_version"},
        )
        db.commit()
        after = db.scalar(select(SystemSetting.updated_at).where(SystemSetting.key == "signature.app_version"))
        assert before == after
    raw_version, _, _, _ = load()
    assert raw_version.app_version == "8.8.8" and calls.count("app") == 5

    with SessionLocal() as db:
        row = db.scalar(select(AppSignature).where(AppSignature.app_id == "t56.app.rule"))
        row.enabled = False
        db.commit()
    disabled_row = load()[0]
    assert disabled_row.app_rules == [] and disabled_row.app_prepared == [] and calls.count("app") == 6

    # Engine switch is checked before the cache and never returns stale enabled data.
    with SessionLocal() as db:
        row = db.scalar(select(AppSignature).where(AppSignature.app_id == "t56.app.rule"))
        row.enabled = True
        original = _engines(db)
        db.commit()
        _set_engines(db, app=False)
    with SessionLocal() as db:
        off = detection_service.prepare_batch_context(db, app=True, cache=True)
        assert off.app_rules == [] and off.app_prepared == [] and off.app_version == "0.0.0"
        assert detection_service.identify_apps(db, flow=_http_flow("t56-first.invalid"), batch_context=off, persist=False)["status"] == "disabled"
    with SessionLocal() as db:
        _set_engines(db, **original)
    restored = load()[0]
    assert [r.app_id for r in restored.app_rules] == ["t56.app.rule"] and restored.app_version == "8.8.8"


def test_av_fingerprint_detects_body_changes_add_disable_delete(clean_db, monkeypatch):
    calls, _ = _spy_builder(monkeypatch)
    with SessionLocal() as db:
        db.execute(update(AvSignature).values(enabled=False))
        db.add(_av_rule())
        db.commit()

    def load():
        with SessionLocal() as db:
            return detection_service.prepare_batch_context(db, av=True, cache=True)

    first = load()
    assert _av_ids(first) == ["T56AV0001"] and calls.count("av") == 1
    assert [m.signature.signature_id for m in _scan_av(first, b"prefix T56_AV_ALPHA suffix")] == ["T56AV0001"]
    again = load()
    assert again is not first and calls.count("av") == 1

    with SessionLocal() as db:
        row = db.scalar(select(AvSignature).where(AvSignature.signature_id == "T56AV0001"))
        row.pattern = "T56_AV_BETA"
        db.commit()
    second = load()
    assert calls.count("av") == 2
    assert _scan_av(second, b"prefix T56_AV_ALPHA suffix") == []
    assert [m.signature.signature_id for m in _scan_av(second, b"prefix T56_AV_BETA suffix")] == ["T56AV0001"]

    with SessionLocal() as db:
        before = db.scalar(select(AvSignature.updated_at).where(AvSignature.signature_id == "T56AV0001"))
        db.execute(text("UPDATE av_signatures SET pattern = :p WHERE signature_id = :sid"), {"p": "T56_AV_RAW_GAMMA", "sid": "T56AV0001"})
        db.commit()
        after = db.scalar(select(AvSignature.updated_at).where(AvSignature.signature_id == "T56AV0001"))
        assert before == after
    third = load()
    assert calls.count("av") == 3
    assert [m.signature.signature_id for m in _scan_av(third, b"x T56_AV_RAW_GAMMA y")] == ["T56AV0001"]

    with SessionLocal() as db:
        db.add(_av_rule("T56AV0002", "T56_AV_ADDED"))
        db.commit()
    fourth = load()
    assert calls.count("av") == 4 and _av_ids(fourth) == ["T56AV0001", "T56AV0002"]

    with SessionLocal() as db:
        row = db.scalar(select(AvSignature).where(AvSignature.signature_id == "T56AV0002"))
        db.delete(row)
        db.commit()
    fifth = load()
    assert calls.count("av") == 5 and _av_ids(fifth) == ["T56AV0001"]


def test_rollback_and_failed_builder_never_poison_next_batch(clean_db, monkeypatch):
    calls, original = _spy_builder(monkeypatch)
    with SessionLocal() as db:
        db.add(_ids_rule())
        db.commit()

    def load(session=None):
        if session is not None:
            return detection_service.prepare_batch_context(session, ids=True, cache=True)
        with SessionLocal() as fresh:
            return detection_service.prepare_batch_context(fresh, ids=True, cache=True)

    def custom(ctx):
        return next(r for r in ctx.ids_rules if r.sid == "T56IDS0001").pattern

    assert custom(load()) == "T56_IDS_ALPHA" and calls.count("ids") == 1

    # A fresh batch sees its own uncommitted raw update; after rollback that
    # candidate must never be served for the committed baseline.
    with SessionLocal() as tx:
        tx.execute(text("UPDATE ids_rules SET pattern = :p WHERE sid = :sid"), {"p": "T56_UNCOMMITTED", "sid": "T56IDS0001"})
        pending = load(tx)
        assert custom(pending) == "T56_UNCOMMITTED" and calls.count("ids") == 2
        tx.rollback()
    after_rollback = load()
    assert custom(after_rollback) == "T56_IDS_ALPHA" and calls.count("ids") == 3

    # A committed new state followed by a builder exception: no old/new partial
    # payload may become reusable; the next successful batch rebuilds and works.
    with SessionLocal() as db:
        db.execute(text("UPDATE ids_rules SET pattern = :p WHERE sid = :sid"), {"p": "T56_IDS_AFTER_ERROR", "sid": "T56IDS0001"})
        db.commit()

    def broken(db, kind):
        raise RuntimeError("t56 simulated builder failure")

    monkeypatch.setattr(detection_service, "_load_prepared_kind", broken)
    with pytest.raises(RuntimeError, match="t56 simulated builder failure"):
        load()
    def recovered_builder(db, kind):
        calls.append(kind)
        return original(db, kind)

    monkeypatch.setattr(detection_service, "_load_prepared_kind", recovered_builder)

    recovered = load()
    assert custom(recovered) == "T56_IDS_AFTER_ERROR" and calls.count("ids") == 4


def test_concurrent_newer_publication_is_not_overwritten_by_older_build(monkeypatch):
    state = {"fp": "A"}
    monkeypatch.setattr(prepared_cache, "backend_fingerprint", lambda db, kind: state["fp"])
    entered = threading.Event()
    release = threading.Event()
    results = {}

    def slow_old_builder():
        entered.set()
        assert release.wait(5), "test did not release old builder"
        return {"payload": "from-A"}

    def run_old():
        results["old"] = prepared_cache.acquire(object(), "ids", slow_old_builder)

    worker = threading.Thread(target=run_old)
    worker.start()
    assert entered.wait(5), "old builder did not start"
    state["fp"] = "B"
    newer = prepared_cache.acquire(object(), "ids", lambda: {"payload": "from-B"})
    assert newer == {"payload": "from-B"}
    release.set()
    worker.join(5)
    assert not worker.is_alive()
    assert results["old"] == {"payload": "from-A"}
    assert prepared_cache.acquire(object(), "ids", lambda: {"payload": "should-not-build"}) == {"payload": "from-B"}


def test_t64_fingerprint_uses_one_statement_per_kind_and_is_stable(clean_db, monkeypatch):
    """The faster token stays order-independent and does not grow round trips."""
    calls, _ = _spy_builder(monkeypatch)
    with SessionLocal() as db:
        db.add(_ids_rule())
        db.add(_app_rule())
        db.add(_av_rule())
        db.commit()
        statements = []

        def record(_conn, _cursor, statement, _parameters, _context, _executemany):
            statements.append(statement)

        event.listen(db.get_bind(), "before_cursor_execute", record)
        try:
            tokens = {}
            for kind in ("ids", "app", "av"):
                before = len(statements)
                first = prepared_cache.backend_fingerprint(db, kind)
                second = prepared_cache.backend_fingerprint(db, kind)
                assert first == second and isinstance(first, str) and len(first) == 64
                assert len(statements) - before == 2, "one fingerprint statement per call"
                # One table component plus one settings component, even when app has two setting keys.
                assert statements[-1].count("UNION ALL") == 1
                assert "count(*)" in statements[-1] and "bit_xor" in statements[-1]
                tokens[kind] = first
            assert len(set(tokens.values())) == 3
        finally:
            event.remove(db.get_bind(), "before_cursor_execute", record)
    assert calls == [], "fingerprinting alone must not build or hydrate any payload"
    with SessionLocal() as db:
        for kind in ("ids", "app", "av"):
            ctx = detection_service.prepare_batch_context(db, **{kind: True}, cache=True)
            assert getattr(ctx, {"ids": "ids_rules", "app": "app_rules", "av": "av_signatures"}[kind])
    assert calls == ["ids", "app", "av"], "same committed content is a hit"


def test_t64_frozen_snapshot_is_independent_of_later_orm_mutation(clean_db, monkeypatch):
    """Frozen plain rows cannot observe later in-session ORM mutation of a cached rule."""
    calls, _ = _spy_builder(monkeypatch)
    with SessionLocal() as db:
        rule = _ids_rule()
        db.add(rule)
        db.commit()
        first = detection_service.prepare_batch_context(db, ids=True, cache=True)
        assert first.ids_rules[0].pattern == "T56_IDS_ALPHA"
        rule.pattern = "T64_ORM_MUTATED_AFTER_CAPTURE"
        second = detection_service.prepare_batch_context(db, ids=True, cache=True)
        assert second.ids_rules[0] is first.ids_rules[0]
        assert second.ids_rules[0].pattern == "T56_IDS_ALPHA"
        with pytest.raises(AttributeError):
            second.ids_rules[0].pattern = "T64_MUTATION_MUST_NOT_POISON"
        assert first.ids_prepared[0].pattern == "T56_IDS_ALPHA"
    assert calls == ["ids"], "the snapshot itself cannot change when its ORM source is later edited"
