"""t26: process-local pattern caches never retain the batch's rule selection.

Each batch must re-read rules, signatures and engine switches from the DB.
The only retained objects are compiled patterns keyed by the pattern string.
"""
from __future__ import annotations

from types import SimpleNamespace

from sqlalchemy import select

from app.core import SessionLocal
from app.core.settings_service import get_setting
from app.domains.detection import ids_engine, service
from app.models.signature import AppSignature, AvSignature, IdsRule
from app.models.system import SystemSetting


def _http_flow(uri: str, host: str) -> SimpleNamespace:
    return SimpleNamespace(
        protocol="TCP", app_protocol="HTTP", dst_port=8080, src_port=50000,
        src_ip="192.0.2.10", dst_ip="192.0.2.20", meta={},
        http={"host": host, "request": {"method": "GET", "uri": uri, "host": host, "headers": {}}},
    )


def test_next_batch_context_reflects_committed_rules_signatures_and_engine_switches(clean_db):
    db = SessionLocal()
    try:
        # Populate the process-local compile/extract caches with the seeded rules
        # and establish a live first ctx, just as two consecutive batches would.
        first_ctx = service.prepare_batch_context(db, ids=True, app=True, av=True)
        assert first_ctx.engine_config["ids"] is True
        assert first_ctx.engine_config["app"] is True
        assert first_ctx.engine_config["av"] is True

        rule = IdsRule(
            sid="T26INV0001", name="t26 next batch regex", protocol="http",
            pattern_type="regex", pattern=r"t26first(?:-needle)?", match={},
            category="generic", severity="medium", enabled=True,
            is_builtin=False, source="custom",
        )
        app_rule = AppSignature(
            app_id="t26-next-batch-app", name="t26 next batch app",
            protocol="http", enabled=True, is_builtin=False, source="custom",
            match={"protocols": ["http"], "http_hosts": ["first-next-batch-t26.invalid"]},
        )
        av_rule = AvSignature(
            signature_id="T26AVINV0001", name="t26 next batch av",
            match_type="string", pattern="T26_AV_INVARIANT_NEEDLE",
            pattern_encoding="ascii", enabled=True, is_builtin=False, source="custom",
        )
        db.add_all([rule, app_rule, av_rule])
        db.commit()

        old_flow = _http_flow("/probe/t26first-needle", "first-next-batch-t26.invalid")
        second_ctx = service.prepare_batch_context(db, ids=True, app=True, av=True)
        old_matches = ids_engine.scan_prepared_rules(
            second_ctx.ids_prepared, ids_engine.build_context(flow=old_flow)
        )
        assert any(m.rule.sid == "T26INV0001" for m in old_matches)
        old_app = service.identify_apps(db, flow=old_flow, batch_context=second_ctx)
        assert "t26-next-batch-app" in {m["app_id"] for m in old_app["matches"]}
        assert "T26AVINV0001" in {s.signature_id for s in second_ctx.av_signatures}

        # Edit the same rows and commit: the next batch gets the new regex,
        # new app condition and the disabled AV signature, not the prior ctx.
        rule.pattern = r"t26second(?:-needle)?"
        app_rule.match = {
            "protocols": ["http"], "http_hosts": ["second-next-batch-t26.invalid"]
        }
        av_rule.enabled = False
        db.commit()

        new_flow = _http_flow("/probe/t26second-needle", "second-next-batch-t26.invalid")
        third_ctx = service.prepare_batch_context(db, ids=True, app=True, av=True)
        new_matches = ids_engine.scan_prepared_rules(
            third_ctx.ids_prepared, ids_engine.build_context(flow=new_flow)
        )
        assert any(m.rule.sid == "T26INV0001" for m in new_matches)
        new_app = service.identify_apps(db, flow=new_flow, batch_context=third_ctx)
        assert "t26-next-batch-app" in {m["app_id"] for m in new_app["matches"]}
        assert "T26AVINV0001" not in {s.signature_id for s in third_ctx.av_signatures}

        stale_ids = ids_engine.scan_prepared_rules(
            third_ctx.ids_prepared, ids_engine.build_context(flow=old_flow)
        )
        assert all(m.rule.sid != "T26INV0001" for m in stale_ids)
        stale_app = service.identify_apps(db, flow=old_flow, batch_context=third_ctx)
        assert "t26-next-batch-app" not in {m["app_id"] for m in stale_app["matches"]}

        # A committed engine switch is visible to the very next batch. Turning
        # it back on is also visible without process restart or cache clearing.
        cfg = dict(get_setting(db, "detection.engines", {}))
        row = db.scalar(select(SystemSetting).where(SystemSetting.key == "detection.engines"))
        assert row is not None, "reset_db should seed the detection.engines setting"
        row.value = {**cfg, "ids": False, "app": False, "av": False}
        db.commit()
        off_ctx = service.prepare_batch_context(db, ids=True, app=True, av=True)
        assert off_ctx.engine_config["ids"] is False
        assert off_ctx.engine_config["app"] is False
        assert off_ctx.engine_config["av"] is False
        assert off_ctx.ids_rules == [] and off_ctx.ids_prepared is None
        assert off_ctx.app_rules == [] and off_ctx.av_signatures == []
        assert service.run_ids(db, flow=new_flow, batch_context=off_ctx) == ([], 0, 0)
        assert service.identify_apps(db, flow=new_flow, batch_context=off_ctx)["status"] == "disabled"

        row.value = {**cfg, "ids": True, "app": True, "av": True}
        db.commit()
        on_ctx = service.prepare_batch_context(db, ids=True, app=True, av=True)
        assert on_ctx.engine_config["ids"] is True
        assert any(m.rule.sid == "T26INV0001" for m in ids_engine.scan_prepared_rules(
            on_ctx.ids_prepared, ids_engine.build_context(flow=new_flow)
        ))
        assert "t26-next-batch-app" in {
            m["app_id"] for m in service.identify_apps(db, flow=new_flow, batch_context=on_ctx)["matches"]
        }
    finally:
        db.close()
