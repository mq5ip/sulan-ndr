"""Seed step: generate one incident-triage AI insight through the real AI service.

In a clean environment there is no remote provider configured, so the service
uses its built-in local engine and records is_fallback=True / provider='fallback'.
If an operator already configured an enabled default provider the request may go
to that provider; nothing is faked either way."""
from __future__ import annotations

from sqlalchemy import select

from app.core.db import session_scope
from app.models import Incident

from .common import seed_user
from .data import DEMO_AI_INSIGHT_KIND


def seed_ai() -> dict:
    from app.domains.ai import insight_service

    with session_scope() as db:
        inc = db.scalar(select(Incident).order_by(Incident.id.asc()).limit(1))
        if inc is None:
            raise RuntimeError("未找到演示事件，无法生成 AI 研判")
        incident_id = int(inc.id)
    with session_scope() as db:
        user = seed_user(db)
        insight, cached = insight_service.create_insight(
            db,
            {"kind": DEMO_AI_INSIGHT_KIND, "ref_type": "incident", "ref_id": incident_id, "force": False},
            user=user,
        )
        db.commit()
        insight_id = int(insight.id)
        insight_uid = insight.insight_uid
        provider = insight.provider
        model = insight.model
        is_fallback = bool(insight.is_fallback)
        verdict = insight.verdict
        summary = (insight.summary or "")[:400]
    return {
        "insight_id": insight_id,
        "insight_uid": insight_uid,
        "kind": DEMO_AI_INSIGHT_KIND,
        "ref_type": "incident",
        "ref_id": incident_id,
        "cached": bool(cached),
        "provider": provider,
        "model": model,
        "is_fallback": is_fallback,
        "verdict": verdict,
        "summary_preview": summary,
    }
