"""Seed step: investigate the correlated incident, rebuild its attack chain, add notes."""
from __future__ import annotations

from sqlalchemy import select

from app.core.db import session_scope
from app.models import Incident

from .common import seed_user


def seed_incidents() -> dict:
    from app.domains.incidents import service as incident_service
    from app.domains.incidents.schemas import (
        ChainRebuildRequest,
        CommentCreate,
        IncidentUpdate,
        TimelineNoteRequest,
    )

    with session_scope() as db:
        inc = db.scalar(select(Incident).order_by(Incident.id.asc()).limit(1))
        if inc is None:
            raise RuntimeError("未找到演示流量回放后由关联规则生成的事件")
        incident_id = int(inc.id)
        incident_uid = inc.incident_uid

    with session_scope() as db:
        user = seed_user(db)
        rebuilt = incident_service.rebuild_incident_chain(
            db, incident_id, ChainRebuildRequest(algorithm="time_ip_mitre", force=False), user=user,
        )
    chain = rebuilt.get("chain") or {}
    nodes = rebuilt.get("nodes") or []
    edges = rebuilt.get("edges") or []

    with session_scope() as db:
        user = seed_user(db)
        update: dict = {
            "status": "investigating",
            "summary": (
                "演示事件：终端 10.10.1.21 在短时间内多次出现 DNS 隧道与可疑 C2 外联告警，"
                "疑似横向移动与命令控制活动；模拟防火墙策略已生成封禁动作等待管理员审批。"
            ),
            "tags": ["demo", "c2", "lateral-movement"],
        }
        if user is not None:
            update["assignee_id"] = int(user.id)
        incident_service.update_incident(db, incident_id, IncidentUpdate(**update), user=user)
        incident_service.add_timeline_note(
            db, incident_id,
            TimelineNoteRequest(
                title="演示研判备注",
                description="种子生成：已确认为演示链路；攻击链由 time_ip_mitre 算法基于告警时间、IP 与 MITRE 阶段重建。",
            ),
            user=user,
        )
        incident_service.add_comment(
            db, incident_id,
            CommentCreate(content="演示评论：请先在响应处置页审批模拟封禁动作，再观察回滚（补偿动作）流程。"),
            user=user,
        )
    return {
        "incident_id": incident_id,
        "incident_uid": incident_uid,
        "chain_id": chain.get("id"),
        "chain_uid": chain.get("chain_uid"),
        "nodes": len(nodes),
        "edges": len(edges),
        "algorithm": chain.get("algorithm"),
    }
