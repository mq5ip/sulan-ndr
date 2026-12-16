"""Seed step: one demo probe node enrolled through the real enrollment flow.

The node is created by create_enrollment_token + enroll_probe, then marked
is_demo=True with an explanatory description. A heartbeat and one small flows
batch are ingested so the distributed pages have data; no real capture agent
process runs for this node."""
from __future__ import annotations

import json

from sqlalchemy import select

from app.core.db import session_scope
from app.core.time import to_iso, utcnow
from app.models import ProbeNode

from .common import seed_user
from .data import DEMO_PROBE_DESCRIPTION, DEMO_PROBE_ENROLL, DEMO_PROBE_NAME, build_demo_probe_flows


def seed_probe() -> dict:
    from app.domains.distributed import service as dist_service

    with session_scope() as db:
        existing = db.scalar(select(ProbeNode).where(ProbeNode.name == DEMO_PROBE_NAME).limit(1))
        if existing is not None:
            return {
                "node_id": existing.node_id,
                "node_name": existing.name,
                "created": False,
                "is_demo": bool(existing.is_demo),
            }
        user = seed_user(db)
        _token_row, plain = dist_service.create_enrollment_token(
            db,
            description="演示探针注册令牌（种子生成，一次使用）",
            group_name="演示分支",
            max_uses=1,
            expires_in_hours=24,
            user_id=int(user.id) if user is not None else None,
        )
        db.flush()
        enrolled = dist_service.enroll_probe(
            db, enrollment_token=plain, data=dict(DEMO_PROBE_ENROLL), center_url=None,
        )
        node_id = enrolled["node_id"]
        config_version = enrolled.get("config_version", 1)
        node = db.get(ProbeNode, node_id)
        node.is_demo = True
        node.description = DEMO_PROBE_DESCRIPTION
        node.tags = ["demo", "seed"]
        db.commit()

    heartbeat_at = to_iso(utcnow())
    with session_scope() as db:
        node = db.get(ProbeNode, node_id)
        dist_service.heartbeat(db, node, {
            "version": "1.0.0",
            "config_version": config_version,
            "cpu_usage": 12.5,
            "memory_usage": 38.2,
            "disk_usage": 41.0,
            "backlog_count": 0,
            "backlog_bytes": 0,
            "dropped_count": 0,
            "sent_count": 1,
            "capture_packets": 0,
            "capture_bytes": 0,
            "clock_offset_ms": 0,
        })
        db.commit()

    records = build_demo_probe_flows(utcnow())
    body = {
        "batch_id": f"demo-seed-{node_id}-flows-1",
        "records": records,
        "seq_start": 1,
        "seq_end": len(records),
    }
    body["checksum_sha256"] = dist_service.compute_batch_checksum(body)
    raw = json.dumps(body, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode("utf-8")
    with session_scope() as db:
        node = db.get(ProbeNode, node_id)
        batch_result = dist_service.ingest_batch(db, node, "flows", raw)
        db.commit()
    return {
        "node_id": node_id,
        "node_name": DEMO_PROBE_NAME,
        "created": True,
        "is_demo": True,
        "batch_id": body["batch_id"],
        "batch_status": batch_result.get("status") if isinstance(batch_result, dict) else str(batch_result),
        "batch_received": batch_result.get("received") if isinstance(batch_result, dict) else None,
        "heartbeat_at": heartbeat_at,
    }
