"""Seed step: demo PCAP replay through the real capture/parse/detection pipeline.

The demo PCAP (150 packets, 16 flows, 5 recovered files) is written to
data/pcap/demo_seed.pcap and replayed twice as ordinary replay capture tasks.
Flows, DNS/TLS sessions, recovered files and IDS/AV alerts are produced by the
real parsers and detection engines; the event bus then feeds analytics,
incident correlation and response policies asynchronously. This step waits for
the queue to drain and for the expected alert/incident/action counts."""
from __future__ import annotations

import time
from pathlib import Path
from types import SimpleNamespace

from sqlalchemy import func, select

from app.core.config import settings
from app.core.db import session_scope
from app.core.events import event_bus
from app.models import Alert, CaptureTask, Flow, Incident, ResponseAction

from .common import seed_user
from .data import DEMO_PCAP_REL, DEMO_REPLAY_TASKS

WAIT_TIMEOUT_SECONDS = 90.0


def _collect_counts() -> dict[str, int]:
    with session_scope() as db:
        def count(model, *where) -> int:
            return int(db.scalar(select(func.count()).select_from(model).where(*where)) or 0)

        return {
            "flows": count(Flow),
            "alerts": count(Alert),
            "c2_alerts": count(Alert, Alert.kill_chain_phase == "command_and_control"),
            "incidents": count(Incident),
            "actions_pending": count(ResponseAction, ResponseAction.status == "pending_approval"),
            "actions_success": count(ResponseAction, ResponseAction.status == "success"),
        }


def _wait_for_effects(timeout: float = WAIT_TIMEOUT_SECONDS) -> tuple[dict[str, int], int]:
    started = time.monotonic()
    deadline = started + timeout
    last: dict[str, int] | None = None
    queued = 0
    stable = 0
    while time.monotonic() < deadline:
        queued = int(event_bus.stats().get("queued", 0) or 0)
        counts = _collect_counts()
        ready = (
            queued == 0
            and counts["alerts"] >= 8
            and counts["c2_alerts"] >= 3
            and counts["incidents"] >= 1
            and counts["actions_pending"] >= 2
            and counts["actions_success"] >= 1
        )
        if ready and counts == last:
            stable += 1
            if stable >= 3:
                return counts, int((time.monotonic() - started) * 1000)
        else:
            stable = 0
        last = counts
        time.sleep(0.2)
    raise RuntimeError(
        f"等待演示流量回放的事件处理超时（{timeout:.0f}s）：counts={last}，queued={queued}"
    )


def seed_traffic() -> dict:
    from app.domains.capture import service as capture_service
    from app.domains.capture.demo_pcap import write_demo_pcap

    data_dir = Path(settings.data_dir)
    pcap_abs = data_dir / DEMO_PCAP_REL
    pcap_meta: dict = {}
    if pcap_abs.exists() and pcap_abs.stat().st_size > 0:
        pcap_meta = {"packets": None, "size_bytes": pcap_abs.stat().st_size, "reused": True}
    else:
        written = write_demo_pcap(pcap_abs)
        pcap_meta = {"packets": written.get("packets"), "size_bytes": written.get("size_bytes"), "reused": False}

    replays = 0
    skipped = 0
    for task_name in DEMO_REPLAY_TASKS:
        with session_scope() as db:
            existing = db.scalar(select(CaptureTask).where(CaptureTask.name == task_name).limit(1))
            if existing is not None and existing.status == "completed":
                skipped += 1
                continue
            user = seed_user(db)
            data = SimpleNamespace(
                name=task_name,
                mode="replay",
                interface=None,
                bpf_filter=None,
                pcap_path=DEMO_PCAP_REL,
                pcap_file_id=None,
                replay_speed=1.0,
                packet_limit=None,
                duration_seconds=None,
                config={"source": "demo_seed", "loop": False},
                auto_start=True,
            )
            capture_service.create_task(db, data, user=user)
            db.commit()
            replays += 1

    counts, waited_ms = _wait_for_effects()
    return {
        "pcap": DEMO_PCAP_REL,
        "pcap_meta": pcap_meta,
        "replays_started": replays,
        "replays_skipped": skipped,
        "waited_ms": waited_ms,
        "counts": counts,
    }
