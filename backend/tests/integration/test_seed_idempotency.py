"""Integration: scripts/seed_demo.py builds a consistent demo environment through real services and is idempotent."""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from sqlalchemy import create_engine, text

REPO_ROOT = Path(__file__).resolve().parents[3]
SEED_SCRIPT = REPO_ROOT / "scripts" / "seed_demo.py"

SEED_STEPS = {"assets", "iocs", "response", "traffic", "incidents", "logs", "notifications", "probe", "ai"}
_COUNT_TABLES = (
    "assets", "iocs", "flows", "dns_records", "tls_sessions", "recovered_files", "alerts",
    "incidents", "attack_chains", "attack_chain_nodes", "log_entries", "response_actions",
    "firewall_devices", "response_policies", "notification_channels", "broadcasts",
    "probe_nodes", "ai_insights", "capture_tasks", "pcap_files",
)


def _temp_db(pg_database_url: str, suffix: str) -> str:
    from sqlalchemy.engine import make_url

    from tests.conftest import create_database

    base = make_url(pg_database_url)
    return create_database(
        base.set(database=f"{base.database}_{suffix}").render_as_string(hide_password=False)
    )


def _run_seed(data_dir: Path, database_url: str, *extra: str) -> tuple[int, dict]:
    env = os.environ.copy()
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    env["DATABASE_URL"] = database_url
    env["NDR_DATABASE_URL"] = database_url
    env["NDR_TSDB_ENABLED"] = "0"
    proc = subprocess.run(
        [sys.executable, str(SEED_SCRIPT), "--data-dir", str(data_dir), "--json", *extra],
        cwd=str(REPO_ROOT), env=env, capture_output=True, text=True, encoding="utf-8",
        errors="replace", timeout=600,
    )
    match = re.search(r"(?m)^\{\s*$", proc.stdout) or re.search(r"(?m)^\{", proc.stdout)
    payload: dict = {}
    if match:
        try:
            payload = json.loads(proc.stdout[match.start():])
        except json.JSONDecodeError:
            payload = {}
    return proc.returncode, {"payload": payload, "stdout": proc.stdout[-4000:], "stderr": proc.stderr[-3000:]}


def _table_counts(database_url: str) -> dict[str, int]:
    engine = create_engine(database_url, future=True)
    try:
        with engine.connect() as conn:
            return {
                table: int(conn.execute(text(f"SELECT COUNT(*) FROM {table}")).scalar_one())
                for table in _COUNT_TABLES
            }
    finally:
        engine.dispose()


def test_seed_demo_reset_then_idempotent_rerun(pg_database_url):
    from tests.conftest import drop_database

    data_dir = Path(tempfile.mkdtemp(prefix="ndr_seed_it_"))
    db_url = _temp_db(pg_database_url, "seed_it1")
    try:
        rc, run1 = _run_seed(data_dir, db_url, "--reset")
        assert rc == 0 and run1["payload"].get("ok") is True, run1["stdout"] + "\n" + run1["stderr"]
        first = run1["payload"]
        assert first["already_seeded"] is False
        assert first["version"] and first["warnings"] == []
        steps = first["steps"]
        assert set(steps) == SEED_STEPS
        failed = {k: v for k, v in steps.items() if v["status"] != "done"}
        assert not failed, failed
        assert steps["assets"]["info"]["created"] >= 12
        assert steps["iocs"]["info"]["created"] == 7
        assert steps["response"]["info"]["device_created"] is True
        assert steps["response"]["info"]["policies_created"] >= 2
        traffic = steps["traffic"]["info"]
        assert traffic["counts"]["flows"] >= 32
        assert traffic["counts"]["alerts"] >= 8
        assert traffic["counts"]["c2_alerts"] >= 3
        assert traffic["counts"]["incidents"] >= 1
        assert traffic["counts"]["actions_pending"] >= 2
        assert traffic["counts"]["actions_success"] >= 1
        assert steps["incidents"]["info"]["nodes"] >= 2
        assert steps["incidents"]["info"]["edges"] >= 1
        assert steps["logs"]["info"]["total_entries"] == 10
        assert steps["logs"]["info"]["failed"] == 0
        assert steps["notifications"]["info"]["total_broadcasts"] >= 2
        assert steps["probe"]["info"]["node_id"].startswith("probe-")
        assert steps["ai"]["info"]["is_fallback"] is True

        counts1 = _table_counts(db_url)
        assert counts1["assets"] >= 14
        assert counts1["alerts"] >= 8 and counts1["incidents"] >= 1
        assert counts1["attack_chains"] >= 1 and counts1["attack_chain_nodes"] >= 2
        assert counts1["log_entries"] == 10
        assert counts1["probe_nodes"] == 1
        assert counts1["ai_insights"] >= 1

        # Seed safety: everything is simulated/disabled/fallback - nothing pretends to be a live success.
        check_engine = create_engine(db_url, future=True)
        try:
            with check_engine.connect() as conn:
                fw = conn.execute(text("SELECT mode, is_simulated, enabled FROM firewall_devices")).all()
                assert fw and all(row[0] == "simulated" and row[1] is True for row in fw), fw
                acts = conn.execute(text("SELECT is_simulated, status FROM response_actions")).all()
                assert acts and all(row[0] is True for row in acts), acts
                assert all(row[1] in ("success", "pending_approval", "pending") for row in acts), acts
                logs = conn.execute(text("SELECT status, is_simulated FROM response_action_logs")).all()
                assert logs and all(row[0] == "simulated" and row[1] is True for row in logs), logs
                chans = conn.execute(text("SELECT enabled FROM notification_channels")).all()
                assert chans and all(row[0] is False for row in chans), chans
                nodes = conn.execute(text("SELECT is_demo, secret_hash FROM probe_nodes")).all()
                assert nodes and all(
                    row[0] is True and row[1] and not str(row[1]).startswith("plain:") for row in nodes
                ), nodes
                insights = conn.execute(text("SELECT is_fallback, provider FROM ai_insights")).all()
                assert insights and all(row[0] is True and row[1] == "fallback" for row in insights), insights
                chains = conn.execute(text("SELECT algorithm FROM attack_chains")).all()
                assert chains and all(row[0] == "time_ip_mitre" for row in chains), chains
        finally:
            check_engine.dispose()

        # Second run without --reset: idempotent, nothing new created.
        rc2, run2 = _run_seed(data_dir, db_url)
        assert rc2 == 0 and run2["payload"].get("ok") is True, run2["stdout"] + "\n" + run2["stderr"]
        second = run2["payload"]
        assert second["already_seeded"] is True
        assert second["steps"] and all(s["status"] == "skipped" for s in second["steps"].values()), second["steps"]
        assert _table_counts(db_url) == counts1
    finally:
        drop_database(db_url)
        shutil.rmtree(data_dir, ignore_errors=True)


def test_seed_demo_reset_rebuilds_clean_database(pg_database_url):
    """--reset rebuilds the same seed from scratch (same natural keys, no duplicates)."""
    from tests.conftest import drop_database

    data_dir = Path(tempfile.mkdtemp(prefix="ndr_seed_reset_it_"))
    db_url = _temp_db(pg_database_url, "seed_it2")
    try:
        rc, run1 = _run_seed(data_dir, db_url, "--reset")
        assert rc == 0 and run1["payload"].get("ok") is True, run1["stdout"] + "\n" + run1["stderr"]
        counts1 = _table_counts(db_url)
        rc, run2 = _run_seed(data_dir, db_url, "--reset")
        assert rc == 0 and run2["payload"].get("ok") is True, run2["stdout"] + "\n" + run2["stderr"]
        assert run2["payload"]["already_seeded"] is False
        counts2 = _table_counts(db_url)
        assert counts2 == counts1, f"reset not deterministic: {counts1} vs {counts2}"
    finally:
        drop_database(db_url)
        shutil.rmtree(data_dir, ignore_errors=True)
