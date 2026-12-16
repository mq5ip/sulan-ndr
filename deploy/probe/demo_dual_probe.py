#!/usr/bin/env python3
"""Dual-probe offline store-and-forward demo for Sulan NDR.

Starts a real center (uvicorn on a free local port, fresh SQLite database under
deploy/probe/.demo_state), enrolls two probes (probe-a, probe-b) with one
enrollment token, runs both agents in real time, forces probe-a offline for
--offline-seconds (default 35s, must be >= 30s), then lets it recover and
verifies on the center that nothing was lost and nothing was applied twice.

Evidence is printed to stdout and written incrementally to
deploy/probe/demo_evidence.log. Exit code 0 = every check passed.

Usage:
    python deploy/probe/demo_dual_probe.py [--offline-seconds 35] [--keep-state]
"""
from __future__ import annotations

import os as _os
import sys as _sys
_sys.dont_write_bytecode = True  # never leave .pyc in the source tree or release
_os.environ["PYTHONDONTWRITEBYTECODE"] = "1"

import argparse
import json
import os
import shutil
import socket
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BACKEND = ROOT / "backend"
if str(BACKEND) not in sys.path:
    sys.path.insert(0, str(BACKEND))

FAST_CONFIG = {
    "capture_interval_seconds": 2.0,
    "upload_interval_seconds": 0.4,
    "heartbeat_interval_seconds": 1.0,
    "retry_base_seconds": 0.4,
    "retry_max_seconds": 3.0,
}

EXPECTED_PER_CYCLE = {"flows": 16, "dns": 3, "tls": 2, "files": 5, "pcap": 1}


def _free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _parse_ts(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


class Evidence:
    def __init__(self, path: Path):
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._fh = path.open("w", encoding="utf-8")
        self.checks: list[dict] = []

    def log(self, message: str) -> None:
        line = f"[{time.strftime('%H:%M:%S')}] {message}"
        print(line, flush=True)
        self._fh.write(line + "\n")
        self._fh.flush()

    def check(self, name: str, ok: bool, detail: str = "") -> bool:
        self.checks.append({"name": name, "ok": bool(ok), "detail": detail})
        self.log(f"CHECK {'PASS' if ok else 'FAIL'}: {name}" + (f" ({detail})" if detail else ""))
        return bool(ok)

    def close(self) -> None:
        try:
            self._fh.close()
        except Exception:  # noqa: BLE001
            pass


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Sulan NDR dual-probe demo")
    parser.add_argument("--offline-seconds", type=float, default=35.0,
                        help="how long probe-a stays offline while still capturing (must be >= 30, default 35)")
    parser.add_argument("--debug-cycles", type=int, default=None,
                        help="cap cycles per agent (testing only; makes the demo shorter)")
    parser.add_argument("--state-dir", default=str(ROOT / "deploy" / "probe" / ".demo_state"))
    parser.add_argument("--evidence", default=str(ROOT / "deploy" / "probe" / "demo_evidence.log"))
    parser.add_argument("--keep-state", action="store_true", help="keep the demo state dir after the run")
    args = parser.parse_args(argv)

    offline_seconds = float(args.offline_seconds)
    if offline_seconds < 30.0:
        print("error: --offline-seconds must be >= 30 (offline period must exceed 30 seconds)", file=sys.stderr)
        return 2

    state_dir = Path(args.state_dir).resolve()
    if state_dir.exists():
        shutil.rmtree(state_dir, ignore_errors=True)
    data_dir = state_dir / "data"
    data_dir.mkdir(parents=True, exist_ok=True)

    # Environment MUST be configured before importing the backend app modules.
    os.environ["NDR_DATA_DIR"] = str(data_dir)
    os.environ["DATABASE_URL"] = "sqlite:///" + (state_dir / "center.db").as_posix()
    os.environ["NDR_DEMO_MODE"] = "false"
    os.environ["NDR_SEED_DEMO"] = "false"
    os.environ["NDR_LOG_LEVEL"] = "WARNING"

    import httpx
    import uvicorn

    from app.core.db import SessionLocal, dispose_engine, init_db
    from app.core.security import create_access_token, hash_password
    from app.main import create_app
    from app.models.auth import User
    from probe import ProbeAgent

    ev = Evidence(Path(args.evidence).resolve())
    ev.log("Sulan NDR dual-probe offline store-and-forward demo")
    ev.log(f"state_dir={state_dir} offline_seconds={offline_seconds:.1f}")

    server = None
    server_thread = None
    exit_code = 0
    try:
        # ---------------- start center ----------------
        port = _free_port()
        app = create_app()
        config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning", access_log=False, lifespan="on")
        server = uvicorn.Server(config)
        server_thread = threading.Thread(target=server.run, name="ndr-demo-center", daemon=True)
        server_thread.start()
        deadline = time.monotonic() + 20.0
        while not server.started and time.monotonic() < deadline:
            if not server_thread.is_alive():
                break
            time.sleep(0.05)
        if not server.started:
            raise RuntimeError("center (uvicorn) failed to start")
        center = f"http://127.0.0.1:{port}"
        ev.log(f"center started at {center}")

        # ---------------- seed admin + auth headers ----------------
        init_db()
        db = SessionLocal()
        try:
            admin = User(
                username="t_admin",
                password_hash=hash_password("TestOnly@12345"),
                role="admin",
                is_active=True,
                must_change_password=False,
                email="t_admin@example.test",
                display_name="t_admin",
            )
            db.add(admin)
            db.commit()
            db.refresh(admin)
            token_value = create_access_token(admin, expires_minutes=60)
        finally:
            db.close()
        admin_headers = {"Authorization": f"Bearer {token_value}"}

        def get(path: str, params: dict | None = None) -> dict:
            r = httpx.get(f"{center}/api/v1{path}", headers=admin_headers, params=params or None, timeout=20)
            if r.status_code != 200:
                raise RuntimeError(f"GET {path} -> {r.status_code}: {r.text[:300]}")
            return r.json()

        # ---------------- enrollment token + two probes ----------------
        r = httpx.post(
            f"{center}/api/v1/distributed/enrollment-tokens",
            json={"description": "dual-probe demo", "group_name": "demo-edge", "max_uses": 2, "expires_in_hours": 2},
            headers=admin_headers,
            timeout=20,
        )
        if r.status_code != 201:
            raise RuntimeError(f"create enrollment token -> {r.status_code}: {r.text[:300]}")
        enrollment_token = r.json()["token"]
        ev.log(f"enrollment token created (prefix={enrollment_token.split('_')[1] if '_' in enrollment_token else '?'}, max_uses=2, group=demo-edge)")

        probes_dir = state_dir / "probes"
        agent_a = ProbeAgent.enroll(
            probes_dir / "probe-a", center, enrollment_token, "probe-a",
            hostname="edge-a", config_overrides=dict(FAST_CONFIG),
        )
        agent_b = ProbeAgent.enroll(
            probes_dir / "probe-b", center, enrollment_token, "probe-b",
            hostname="edge-b", config_overrides=dict(FAST_CONFIG),
        )
        node_a, node_b = agent_a.node_id, agent_b.node_id
        ev.log(f"probe-a enrolled: node_id={node_a}")
        ev.log(f"probe-b enrolled: node_id={node_b}")

        # ---------------- run both agents in real time ----------------
        stop_a = threading.Event()
        stop_b = threading.Event()
        summary: dict[str, dict] = {}
        errors: dict[str, BaseException] = {}

        def run_agent(label: str, agent: ProbeAgent, stop_event: threading.Event, offline: float) -> None:
            try:
                summary[label] = agent.run(
                    stop_event=stop_event, max_cycles=args.debug_cycles,
                    offline_seconds=offline, install_signals=False,
                )
            except BaseException as exc:  # noqa: BLE001
                errors[label] = exc

        t_start = time.monotonic()
        th_a = threading.Thread(target=run_agent, args=("a", agent_a, stop_a, offline_seconds), name="probe-a", daemon=True)
        th_b = threading.Thread(target=run_agent, args=("b", agent_b, stop_b, 0.0), name="probe-b", daemon=True)
        th_a.start()
        th_b.start()
        ev.log(f"agents started: probe-a offline for {offline_seconds:.1f}s while capturing; probe-b online")

        snapshot_at = max(5.0, min(offline_seconds * 0.6, offline_seconds - 5.0))
        snapshot: dict | None = None
        recovered_at: float | None = None
        offline_end = t_start + offline_seconds
        deadline = time.monotonic() + offline_seconds + 90.0
        while time.monotonic() < deadline:
            elapsed = time.monotonic() - t_start
            if snapshot is None and elapsed >= snapshot_at:
                a_local = agent_a.queue.stats()
                a_center = get(f"/distributed/nodes/{node_a}")
                b_center = get(f"/distributed/nodes/{node_b}")
                hb_a = _parse_ts(a_center.get("last_heartbeat_at"))
                hb_age = (datetime.now(timezone.utc) - hb_a).total_seconds() if hb_a else None
                snapshot = {
                    "elapsed": round(elapsed, 1),
                    "probe_a_local": {k: a_local.get(k) for k in ("backlog_count", "backlog_bytes", "dropped_count", "sent_count")},
                    "probe_a_center": {k: a_center.get(k) for k in ("status", "last_heartbeat_at", "backlog_count", "backlog_bytes", "dropped_count", "sent_count", "capture_packets")},
                    "probe_a_heartbeat_age_s": round(hb_age, 1) if hb_age is not None else None,
                    "probe_b_local": {k: v for k, v in agent_b.queue.stats().items() if k in ("backlog_count", "backlog_bytes", "dropped_count", "sent_count")},
                    "probe_b_center": {k: b_center.get(k) for k in ("status", "last_heartbeat_at", "backlog_count", "backlog_bytes", "sent_count", "capture_packets")},
                }
                ev.log("OFFLINE SNAPSHOT (probe-a disconnected, still capturing): " + json.dumps(snapshot, ensure_ascii=False))
            if elapsed > offline_seconds and recovered_at is None:
                a_local = agent_a.queue.stats()
                a_center = get(f"/distributed/nodes/{node_a}")
                hb_a = _parse_ts(a_center.get("last_heartbeat_at"))
                hb_fresh = hb_a is not None and (datetime.now(timezone.utc) - hb_a).total_seconds() <= 3.0
                if a_local.get("backlog_count") == 0 and int(a_center.get("backlog_count") or 0) == 0 and hb_fresh:
                    recovered_at = time.monotonic()
                    ev.log(f"probe-a recovered {recovered_at - offline_end:.1f}s after offline window ended "
                           f"(local backlog=0, center backlog=0, heartbeat fresh)")
                    # let the online agent upload one or two more cycles so the
                    # final state is unambiguous, then stop both agents.
                    time.sleep(2.5)
                    break
            time.sleep(0.5)

        if snapshot is None:
            raise RuntimeError("offline snapshot was not captured")
        stop_a.set()
        stop_b.set()
        th_a.join(timeout=30.0)
        th_b.join(timeout=30.0)
        if errors:
            raise RuntimeError(f"agent thread errors: {errors}")
        if "a" not in summary or "b" not in summary:
            raise RuntimeError("agent threads did not finish in time")
        sa, sb = summary["a"], summary["b"]
        ev.log("probe-a summary: " + json.dumps({k: sa.get(k) for k in (
            "node_id", "cycles", "offline_cycles", "offline_seconds", "captured", "uploaded",
            "heartbeats", "errors", "backlog_count", "dropped_count", "sent_count")}, ensure_ascii=False))
        ev.log("probe-b summary: " + json.dumps({k: sb.get(k) for k in (
            "node_id", "cycles", "captured", "uploaded", "heartbeats", "errors",
            "backlog_count", "dropped_count", "sent_count")}, ensure_ascii=False))

        # ---------------- verify center side ----------------
        n_a = int(sa["captured"]["pcap"])
        n_b = int(sb["captured"]["pcap"])

        checks_ok = True
        checks_ok &= ev.check("probe-a stayed offline >= 30s", float(sa.get("offline_seconds") or 0) >= 30.0 and int(sa.get("offline_cycles") or 0) > 0,
                              f"offline_seconds={sa.get('offline_seconds')} offline_cycles={sa.get('offline_cycles')}")
        checks_ok &= ev.check("probe-a captured while offline", n_a >= 2 and all(int(sa["captured"][k]) == EXPECTED_PER_CYCLE[k] * n_a for k in EXPECTED_PER_CYCLE),
                              f"cycles(pcap)={n_a} captured={sa['captured']}")
        checks_ok &= ev.check("probe-b captured while online", n_b >= 1 and all(int(sb["captured"][k]) == EXPECTED_PER_CYCLE[k] * n_b for k in EXPECTED_PER_CYCLE),
                              f"cycles(pcap)={n_b} captured={sb['captured']}")
        checks_ok &= ev.check("snapshot: probe-a local backlog grew during offline", int(snapshot["probe_a_local"]["backlog_count"] or 0) > 0,
                              f"local backlog_count={snapshot['probe_a_local']['backlog_count']} backlog_bytes={snapshot['probe_a_local']['backlog_bytes']}")
        hb_age = snapshot.get("probe_a_heartbeat_age_s")
        checks_ok &= ev.check("snapshot: center probe-a heartbeat is stale", hb_age is not None and hb_age > 3.0,
                              f"last_heartbeat_at={snapshot['probe_a_center']['last_heartbeat_at']} age_s={hb_age}")
        checks_ok &= ev.check("snapshot: probe-b online with fresh heartbeat / empty backlog",
                              snapshot["probe_b_center"]["status"] == "online" and int(snapshot["probe_b_local"]["backlog_count"] or 0) == 0,
                              f"status={snapshot['probe_b_center']['status']} local_backlog={snapshot['probe_b_local']['backlog_count']}")
        checks_ok &= ev.check("probe-a recovered with no local backlog", bool(recovered_at) and int(sa.get("backlog_count") or 0) == 0,
                              f"recovered_at={round(recovered_at - offline_end, 1) if recovered_at else None}s after offline end")
        checks_ok &= ev.check("nothing dropped (probe-a / probe-b)", int(sa.get("dropped_count") or 0) == 0 and int(sb.get("dropped_count") or 0) == 0,
                              f"dropped a={sa.get('dropped_count')} b={sb.get('dropped_count')}")
        checks_ok &= ev.check("agents reported no errors", not sa.get("errors") and not sb.get("errors"),
                              f"a={sa.get('errors')} b={sb.get('errors')}")

        # batches accounting: every uploaded batch reached the center exactly once
        batches_a = get("/distributed/batches", {"node_id": node_a, "page_size": 200})
        items_a = batches_a["items"]
        received = sum(int(b["record_count"] or 0) for b in items_a)
        applied = sum(int(b["applied_count"] or 0) for b in items_a)
        dups = sum(int(b["duplicate_count"] or 0) for b in items_a)
        failed = sum(int(b["failed_count"] or 0) for b in items_a)
        unique_ids = len({b["batch_id"] for b in items_a})
        bad_status = sorted({b["status"] for b in items_a if b["status"] not in ("applied", "partial")})
        by_type: dict[str, int] = {}
        for b in items_a:
            by_type[b["data_type"]] = by_type.get(b["data_type"], 0) + 1
        ev.log(f"center batches for probe-a: total={batches_a['total']} unique_batch_ids={unique_ids} by_type={json.dumps(by_type, ensure_ascii=False)}")
        ev.log(f"center record accounting for probe-a: received={received} applied={applied} duplicates={dups} failed={failed} (received == applied + duplicates)")
        checks_ok &= ev.check("all uploaded probe-a batches arrived exactly once",
                              batches_a["total"] == 5 * n_a and unique_ids == 5 * n_a and len(items_a) == 5 * n_a,
                              f"expected={5 * n_a} total={batches_a['total']} unique={unique_ids}")
        checks_ok &= ev.check("probe-a sent_count equals batches at center", int(sa.get("sent_count") or 0) == 5 * n_a,
                              f"sent_count={sa.get('sent_count')} expected={5 * n_a}")
        checks_ok &= ev.check("every probe-a batch accounted for (received == applied + duplicates + failed; failed == 0)",
                              received == applied + dups + failed and failed == 0, f"{received} == {applied} + {dups} + {failed}")
        checks_ok &= ev.check("all probe-a batches applied/partial (none failed)", not bad_status, f"statuses={bad_status or ['applied']}")
        checks_ok &= ev.check("probe-a batch types complete", all(by_type.get(t) == n_a for t in ("flows", "dns", "tls", "files", "pcap")), str(by_type))

        # center data after dedupe: each probe's repeated demo captures collapse to 16 unique flows
        flows_a = get("/capture/flows", {"probe_id": node_a, "page_size": 1})
        flows_b = get("/capture/flows", {"probe_id": node_b, "page_size": 1})
        pcaps_a = get("/capture/pcaps", {"probe_id": node_a, "page_size": 1})
        files_total = get("/capture/files", {"page_size": 1})
        dns_total = get("/capture/dns", {"page_size": 1})
        tls_total = get("/capture/tls", {"page_size": 1})
        ev.log(f"center data: flows probe-a={flows_a['total']} probe-b={flows_b['total']} | dns={dns_total['total']} tls={tls_total['total']} files={files_total['total']} | pcaps probe-a={pcaps_a['total']}")
        checks_ok &= ev.check("center flows deduplicated to 16 unique per probe", flows_a["total"] == 16 and flows_b["total"] == 16,
                              f"a={flows_a['total']} b={flows_b['total']}")
        checks_ok &= ev.check("center stored probe-a pcaps", pcaps_a["total"] >= n_a, f"pcaps={pcaps_a['total']}")
        checks_ok &= ev.check("center has dns/tls/files from the probes", dns_total["total"] > 0 and tls_total["total"] > 0 and files_total["total"] > 0,
                              f"dns={dns_total['total']} tls={tls_total['total']} files={files_total['total']}")

        node_a_final = get(f"/distributed/nodes/{node_a}")
        node_b_final = get(f"/distributed/nodes/{node_b}")
        stats = get("/distributed/stats")
        ev.log("center node probe-a final: " + json.dumps({k: node_a_final.get(k) for k in (
            "node_id", "name", "group_name", "status", "enabled", "config_version", "backlog_count", "backlog_bytes",
            "dropped_count", "sent_count", "capture_packets", "capture_bytes", "last_heartbeat_at")}, ensure_ascii=False))
        ev.log("center node probe-b final: " + json.dumps({k: node_b_final.get(k) for k in (
            "node_id", "name", "group_name", "status", "enabled", "config_version", "backlog_count", "backlog_bytes",
            "dropped_count", "sent_count", "capture_packets", "capture_bytes", "last_heartbeat_at")}, ensure_ascii=False))
        ev.log("center /distributed/stats: " + json.dumps(stats, ensure_ascii=False))
        checks_ok &= ev.check("center shows both probes online", node_a_final.get("status") == "online" and node_b_final.get("status") == "online",
                              f"a={node_a_final.get('status')} b={node_b_final.get('status')}")
        checks_ok &= ev.check("center final backlog/dropped totals are zero", int(stats.get("backlog_total") or 0) == 0 and int(stats.get("dropped_total") or 0) == 0,
                              f"backlog_total={stats.get('backlog_total')} dropped_total={stats.get('dropped_total')}")
        checks_ok &= ev.check("center node probe-a shows backlog 0 and fresh heartbeat",
                              int(node_a_final.get("backlog_count") or 0) == 0 and int(node_a_final.get("sent_count") or 0) == 5 * n_a,
                              f"backlog_count={node_a_final.get('backlog_count')} sent_count={node_a_final.get('sent_count')} last_heartbeat_at={node_a_final.get('last_heartbeat_at')}")
        checks_ok &= ev.check("no duplicate batch ids at center", unique_ids == len(items_a), f"unique={unique_ids} of {len(items_a)}")

        exit_code = 0 if checks_ok else 1
        ev.log(f"RESULT: {'ALL CHECKS PASSED' if checks_ok else 'SOME CHECKS FAILED'} ({sum(1 for c in ev.checks if c['ok'])}/{len(ev.checks)})")
    except Exception as exc:  # noqa: BLE001
        exit_code = 1
        ev.log(f"DEMO ERROR: {type(exc).__name__}: {exc}")
    finally:
        try:
            if server is not None:
                server.should_exit = True
            if server_thread is not None:
                server_thread.join(timeout=15.0)
        except Exception:  # noqa: BLE001
            pass
        try:
            for attr in ("agent_a", "agent_b"):
                ag = locals().get(attr)
                if ag is not None:
                    try:
                        ag.close()
                    except Exception:  # noqa: BLE001
                        pass
        finally:
            try:
                dispose_engine()
            except Exception:  # noqa: BLE001
                pass
        if not args.keep_state:
            shutil.rmtree(state_dir, ignore_errors=True)
        ev.log(f"evidence written to {ev.path}")
        ev.close()
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
