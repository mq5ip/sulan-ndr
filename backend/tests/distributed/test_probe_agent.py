"""Agent end-to-end tests against a live uvicorn center."""
from __future__ import annotations

import json
import os
import time
from pathlib import Path

import httpx
import pytest

from probe import ProbeAgent, ProbeHTTPError


def _make_token(center: str, admin_headers: dict, **overrides) -> str:
    body = {"description": "pytest", "group_name": "edge", "max_uses": 5, "expires_in_hours": 1}
    body.update(overrides)
    r = httpx.post(f"{center}/api/v1/distributed/enrollment-tokens", json=body, headers=admin_headers, timeout=15)
    assert r.status_code == 201, r.text
    return r.json()["token"]


def _enroll(center: str, admin_headers: dict, tmp_path: Path, name: str = "probe-test-1", **kwargs) -> ProbeAgent:
    token = _make_token(center, admin_headers)
    return ProbeAgent.enroll(tmp_path / name, center, token, name, **kwargs)


def _get(center: str, path: str, headers: dict, **params):
    r = httpx.get(f"{center}/api/v1{path}", headers=headers, params=params or None, timeout=20)
    assert r.status_code == 200, f"{path}: {r.status_code} {r.text}"
    return r.json()


class FakeClock:
    """Deterministic clock whose sleep() advances virtual time instantly."""

    def __init__(self, start: float):
        self.now = float(start)

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += max(0.0, float(seconds))


def test_enroll_and_sync_once_uploads_all_data_types(live_center, live_admin_headers, tmp_path):
    agent = _enroll(live_center, live_admin_headers, tmp_path)
    try:
        assert agent.node_id and agent.node_id.startswith("probe-")
        node_file = tmp_path / "probe-test-1" / "node.json"
        assert node_file.exists()
        node_json = json.loads(node_file.read_text(encoding="utf-8"))
        assert node_json["node_secret"]
        if os.name != "nt":  # POSIX: credentials file is private
            assert node_file.stat().st_mode & 0o077 == 0

        detail = _get(live_center, f"/distributed/nodes/{agent.node_id}", live_admin_headers)
        assert detail["name"] == "probe-test-1"
        assert detail["status"] == "online"
        assert detail["group_name"] == "edge"
        assert detail["last_heartbeat_at"]
        assert "secret_hash" not in detail and "node_secret" not in detail
        assert detail["config"]["queue_max_mb"] == 512

        # probe protocol: config + commands with node credentials
        creds = {"X-Probe-Id": agent.node_id, "X-Probe-Secret": agent.node_secret}
        cfg = _get(live_center, "/probe/config", creds)
        assert cfg["node_id"] == agent.node_id
        assert cfg["config_version"] == 1
        assert cfg["heartbeat_interval_seconds"] == 30
        assert cfg["batch_max_mb"] == 50 and cfg["pcap_max_mb"] == 200
        assert cfg["queue_max_mb"] == 512
        assert "upload" in cfg and "config" in cfg

        result = agent.sync_once()
        assert result["error"] is None, result
        assert result["captured"]["flows"] == 16
        assert result["captured"]["dns"] == 3
        assert result["captured"]["tls"] == 2
        assert result["captured"]["files"] == 5
        assert result["captured"]["pcap"] == 1
        # 5 batch types are uploaded: flows, dns, tls, files and the raw pcap
        assert result["uploaded"] == 5, json.dumps(result, ensure_ascii=False)
        stats = agent.queue.stats()
        assert stats["backlog_count"] == 0
        assert stats["sent_count"] == 5
        assert stats["dropped_count"] == 0
        assert result["heartbeat"]["ack"] is True
        assert result["heartbeat"]["node_id"] == agent.node_id
    finally:
        agent.close()

    # center aggregated all record types under probe_id = node_id
    flows = _get(live_center, "/capture/flows", live_admin_headers, probe_id=agent.node_id, page_size=100)
    assert flows["total"] == 16
    apps = sorted(f["app_protocol"] for f in flows["items"])
    assert apps.count("TLS") == 2 and apps.count("HTTP") == 3 and apps.count("DNS") == 3
    assert all(f["probe_id"] == agent.node_id for f in flows["items"])
    dns = _get(live_center, "/capture/dns", live_admin_headers, page_size=100)
    assert dns["total"] == 3
    flagged = [d for d in dns["items"] if d["threat_flags"] and d["query_type"] == "TXT"]
    assert len(flagged) == 1 and "suspicious_tld" in flagged[0]["threat_flags"]
    tls = _get(live_center, "/capture/tls", live_admin_headers, page_size=100)
    assert tls["total"] == 2
    assert any("self_signed_cert" in (t["risk_flags"] or []) for t in tls["items"])
    files = _get(live_center, "/capture/files", live_admin_headers, page_size=100)
    assert files["total"] == 5
    assert {f["filename"] for f in files["items"]} == {
        "invoice.pdf", "quarterly-report.pdf", "report.zip", "shipping_update.exe", "evil.exe",
    }
    assert all("storage_path" not in f for f in files["items"])
    assert all(f["probe_id"] == agent.node_id for f in files["items"])
    # dns/tls/files all linked to probe flows
    assert all(d["flow_id"] for d in dns["items"])
    assert all(t["flow_id"] for t in tls["items"])
    assert all(f["flow_id"] for f in files["items"])

    # pcap uploaded by probe is visible in capture domain
    pcaps = _get(live_center, "/capture/pcaps", live_admin_headers, probe_id=agent.node_id)
    assert pcaps["total"] == 1
    assert pcaps["items"][0]["source"] == "probe"
    assert pcaps["items"][0]["storage_path"].startswith("pcaps/probe_")

    batches = _get(live_center, "/distributed/batches", live_admin_headers, node_id=agent.node_id, page_size=100)
    assert batches["total"] == 5
    by_type = {b["data_type"]: b for b in batches["items"]}
    assert set(by_type) == {"flows", "dns", "tls", "files", "pcap"}
    assert by_type["flows"]["applied_count"] == 16 and by_type["flows"]["status"] == "applied"
    assert by_type["flows"]["seq_start"] == 1 and by_type["flows"]["seq_end"] == 1
    assert by_type["pcap"]["status"] == "applied" and by_type["pcap"]["applied_count"] == 1

    detail = _get(live_center, f"/distributed/nodes/{agent.node_id}", live_admin_headers)
    assert detail["backlog_count"] == 0
    assert detail["capture_packets"] == 150
    assert detail["capture_bytes"] > 0
    sync = {s["data_type"]: s for s in detail["sync_states"]}
    assert set(sync) == {"flows", "dns", "tls", "files"}
    assert all(s["last_seq"] == 1 for s in sync.values())
    assert detail["sent_count"] == 5
    assert len(detail["recent_batches"]) == 5


def test_probe_executes_center_commands_and_reloads_config(live_center, live_admin_headers, tmp_path):
    agent = _enroll(live_center, live_admin_headers, tmp_path, name="probe-cmd")
    try:
        ping = httpx.post(f"{live_center}/api/v1/distributed/nodes/{agent.node_id}/commands",
                          json={"command": "ping"}, headers=live_admin_headers, timeout=15)
        assert ping.status_code == 201
        upg = httpx.post(f"{live_center}/api/v1/distributed/nodes/{agent.node_id}/commands",
                         json={"command": "upgrade"}, headers=live_admin_headers, timeout=15)
        assert upg.status_code == 201

        handled = agent.handle_commands()
        assert handled == 2
        cmds = _get(live_center, f"/distributed/nodes/{agent.node_id}/commands", live_admin_headers)
        by_cmd = {c["command"]: c for c in cmds["items"]}
        assert by_cmd["ping"]["status"] == "success"
        assert by_cmd["ping"]["result"]["pong"] is True
        assert by_cmd["upgrade"]["status"] == "failed"
        assert "upgrade" in (by_cmd["upgrade"]["error"] or "")

        # PATCH a capture-relevant field -> config_version bump + auto reload_config command
        patch = httpx.patch(f"{live_center}/api/v1/distributed/nodes/{agent.node_id}",
                            json={"bpf_filter": "tcp port 8443", "sampling_rate": 0.5},
                            headers=live_admin_headers, timeout=15)
        assert patch.status_code == 200, patch.text
        assert patch.json()["config_version"] == 2
        assert patch.json()["sampling_rate"] == 0.5
        cmds = _get(live_center, f"/distributed/nodes/{agent.node_id}/commands", live_admin_headers)
        pending = [c for c in cmds["items"] if c["command"] == "reload_config" and c["status"] == "pending"]
        assert len(pending) == 1
        assert pending[0]["payload"]["config_version"] == 2
        assert pending[0]["payload"]["bpf_filter"] == "tcp port 8443"

        assert agent.handle_commands() == 1
        assert agent.applied_config_version == 2
        assert agent.config["bpf_filter"] == "tcp port 8443"
        assert agent.config["sampling_rate"] == 0.5
        saved = json.loads((tmp_path / "probe-cmd" / "config.json").read_text(encoding="utf-8"))
        assert saved["config_version"] == 2 and saved["config"]["bpf_filter"] == "tcp port 8443"
        cmds = _get(live_center, f"/distributed/nodes/{agent.node_id}/commands", live_admin_headers)
        reloaded = [c for c in cmds["items"] if c["command"] == "reload_config"]
        assert reloaded and reloaded[0]["status"] == "success"

        # description-only patch does not bump config_version
        patch = httpx.patch(f"{live_center}/api/v1/distributed/nodes/{agent.node_id}",
                            json={"description": "only a note"}, headers=live_admin_headers, timeout=15)
        assert patch.status_code == 200 and patch.json()["config_version"] == 2

        # stop_capture / start_capture commands toggle capturing
        httpx.post(f"{live_center}/api/v1/distributed/nodes/{agent.node_id}/commands",
                   json={"command": "stop_capture"}, headers=live_admin_headers, timeout=15)
        assert agent.handle_commands() == 1 and agent.capturing is False
        assert agent.capture_cycle()["flows"] == 0  # nothing captured while stopped
        httpx.post(f"{live_center}/api/v1/distributed/nodes/{agent.node_id}/commands",
                   json={"command": "start_capture"}, headers=live_admin_headers, timeout=15)
        assert agent.handle_commands() == 1 and agent.capturing is True

        # heartbeat reports the applied config version -> no extra pending commands
        hb = agent.send_heartbeat()
        assert hb["config_version"] == 2
        assert hb["commands_pending"] == 0
        detail = _get(live_center, f"/distributed/nodes/{agent.node_id}", live_admin_headers)
        assert detail["config_version"] == 2
    finally:
        agent.close()


def test_upload_failure_retains_queue_and_retries_with_backoff(live_center, live_admin_headers, tmp_path, monkeypatch):
    agent = _enroll(live_center, live_admin_headers, tmp_path, name="probe-retry",
                    config_overrides={"pcap_upload": False})
    try:
        captured = agent.capture_cycle()
        assert captured["pcap"] == 0
        queued = agent.queue.stats()["backlog_count"]
        assert queued == 4  # flows, dns, tls, files

        def boom(*args, **kwargs):
            raise ProbeHTTPError("center unavailable", status_code=503, code="UNAVAILABLE", retryable=True)

        monkeypatch.setattr(agent.client, "ingest", boom)
        now = agent._clock()
        assert agent.upload_due(now=now) == 0
        stats = agent.queue.stats()
        assert stats["backlog_count"] == queued and stats["sent_count"] == 0
        row = agent.queue.due(now=now + 1000.0)[0]
        assert row["attempts"] == 1
        assert row["next_attempt_at"] > now
        # not due immediately after failure (backoff)
        assert agent.upload_due(now=now) == 0
        # a second failure increases attempts
        agent.upload_due(now=now + 100.0)
        row = agent.queue.get(row["id"])
        assert row["attempts"] == 2

        monkeypatch.undo()
        uploaded = agent.upload_due(now=now + 1000.0)
        assert uploaded == queued
        stats = agent.queue.stats()
        assert stats["backlog_count"] == 0 and stats["dropped_count"] == 0
        assert stats["sent_count"] == queued
        flows = _get(live_center, "/capture/flows", live_admin_headers, probe_id=agent.node_id, page_size=100)
        assert flows["total"] == 16
    finally:
        agent.close()


def test_offline_for_35s_keeps_capturing_then_recovers_without_loss_or_duplicates(
    live_center, live_admin_headers, tmp_path
):
    clock = FakeClock(time.time())
    name = "probe-offline"
    agent = _enroll(live_center, live_admin_headers, tmp_path, name=name, clock=clock, sleep=clock.sleep,
                    config_overrides={"capture_interval_seconds": 8.0, "heartbeat_interval_seconds": 5.0,
                                      "upload_interval_seconds": 1.0})
    try:
        summary = agent.run(max_cycles=45, offline_seconds=35.0)
        assert summary["offline_cycles"] >= 35, summary
        assert summary["errors"] == []
        n = summary["captured"]["pcap"]
        assert n >= 5
        # every cycle captured a full set of record types and queued them while offline
        assert summary["captured"]["flows"] == 16 * n
        assert summary["captured"]["dns"] == 3 * n
        assert summary["captured"]["tls"] == 2 * n
        assert summary["captured"]["files"] == 5 * n
        # backlog fully drained after recovery; nothing dropped
        assert summary["backlog_count"] == 0
        assert summary["dropped_count"] == 0
        assert summary["uploaded"] == 5 * n == summary["sent_count"]
        assert summary["heartbeats"] >= 1
        probe_stats = agent.queue.stats()
        assert probe_stats["backlog_count"] == 0
        assert probe_stats["by_type"] == {}
        assert agent.queue.due(now=clock.now + 10000) == []
    finally:
        agent.close()

    # --- center side: unique records exactly once, duplicate resends counted but not re-applied ---
    flows = _get(live_center, "/capture/flows", live_admin_headers, probe_id=agent.node_id, page_size=100)
    assert flows["total"] == 16  # same 16 flows each cycle -> merged into 16
    dns = _get(live_center, "/capture/dns", live_admin_headers, page_size=100)
    assert dns["total"] == 3 * n  # shifted query times are distinct records, each stored once
    tls = _get(live_center, "/capture/tls", live_admin_headers, page_size=100)
    assert tls["total"] == 2 * n
    files = _get(live_center, "/capture/files", live_admin_headers, page_size=100)
    assert files["total"] == 5  # same sha256/filename/direction deduplicated across cycles
    pcaps = _get(live_center, "/capture/pcaps", live_admin_headers, probe_id=agent.node_id, page_size=100)
    assert pcaps["total"] == n

    batches = _get(live_center, "/distributed/batches", live_admin_headers, node_id=agent.node_id, page_size=200)
    assert batches["total"] == 5 * n
    assert all(b["status"] in ("applied", "partial") for b in batches["items"])
    assert all(b["failed_count"] == 0 for b in batches["items"])
    total_applied = sum(b["applied_count"] for b in batches["items"])
    total_dup = sum(b["duplicate_count"] for b in batches["items"])
    total_records = sum(b["record_count"] for b in batches["items"])
    assert total_records == (16 + 3 + 2 + 5 + 1) * n
    # applied unique records = flows 16 + dns 3n + tls 2n + files 5 + pcaps n
    assert total_applied == 16 + 3 * n + 2 * n + 5 + n
    # duplicates = flows 16*(n-1) + files 5*(n-1) (merged/deduped, never dropped silently)
    assert total_dup == (16 + 5) * (n - 1)
    assert total_applied + total_dup == total_records
    # batch ids / per-type sequences are contiguous 1..n (no gaps)
    # the agent produces these 5 data types (alerts/logs are accepted by the center but not generated locally)
    for data_type in ["flows", "dns", "tls", "files", "pcap"]:
        rows = [b for b in batches["items"] if b["data_type"] == data_type]
        # every batch uploaded exactly once (duplicate batches are not re-sent)
        assert len(rows) == n, (data_type, [b["batch_id"] for b in rows])
        assert len({b["batch_id"] for b in rows}) == n
        if data_type == "pcap":
            # pcap uploads are not part of the sequenced record stream
            continue
        seqs = sorted(b["seq_end"] for b in rows)
        assert seqs == list(range(1, n + 1)), (data_type, seqs)

    detail = _get(live_center, f"/distributed/nodes/{agent.node_id}", live_admin_headers)
    assert detail["backlog_count"] == 0
    assert detail["capture_packets"] == 150 * n
    sync = {s["data_type"]: s for s in detail["sync_states"]}
    assert all(s["last_seq"] == n for s in sync.values())
    # heartbeat after recovery reported backlog; final heartbeat reported 0
    assert detail["sent_count"] == 5 * n


def test_idempotent_resend_of_uploaded_batch_is_counted_as_duplicate(live_center, live_admin_headers, tmp_path):
    agent = _enroll(live_center, live_admin_headers, tmp_path, name="probe-idem",
                    config_overrides={"pcap_upload": False})
    try:
        agent.capture_cycle()
        now = agent._clock()
        rows = agent.queue.due(now=now)
        flows_row = next(r for r in rows if r["data_type"] == "flows")
        body = agent._build_envelope(flows_row, now)
        first = agent.client.ingest("flows", body)
        assert first["status"] == "applied" and first["applied"] == 16 and first["duplicates"] == 0
        assert first["server_seq"] == 1
        # resend the exact same batch (simulating "ack lost" retry)
        again = agent.client.ingest("flows", body)
        assert again["status"] == "duplicate"
        assert again["received"] == 0 and again["applied"] == 0 and again["duplicates"] == 16
        assert again["server_seq"] == 1
        # center still has exactly 16 flows for this probe
        flows = _get(live_center, "/capture/flows", live_admin_headers, probe_id=agent.node_id, page_size=100)
        assert flows["total"] == 16
        batches = _get(live_center, "/distributed/batches", live_admin_headers, node_id=agent.node_id)
        assert batches["total"] == 1
    finally:
        agent.close()


def test_real_clock_offline_then_recovery(live_center, live_admin_headers, tmp_path):
    agent = _enroll(live_center, live_admin_headers, tmp_path, name="probe-realclock",
                    config_overrides={"capture_interval_seconds": 0.3, "heartbeat_interval_seconds": 0.5,
                                      "upload_interval_seconds": 0.1, "pcap_upload": False})
    try:
        summary = agent.run(max_cycles=12, offline_seconds=1.0)
        assert summary["offline_cycles"] >= 1
        assert summary["errors"] == []
        assert summary["captured"]["flows"] >= 16
        assert summary["uploaded"] >= 4
        assert summary["heartbeats"] >= 1
        assert summary["backlog_count"] == 0
        assert summary["dropped_count"] == 0
    finally:
        agent.close()
    flows = _get(live_center, "/capture/flows", live_admin_headers, probe_id=agent.node_id, page_size=100)
    assert flows["total"] == 16  # same flow keys merged even across multiple capture cycles
    detail = _get(live_center, f"/distributed/nodes/{agent.node_id}", live_admin_headers)
    assert detail["status"] == "online"
    assert detail["backlog_count"] == 0
