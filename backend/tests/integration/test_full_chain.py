"""Integration: end-to-end backend chains through the public /api/v1 API.

Two independent chains on a clean database:

* capture replay -> parsing -> IDS/AV alerts -> correlated incident + attack chain ->
  threat intel, sandbox (static only), unified search and PCAP forensics;
* response (simulated firewall), notifications/broadcasts, log import, probe protocol,
  AI fallback, dashboards and system/network views.

Everything runs in-process against the real FastAPI app (TestClient lifespan), so the
event bus, scheduler and startup hooks behave exactly as in production.
"""
from __future__ import annotations

import json
import uuid
from datetime import timedelta

from app.core import to_iso, utcnow
from app.core.config import settings
from app.domains.capture import demo_pcap
from app.domains.distributed import service as distributed_service
from tests.conftest import wait_until

API = "/api/v1"
PCAP_MAGICS = (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")


def _j(resp, status):
    assert resp.status_code == status, f"HTTP {resp.status_code} (expected {status}) for {resp.request.method} {resp.request.url}: {resp.text[:800]}"
    if status == 204:
        return None
    return resp.json()


def _list_from(body):
    if isinstance(body, dict):
        if isinstance(body.get("items"), list):
            return body["items"]
        for key in ("data", "results", "records"):
            if isinstance(body.get(key), list):
                return body[key]
    return body if isinstance(body, list) else []


# ---------------------------------------------------------------------------
# Chain 1: capture -> detection -> incident/attack chain -> intel/search/PCAP
# ---------------------------------------------------------------------------
def test_capture_replay_to_incident_chain_and_forensics(
    client, db_session, users, admin_headers, analyst_headers, viewer_headers
):
    health = _j(client.get(f"{API}/health"), 200)
    assert health["status"] == "ok"
    version = _j(client.get(f"{API}/version"), 200)
    assert version["name"] == "Sulan NDR" and version["api_version"] == "v1"

    # Asset inventory (analyst write, viewer read)
    asset = _j(client.post(f"{API}/assets", headers=analyst_headers, json={
        "ip": "10.10.1.21", "hostname": "FIN-PC-021", "device_type": "workstation",
        "importance": "high", "department": "财务部",
    }), 201)
    assert asset["ip"] == "10.10.1.21"
    profile = _j(client.get(f"{API}/assets/{asset['id']}/profile", headers=viewer_headers), 200)
    assert isinstance(profile, dict)

    # Builtin correlation rules run event-driven on alert.created and would consume
    # the replayed alerts before the explicit custom-rule run. Disable them so the
    # chain asserts the deterministic custom rule path regardless of event timing.
    from app.models import CorrelationRule

    db_session.query(CorrelationRule).filter(CorrelationRule.is_builtin.is_(True)).update(
        {"enabled": False}, synchronize_session=False
    )
    db_session.commit()

    # Upload the demo PCAP and replay it through the real capture/parse pipeline
    pcap_bytes = demo_pcap.generate_demo_pcap_bytes()
    pcap = _j(client.post(
        f"{API}/capture/pcaps", headers=analyst_headers,
        files={"file": ("integration-demo.pcap", pcap_bytes, "application/vnd.tcpdump.pcap")},
        data={"description": "integration replay"},
    ), 201)
    task = _j(client.post(f"{API}/capture/replay", headers=analyst_headers, json={"pcap_file_id": pcap["id"]}), 201)
    assert task["mode"] == "replay" and task["status"] == "completed"
    assert task["packets_captured"] == 150 and task["flows_parsed"] == 16

    # IDS/AV detection is driven asynchronously by the event bus (flow.created/dns.created/...)
    def _detected() -> bool:
        alerts = client.get(f"{API}/alerts", headers=viewer_headers, params={"page_size": 100}).json()
        sources = {a.get("source") for a in alerts.get("items", [])}
        return alerts.get("total", 0) >= 5 and {"ids", "av"} <= sources

    assert wait_until(_detected, timeout=30.0, interval=0.1), "IDS/AV alerts not materialised within 30s"

    # Behavior/anomaly detectors run over the replayed window (analyst+), then a correlation
    # rule groups the alerts into an incident deterministically (no dependence on the 120s sweep).
    _j(client.post(f"{API}/analytics/run", headers=analyst_headers, json={}), 200)
    # Creating correlation rules is an admin operation
    rule = _j(client.post(f"{API}/correlation-rules", headers=admin_headers, json={
        "name": "integration-correlate",
        "enabled": False,
        "conditions": {"operator": "and", "items": [{"field": "source", "op": "in", "value": ["ids", "av"]}]},
        "group_by": ["src_ip"], "window_seconds": 900, "min_alerts": 2,
        "severity": "high", "attack_type": "integration_chain",
    }), 201)
    rule_run = _j(client.post(f"{API}/correlation-rules/{rule['id']}/run", headers=analyst_headers, json={"lookback_seconds": 3600}), 200)
    assert rule_run["incidents_created"] >= 1 and rule_run["alerts_linked"] >= 2

    flows = _j(client.get(f"{API}/capture/flows", headers=viewer_headers, params={"page_size": 100}), 200)
    assert flows["total"] == 16
    http_flow = next((f for f in flows["items"] if f.get("app_protocol") == "HTTP"), None)
    assert http_flow is not None and "metadata" in http_flow
    assert _j(client.get(f"{API}/capture/dns", headers=viewer_headers, params={"page_size": 50}), 200)["total"] >= 1
    assert _j(client.get(f"{API}/capture/tls", headers=viewer_headers, params={"page_size": 50}), 200)["total"] >= 1
    files = _j(client.get(f"{API}/capture/files", headers=viewer_headers, params={"page_size": 50}), 200)
    assert files["total"] >= 1
    recovered = files["items"][0]
    for field in ("sha256", "filename", "file_type", "av_verdict"):
        assert field in recovered, f"missing {field} in recovered file: {list(recovered)}"
    # Recovered files are always served as attachments, never inline
    dl = client.get(f"{API}/capture/files/{recovered['id']}/download", headers=analyst_headers)
    assert dl.status_code == 200
    assert dl.headers["content-type"].startswith("application/octet-stream")
    assert "attachment" in dl.headers["content-disposition"]
    assert dl.headers.get("x-content-type-options") == "nosniff"

    alerts = _j(client.get(f"{API}/alerts", headers=viewer_headers, params={"page_size": 100}), 200)
    sources = {a["source"] for a in alerts["items"]}
    assert "ids" in sources and "av" in sources, f"alert sources={sources}"
    alert_detail = _j(client.get(f"{API}/alerts/{alerts['items'][0]['id']}", headers=viewer_headers), 200)
    assert alert_detail.get("evidence") is not None and alert_detail["alert_uid"].startswith("AL-")
    _j(client.get(f"{API}/alerts/stats", headers=viewer_headers), 200)

    # Incident + attack chain (rebuild is analyst+)
    incidents = _j(client.get(f"{API}/incidents", headers=viewer_headers, params={"page_size": 20}), 200)
    incident = incidents["items"][0]
    incident_id = incident["id"]
    before = _j(client.get(f"{API}/incidents/{incident_id}/attack-chain", headers=viewer_headers), 200)
    assert {"chain", "nodes", "edges"} <= set(before)
    # Rebuilding is the analyst+ operation that materialises the chain from the incident's alerts
    rebuilt = _j(client.post(
        f"{API}/incidents/{incident_id}/attack-chain/rebuild", headers=analyst_headers,
        json={"algorithm": "time_ip_mitre"},
    ), 200)
    assert rebuilt["chain"]["algorithm"] == "time_ip_mitre"
    assert len(rebuilt["nodes"]) >= 2 and len(rebuilt["edges"]) >= 1
    chain = _j(client.get(f"{API}/incidents/{incident_id}/attack-chain", headers=viewer_headers), 200)
    assert chain["chain"]["id"] == rebuilt["chain"]["id"] and len(chain["nodes"]) == len(rebuilt["nodes"])
    _j(client.get(f"{API}/attack-chains", headers=viewer_headers), 200)
    _j(client.get(f"{API}/incidents/{incident_id}/timeline", headers=viewer_headers), 200)
    note = _j(client.post(
        f"{API}/incidents/{incident_id}/timeline", headers=analyst_headers,
        json={"title": "集成测试备注", "description": "由 integration test 添加"},
    ), 201)
    assert note["title"] == "集成测试备注"

    # Threat intel: manual IOC + local lookup
    ioc = _j(client.post(f"{API}/intel/iocs", headers=analyst_headers, json={
        "ioc_type": "ip", "value": "45.83.220.66", "threat_type": "c2",
        "threat_level": "malicious", "confidence": 90.0,
    }), 201)
    assert ioc["value"] == "45.83.220.66"
    lookup = _j(client.post(f"{API}/intel/lookup", headers=analyst_headers, json={"indicator": "45.83.220.66"}), 200)
    assert lookup["local"]["matched"] is True and lookup["local"]["threat_level"] == "malicious"
    assert any(s.get("provider") == "local" for s in lookup["sources"])

    # Sandbox: static analysis only - the sample is never executed
    sub_resp = client.post(
        f"{API}/intel/sandbox/submissions", headers=analyst_headers,
        json={"file_id": recovered["id"], "engine": "local_static"},
    )
    assert sub_resp.status_code in (200, 201), sub_resp.text
    sub_body = sub_resp.json()
    sub = sub_body.get("submission") if isinstance(sub_body.get("submission"), dict) else sub_body
    report = sub.get("report") if isinstance(sub.get("report"), dict) else {}
    limitations = str(report.get("limitations") or sub.get("limitations") or "")
    assert "未执行" in limitations or "静态" in limitations, f"limitations={limitations!r}"
    assert sub.get("engine") == "local_static"
    assert report.get("executed") is not True

    # Unified search across scopes + single-scope search
    search_all = _j(client.get(f"{API}/search", headers=viewer_headers, params={"q": "10.10.1.21", "scope": "all"}), 200)
    assert search_all["scope"] == "all" and isinstance(search_all["groups"], dict)
    assert search_all["groups"]["flows"]["total"] >= 1
    flow_search = _j(client.get(f"{API}/search", headers=viewer_headers, params={"q": "10.10.1.21", "scope": "flows"}), 200)
    assert flow_search["total"] >= 1

    # PCAP forensics: extract by time window and by flow, then download
    now = utcnow()
    window_req = {
        "mode": "window", "start": to_iso(now - timedelta(hours=3)), "end": to_iso(now + timedelta(minutes=10)),
        "name": "integration-extract", "max_packets": 500,
    }
    extract = _j(client.post(f"{API}/search/pcap/extract", headers=analyst_headers, json=window_req), 201)
    extracted = extract["pcap_file"]
    assert extracted["packet_count"] >= 1
    pcap_dl = client.get(extract["download_url"], headers=analyst_headers)
    assert pcap_dl.status_code == 200 and pcap_dl.content[:4] in PCAP_MAGICS
    assert pcap_dl.headers["content-type"].startswith("application/octet-stream")
    flow_extract = _j(client.post(
        f"{API}/search/pcap/extract", headers=analyst_headers,
        json={"mode": "flow", "ref_id": http_flow["id"], "name": "integration-extract-flow"},
    ), 201)
    assert flow_extract["pcap_file"]["packet_count"] >= 1

    # Detection / signature status stays consistent with the replay
    engines = _j(client.get(f"{API}/detection/engines", headers=viewer_headers), 200)
    assert isinstance(_list_from(engines), list) and len(_list_from(engines)) >= 6
    detectors = _j(client.get(f"{API}/analytics/detectors", headers=viewer_headers), 200)
    assert len(_list_from(detectors)) == 13
    sig_status = _j(client.get(f"{API}/signatures/status", headers=admin_headers), 200)
    assert "ids" in sig_status and "av" in sig_status
    packages = _j(client.get(f"{API}/signatures/packages", headers=viewer_headers), 200)
    assert len(_list_from(packages)) >= 1


# ---------------------------------------------------------------------------
# Chain 2: response / notifications / logs / probe / AI / dashboards / system
# ---------------------------------------------------------------------------
def test_response_notifications_ai_probe_and_system(client, users, admin_headers, analyst_headers, viewer_headers):
    # A manual alert so AI triage has a target without replaying traffic
    alert = _j(client.post(f"{API}/alerts", headers=analyst_headers, json={"title": "集成测试手动告警", "severity": "high"}), 201)
    alert_id = alert["id"]

    # ---- response: simulated firewall device, dry-run, approval, rollback, gates
    device = _j(client.post(f"{API}/response/firewalls", headers=admin_headers, json={
        "name": "it-mock-fw", "vendor": "huawei_usg", "mode": "simulated",
    }), 201)
    assert device["mode"] == "simulated" and device["is_simulated"] is True
    device_id = device["id"]
    vendors = _j(client.get(f"{API}/response/vendors", headers=viewer_headers), 200)
    assert len(_list_from(vendors)) == 11

    dry = _j(client.post(f"{API}/response/actions", headers=analyst_headers, json={
        "action_type": "block_ip", "target_value": "198.51.100.77", "firewall_device_id": device_id,
        "dry_run": True, "reason": "integration dry-run",
    }), 201)
    assert dry["status"] == "success" and dry["dry_run"] is True and dry["is_simulated"] is True
    assert dry["result"]["simulated"] is True and dry["result"]["executed"] is False

    # Non-dry-run simulated action waits for approval; compensation must also be approved
    pending = _j(client.post(f"{API}/response/actions", headers=analyst_headers, json={
        "action_type": "block_ip", "target_value": "198.51.100.88", "firewall_device_id": device_id,
        "dry_run": False, "reason": "integration approval",
    }), 201)
    assert pending["status"] == "pending_approval" and pending["approval_status"] == "pending"
    action_id = pending["id"]
    # Only admins may approve
    assert client.post(f"{API}/response/actions/{action_id}/approve", headers=analyst_headers, json={}).status_code == 403
    approved = _j(client.post(f"{API}/response/actions/{action_id}/approve", headers=admin_headers, json={"note": "ok"}), 200)
    assert approved["status"] == "success" and approved["is_simulated"] is True
    assert approved["result"]["executed"] is False
    rollback = _j(client.post(f"{API}/response/actions/{action_id}/rollback", headers=analyst_headers, json={}), 201)
    assert rollback["original_action_id"] == action_id and rollback["original_status"] == "success"
    comp = rollback["action"]
    assert comp["action_type"] == "unblock_ip" and comp["rollback_of_id"] == action_id
    assert comp["status"] == "pending_approval" and comp["is_simulated"] is True
    # Original stays success until the compensation succeeds
    assert _j(client.get(f"{API}/response/actions/{action_id}", headers=viewer_headers), 200)["status"] == "success"
    comp_done = _j(client.post(f"{API}/response/actions/{comp['id']}/approve", headers=admin_headers, json={}), 200)
    assert comp_done["status"] == "success" and comp_done["result"]["simulated"] is True
    assert _j(client.get(f"{API}/response/actions/{action_id}", headers=viewer_headers), 200)["status"] == "rolled_back"
    logs = _j(client.get(f"{API}/response/actions/{action_id}/logs", headers=viewer_headers), 200)
    assert len(_list_from(logs)) >= 1
    _j(client.get(f"{API}/response/stats", headers=viewer_headers), 200)

    # Reject flow
    pending2 = _j(client.post(f"{API}/response/actions", headers=analyst_headers, json={
        "action_type": "block_ip", "target_value": "198.51.100.89", "firewall_device_id": device_id,
        "dry_run": False, "reason": "integration reject",
    }), 201)
    rejected = _j(client.post(f"{API}/response/actions/{pending2['id']}/reject", headers=admin_headers, json={"reason": "not needed"}), 200)
    assert rejected["status"] == "rejected"

    # Safety gates: live mode disabled, host isolation disabled, protected target blocked
    live = client.post(f"{API}/response/firewalls", headers=admin_headers, json={
        "name": "it-live-fw", "vendor": "huawei_usg", "mode": "live", "base_url": "https://192.0.2.10",
        "username": "api", "password": "Integration@2026!Pass",
    })
    assert live.status_code == 409 and live.json()["error"]["code"] == "LIVE_MODE_DISABLED"
    isolated = client.post(f"{API}/response/actions", headers=analyst_headers, json={
        "action_type": "isolate_host", "target_value": "10.10.1.21", "firewall_device_id": device_id,
        "reason": "integration isolate gate",
    })
    assert isolated.status_code == 409 and isolated.json()["error"]["code"] == "HOST_OPS_DISABLED"
    blocked = client.post(f"{API}/response/actions", headers=analyst_headers, json={
        "action_type": "block_ip", "target_value": "127.0.0.1", "firewall_device_id": device_id,
        "dry_run": True, "reason": "integration protected target",
    })
    assert blocked.status_code == 400 and blocked.json()["error"]["code"] == "TARGET_BLOCKED"

    # ---- notifications + broadcasts
    channel = _j(client.post(f"{API}/notifications/channels", headers=admin_headers, json={
        "name": "it-webhook", "type": "webhook", "enabled": False,
        "config": {"url": "https://hooks.invalid/it"},
    }), 201)
    assert channel["id"] is not None
    chans = _j(client.get(f"{API}/notifications/channels", headers=viewer_headers), 200)
    assert any(c["id"] == channel["id"] for c in _list_from(chans))
    _j(client.get(f"{API}/notifications/deliveries", headers=admin_headers), 200)
    _j(client.get(f"{API}/notifications/stats", headers=admin_headers), 200)

    bcast = _j(client.post(f"{API}/broadcasts", headers=admin_headers, json={
        "text": "集成测试播报：请关注高危告警。", "mode": "text", "priority": "normal", "broadcast_type": "manual",
    }), 201)
    bid = bcast["id"]
    queue = _j(client.get(f"{API}/broadcasts/queue", headers=viewer_headers), 200)
    assert any(b["id"] == bid for b in _list_from(queue))
    assert (_j(client.post(f"{API}/broadcasts/{bid}/ack", headers=admin_headers, json={"status": "queued"}), 200))["status"] == "queued"
    spoken = _j(client.post(f"{API}/broadcasts/{bid}/ack", headers=admin_headers, json={"status": "spoken", "duration_seconds": 1.2}), 200)
    assert spoken["status"] == "spoken"
    replay = _j(client.post(f"{API}/broadcasts/{bid}/replay", headers=admin_headers, json={}), 201)
    assert replay["id"] != bid and replay["text"] == bcast["text"]
    suppressed = _j(client.post(f"{API}/broadcasts/{replay['id']}/suppress", headers=admin_headers, json={"reason": "integration suppress"}), 200)
    assert suppressed["status"] == "suppressed"

    # ---- logs: JSON-lines import creates an upload source and parsed entries
    log_lines = [
        {"event_time": to_iso(utcnow()), "host": "fw-it-01", "device": "fw", "vendor": "huawei",
         "src_ip": "10.10.1.21", "dst_ip": "45.83.220.66", "action": "deny", "severity": "high",
         "message": "integration log line one"},
        {"event_time": to_iso(utcnow()), "host": "fw-it-01", "device": "fw", "vendor": "huawei",
         "src_ip": "10.10.1.21", "dst_ip": "203.0.113.9", "action": "deny", "severity": "medium",
         "message": "integration log line two"},
    ]
    import_resp = _j(client.post(
        f"{API}/logs/import", headers=analyst_headers,
        files={"file": ("it-logs.jsonl", ("\n".join(json.dumps(x) for x in log_lines)).encode("utf-8"), "application/x-ndjson")},
        data={"format": "json"},
    ), 200)
    assert import_resp["parsed"] == 2 and import_resp["failed"] == 0
    src_id = import_resp["source_id"]
    entries = _j(client.get(f"{API}/logs/entries", headers=viewer_headers, params={"source_id": src_id, "page_size": 20}), 200)
    assert entries["total"] == 2
    assert all("raw" not in e for e in entries["items"])
    _j(client.get(f"{API}/logs/stats", headers=viewer_headers), 200)

    # ---- distributed probe protocol: enroll -> heartbeat -> ingest (idempotent batch)
    tok = _j(client.post(f"{API}/distributed/enrollment-tokens", headers=admin_headers, json={"max_uses": 1, "group_name": "it-edge"}), 201)
    assert tok["token"].startswith("tje_")
    node_resp = client.post(
        f"{API}/probe/enroll", headers={"X-Enrollment-Token": tok["token"]},
        json={"name": "it-probe-01", "hostname": "it-probe-host", "platform": "linux", "version": "1.0.0", "capture_interface": "eth1"},
    )
    assert node_resp.status_code == 201, node_resp.text
    node = node_resp.json()
    assert node["node_id"].startswith("probe-") and node["node_secret"]
    ph = {"X-Probe-Id": node["node_id"], "X-Probe-Secret": node["node_secret"]}
    hb = _j(client.post(f"{API}/probe/heartbeat", headers=ph, json={"version": "1.0.0", "config_version": node["config_version"]}), 200)
    assert hb.get("ack") is True
    now = utcnow()
    flow_rec = {
        "flow_key": f"TCP:192.0.2.10:40000-198.51.100.20:8080",
        "src_ip": "192.0.2.10", "src_port": 40000, "dst_ip": "198.51.100.20", "dst_port": 8080,
        "protocol": "TCP", "app_protocol": "HTTP", "direction": "outbound",
        "start_time": to_iso(now), "end_time": to_iso(now + timedelta(seconds=1)), "duration_ms": 1000.0,
        "packets_fwd": 4, "packets_rev": 3, "bytes_fwd": 400, "bytes_rev": 300,
        "packets_total": 7, "bytes_total": 700, "tcp_state": "closed", "risk_score": 10.0,
        "http": {"method": "GET", "uri": "/index.html", "status_code": 200},
        "metadata": {"integration": True},
    }
    batch_id = f"it-{uuid.uuid4().hex[:16]}"
    body = {"batch_id": batch_id, "records": [flow_rec], "seq_start": 1, "seq_end": 1}
    body["checksum_sha256"] = distributed_service.compute_batch_checksum(body)
    raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
    ingested = client.post(f"{API}/probe/ingest/flows", content=raw, headers={**ph, "Content-Type": "application/json"})
    assert ingested.status_code in (200, 201), ingested.text
    ibody = ingested.json()
    assert ibody["status"] == "applied" and ibody["applied"] == 1
    dupe = client.post(f"{API}/probe/ingest/flows", content=raw, headers={**ph, "Content-Type": "application/json"})
    assert dupe.status_code == 200 and dupe.json()["status"] == "duplicate"
    nodes = _j(client.get(f"{API}/distributed/nodes", headers=admin_headers), 200)
    node_row = next((n for n in _list_from(nodes) if n["node_id"] == node["node_id"]), None)
    assert node_row is not None and node_row["status"] == "online"
    _j(client.get(f"{API}/distributed/stats", headers=admin_headers), 200)
    # Node inventory is readable by viewers; enrollment tokens stay admin-only
    assert _j(client.get(f"{API}/distributed/nodes", headers=viewer_headers), 200)["total"] >= 1
    assert client.post(f"{API}/distributed/enrollment-tokens", headers=viewer_headers, json={"max_uses": 1}).status_code == 403

    # ---- AI: no remote provider configured -> deterministic local fallback everywhere
    status = _j(client.get(f"{API}/ai/status", headers=admin_headers), 200)
    assert status["degraded"] is True and status["mode"] == "fallback"
    insight_resp = client.post(f"{API}/ai/insights", headers=admin_headers, json={
        "kind": "alert_triage", "ref_type": "alert", "ref_id": alert_id,
    })
    assert insight_resp.status_code == 201, insight_resp.text
    ib = insight_resp.json()
    insight = ib.get("insight") if isinstance(ib.get("insight"), dict) else ib
    assert insight["is_fallback"] is True and insight["provider"] == "fallback"
    cached_resp = client.post(f"{API}/ai/insights", headers=admin_headers, json={
        "kind": "alert_triage", "ref_type": "alert", "ref_id": alert_id,
    })
    assert cached_resp.status_code == 200 and cached_resp.json().get("cached") is True
    conv = _j(client.post(f"{API}/ai/conversations", headers=admin_headers, json={"title": "集成测试会话"}), 201)
    conv_body = conv.get("conversation") if isinstance(conv.get("conversation"), dict) else conv
    msg = _j(client.post(
        f"{API}/ai/conversations/{conv_body['id']}/messages", headers=admin_headers,
        json={"content": "请用一句话总结当前最需要关注的风险。", "stream": False},
    ), 200)
    assistant = msg.get("assistant_message") or {}
    assert msg.get("is_fallback") is True or assistant.get("is_fallback") is True
    assert assistant.get("content")
    report_resp = _j(client.post(f"{API}/ai/reports", headers=admin_headers, json={"report_type": "daily", "format": "markdown"}), 201)
    report = report_resp.get("report") if isinstance(report_resp.get("report"), dict) else report_resp
    assert report["status"] == "ready" and len(str(report.get("content_markdown") or "")) > 30
    _j(client.get(f"{API}/ai/usage", headers=admin_headers), 200)

    # ---- dashboards: all six views answer for a viewer
    for name in ("overview", "traffic", "threats", "topology", "geo", "attack-chains"):
        body = _j(client.get(f"{API}/dashboards/{name}", headers=viewer_headers, params={"window": "24h"}), 200)
        assert isinstance(body, dict) and body, name

    # ---- system, settings, network (simulated on non-Linux), audit
    info = _j(client.get(f"{API}/system/info", headers=admin_headers), 200)
    features = info["features"]
    assert features["live_response"] is False and features["host_ops"] is False
    assert features["sandbox_dynamic"] is False and features["offline_signature_upgrade"] is True
    _j(client.get(f"{API}/system/version", headers=admin_headers), 200)
    settings_body = _j(client.get(f"{API}/system/settings", headers=admin_headers), 200)
    keys = {item["key"] for item in settings_body["items"]}
    assert {"response.live_enabled", "host.ops_enabled", "site.name"} <= keys
    assert all(item["value"] is None for item in settings_body["items"] if item.get("is_secret"))
    updated = _j(client.put(
        f"{API}/system/settings", headers=admin_headers,
        json={"items": [{"key": "site.name", "value": "溯澜 NDR 集成测试"}]},
    ), 200)
    assert any(u["key"] == "site.name" and u["value"] == "溯澜 NDR 集成测试" for u in updated["updated"])
    services = _j(client.get(f"{API}/system/services", headers=admin_headers), 200)
    assert any(s["name"] == "ndr-api" for s in services["items"])
    is_linux = bool(info["platform"]["is_linux"])
    if not is_linux:
        restart = _j(client.post(f"{API}/system/services/ndr-api/restart", headers=admin_headers, json={}), 200)
        assert restart.get("simulated") is True and restart.get("executed") is False
    else:
        # Linux: privileged restart requires a single-use confirmation token
        missing = client.post(f"{API}/system/services/ndr-api/restart", headers=admin_headers, json={})
        assert missing.status_code == 428 and missing.json()["error"]["code"] == "CONFIRMATION_REQUIRED"
        token = _j(client.post(f"{API}/system/confirmations", headers=admin_headers, json={"action": "service.restart", "target": "ndr-api"}), 201)
        restart = client.post(f"{API}/system/services/ndr-api/restart", headers=admin_headers, json={"confirm_token": token["token"]})
        assert restart.status_code in (200, 202), restart.text
        reused = client.post(f"{API}/system/services/ndr-api/restart", headers=admin_headers, json={"confirm_token": token["token"]})
        assert reused.status_code == 428 and reused.json()["error"]["details"]["reason"] == "used"
    reboot = client.post(f"{API}/system/host/reboot", headers=admin_headers, json={"delay_seconds": 1})
    assert reboot.status_code == 409 and reboot.json()["error"]["code"] == "HOST_OPS_DISABLED"
    nics = _j(client.get(f"{API}/network/interfaces", headers=admin_headers), 200)
    assert len(nics["items"]) >= 1
    _j(client.get(f"{API}/network/routes", headers=admin_headers), 200)
    _j(client.get(f"{API}/network/dns", headers=admin_headers), 200)
    audit = _j(client.get(f"{API}/audit-logs", headers=admin_headers, params={"page_size": 100}), 200)
    assert audit["total"] > 0 and audit["total"] >= len(audit["items"])
    actions = {row.get("action") for row in audit["items"]}
    assert {"response.action.create", "system.settings.update"} <= actions, list(actions)[:20]

    # ---- RBAC spot checks (viewer read-only, analyst not admin)
    assert client.post(f"{API}/assets", headers=viewer_headers, json={"ip": "10.10.1.220"}).status_code == 403
    assert client.post(f"{API}/response/actions", headers=viewer_headers, json={"action_type": "block_ip", "target_value": "198.51.100.90"}).status_code == 403
    assert client.get(f"{API}/users", headers=analyst_headers).status_code == 403
    assert client.put(f"{API}/system/settings", headers=analyst_headers, json={"items": [{"key": "site.name", "value": "x"}]}).status_code == 403
