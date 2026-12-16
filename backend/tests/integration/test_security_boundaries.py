"""Integration: safety and capability boundaries that must hold on every platform.

These tests assert the documented boundaries rather than a particular OS:
* sandbox submissions never execute samples (static and simulated engines only);
* firewall live mode is refused while NDR_RESPONSE_LIVE_ENABLED is off, and simulated
  devices report simulated/not-executed results;
* host operations (isolate/reboot/service restart) are gated by feature flags and
  confirmation tokens;
* AI degrades to the deterministic local engine, suggestions are never auto-executed;
* API authentication, RBAC and password-change enforcement fail closed.
"""
from __future__ import annotations

from app.core import to_iso, utcnow
from app.domains.capture import demo_pcap
from tests.conftest import wait_until

API = "/api/v1"


def _j(resp, status):
    assert resp.status_code == status, f"HTTP {resp.status_code} (expected {status}) for {resp.request.method} {resp.request.url}: {resp.text[:800]}"
    if status == 204:
        return None
    return resp.json()


def _unsubmitted(file_id, engine, headers):
    return headers, {"file_id": file_id, "engine": engine}


def _replay_demo(client, analyst_headers):
    pcap_bytes = demo_pcap.generate_demo_pcap_bytes()
    pcap = _j(client.post(
        f"{API}/capture/pcaps", headers=analyst_headers,
        files={"file": ("boundary-demo.pcap", pcap_bytes, "application/vnd.tcpdump.pcap")},
        data={"description": "boundary replay"},
    ), 201)
    _j(client.post(f"{API}/capture/replay", headers=analyst_headers, json={"pcap_file_id": pcap["id"]}), 201)
    files = _j(client.get(f"{API}/capture/files", headers=analyst_headers, params={"page_size": 50}), 200)
    assert files["total"] >= 1
    return files["items"][0]


def test_unauthenticated_and_unknown_routes_fail_closed(client, users, admin_headers):
    for path in ("/assets", "/alerts", "/incidents", "/system/settings", "/distributed/nodes", "/ai/status"):
        resp = client.get(f"{API}{path}")
        assert resp.status_code == 401, f"{path} should require authentication, got {resp.status_code}"
        body = resp.json()
        assert body["error"]["code"] == "UNAUTHENTICATED" and "request_id" in body["error"]
    # Forged bearer token is rejected
    forged = client.get(f"{API}/system/settings", headers={"Authorization": "Bearer not.a.real.token"})
    assert forged.status_code == 401
    # Unknown API paths return the JSON error envelope, never the SPA shell
    for method, path in (("get", "/no-such-endpoint"), ("post", "/no-such-endpoint")):
        resp = getattr(client, method)(f"{API}{path}", headers=admin_headers)
        assert resp.status_code == 404
        assert resp.headers["content-type"].startswith("application/json")
        assert resp.json()["error"]["code"] == "NOT_FOUND"


def test_password_change_is_enforced_before_other_endpoints(client, users, admin_headers):
    created = _j(client.post(f"{API}/users", headers=admin_headers, json={
        "username": "it_forced", "password": "InitPass@2026", "role": "viewer", "must_change_password": True,
    }), 201)
    assert created["username"] == "it_forced"
    login = _j(client.post(f"{API}/auth/login", json={"username": "it_forced", "password": "InitPass@2026"}), 200)
    assert login.get("must_change_password") is True
    token = login["access_token"]
    headers = {"Authorization": f"Bearer {token}"}
    blocked = client.get(f"{API}/assets", headers=headers)
    assert blocked.status_code == 403
    assert blocked.json()["error"]["code"] == "FORBIDDEN"
    assert blocked.json()["error"]["details"]["reason"] == "password_change_required"
    me = _j(client.get(f"{API}/auth/me", headers=headers), 200)
    assert me["username"] == "it_forced"


def test_sandbox_never_executes_samples(client, users, analyst_headers, admin_headers):
    recovered = _replay_demo(client, analyst_headers)
    file_id = recovered["id"]
    sha_before = recovered.get("sha256")

    # local_static: pure static analysis, explicitly documented as not executed
    resp = client.post(f"{API}/intel/sandbox/submissions", headers=analyst_headers, json={"file_id": file_id, "engine": "local_static"})
    assert resp.status_code in (200, 201), resp.text
    body = resp.json()
    sub = body.get("submission") if isinstance(body.get("submission"), dict) else body
    assert sub["engine"] == "local_static"
    assert sub["status"] in ("completed", "failed")
    report = sub.get("report") if isinstance(sub.get("report"), dict) else {}
    assert report.get("executed") is not True and report.get("dynamic_analysis") in (None, False, "disabled", "none")
    limitations = str(report.get("limitations") or "")
    assert "未执行" in limitations or "静态" in limitations, f"limitations={limitations!r}"
    assert report.get("sha256") in (None, sha_before)
    # Analyzing the sample must not alter the quarantine record
    after = _j(client.get(f"{API}/capture/files/{file_id}", headers=analyst_headers), 200)
    assert after.get("sha256") == sha_before
    assert after.get("quarantined") == recovered.get("quarantined")

    # simulated engine is marked as simulated and never touches the sample
    sim_resp = client.post(f"{API}/intel/sandbox/submissions", headers=analyst_headers, json={"file_id": file_id, "engine": "simulated"})
    assert sim_resp.status_code in (200, 201), sim_resp.text
    sim_body = sim_resp.json()
    sim = sim_body.get("submission") if isinstance(sim_body.get("submission"), dict) else sim_body
    assert sim["engine"] == "simulated" and sim.get("is_simulated") is True
    sim_report = sim.get("report") if isinstance(sim.get("report"), dict) else {}
    assert "模拟" in str(sim_report.get("limitations") or "") or sim_report.get("is_simulated") is True

    # remote_api without configuration is a validation error, never an implicit execution
    remote = client.post(f"{API}/intel/sandbox/submissions", headers=analyst_headers, json={"file_id": file_id, "engine": "remote_api"})
    assert remote.status_code in (409, 422, 503) or (remote.status_code in (200, 201) and remote.json().get("status") == "failed")
    # The platform feature matrix never advertises dynamic sample execution
    info = _j(client.get(f"{API}/system/info", headers=admin_headers), 200)
    assert info["features"]["sandbox_dynamic"] is False


def test_firewall_live_mode_and_host_ops_are_gated(client, users, admin_headers, analyst_headers):
    info = _j(client.get(f"{API}/system/info", headers=admin_headers), 200)
    assert info["features"]["live_response"] is False
    assert info["features"]["host_ops"] is False

    # Live device creation refused while the environment switch is off
    live = client.post(f"{API}/response/firewalls", headers=admin_headers, json={
        "name": "boundary-live-fw", "vendor": "huawei_usg", "mode": "live",
        "base_url": "https://192.0.2.10", "username": "api", "password": "Boundary@2026!Pass",
    })
    assert live.status_code == 409 and live.json()["error"]["code"] == "LIVE_MODE_DISABLED"
    # Enabling the setting through the API cannot bypass the environment switch
    refuse = client.put(f"{API}/system/settings", headers=admin_headers, json={"items": [{"key": "response.live_enabled", "value": True}]})
    assert refuse.status_code == 409 and refuse.json()["error"]["code"] == "LIVE_MODE_DISABLED"
    refuse_host = client.put(f"{API}/system/settings", headers=admin_headers, json={"items": [{"key": "host.ops_enabled", "value": True}]})
    assert refuse_host.status_code == 409 and refuse_host.json()["error"]["code"] == "HOST_OPS_DISABLED"

    # A simulated device pointing at an unreachable endpoint still never sends traffic
    device = _j(client.post(f"{API}/response/firewalls", headers=admin_headers, json={
        "name": "boundary-sim-fw", "vendor": "sangfor_af", "mode": "simulated",
        "base_url": "http://127.0.0.1:1/should-never-be-called",
    }), 201)
    assert device["mode"] == "simulated" and device["is_simulated"] is True
    action = _j(client.post(f"{API}/response/actions", headers=analyst_headers, json={
        "action_type": "block_ip", "target_value": "198.51.100.55", "firewall_device_id": device["id"],
        "dry_run": True, "reason": "boundary simulated action",
    }), 201)
    assert action["status"] == "success" and action["is_simulated"] is True
    assert action["result"]["simulated"] is True and action["result"]["executed"] is False
    action_logs = _j(client.get(f"{API}/response/actions/{action['id']}/logs", headers=admin_headers), 200)
    rows = action_logs["items"] if isinstance(action_logs, dict) and isinstance(action_logs.get("items"), list) else action_logs
    assert any(r.get("status") == "simulated" for r in rows)

    # Host operations are refused while disabled, and protected targets can never be blocked
    iso = client.post(f"{API}/response/actions", headers=analyst_headers, json={
        "action_type": "isolate_host", "target_value": "10.10.1.21", "firewall_device_id": device["id"],
        "reason": "boundary isolate host",
    })
    assert iso.status_code == 409 and iso.json()["error"]["code"] == "HOST_OPS_DISABLED"
    reboot = client.post(f"{API}/system/host/reboot", headers=admin_headers, json={"delay_seconds": 1})
    assert reboot.status_code == 409 and reboot.json()["error"]["code"] == "HOST_OPS_DISABLED"
    for target in ("127.0.0.1", "127.0.0.2", "::1"):
        blocked = client.post(f"{API}/response/actions", headers=analyst_headers, json={
            "action_type": "block_ip", "target_value": target, "firewall_device_id": device["id"],
            "dry_run": True, "reason": "boundary protected target",
        })
        assert blocked.status_code == 400 and blocked.json()["error"]["code"] == "TARGET_BLOCKED", target


def test_ai_degrades_without_provider_and_never_auto_executes(client, users, admin_headers, analyst_headers):
    status = _j(client.get(f"{API}/ai/status", headers=admin_headers), 200)
    assert status["degraded"] is True and status["mode"] == "fallback"
    alert = _j(client.post(f"{API}/alerts", headers=analyst_headers, json={"title": "边界测试告警", "severity": "critical"}), 201)
    resp = client.post(f"{API}/ai/insights", headers=admin_headers, json={
        "kind": "response_advice", "ref_type": "alert", "ref_id": alert["id"],
    })
    assert resp.status_code == 201, resp.text
    raw = resp.json()
    insight = raw.get("insight") if isinstance(raw.get("insight"), dict) else raw
    assert insight["is_fallback"] is True and insight["provider"] == "fallback"
    assert insight.get("summary") and insight.get("next_steps")
    # Any suggestion is advisory: it is flagged requires_confirmation and no response action was created
    for suggestion in insight.get("response_suggestions") or []:
        if isinstance(suggestion, dict) and "requires_confirmation" in suggestion:
            assert suggestion["requires_confirmation"] is True
    actions = _j(client.get(f"{API}/response/actions", headers=admin_headers, params={"page_size": 100}), 200)
    items = actions["items"] if isinstance(actions, dict) else actions
    assert items == [], "AI insight must not create response actions automatically"
    # A conversation without remote providers returns a local deterministic reply marked fallback
    conv = _j(client.post(f"{API}/ai/conversations", headers=admin_headers, json={"title": "边界测试会话"}), 201)
    cbody = conv.get("conversation") if isinstance(conv.get("conversation"), dict) else conv
    msg = _j(client.post(
        f"{API}/ai/conversations/{cbody['id']}/messages", headers=admin_headers,
        json={"content": "当前告警应该如何处理？", "stream": False},
    ), 200)
    assistant = msg.get("assistant_message") or {}
    assert msg.get("is_fallback") is True and assistant.get("content")


def test_privileged_system_operations_require_confirmation_token(client, users, admin_headers):
    info = _j(client.get(f"{API}/system/info", headers=admin_headers), 200)
    is_linux = bool(info["platform"]["is_linux"])
    # Non-admin cannot mint confirmation tokens
    assert client.post(f"{API}/system/confirmations", headers={"Authorization": ""}, json={"action": "service.restart", "target": "ndr-api"}).status_code == 401
    if not is_linux:
        # On non-Linux everything privileged is explicitly simulated, never silently 'succeeded'
        restart = _j(client.post(f"{API}/system/services/ndr-api/restart", headers=admin_headers, json={}), 200)
        assert restart.get("simulated") is True and restart.get("executed") is False
        nics = _j(client.get(f"{API}/network/interfaces", headers=admin_headers), 200)
        assert nics.get("simulated") is True
        return
    # Linux: token is single-use and bound to action + target
    missing = client.post(f"{API}/system/services/ndr-api/restart", headers=admin_headers, json={})
    assert missing.status_code == 428 and missing.json()["error"]["details"]["reason"] in ("missing", "invalid")
    token = _j(client.post(f"{API}/system/confirmations", headers=admin_headers, json={"action": "service.restart", "target": "ndr-api"}), 201)
    assert token["expires_in_seconds"] == 120
    wrong = client.post(f"{API}/system/services/ndr-api/restart", headers=admin_headers, json={"confirm_token": token["token"] + "x"})
    assert wrong.status_code in (422, 428)
    ok = client.post(f"{API}/system/services/ndr-api/restart", headers=admin_headers, json={"confirm_token": token["token"]})
    assert ok.status_code in (200, 202), ok.text
    reused = client.post(f"{API}/system/services/ndr-api/restart", headers=admin_headers, json={"confirm_token": token["token"]})
    assert reused.status_code == 428 and reused.json()["error"]["details"]["reason"] == "used"


def test_signature_upgrade_rejects_insecure_http_sources(client, users, admin_headers):
    resp = client.post(f"{API}/signatures/upgrade-sources", headers=admin_headers, json={
        "name": "boundary-http-source", "kind": "all", "url": "http://updates.invalid/signatures.zip",
    })
    assert resp.status_code == 422, resp.text
    # Offline import path remains available without any external network (built-in packages exist)
    status = _j(client.get(f"{API}/signatures/status", headers=admin_headers), 200)
    assert status.get("ids") and status.get("av")
