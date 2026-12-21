"""API tests for log source management (CRUD, start/stop, validation, permissions)."""
from __future__ import annotations

import random
import socket

from app.domains.logs import service

BASE = "/api/v1/logs"
CEF_LINE = (
    "CEF:0|Acme Security|IDS|2.1|1001|SQL Injection Attempt|8|"
    "rt=1768465800000 src=203.0.113.90 dst=10.0.20.8 spt=52000 dpt=443 suser=bob act=blocked"
)


def _free_port(socktype: int = socket.SOCK_DGRAM) -> int:
    """Pick a port actually bindable for the protocol under test.

    Windows can reserve UDP port ranges (Hyper-V/WSL excluded port ranges) where a
    UDP bind fails with WinError 10013 even though the port is TCP-free; probing
    with the same socket type avoids choosing such a port.
    """
    with socket.socket(socket.AF_INET, socktype) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _create(client, headers, **payload):
    return client.post(BASE + "/sources", json=payload, headers=headers)


def _free_udp_tcp_port() -> int:
    """Return one numeric loopback port bindable on both UDP and TCP.

    bind(..., 0) draws from the OS ephemeral range; on Windows that shared
    49152-65535 pool can be largely occupied or excluded after a long test
    run, so repeated UDP ephemeral picks may never yield a port on which TCP
    can also bind. Probe a shuffled set of ordinary unprivileged ports
    instead, still requiring BOTH binds on the same numeric port to succeed.
    """
    candidates = list(range(20000, 60001))
    random.shuffle(candidates)
    last_error: OSError | None = None
    for port in candidates:
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            try:
                udp.bind(("127.0.0.1", port))
                tcp.bind(("127.0.0.1", port))
            except OSError as exc:
                last_error = exc
                continue
            return port
        finally:
            tcp.close()
            udp.close()
    raise RuntimeError("no loopback port bindable for both UDP and TCP") from last_error


def test_source_permissions(client, admin_headers, analyst_headers, viewer_headers):
    payload = {"name": "perm-src", "source_type": "http", "enabled": False}
    assert _create(client, viewer_headers, **payload).status_code == 403
    assert _create(client, analyst_headers, **payload).status_code == 403
    assert _create(client, {}, **payload).status_code == 401
    # viewer can read, analyst can read
    assert client.get(BASE + "/sources", headers=viewer_headers).status_code == 200
    assert client.get(BASE + "/sources", headers=analyst_headers).status_code == 200
    created = _create(client, admin_headers, **payload)
    assert created.status_code == 201
    sid = created.json()["id"]
    for method, path in (("post", "/stop"), ("post", "/start")):
        assert client.request(method.upper(), BASE + f"/sources/{sid}{path}", headers=analyst_headers).status_code == 403
        assert client.request(method.upper(), BASE + f"/sources/{sid}{path}", headers=viewer_headers).status_code == 403
    assert client.patch(BASE + f"/sources/{sid}", json={"name": "x"}, headers=analyst_headers).status_code == 403
    assert client.delete(BASE + f"/sources/{sid}", headers=viewer_headers).status_code == 403
    # viewer-only detail read is allowed
    assert client.get(BASE + f"/sources/{sid}", headers=viewer_headers).status_code == 200


def test_source_crud_lifecycle(client, admin_headers, viewer_headers):
    resp = _create(
        client, admin_headers,
        name="http-crud", source_type="http", description="http push source",
        format="auto", enabled=True, config={"note": "test"},
    )
    assert resp.status_code == 201, resp.text
    created = resp.json()
    sid = created["id"]
    expected_keys = {
        "id", "name", "description", "source_type", "enabled", "bind_host", "port", "format",
        "file_path", "config", "status", "last_received_at", "last_error", "received_count",
        "parsed_count", "parse_failed_count", "created_at", "updated_at",
    }
    assert expected_keys <= set(created)
    assert created["name"] == "http-crud"
    assert created["source_type"] == "http"
    assert created["enabled"] is True
    assert created["status"] == "running"
    assert created["config"] == {"note": "test"}
    assert created["created_at"].endswith("Z")

    # list + filters
    listed = client.get(BASE + "/sources", params={"source_type": "http", "q": "crud", "enabled": "true"},
                        headers=viewer_headers)
    assert listed.status_code == 200
    body = listed.json()
    assert body["total"] == 1
    assert body["page"] == 1 and body["page_size"] >= 1
    assert body["items"][0]["id"] == sid
    assert client.get(BASE + "/sources", params={"source_type": "file"}, headers=viewer_headers).json()["total"] == 0
    assert client.get(BASE + "/sources", params={"status": "stopped"}, headers=viewer_headers).json()["total"] == 0
    assert client.get(BASE + "/sources", params={"status": "bogus"}, headers=viewer_headers).status_code == 422
    assert client.get(BASE + "/sources", params={"source_type": "bogus"}, headers=viewer_headers).status_code == 422

    # detail
    detail = client.get(BASE + f"/sources/{sid}", headers=viewer_headers)
    assert detail.status_code == 200
    assert detail.json()["recent_failures"] == []
    assert client.get(BASE + "/sources/999999", headers=viewer_headers).status_code == 404

    # patch description + format
    patched = client.patch(BASE + f"/sources/{sid}", json={"description": "updated", "format": "cef"},
                           headers=admin_headers)
    assert patched.status_code == 200, patched.text
    assert patched.json()["description"] == "updated"
    assert patched.json()["format"] == "cef"
    assert client.patch(BASE + f"/sources/{sid}", json={"enabled": None}, headers=admin_headers).status_code == 422
    assert client.patch(BASE + f"/sources/{sid}", json={"format": "xml"}, headers=admin_headers).status_code == 422

    # start is idempotent while running
    started = client.post(BASE + f"/sources/{sid}/start", headers=admin_headers)
    assert started.status_code == 200
    assert started.json()["started"] is True
    assert started.json()["already_running"] is True

    # stop
    stopped = client.post(BASE + f"/sources/{sid}/stop", headers=admin_headers)
    assert stopped.status_code == 200
    assert stopped.json()["status"] == "stopped"
    assert stopped.json()["stopped"] is True
    assert stopped.json()["enabled"] is False
    assert stopped.json()["already_stopped"] is False
    stopped_again = client.post(BASE + f"/sources/{sid}/stop", headers=admin_headers)
    assert stopped_again.status_code == 200
    assert stopped_again.json()["already_stopped"] is True
    assert client.get(BASE + f"/sources/{sid}", headers=viewer_headers).json()["status"] == "stopped"

    # start again
    restarted = client.post(BASE + f"/sources/{sid}/start", headers=admin_headers)
    assert restarted.status_code == 200
    assert restarted.json()["started"] is True
    assert restarted.json()["already_running"] is False
    assert restarted.json()["status"] == "running"

    # delete
    deleted = client.delete(BASE + f"/sources/{sid}", headers=admin_headers)
    assert deleted.status_code == 204
    assert client.get(BASE + f"/sources/{sid}", headers=viewer_headers).status_code == 404
    assert client.get(BASE + "/sources", headers=viewer_headers).json()["total"] == 0


def test_delete_source_removes_entries(client, admin_headers, viewer_headers):
    created = _create(client, admin_headers, name="http-del", source_type="http", format="auto", enabled=True).json()
    sid = created["id"]
    ing = client.post(BASE + f"/sources/{sid}/ingest", content=CEF_LINE, headers={**admin_headers, "Content-Type": "text/plain"})
    assert ing.status_code == 200
    assert client.get(BASE + "/entries", params={"source_id": sid}, headers=viewer_headers).json()["total"] == 1
    assert client.delete(BASE + f"/sources/{sid}", headers=admin_headers).status_code == 204
    assert client.get(BASE + "/entries", params={"source_id": sid}, headers=viewer_headers).json()["total"] == 0


def test_name_and_payload_validation(client, admin_headers, viewer_headers):
    first = _create(client, admin_headers, name="dup-name", source_type="http", enabled=False)
    assert first.status_code == 201
    dup = _create(client, admin_headers, name="DUP-NAME", source_type="http", enabled=False)
    assert dup.status_code == 409
    err = dup.json()["error"]
    assert err["code"] == "CONFLICT"
    assert err["details"]["reason"] == "name_exists"
    rid = _create(client, admin_headers, name="dup-name", source_type="http", enabled=False)
    assert rid.status_code == 409

    bad_type = _create(client, admin_headers, name="bad-type", source_type="ftp", enabled=False)
    assert bad_type.status_code == 422
    bad_fmt = _create(client, admin_headers, name="bad-fmt", source_type="http", format="xml", enabled=False)
    assert bad_fmt.status_code == 422
    bad_port = _create(client, admin_headers, name="bad-port", source_type="syslog_udp", port=70000, enabled=False)
    assert bad_port.status_code == 422
    empty_name = _create(client, admin_headers, name="   ", source_type="http", enabled=False)
    assert empty_name.status_code == 422
    extra = _create(client, admin_headers, name="extra", source_type="http", enabled=False, bogus=1)
    assert extra.status_code == 422
    # error envelope shape
    body = bad_type.json()
    assert set(body["error"]) >= {"code", "message"}


def test_syslog_port_resolution_priority(client, admin_headers, monkeypatch):
    env_port = _free_port()
    cfg_port = _free_port()
    explicit_port = _free_port()
    monkeypatch.setenv("NDR_SYSLOG_PORT", str(env_port))
    env_src = _create(client, admin_headers, name="port-env", source_type="syslog_udp", enabled=False)
    assert env_src.status_code == 201, env_src.text
    assert env_src.json()["port"] == env_port
    cfg_src = _create(client, admin_headers, name="port-cfg", source_type="syslog_tcp", enabled=False,
                      config={"port": cfg_port})
    assert cfg_src.status_code == 201
    assert cfg_src.json()["port"] == cfg_port
    exp_src = _create(client, admin_headers, name="port-exp", source_type="syslog_udp", enabled=False,
                      port=explicit_port, config={"port": cfg_port})
    assert exp_src.status_code == 201
    assert exp_src.json()["port"] == explicit_port
    # bad config port
    bad = _create(client, admin_headers, name="port-bad", source_type="syslog_udp", enabled=False,
                  config={"port": "abc"})
    assert bad.status_code == 422


def test_default_syslog_port_5514_without_env(client, admin_headers, monkeypatch):
    monkeypatch.delenv("NDR_SYSLOG_PORT", raising=False)
    src = _create(client, admin_headers, name="port-default", source_type="syslog_udp", enabled=False)
    assert src.status_code == 201
    assert src.json()["port"] == 5514


def test_port_conflict_returns_409(client, admin_headers, viewer_headers):
    port = _free_port()
    first = _create(client, admin_headers, name="conf-a", source_type="syslog_udp", bind_host="127.0.0.1",
                    port=port, enabled=True)
    assert first.status_code == 201, first.text
    assert first.json()["status"] == "running"
    second = _create(client, admin_headers, name="conf-b", source_type="syslog_udp", bind_host="127.0.0.1",
                     port=port, enabled=True)
    assert second.status_code == 409, second.text
    err = second.json()["error"]
    assert err["details"]["reason"] == "port_in_use"
    assert "port_used" not in err["details"] and err["details"]["port"] == port
    # second source was rolled back, first still running
    sources = client.get(BASE + "/sources", headers=viewer_headers).json()
    assert sources["total"] == 1
    assert sources["items"][0]["name"] == "conf-a"
    assert client.delete(BASE + f"/sources/{first.json()['id']}", headers=admin_headers).status_code == 204
    # port is free again
    again = _create(client, admin_headers, name="conf-b", source_type="syslog_udp", bind_host="127.0.0.1",
                    port=port, enabled=True)
    assert again.status_code == 201, again.text
    assert again.json()["status"] == "running"
    assert client.delete(BASE + f"/sources/{again.json()['id']}", headers=admin_headers).status_code == 204


def test_udp_and_tcp_can_share_same_port(client, admin_headers):
    """Syslog UDP and TCP listeners are independent transports on one numeric port."""
    port = _free_udp_tcp_port()
    udp = _create(client, admin_headers, name="share-udp", source_type="syslog_udp",
                  bind_host="127.0.0.1", port=port, enabled=True)
    assert udp.status_code == 201, udp.text
    tcp = _create(client, admin_headers, name="share-tcp", source_type="syslog_tcp",
                  bind_host="127.0.0.1", port=port, enabled=True)
    assert tcp.status_code == 201, tcp.text
    assert tcp.json()["status"] == "running", tcp.text
    assert udp.json()["port"] == tcp.json()["port"] == port
    # Same transport on the same port/address must still be rejected.
    dup = _create(client, admin_headers, name="share-dup", source_type="syslog_tcp",
                  bind_host="127.0.0.1", port=port, enabled=True)
    assert dup.status_code == 409
    assert dup.json()["error"]["details"]["reason"] == "port_in_use"
    for sid in (udp.json()["id"], tcp.json()["id"]):
        assert client.delete(BASE + f"/sources/{sid}", headers=admin_headers).status_code == 204


def test_running_source_rejects_network_field_change(client, admin_headers, viewer_headers):
    port = _free_port()
    other_port = _free_port()
    created = _create(client, admin_headers, name="run-lock", source_type="syslog_udp",
                      bind_host="127.0.0.1", port=port, enabled=True)
    assert created.status_code == 201, created.text
    sid = created.json()["id"]
    for change, field in (({"port": other_port}, "port"), ({"source_type": "syslog_tcp"}, "source_type"),
                          ({"bind_host": "0.0.0.0"}, "bind_host")):
        resp = client.patch(BASE + f"/sources/{sid}", json=change, headers=admin_headers)
        assert resp.status_code == 409, resp.text
        assert resp.json()["error"]["details"]["reason"] == "running"
        assert resp.json()["error"]["details"]["field"] == field
    # format is editable while running
    ok = client.patch(BASE + f"/sources/{sid}", json={"format": "rfc5424"}, headers=admin_headers)
    assert ok.status_code == 200
    assert ok.json()["format"] == "rfc5424"
    assert ok.json()["status"] == "running"
    # stop, then change port/bind host
    assert client.post(BASE + f"/sources/{sid}/stop", headers=admin_headers).status_code == 200
    moved = client.patch(BASE + f"/sources/{sid}", json={"port": other_port, "bind_host": "127.0.0.1"},
                         headers=admin_headers)
    assert moved.status_code == 200, moved.text
    assert moved.json()["port"] == other_port
    assert moved.json()["status"] == "stopped"
    restarted = client.post(BASE + f"/sources/{sid}/start", headers=admin_headers)
    assert restarted.status_code == 200
    assert restarted.json()["status"] == "running"
    assert client.delete(BASE + f"/sources/{sid}", headers=admin_headers).status_code == 204


def test_file_source_path_validation(client, admin_headers):
    logs_dir = service.logs_data_dir().resolve()
    bad_rel = _create(client, admin_headers, name="file-escape", source_type="file",
                      file_path="../../escape.log", enabled=False)
    assert bad_rel.status_code == 422
    bad_abs = _create(client, admin_headers, name="file-abs", source_type="file",
                      file_path=str(logs_dir.parent / "outside.log"), enabled=False)
    assert bad_abs.status_code == 422
    missing = _create(client, admin_headers, name="file-missing", source_type="file", enabled=False)
    assert missing.status_code == 422
    inside = _create(client, admin_headers, name="file-ok", source_type="file",
                     file_path="samples/app.log", enabled=False, format="auto")
    assert inside.status_code == 201, inside.text
    stored = inside.json()["file_path"]
    assert stored is not None
    assert str(logs_dir) in stored.replace("\\\\", "\\")
    assert stored.endswith("app.log")
    assert inside.json()["status"] == "stopped"
    # directory traversal on PATCH is rejected too
    sid = inside.json()["id"]
    patched = client.patch(BASE + f"/sources/{sid}", json={"file_path": "../oops.log"}, headers=admin_headers)
    assert patched.status_code == 422


def test_demo_source_requires_demo_mode(client, admin_headers, viewer_headers, monkeypatch):
    monkeypatch.setenv("NDR_DEMO_MODE", "false")
    denied = _create(client, admin_headers, name="demo-denied", source_type="demo", enabled=False)
    assert denied.status_code == 422
    monkeypatch.setenv("NDR_DEMO_MODE", "true")
    ok = _create(client, admin_headers, name="demo-ok", source_type="demo", enabled=True)
    assert ok.status_code == 201, ok.text
    sid = ok.json()["id"]
    assert ok.json()["status"] == "running"
    # demo_tick ingests static sample records into the enabled demo source
    service.demo_tick()
    entries = client.get(BASE + "/entries", params={"source_id": sid}, headers=viewer_headers)
    assert entries.status_code == 200
    body = entries.json()
    assert body["total"] >= 1
    assert any(item["parse_status"] == "parsed" for item in body["items"])
    detail = client.get(BASE + f"/sources/{sid}", headers=viewer_headers).json()
    assert detail["received_count"] >= 1
    assert detail["parsed_count"] >= 1
    monkeypatch.setenv("NDR_DEMO_MODE", "false")
    # once demo mode is off, the running demo source stops producing
    service.demo_tick()
    before = detail["received_count"]
    assert client.get(BASE + f"/sources/{sid}", headers=viewer_headers).json()["received_count"] == before
    assert client.delete(BASE + f"/sources/{sid}", headers=admin_headers).status_code == 204


def test_create_with_bind_failure_still_returns_201(client, admin_headers):
    port = _free_port()
    resp = _create(client, admin_headers, name="bad-bind", source_type="syslog_udp",
                   bind_host="203.0.113.254", port=port, enabled=True)
    assert resp.status_code == 201, resp.text
    body = resp.json()
    if body["status"] == "error":
        assert body["enabled"] is True
        assert body["last_error"]
    assert client.delete(BASE + f"/sources/{body['id']}", headers=admin_headers).status_code == 204
