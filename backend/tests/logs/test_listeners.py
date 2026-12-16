"""Tests for Syslog UDP/TCP listeners: ingest, framing, failure isolation and lifecycle."""
from __future__ import annotations

import socket
import time

from app.domains.logs.listeners import manager

BASE = "/api/v1/logs"

CEF_LINE = (
    "CEF:0|Acme Security|IDS|2.1|1001|SQL Injection Attempt|8|"
    "rt=1736935320000 src=203.0.113.90 dst=10.20.0.8 spt=52000 dpt=443 "
    "suser=bob act=blocked msg=Detected SQL injection attempt"
)
RFC5424_LINE = (
    "<34>1 2025-01-15T10:00:00Z fw-edge-01 sshd 1234 ID47 - "
    "Failed password for root from 203.0.113.45 port 51234 ssh2"
)
ECS_JSON_LINE = (
    '{"@timestamp":"2025-01-15T10:05:00Z","event":{"action":"login_failed",'
    '"category":"authentication","severity":"high"},"host":{"name":"dc-01"},'
    '"source":{"ip":"203.0.113.90","port":52000},'
    '"destination":{"ip":"10.20.0.8","port":22},"user":{"name":"bob"},'
    '"message":"Failed login for bob"}'
)


def _free_port(socktype=socket.SOCK_DGRAM):
    s = socket.socket(socket.AF_INET, socktype)
    try:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]
    finally:
        s.close()


def _send_udp(port, payload):
    if isinstance(payload, str):
        payload = payload.encode("utf-8")
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.sendto(payload, ("127.0.0.1", port))
    except OSError:
        pass
    finally:
        s.close()


def _wait(predicate, timeout=5.0, interval=0.05):
    deadline = time.monotonic() + timeout
    while True:
        result = predicate()
        if result:
            return result
        if time.monotonic() >= deadline:
            return result
        time.sleep(interval)


def _mk_source(client, admin_headers, name, source_type="syslog_udp", port=None, fmt="auto"):
    payload = {
        "name": name,
        "source_type": source_type,
        "enabled": True,
        "bind_host": "127.0.0.1",
        "format": fmt,
    }
    if port is not None:
        payload["port"] = port
    resp = client.post(BASE + "/sources", json=payload, headers=admin_headers)
    assert resp.status_code == 201, resp.text
    return resp.json()


def _entries(client, headers, **params):
    resp = client.get(BASE + "/entries", params=params, headers=headers)
    assert resp.status_code == 200, resp.text
    return resp.json()


def _source(client, headers, sid):
    resp = client.get(BASE + f"/sources/{sid}", headers=headers)
    assert resp.status_code == 200, resp.text
    return resp.json()


def test_udp_listener_receives_cef_and_multiline(client, admin_headers, viewer_headers):
    port = _free_port(socket.SOCK_DGRAM)
    src = _mk_source(client, admin_headers, "udp-cef-src", "syslog_udp", port)
    sid = src["id"]
    try:
        assert src["status"] == "running", src
        assert manager.is_running(sid)
        _send_udp(port, CEF_LINE)
        assert _wait(lambda: _entries(client, viewer_headers, source_id=sid)["total"] >= 1), "CEF datagram not ingested"
        page = _entries(client, viewer_headers, source_id=sid)
        assert page["total"] == 1
        item = page["items"][0]
        assert item["format"] == "cef"
        assert item["severity"] == "high"
        assert item["level_raw"] == "8"
        assert item["src_ip"] == "203.0.113.90"
        assert item["dst_ip"] == "10.20.0.8"
        assert item["src_port"] == 52000
        assert item["dst_port"] == 443
        assert item["user_name"] == "bob"
        assert item["action"] == "blocked"
        assert item["source_id"] == sid
        assert item["source_name"] == "udp-cef-src"

        # One datagram containing multiple newline-separated records -> multiple entries.
        _send_udp(port, RFC5424_LINE + "\n" + ECS_JSON_LINE + "\n")
        assert _wait(lambda: _entries(client, viewer_headers, source_id=sid)["total"] >= 3), "multiline datagram not ingested"
        page = _entries(client, viewer_headers, source_id=sid)
        assert page["total"] == 3
        formats = sorted(i["format"] for i in page["items"])
        assert formats == ["cef", "json", "rfc5424"]

        s = _source(client, viewer_headers, sid)
        assert s["status"] == "running"
        assert s["received_count"] == 3
        assert s["parsed_count"] == 3
        assert s["parse_failed_count"] == 0
        assert s["last_received_at"] is not None
        assert s["last_error"] is None
    finally:
        r = client.delete(BASE + f"/sources/{sid}", headers=admin_headers)
        assert r.status_code in (204, 404)
        assert not manager.is_running(sid)


def test_udp_malformed_datagram_is_stored_failed_and_listener_survives(client, admin_headers, viewer_headers):
    port = _free_port(socket.SOCK_DGRAM)
    src = _mk_source(client, admin_headers, "udp-bad-src", "syslog_udp", port)
    sid = src["id"]
    try:
        _send_udp(port, "!!! not a syslog line at all %%%")
        assert _wait(lambda: _entries(client, viewer_headers, source_id=sid, parse_status="failed")["total"] >= 1), "malformed datagram not stored"
        failed = _entries(client, viewer_headers, source_id=sid, parse_status="failed")["items"][0]
        assert failed["severity"] == "unknown"
        detail = client.get(BASE + f"/entries/{failed['id']}", headers=viewer_headers).json()
        assert detail["parse_status"] == "failed"
        assert detail["parse_error"]
        assert "not a syslog line" in detail["raw"]

        # Listener must still be alive and ingest the next valid datagram.
        _send_udp(port, CEF_LINE)
        assert _wait(lambda: _entries(client, viewer_headers, source_id=sid, parse_status="parsed")["total"] >= 1), "listener stopped after malformed record"
        s = _source(client, viewer_headers, sid)
        assert s["status"] == "running"
        assert s["parse_failed_count"] == 1
        assert s["parsed_count"] == 1
        assert s["received_count"] == 2

        # Failed raw logs are visible through recent_failures on source detail.
        assert _wait(lambda: len(_source(client, viewer_headers, sid).get("recent_failures", [])) >= 1)
    finally:
        r = client.delete(BASE + f"/sources/{sid}", headers=admin_headers)
        assert r.status_code in (204, 404)


def test_tcp_listener_newline_and_octet_counting_frames(client, admin_headers, viewer_headers):
    port = _free_port(socket.SOCK_STREAM)
    src = _mk_source(client, admin_headers, "tcp-framing-src", "syslog_tcp", port)
    sid = src["id"]
    conn = None
    try:
        assert src["status"] == "running", src
        assert manager.is_running(sid)
        conn = socket.create_connection(("127.0.0.1", port), timeout=5)
        conn.settimeout(5)
        # Two newline-delimited records in a single write.
        conn.sendall((RFC5424_LINE + "\n" + CEF_LINE + "\n").encode("utf-8"))
        assert _wait(lambda: _entries(client, viewer_headers, source_id=sid)["total"] >= 2), "newline frames not ingested"

        # RFC 6587 octet counting with a partial write in the middle of the frame.
        payload = ECS_JSON_LINE.encode("utf-8")
        frame = str(len(payload)).encode("ascii") + b" " + payload
        split_at = 9
        conn.sendall(frame[:split_at])
        time.sleep(0.15)
        # No newline terminator: the frame must only complete via octet count.
        assert _entries(client, viewer_headers, source_id=sid)["total"] == 2
        conn.sendall(frame[split_at:])
        assert _wait(lambda: _entries(client, viewer_headers, source_id=sid)["total"] >= 3), "octet-counted frame not ingested"
        page = _entries(client, viewer_headers, source_id=sid)
        assert page["total"] == 3
        formats = sorted(i["format"] for i in page["items"])
        assert formats == ["cef", "json", "rfc5424"]

        s = _source(client, viewer_headers, sid)
        assert s["status"] == "running"
        assert s["received_count"] == 3
        assert s["parsed_count"] == 3
        assert s["parse_failed_count"] == 0

        # A malformed line on the same stream is stored failed, then the next line parses.
        conn.sendall(b"++++ garbage line ++++\n" + CEF_LINE.replace("203.0.113.90", "198.51.100.77").encode("utf-8") + b"\n")
        assert _wait(lambda: _entries(client, viewer_headers, source_id=sid, parse_status="failed")["total"] >= 1), "malformed TCP line not stored failed"
        assert _wait(lambda: _entries(client, viewer_headers, source_id=sid, src_ip="198.51.100.77")["total"] >= 1), "TCP listener did not continue after malformed line"
        assert _source(client, viewer_headers, sid)["status"] == "running"
    finally:
        if conn is not None:
            try:
                conn.close()
            except OSError:
                pass
        r = client.delete(BASE + f"/sources/{sid}", headers=admin_headers)
        assert r.status_code in (204, 404)
        assert not manager.is_running(sid)


def test_stop_start_delete_udp_listener(client, admin_headers, viewer_headers):
    port = _free_port(socket.SOCK_DGRAM)
    src = _mk_source(client, admin_headers, "udp-lifecycle-src", "syslog_udp", port)
    sid = src["id"]
    sid2 = None
    try:
        _send_udp(port, CEF_LINE)
        assert _wait(lambda: _entries(client, viewer_headers, source_id=sid)["total"] == 1), "initial datagram not ingested"

        # Stop: listener stops receiving; row is marked stopped and disabled.
        r = client.post(BASE + f"/sources/{sid}/stop", headers=admin_headers)
        assert r.status_code == 200, r.text
        assert r.json()["stopped"] is True
        assert r.json()["status"] == "stopped"
        assert not manager.is_running(sid)
        s = _source(client, viewer_headers, sid)
        assert s["status"] == "stopped"
        assert s["enabled"] is False

        _send_udp(port, CEF_LINE)
        _send_udp(port, RFC5424_LINE)
        time.sleep(0.6)
        assert _entries(client, viewer_headers, source_id=sid)["total"] == 1, "datagram ingested while stopped"

        # Restart: a new datagram is ingested again.
        r = client.post(BASE + f"/sources/{sid}/start", headers=admin_headers)
        assert r.status_code == 200, r.text
        assert r.json()["started"] is True
        assert r.json()["status"] == "running"
        assert manager.is_running(sid)
        _send_udp(port, RFC5424_LINE)
        assert _wait(lambda: _entries(client, viewer_headers, source_id=sid)["total"] == 2), "datagram not ingested after restart"

        # Delete: listener stops and the port becomes reusable.
        r = client.delete(BASE + f"/sources/{sid}", headers=admin_headers)
        assert r.status_code == 204
        assert not manager.is_running(sid)
        sid = None

        other = _mk_source(client, admin_headers, "udp-reuse-src", "syslog_udp", port)
        sid2 = other["id"]
        assert other["status"] == "running", other
        _send_udp(port, CEF_LINE)
        assert _wait(lambda: _entries(client, viewer_headers, source_id=sid2)["total"] == 1), "reused port listener not receiving"
    finally:
        if sid is not None:
            client.delete(BASE + f"/sources/{sid}", headers=admin_headers)
        if sid2 is not None:
            client.delete(BASE + f"/sources/{sid2}", headers=admin_headers)
