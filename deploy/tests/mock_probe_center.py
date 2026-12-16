#!/usr/bin/env python3
"""Minimal HTTPS mock center for T52 installer tests (standard library only).

The mock never logs credential headers or token values. Expected enrollment token is
read from the PROBE_MOCK_TOKEN environment variable, never argv. Request logs only
record method, path, status and node id.
"""
from __future__ import annotations

import argparse
import json
import os
import ssl
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

STATE = {"nodes": {}, "enroll_count": 0}
LOCK = threading.Lock()
MOCK_LOG = os.environ.get("PROBE_MOCK_LOG", "")
EXPECTED_TOKEN = os.environ.get("PROBE_MOCK_TOKEN", "")


def _log(line: str) -> None:
    if not MOCK_LOG:
        return
    try:
        with open(MOCK_LOG, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")
    except OSError:
        pass


def _send_json(handler: BaseHTTPRequestHandler, status: int, payload: dict) -> None:
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json; charset=utf-8")
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # noqa: A003
        _log("[http] " + (fmt % args))

    def _read_json(self) -> dict:
        try:
            length = int(self.headers.get("Content-Length") or "0")
        except ValueError:
            length = 0
        raw = self.rfile.read(length) if length > 0 else b""
        try:
            data = json.loads(raw.decode("utf-8")) if raw else {}
        except (ValueError, UnicodeDecodeError):
            data = {}
        return data if isinstance(data, dict) else {}

    def do_POST(self):  # noqa: N802
        path = self.path.split("?", 1)[0]
        if path != "/api/v1/probe/enroll":
            _log(f"POST {path} -> 404")
            _send_json(self, 404, {"detail": "not found"})
            return
        presented = self.headers.get("X-Enrollment-Token") or ""
        if not EXPECTED_TOKEN or presented != EXPECTED_TOKEN:
            _log("POST /api/v1/probe/enroll -> 401 (bad token)")
            _send_json(self, 401, {"detail": "invalid enrollment token"})
            return
        body = self._read_json()
        name = str(body.get("name") or "").strip()
        if not name:
            _log("POST /api/v1/probe/enroll -> 422 (missing name)")
            _send_json(self, 422, {"detail": "name required"})
            return
        import hashlib
        import time
        with LOCK:
            STATE["enroll_count"] += 1
            n = STATE["enroll_count"]
            node_id = "mock-node-%d" % n
            secret_src = f"{node_id}:{time.time_ns()}:{name}".encode("utf-8")
            node_secret = "mocksecret" + hashlib.sha256(secret_src).hexdigest()[:32]
            node = {"node_id": node_id, "node_secret": node_secret, "name": name,
                    "group_name": body.get("group_name") or body.get("group") or "default",
                    "capture_interface": body.get("capture_interface")}
            STATE["nodes"][node_id] = node
        _log(f"POST /api/v1/probe/enroll -> 201 node={node_id}")
        _send_json(self, 201, {"node_id": node_id, "node_secret": node_secret, "name": name,
                               "group_name": node["group_name"], "config_version": 1,
                               "heartbeat_interval_seconds": 30})

    def do_GET(self):  # noqa: N802
        path = self.path.split("?", 1)[0]
        if path != "/api/v1/probe/config":
            _log(f"GET {path} -> 404")
            _send_json(self, 404, {"detail": "not found"})
            return
        node_id = self.headers.get("X-Probe-Id") or ""
        node_secret = self.headers.get("X-Probe-Secret") or ""
        with LOCK:
            node = STATE["nodes"].get(node_id)
        if not node or node_secret != node.get("node_secret"):
            _log(f"GET /api/v1/probe/config -> 401 node={node_id if node_id else 'none'}")
            _send_json(self, 401, {"detail": "invalid probe credentials"})
            return
        cfg = {"config_version": 1, "heartbeat_interval_seconds": 30, "capture_interval_seconds": 10,
               "upload_interval_seconds": 5, "queue_max_mb": 64, "pcap_upload": False,
               "capture_interface": node.get("capture_interface")}
        _log(f"GET /api/v1/probe/config -> 200 node={node_id}")
        _send_json(self, 200, cfg)

    def do_PUT(self):  # noqa: N802
        path = self.path.split("?", 1)[0]
        _log(f"PUT {path} -> 404")
        _send_json(self, 404, {"detail": "not found"})


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def main() -> int:
    parser = argparse.ArgumentParser(description="Mock HTTPS probe enrollment center")
    parser.add_argument("--cert", required=True)
    parser.add_argument("--key", required=True)
    parser.add_argument("--port-file", required=True)
    parser.add_argument("--host", default="127.0.0.1")
    args = parser.parse_args()
    if not EXPECTED_TOKEN:
        print("PROBE_MOCK_TOKEN is required", file=sys.stderr)
        return 2
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=args.cert, keyfile=args.key)
    server = Server((args.host, 0), Handler)
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    port = server.server_address[1]
    tmp = Path(args.port_file + ".tmp")
    tmp.write_text(str(port) + "\n", encoding="utf-8")
    tmp.replace(args.port_file)
    print(f"mock_probe_center listening on https://{args.host}:{port}", flush=True)
    try:
        server.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
