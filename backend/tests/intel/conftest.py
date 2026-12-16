"""Shared fixtures for IOC feed source tests (deterministic, no public network)."""
from __future__ import annotations

import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import pytest


@pytest.fixture()
def feed_server():
    """A tiny local HTTP server whose routes are configured per test."""
    state: dict = {"routes": {}, "requests": []}

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self):  # noqa: N802
            path = self.path.split("?", 1)[0]
            state["requests"].append(
                {
                    "path": self.path,
                    "if_none_match": self.headers.get("If-None-Match"),
                    "if_modified_since": self.headers.get("If-Modified-Since"),
                    "user_agent": self.headers.get("User-Agent"),
                }
            )
            entry = state["routes"].get(path)
            if entry is None:
                body = b"not found"
                self.send_response(404)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            delay = float(entry.get("delay") or 0)
            if delay:
                time.sleep(delay)
            etag = entry.get("etag")
            if etag and self.headers.get("If-None-Match") == etag:
                self.send_response(304)
                for key, value in (entry.get("headers") or {}).items():
                    self.send_header(key, value)
                self.end_headers()
                return
            if entry.get("redirect"):
                self.send_response(int(entry.get("status") or 302))
                self.send_header("Location", entry["redirect"])
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            body = entry.get("body", b"")
            if isinstance(body, str):
                body = body.encode("utf-8")
            self.send_response(int(entry.get("status") or 200))
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            if etag:
                self.send_header("ETag", etag)
            for key, value in (entry.get("headers") or {}).items():
                self.send_header(key, value)
            self.end_headers()
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass

        def log_message(self, *args):  # silence test server logging
            return

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    httpd.daemon_threads = True
    port = httpd.server_address[1]
    thread = threading.Thread(
        target=httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
    )
    thread.start()
    srv = SimpleNamespace(
        base=f"http://127.0.0.1:{port}",
        port=port,
        state=state,
        routes=state["routes"],
        requests=state["requests"],
        url=lambda path="/feed.txt": f"http://127.0.0.1:{port}{path}",
    )
    try:
        yield srv
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=3)
