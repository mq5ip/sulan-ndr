"""Real-upriver WebSocket upgrade regression (T43).

The FastAPI TestClient bypasses uvicorn's protocol layer, so it keeps working
even when no server-side WebSocket implementation (websockets / wsproto) is
installed. In production uvicorn then handles the Upgrade request as plain HTTP
and the application answers 404, leaving the UI stuck on "reconnecting".

This module starts a real uvicorn subprocess and drives the handshake with a
raw socket (standard library only), asserting:

  * /api/v1/health reports the WebSocket server implementation;
  * an Upgrade request without / with an invalid ticket gets HTTP 101 and a
    WebSocket close frame with code 4401 (never an application HTTP 404);
  * a valid one-time ticket upgrades, answers ping with pong, and shows up in
    health components.websocket.connections until the socket is closed.
"""
from __future__ import annotations

import base64
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

BACKEND = Path(__file__).resolve().parents[2]
INITIAL_PASSWORD = "WsTest@2026!Init"
NEW_PASSWORD = "WsTest@2026!Newpass9"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _http(method: str, url: str, payload: dict | None = None, token: str | None = None, timeout: float = 10.0):
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    headers = {"Accept": "application/json"}
    if payload is not None:
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
            return resp.status, json.loads(raw.decode("utf-8")) if raw else None
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        try:
            body = json.loads(raw.decode("utf-8")) if raw else None
        except Exception:
            body = raw.decode("utf-8", "replace")
        return exc.code, body


@pytest.fixture(scope="module")
def live_server():
    from sqlalchemy.engine import make_url

    from tests.conftest import create_database, drop_database

    data_dir = Path(tempfile.mkdtemp(prefix="ndr_ws_reg_"))
    port = _free_port()
    base_url = os.environ.get(
        "NDR_TEST_DATABASE_URL",
        "postgresql+psycopg://postgres@127.0.0.1:55432/sulan_ndr_test",
    )
    base = make_url(base_url)
    db_url = create_database(
        base.set(database=f"{base.database}_wsup").render_as_string(hide_password=False)
    )
    env = dict(os.environ)
    env.update(
        {
            "NDR_DATA_DIR": str(data_dir),
            "DATABASE_URL": db_url,
            "NDR_DATABASE_URL": db_url,
            "NDR_TSDB_ENABLED": "0",
            "NDR_DEMO_MODE": "false",
            "NDR_SEED_DEMO": "false",
            "NDR_RESPONSE_LIVE_ENABLED": "false",
            "NDR_HOST_OPS_ENABLED": "false",
            "NDR_INITIAL_ADMIN_PASSWORD": INITIAL_PASSWORD,
            "NDR_LOG_LEVEL": "WARNING",
            "PYTHONUTF8": "1",
        }
    )
    log_path = data_dir / "uvicorn.log"
    log_file = open(log_path, "wb")
    proc = subprocess.Popen(
        [
            sys.executable, "-m", "uvicorn", "app.main:app",
            "--host", "127.0.0.1", "--port", str(port), "--log-level", "warning",
        ],
        cwd=str(BACKEND),
        env=env,
        stdout=log_file,
        stderr=subprocess.STDOUT,
    )
    base = f"http://127.0.0.1:{port}"
    deadline = time.time() + 90.0
    last_error = "not started"
    ready = False
    try:
        while time.time() < deadline:
            if proc.poll() is not None:
                break
            try:
                with urllib.request.urlopen(base + "/api/v1/health", timeout=2.0) as resp:
                    if resp.status == 200:
                        ready = True
                        break
            except Exception as exc:  # noqa: BLE001
                last_error = repr(exc)
            time.sleep(0.25)
        if not ready:
            try:
                log_tail = log_path.read_text(encoding="utf-8", errors="replace")[-4000:]
            except OSError:
                log_tail = ""
            pytest.fail(f"uvicorn did not become ready ({last_error}); log tail:\n{log_tail}")
        yield {"base": base, "host": "127.0.0.1", "port": port, "data_dir": data_dir, "log_path": log_path}
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=10)
        log_file.close()
        shutil.rmtree(data_dir, ignore_errors=True)
        drop_database(db_url)


class RawWebSocket:
    """Minimal RFC6455 client over a plain socket (no third-party library)."""

    def __init__(self, host: str, port: int, path: str):
        self.sock = socket.create_connection((host, port), timeout=10.0)
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        request = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            "Connection: Upgrade\r\n"
            "Upgrade: websocket\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n"
            "\r\n"
        )
        self.sock.sendall(request.encode("ascii"))
        self.buffer = b""
        head = self._read_until(b"\r\n\r\n")
        self.response_head = head.decode("latin1")
        self.status_line = self.response_head.split("\r\n", 1)[0]

    def _recv(self, timeout: float = 5.0) -> bytes:
        self.sock.settimeout(timeout)
        chunk = self.sock.recv(4096)
        if not chunk:
            raise ConnectionError("websocket closed by peer")
        return chunk

    def _read_until(self, marker: bytes) -> bytes:
        while marker not in self.buffer:
            self.buffer += self._recv()
        head, self.buffer = self.buffer.split(marker, 1)
        return head

    def _read_exact(self, n: int) -> bytes:
        while len(self.buffer) < n:
            self.buffer += self._recv()
        out, self.buffer = self.buffer[:n], self.buffer[n:]
        return out

    def read_frame(self, timeout: float = 5.0) -> tuple[int, bytes]:
        first = self._read_exact(2)
        opcode = first[0] & 0x0F
        masked = bool(first[1] & 0x80)
        length = first[1] & 0x7F
        if length == 126:
            length = struct.unpack("!H", self._read_exact(2))[0]
        elif length == 127:
            length = struct.unpack("!Q", self._read_exact(8))[0]
        mask_key = self._read_exact(4) if masked else None
        payload = self._read_exact(length)
        if mask_key:
            payload = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
        return opcode, payload

    def send_frame(self, opcode: int, payload: bytes) -> None:
        header = bytes([0x80 | opcode])
        mask = os.urandom(4)
        length = len(payload)
        if length < 126:
            header += bytes([0x80 | length])
        elif length < 65536:
            header += bytes([0x80 | 126]) + struct.pack("!H", length)
        else:
            header += bytes([0x80 | 127]) + struct.pack("!Q", length)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        self.sock.sendall(header + mask + masked)

    def send_json(self, obj: dict) -> None:
        self.send_frame(0x1, json.dumps(obj).encode("utf-8"))

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass


def _expect_close_4401(ws: RawWebSocket) -> None:
    deadline = time.time() + 8.0
    while time.time() < deadline:
        opcode, payload = ws.read_frame(timeout=max(1.0, deadline - time.time()))
        if opcode == 0x8:
            assert len(payload) >= 2, f"close frame missing code: {payload!r}"
            code = struct.unpack("!H", payload[:2])[0]
            assert code == 4401, f"expected close code 4401, got {code} ({payload[2:]!r})"
            return
        # ignore any ping/other frame before the close
    raise AssertionError("did not receive a close frame with code 4401")


def test_health_reports_websocket_server_implementation(live_server):
    status, body = _http("GET", live_server["base"] + "/api/v1/health")
    assert status == 200, body
    ws_info = body["components"]["websocket"]
    assert ws_info["connections"] == 0
    server = ws_info["server"]
    assert server["available"] is True, f"no server-side WebSocket implementation: {server}"
    assert server["status"] == "ok"
    assert server["implementation"] == "websockets"
    assert "websockets" in server["supported"]
    assert server["version"]


@pytest.mark.parametrize("path", ["/api/v1/ws", "/api/v1/ws?ticket=invalid-probe"])
def test_raw_upgrade_without_valid_ticket_closes_4401(live_server, path):
    ws = RawWebSocket(live_server["host"], live_server["port"], path)
    try:
        assert " 101 " in ws.status_line, (
            "WebSocket Upgrade was not accepted (missing server-side WS library?): "
            + ws.response_head[:300]
        )
        _expect_close_4401(ws)
    finally:
        ws.close()


def test_valid_ticket_upgrade_ping_pong_and_connection_count(live_server):
    base = live_server["base"]
    status, body = _http("POST", base + "/api/v1/auth/login", {"username": "admin", "password": INITIAL_PASSWORD})
    assert status == 200, body
    assert body["must_change_password"] is True
    token = body["access_token"]
    status, body = _http(
        "POST",
        base + "/api/v1/auth/change-password",
        {"current_password": INITIAL_PASSWORD, "new_password": NEW_PASSWORD},
        token=token,
    )
    assert status == 200, body
    status, body = _http("POST", base + "/api/v1/auth/login", {"username": "admin", "password": NEW_PASSWORD})
    assert status == 200, body
    token = body["access_token"]
    status, ticket_body = _http("POST", base + "/api/v1/auth/ws-ticket", token=token)
    assert status == 201, ticket_body
    ticket = ticket_body["ticket"]

    ws = RawWebSocket(base.split("://", 1)[1].split(":")[0], _port_of(base), f"/api/v1/ws?ticket={ticket}")
    try:
        assert " 101 " in ws.status_line, ws.response_head[:300]
        ws.send_json({"action": "ping"})
        got_pong = False
        deadline = time.time() + 8.0
        while time.time() < deadline:
            opcode, payload = ws.read_frame(timeout=max(1.0, deadline - time.time()))
            if opcode == 0x1:
                message = json.loads(payload.decode("utf-8"))
                if message.get("type") == "pong":
                    got_pong = True
                    break
            elif opcode == 0x8:
                raise AssertionError(f"unexpected close before pong: {payload!r}")
        assert got_pong, "did not receive pong for ping"

        status, health = _http("GET", base + "/api/v1/health")
        assert status == 200
        assert health["components"]["websocket"]["connections"] >= 1, health["components"]["websocket"]

        ws.send_frame(0x8, struct.pack("!H", 1000))
        deadline = time.time() + 5.0
        while time.time() < deadline:
            opcode, _payload = ws.read_frame(timeout=max(0.5, deadline - time.time()))
            if opcode == 0x8:
                break
    finally:
        ws.close()

    deadline = time.time() + 8.0
    count = None
    while time.time() < deadline:
        status, health = _http("GET", base + "/api/v1/health")
        count = health["components"]["websocket"]["connections"]
        if count == 0:
            break
        time.sleep(0.1)
    assert count == 0, f"websocket connection count did not return to 0 (got {count})"


def _port_of(base: str) -> int:
    return int(base.rsplit(":", 1)[1])
