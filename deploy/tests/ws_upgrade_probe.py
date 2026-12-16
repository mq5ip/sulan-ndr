#!/usr/bin/env python3
"""Real WebSocket upgrade probe for deploy/tests/verify_deploy.sh (T43).

Starts a real uvicorn server from a release directory using the WebSocket
wheel from that release's offline wheelhouse (so a missing websockets wheel is
detected even when the verification host happens to have one installed), then
sends a raw RFC6455 Upgrade request with an invalid ticket.

  mode=auto  : expects HTTP 101 Switching Protocols followed by a close frame
               with code 4401 (never an application-level HTTP 404).
  mode=none  : starts uvicorn with --ws none (no server-side WebSocket
               implementation) and expects the HTTP 404 failure mode. This
               self-test documents the exact breakage this probe must catch.

Exit code 0 on the expected outcome, 1 otherwise.
"""
from __future__ import annotations

import sys as _sys
_sys.dont_write_bytecode = True  # never leave .pyc in the source tree or release

import argparse
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _lock_pin(lock_path: Path, package: str) -> str | None:
    pattern = re.compile(rf"^{re.escape(package)}==([^\s#]+)", re.IGNORECASE)
    for line in lock_path.read_text(encoding="utf-8").splitlines():
        m = pattern.match(line.strip())
        if m:
            return m.group(1)
    return None


def _find_ws_wheel(wheelhouse: Path, version: str) -> Path | None:
    candidates = sorted(wheelhouse.glob("websockets-*.whl"))
    for cand in candidates:
        if f"-{version}-" in cand.name:
            return cand
    return candidates[0] if candidates else None


def _http_json(url: str, timeout: float = 3.0) -> tuple[int, dict]:
    with urllib.request.urlopen(url, timeout=timeout) as resp:
        return resp.status, json.loads(resp.read().decode("utf-8"))


def _read_until(sock: socket.socket, buffer: bytes, marker: bytes) -> tuple[bytes, bytes]:
    while marker not in buffer:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buffer += chunk
    if marker in buffer:
        head, rest = buffer.split(marker, 1)
        return head, rest
    return buffer, b""


def _read_frame(sock: socket.socket, buffer: bytes, timeout: float = 8.0) -> tuple[int, bytes, bytes]:
    deadline = time.time() + timeout
    need = 2
    while len(buffer) < need:
        sock.settimeout(max(0.2, deadline - time.time()))
        chunk = sock.recv(4096)
        if not chunk:
            raise ConnectionError("connection closed before frame header")
        buffer += chunk
    b0, b1 = buffer[0], buffer[1]
    opcode = b0 & 0x0F
    masked = bool(b1 & 0x80)
    length = b1 & 0x7F
    pos = 2
    if length == 126:
        while len(buffer) < pos + 2:
            buffer += sock.recv(4096)
        length = struct.unpack("!H", buffer[pos:pos + 2])[0]
        pos += 2
    elif length == 127:
        while len(buffer) < pos + 8:
            buffer += sock.recv(4096)
        length = struct.unpack("!Q", buffer[pos:pos + 8])[0]
        pos += 8
    mask_key = b""
    if masked:
        while len(buffer) < pos + 4:
            buffer += sock.recv(4096)
        mask_key = buffer[pos:pos + 4]
        pos += 4
    while len(buffer) < pos + length:
        sock.settimeout(max(0.2, deadline - time.time()))
        chunk = sock.recv(4096)
        if not chunk:
            raise ConnectionError("connection closed before frame payload")
        buffer += chunk
    payload = buffer[pos:pos + length]
    if masked:
        payload = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
    return opcode, payload, buffer[pos + length:]


def _upgrade_probe(port: int, path: str) -> tuple[str, bytes, int | None, str]:
    """Return (status_line, response_head_tail, close_code, detail)."""
    sock = socket.create_connection(("127.0.0.1", port), timeout=10.0)
    try:
        key = "dGhlIHNhbXBsZSBub25jZQ=="
        request = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\n"
            "Connection: Upgrade\r\n"
            "Upgrade: websocket\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n"
            "\r\n"
        )
        sock.sendall(request.encode("ascii"))
        head, rest = _read_until(sock, b"", b"\r\n\r\n")
        text = head.decode("latin1", "replace")
        status_line = text.split("\r\n", 1)[0]
        if " 101 " not in status_line:
            return status_line, rest, None, text
        # Expect a close frame with code 4401 (unauthorized).
        buffer = rest
        deadline = time.time() + 8.0
        while time.time() < deadline:
            opcode, payload, buffer = _read_frame(sock, buffer, timeout=max(0.5, deadline - time.time()))
            if opcode == 0x8:
                code = struct.unpack("!H", payload[:2])[0] if len(payload) >= 2 else None
                return status_line, buffer, code, text
        return status_line, buffer, None, text
    finally:
        try:
            sock.close()
        except OSError:
            pass


def main() -> int:
    parser = argparse.ArgumentParser(description="Probe real uvicorn WebSocket upgrade from a release wheelhouse")
    parser.add_argument("--backend", required=True)
    parser.add_argument("--wheelhouse", required=True)
    parser.add_argument("--lock", required=True)
    parser.add_argument("--data-dir", required=True)
    parser.add_argument("--mode", choices=["auto", "none"], default="auto")
    parser.add_argument("--timeout", type=float, default=60.0)
    args = parser.parse_args()

    backend = Path(args.backend)
    wheelhouse = Path(args.wheelhouse)
    lock = Path(args.lock)
    data_dir = Path(args.data_dir)
    pin = _lock_pin(lock, "websockets")
    if not pin:
        print("WS_PROBE_FAIL: requirements.lock has no websockets==<version> pin", file=sys.stderr)
        return 1
    wheel = _find_ws_wheel(wheelhouse, pin)
    if wheel is None:
        print(f"WS_PROBE_FAIL: wheelhouse {wheelhouse} has no websockets wheel (lock pin {pin})", file=sys.stderr)
        return 1
    if f"-{pin}-" not in wheel.name:
        print(f"WS_PROBE_FAIL: wheelhouse websockets wheel {wheel.name} does not match lock pin {pin}", file=sys.stderr)
        return 1

    # Prove the websockets package is importable FROM the release wheel.
    check_env = dict(os.environ)
    check_env["PYTHONDONTWRITEBYTECODE"] = "1"
    check_env["PYTHONPATH"] = str(wheel) + os.pathsep + str(backend)
    check_code = (
        "import sys, websockets; p = str(getattr(websockets, '__file__', ''));"
        "sys.stdout.write(p)"
    )
    chk = subprocess.run([sys.executable, "-c", check_code], env=check_env, capture_output=True, text=True, timeout=60)
    ws_file = (chk.stdout or "").strip()
    if chk.returncode != 0 or ".whl" not in ws_file.lower() or "websockets" not in ws_file.lower():
        print(
            f"WS_PROBE_FAIL: websockets was not imported from the release wheel {wheel.name} "
            f"(imported={ws_file!r}, rc={chk.returncode}, stderr={chk.stderr[-500:]})",
            file=sys.stderr,
        )
        return 1

    data_dir.mkdir(parents=True, exist_ok=True)
    port = _free_port()
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    for key in list(env):
        if key.startswith("NDR_") or key.startswith("TJ_"):
            env.pop(key, None)
    env.update(
        {
            "PYTHONPATH": str(wheel) + os.pathsep + str(backend),
            "PYTHONUTF8": "1",
            "PYTHONIOENCODING": "utf-8",
            "NDR_DATA_DIR": str(data_dir),
            "DATABASE_URL": f"sqlite:///{(data_dir / 'ndr.db').as_posix()}",
            "NDR_DEMO_MODE": "false",
            "NDR_SEED_DEMO": "false",
            "NDR_RESPONSE_LIVE_ENABLED": "false",
            "NDR_HOST_OPS_ENABLED": "false",
            "NDR_INITIAL_ADMIN_PASSWORD": "WsVerify@2026!Init",
            "NDR_LOG_LEVEL": "WARNING",
        }
    )
    log_path = data_dir / "uvicorn.log"
    log_file = open(log_path, "wb")
    cmd = [
        sys.executable, "-m", "uvicorn", "app.main:app",
        "--host", "127.0.0.1", "--port", str(port), "--log-level", "warning",
    ]
    if args.mode == "none":
        cmd += ["--ws", "none"]
    proc = subprocess.Popen(cmd, cwd=str(backend), env=env, stdout=log_file, stderr=subprocess.STDOUT)
    base = f"http://127.0.0.1:{port}"
    try:
        ready = False
        deadline = time.time() + args.timeout
        last_error = "not ready"
        while time.time() < deadline:
            if proc.poll() is not None:
                last_error = f"uvicorn exited rc={proc.returncode}"
                break
            try:
                status, _health = _http_json(base + "/api/v1/health", timeout=2.0)
                if status == 200:
                    ready = True
                    break
            except Exception as exc:  # noqa: BLE001
                last_error = repr(exc)
            time.sleep(0.25)
        if not ready:
            log_file.flush()
            tail = log_path.read_text(encoding="utf-8", errors="replace")[-3000:]
            print(f"WS_PROBE_FAIL: uvicorn not ready ({last_error})\n{tail}", file=sys.stderr)
            return 1

        status, health = _http_json(base + "/api/v1/health", timeout=5.0)
        ws_info = health["components"]["websocket"]
        server = ws_info.get("server", {})

        if args.mode == "none":
            status_line, _rest, _code, _detail = _upgrade_probe(port, "/api/v1/ws?ticket=invalid-probe")
            if " 404 " in status_line:
                print(f"WS_NEGATIVE_OK status=404 implementation={server.get('implementation')} ws_available={server.get('available')}")
                return 0
            print(f"WS_PROBE_FAIL: self-test expected HTTP 404 without WS implementation, got {status_line!r}", file=sys.stderr)
            return 1

        if not server.get("available") or server.get("implementation") not in ("websockets", "wsproto"):
            print(f"WS_PROBE_FAIL: health reports no WebSocket server implementation: {server}", file=sys.stderr)
            return 1
        if server.get("version") != pin:
            print(f"WS_PROBE_FAIL: health WS server version {server.get('version')!r} != lock pin {pin!r}", file=sys.stderr)
            return 1
        if ws_info.get("connections") != 0:
            print(f"WS_PROBE_FAIL: expected 0 connections before probe, got {ws_info.get('connections')}", file=sys.stderr)
            return 1

        status_line, _rest, close_code, detail = _upgrade_probe(port, "/api/v1/ws?ticket=invalid-probe")
        if " 101 " not in status_line:
            print(
                f"WS_PROBE_FAIL: Upgrade was not accepted (expected 101 + close 4401, got {status_line!r}); "
                f"application returned a plain HTTP error, meaning no WebSocket server implementation is active",
                file=sys.stderr,
            )
            return 1
        if close_code != 4401:
            print(f"WS_PROBE_FAIL: expected WebSocket close code 4401, got {close_code!r}; response={detail[:300]!r}", file=sys.stderr)
            return 1
        print(
            f"WS_PROBE_OK status=101 close={close_code} implementation={server.get('implementation')} "
            f"version={server.get('version')} wheel={wheel.name} lock_pin={pin}"
        )
        return 0
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=10)
        log_file.close()


if __name__ == "__main__":
    sys.exit(main())
