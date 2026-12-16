"""Fixtures for distributed-probe tests: live uvicorn center for the agent tests."""
from __future__ import annotations

import socket
import threading
import time

import pytest
import uvicorn

from tests.conftest import _seed_users, headers_for


def _free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


@pytest.fixture()
def live_users(clean_db):
    """Seed the standard test users without starting a TestClient lifespan."""
    return _seed_users()


@pytest.fixture()
def live_admin_headers(live_users):
    return headers_for(live_users["admin"])


@pytest.fixture()
def live_viewer_headers(live_users):
    return headers_for(live_users["viewer"])


@pytest.fixture()
def live_center(clean_db, app):
    """Run the FastAPI app with uvicorn on a free port for plain HTTP probe clients."""
    port = _free_port()
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning", access_log=False, lifespan="on")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, name="ndr-test-center", daemon=True)
    thread.start()
    deadline = time.monotonic() + 15.0
    while not server.started and time.monotonic() < deadline:
        if not thread.is_alive():
            break
        time.sleep(0.02)
    if not server.started:
        raise RuntimeError("uvicorn test center failed to start")
    base = f"http://127.0.0.1:{port}"
    try:
        yield base
    finally:
        server.should_exit = True
        thread.join(timeout=15.0)
