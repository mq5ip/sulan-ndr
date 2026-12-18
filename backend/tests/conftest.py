"""Shared pytest fixtures for the Sulan NDR backend test-suite.

Environment is configured BEFORE app.core/app.main are imported so the
application uses a throwaway data directory and SQLite database.
"""
from __future__ import annotations

import sys

# Never write .pyc files into the repository during test runs.
sys.dont_write_bytecode = True

import atexit
import gc
import os
import shutil
import tempfile
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable

import pytest

_TMP = Path(tempfile.mkdtemp(prefix="ndr_test_"))
os.environ["NDR_DATA_DIR"] = _TMP.as_posix()
os.environ["DATABASE_URL"] = "sqlite:///" + (_TMP / "test.db").as_posix()
os.environ["NDR_SECRET_KEY"] = "test-secret-key-for-ndr-tests-0123456789abcdef"
os.environ["NDR_ENV"] = "test"
os.environ["NDR_DEMO_MODE"] = "false"
os.environ["NDR_SEED_DEMO"] = "false"
os.environ["NDR_RESPONSE_LIVE_ENABLED"] = "false"
os.environ["NDR_HOST_OPS_ENABLED"] = "false"
# T47: tests must not have a default live capture task auto-created at startup.
os.environ["NDR_CAPTURE_AUTO_CREATE"] = "0"
os.environ["NDR_LOG_LEVEL"] = "CRITICAL"
# Tests need a known bootstrap admin password; production never defaults to one.
os.environ["NDR_INITIAL_ADMIN_PASSWORD"] = "TestOnly@2026"

from fastapi.testclient import TestClient  # noqa: E402

from app.core.db import SessionLocal, reset_db  # noqa: E402
from app.core import token_usage  # noqa: E402
from app.core.security import create_access_token, hash_password  # noqa: E402
from app.domains.auth.service import reset_login_rate_limiter  # noqa: E402
from app.main import app as fastapi_app  # noqa: E402
from app.models.auth import User  # noqa: E402

TEST_PASSWORD = "TestOnly@12345"


def _cleanup_tmp() -> None:
    """Remove this session's throwaway data directory (idempotent, best effort).

    Called from pytest_sessionfinish and again from atexit so a normal test run
    — or an early exit — never leaves ndr_test_* directories (and the synthetic
    recovered-file fixtures inside them) behind on disk.
    """
    if not _TMP.exists():
        return
    try:
        from app.core.db import dispose_engine

        dispose_engine()
    except Exception:  # pragma: no cover - defensive during interpreter teardown
        pass
    gc.collect()
    for _ in range(5):
        shutil.rmtree(_TMP, ignore_errors=True)
        if not _TMP.exists():
            break
        time.sleep(0.1)


atexit.register(_cleanup_tmp)


@pytest.hookimpl(trylast=True)
def pytest_sessionfinish(session, exitstatus):  # noqa: ARG001
    """Drop the session temp dir after every run, even when tests failed."""
    _cleanup_tmp()
DEFAULT_ADMIN_PASSWORD = "TestOnly@2026"
DEFAULT_ADMIN_USERNAME = "admin"

ACCOUNTS = {
    "admin": ("t_admin", "admin"),
    "analyst": ("t_analyst", "analyst"),
    "viewer": ("t_viewer", "viewer"),
}


@pytest.fixture(scope="session")
def app():
    return fastapi_app


@pytest.fixture()
def clean_db():
    """Drop and recreate every table, re-seeding defaults + the bootstrap admin."""
    # Drain the best-effort token-usage worker before dropping its table; keep
    # throttle state isolated between tests that reuse SQLite ids.
    token_usage.reset_for_tests()
    reset_db()
    yield


@pytest.fixture()
def client(clean_db, app):
    """TestClient running the full lifespan (scheduler, event bus) on a clean DB."""
    reset_login_rate_limiter()
    with TestClient(app) as c:
        yield c
    reset_login_rate_limiter()


def _seed_users() -> dict[str, SimpleNamespace]:
    db = SessionLocal()
    result: dict[str, SimpleNamespace] = {}
    try:
        for role, (username, _role) in ACCOUNTS.items():
            user = User(
                username=username,
                password_hash=hash_password(TEST_PASSWORD),
                role=role,
                is_active=True,
                must_change_password=False,
                email=f"{username}@example.test",
                display_name=username,
            )
            db.add(user)
            db.commit()
            db.refresh(user)
            result[role] = SimpleNamespace(
                id=user.id, username=user.username, role=user.role
            )
    finally:
        db.close()
    return result


@pytest.fixture()
def users(client) -> dict[str, SimpleNamespace]:
    """t_admin / t_analyst / t_viewer accounts (password TestOnly@12345)."""
    return _seed_users()


def headers_for(user: Any, expires_minutes: int = 30) -> dict[str, str]:
    token = create_access_token(user, expires_minutes=expires_minutes)
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture()
def admin_token(users) -> str:
    return create_access_token(users["admin"], expires_minutes=30)


@pytest.fixture()
def analyst_token(users) -> str:
    return create_access_token(users["analyst"], expires_minutes=30)


@pytest.fixture()
def viewer_token(users) -> str:
    return create_access_token(users["viewer"], expires_minutes=30)


@pytest.fixture()
def admin_headers(admin_token) -> dict[str, str]:
    return {"Authorization": f"Bearer {admin_token}"}


@pytest.fixture()
def analyst_headers(analyst_token) -> dict[str, str]:
    return {"Authorization": f"Bearer {analyst_token}"}


@pytest.fixture()
def viewer_headers(viewer_token) -> dict[str, str]:
    return {"Authorization": f"Bearer {viewer_token}"}


@pytest.fixture()
def db_session(client):
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


@pytest.fixture(autouse=True)
def _isolate_capture_live_telemetry():
    """Keep process-global capture telemetry from leaking across reused DB ids."""
    from app.domains.capture import service as capture_service

    def _clear() -> None:
        with capture_service._live_stats_lock:
            capture_service._live_stats.clear()

    _clear()
    yield
    _clear()


def login(client: TestClient, username: str, password: str):
    return client.post("/api/v1/auth/login", json={"username": username, "password": password})


def recv_json(ws, timeout: float = 5.0) -> dict[str, Any]:
    """Receive one JSON frame from a TestClient WebSocket with a hard timeout."""
    box: dict[str, Any] = {}

    def _run() -> None:
        try:
            box["value"] = ws.receive_json()
        except BaseException as exc:  # pragma: no cover - surfaced to the test
            box["error"] = exc

    thread = threading.Thread(target=_run, daemon=True)
    thread.start()
    thread.join(timeout)
    if thread.is_alive():
        raise TimeoutError(f"timed out after {timeout}s waiting for a WebSocket frame")
    if "error" in box:
        raise box["error"]
    return box["value"]


def wait_until(predicate: Callable[[], bool], timeout: float = 3.0, interval: float = 0.02) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return predicate()
