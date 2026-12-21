"""Shared pytest fixtures for the Sulan NDR backend test-suite.

Environment is configured BEFORE app.core/app.main are imported so the
application uses a throwaway data directory and a real PostgreSQL database.

t31: the backend is PostgreSQL-only.  ``NDR_TEST_DATABASE_URL`` selects the
server (default: the local PG16 instance on port 55432); the default database
name ``sulan_ndr_test`` is created on demand and every test starts from
``reset_db()`` (TRUNCATE ... RESTART IDENTITY).  Tests that need a truly
isolated database (migration / subprocess tests) use the ``pg_database_url``
fixture, which creates and drops a uniquely named database.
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
import uuid
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable

import pytest

def _test_database_url() -> str:
    return (
        os.environ.get("NDR_TEST_DATABASE_URL")
        or "postgresql+psycopg://postgres@127.0.0.1:55432/sulan_ndr_test"
    )


def create_database(url: str) -> str:
    """Create the database named by *url* on its server (idempotent)."""
    from sqlalchemy.engine import make_url

    target = make_url(url)
    dbname = target.database
    if not dbname:
        raise RuntimeError(f"test database URL has no database name: {url}")
    import psycopg

    kwargs = {
        "host": target.host or "127.0.0.1",
        "port": target.port or 5432,
        "user": target.username or "postgres",
        "dbname": "postgres",
    }
    if target.password:
        kwargs["password"] = target.password
    with psycopg.connect(**kwargs, autocommit=True) as conn:
        row = conn.execute("SELECT 1 FROM pg_database WHERE datname = %s", (dbname,)).fetchone()
        if row is None:
            conn.execute(f'CREATE DATABASE "{dbname}"')
    return url


def drop_database(url: str) -> None:
    """Drop the database named by *url* (best effort)."""
    from sqlalchemy.engine import make_url

    target = make_url(url)
    dbname = target.database
    if not dbname or dbname == "sulan_ndr_test":
        return
    import psycopg

    kwargs = {
        "host": target.host or "127.0.0.1",
        "port": target.port or 5432,
        "user": target.username or "postgres",
        "dbname": "postgres",
    }
    if target.password:
        kwargs["password"] = target.password
    with psycopg.connect(**kwargs, autocommit=True) as conn:
        conn.execute(
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
            "WHERE datname = %s AND pid <> pg_backend_pid()",
            (dbname,),
        )
        conn.execute(f'DROP DATABASE IF EXISTS "{dbname}"')


def pg_connection(url: str, *, autocommit: bool = False):
    """Open a plain psycopg connection for lock simulations in tests."""
    from sqlalchemy.engine import make_url

    import psycopg

    target = make_url(url)
    kwargs = {
        "host": target.host or "127.0.0.1",
        "port": target.port or 5432,
        "user": target.username or "postgres",
        "dbname": target.database,
        "autocommit": autocommit,
    }
    if target.password:
        kwargs["password"] = target.password
    return psycopg.connect(**kwargs)


def _temp_database_url() -> str:
    base = _test_database_url()
    from sqlalchemy.engine import make_url

    return make_url(base).set(database=f"sulan_ndr_t_{uuid.uuid4().hex[:12]}").render_as_string(
        hide_password=False
    )


_TMP = Path(tempfile.mkdtemp(prefix="ndr_test_"))
_TEST_DB_URL = create_database(_test_database_url())
os.environ["NDR_DATA_DIR"] = _TMP.as_posix()
os.environ["DATABASE_URL"] = _TEST_DB_URL
os.environ["NDR_DATABASE_URL"] = _TEST_DB_URL
os.environ["NDR_TSDB_ENABLED"] = "0"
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


@pytest.fixture()
def pg_database_url():
    """URL of a freshly created, empty PostgreSQL database (dropped afterwards)."""
    url = create_database(_temp_database_url())
    try:
        yield url
    finally:
        drop_database(url)


@pytest.fixture(scope="session")
def app():
    return fastapi_app


# t55 test-only infrastructure hardening: the t51 run observed PostgreSQL
# DeadlockDetected in reset_db()'s TRUNCATE.  TestClient.shutdown() joins
# ndr-scheduler / ndr-event-bus for only two seconds, and the dashboard warm /
# snapshot workers are not joined at all.  A worker that outlives its test
# can therefore still hold or request a table lock while the next test resets
# the database.  Before resetting, ask the app-owned workers to stop, drain
# the persistent token-usage writer, and join the transient DB workers.  This
# changes test lifecycle only: no assertion, product path or DB semantics.
_TEST_DB_WORKERS = {"ndr-event-bus", "ndr-scheduler", "ndr-dash-warm"}
_TEST_DB_WORKER_PREFIXES = ("ndr-dash-snapshot-",)
_TEST_DB_QUIESCE_TIMEOUT_S = 30.0


def _quiesce_test_db_workers() -> None:
    from app.core import event_bus, scheduler
    from app.domains.dashboards import long_snapshots

    # TestClient already calls these in lifespan shutdown, but event_bus._run
    # is an unbounded get(timeout=0.25) loop and a publish racing shutdown can
    # restart it after _stop was set.  Signal stop again now that the client
    # is closed, so orphaned and current bus threads all observe _stop.
    event_bus.shutdown(timeout=5.0)
    scheduler.shutdown(timeout=5.0)
    # Signal both transient worker families to finish: snapshot reset clears
    # refreshers and wakes its scheduler; token reset wakes the usage writer.
    long_snapshots.reset_for_tests()
    token_usage.reset_for_tests()
    deadline = time.monotonic() + _TEST_DB_QUIESCE_TIMEOUT_S
    if not token_usage.drain(timeout=_TEST_DB_QUIESCE_TIMEOUT_S):
        raise RuntimeError("t55 test DB quiescence: token-usage write is still in flight")
    while True:
        alive = [
            t for t in threading.enumerate()
            if t is not threading.current_thread() and t.is_alive()
            and (t.name in _TEST_DB_WORKERS
                 or t.name.startswith(_TEST_DB_WORKER_PREFIXES))
        ]
        if not alive:
            return
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            import sys
            import traceback

            for thread in alive:
                frame = sys._current_frames().get(thread.ident)
                stack = "".join(traceback.format_stack(frame)) if frame else "<no frame>"
                print(f"t55 still-running {thread.name} ({thread.ident}):\n{stack}", file=sys.stderr, flush=True)
            raise RuntimeError(
                "t55 test DB quiescence: app-owned DB workers still alive after "
                f"{_TEST_DB_QUIESCE_TIMEOUT_S:.0f}s: "
                + ", ".join(sorted(t.name for t in alive))
            )
        # Wake/join repeatedly so a worker spawned just before a scheduler
        # or warm-up thread exited is also observed rather than missed.
        # The event-bus can be restarted by publish() from an in-flight
        # handler; re-signal shutdown on every turn until the queue handlers
        # and all bus generations have actually stopped.
        event_bus.shutdown(timeout=min(0.1, max(0.0, remaining)))
        scheduler.shutdown(timeout=min(0.1, max(0.0, remaining)))
        for thread in alive:
            thread.join(min(0.2, max(0.0, remaining)))


@pytest.fixture()
def clean_db():
    """Drop and recreate every table, re-seeding defaults + the bootstrap admin."""
    # Drain and quiesce app-owned background DB work before truncating; keep
    # throttle/snapshot state isolated between tests that reuse database ids.
    _quiesce_test_db_workers()
    reset_db()
    yield
    _quiesce_test_db_workers()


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
