"""t21: API-token usage metadata must never run a request-path database write."""
from __future__ import annotations

import threading
import time

from sqlalchemy import event

from app.core import token_usage
from app.core.db import engine


_APP_BACKGROUND_PREFIXES = ("ndr-", "geoip-", "signature-upgrade-")


def _make_token(client, admin_headers):
    response = client.post(
        "/api/v1/api-tokens", headers=admin_headers,
        json={"name": "t21-usage", "scopes": ["alerts:read"], "role": "viewer"},
    )
    assert response.status_code == 201, response.text
    return response.json()


def test_consecutive_requests_do_not_block_or_write_on_request_path(client, users, admin_headers, monkeypatch):
    token_usage.reset_for_tests()
    monkeypatch.setattr(token_usage, "usage_interval", lambda: 60.0)
    calls = []
    started = threading.Event()
    release = threading.Event()

    def slow_write(*args):
        calls.append(args)
        started.set()
        release.wait(30.0)

    monkeypatch.setattr(token_usage, "_write_usage", slow_write)
    created = _make_token(client, admin_headers)
    headers = {"Authorization": "Bearer " + created["token"], "X-Forwarded-For": "203.0.113.21"}
    statements = []
    observed_sql_threads = set()

    def _capture(_conn, _cursor, statement, _params, _ctx, _many):
        # TestClient handles requests on its portal thread, so this listener
        # cannot be scoped to the pytest thread. Exclude only named app-owned
        # background workers; record non-background SQL threads to keep the
        # negative assertion demonstrably non-vacuous.
        thread = threading.current_thread()
        if thread.name.startswith(_APP_BACKGROUND_PREFIXES):
            return
        observed_sql_threads.add(thread.name)
        if statement.lstrip().lower().startswith("update api_tokens"):
            statements.append(statement)

    event.listen(engine, "before_cursor_execute", _capture)
    try:
        started_at = time.perf_counter()
        responses = [client.get("/api/v1/auth/me", headers=headers) for _ in range(8)]
        elapsed = time.perf_counter() - started_at
        assert all(r.status_code == 200 for r in responses), [r.status_code for r in responses]
        assert started.wait(2.0), "usage worker did not start"
        # The fake worker is still blocked on release.wait(30): returning from
        # all requests here proves auth did not wait for the metadata write.
        assert not token_usage.drain(0.0), "usage worker unexpectedly finished while blocked"
        # On Windows the periodic psutil host-metrics scan can stall Python work for seconds.
        # The fake writer stays blocked for 30s, so waiting for it would still exceed this bound.
        assert elapsed < 25.0, f"auth waited for usage write: {elapsed:.3f}s"
        assert calls and len(calls) == 1, calls
        assert created["token"] not in repr(calls)
        assert observed_sql_threads, "listener saw no request-path SQL on non-background threads"
        assert statements == [], "request path executed UPDATE api_tokens"
    finally:
        release.set()
        event.remove(engine, "before_cursor_execute", _capture)
        assert token_usage.drain(3.0)
        token_usage.reset_for_tests()


def test_usage_write_failure_is_best_effort_and_auth_still_succeeds(client, users, admin_headers, monkeypatch):
    token_usage.reset_for_tests()
    monkeypatch.setattr(token_usage, "usage_interval", lambda: 60.0)
    calls = []
    attempted = threading.Event()

    def failing_write(*args):
        calls.append(args)
        attempted.set()
        raise RuntimeError("simulated usage write failure")

    monkeypatch.setattr(token_usage, "_write_usage", failing_write)
    created = _make_token(client, admin_headers)
    headers = {"X-API-Key": created["token"]}
    try:
        for _ in range(4):
            response = client.get("/api/v1/auth/me", headers=headers)
            assert response.status_code == 200, response.text
            assert response.json()["username"] == users["admin"].username
        assert attempted.wait(2.0)
        assert token_usage.drain(3.0)
        assert len(calls) == 1
        # The worker survived the failure and the throttle still suppresses storms.
        assert client.get("/api/v1/auth/me", headers=headers).status_code == 200
        assert token_usage.drain(3.0)
        assert len(calls) == 1
    finally:
        token_usage.reset_for_tests()


def test_actual_usage_writer_persists_fresh_session_and_ip(client, users, admin_headers, db_session, monkeypatch):
    token_usage.reset_for_tests()
    monkeypatch.setattr(token_usage, "usage_interval", lambda: 60.0)
    created = _make_token(client, admin_headers)
    response = client.get(
        "/api/v1/auth/me",
        headers={"Authorization": "Bearer " + created["token"], "X-Forwarded-For": "198.51.100.44"},
    )
    assert response.status_code == 200
    assert token_usage.drain(3.0)
    from app.models.auth import ApiToken

    db_session.expire_all()
    row = db_session.get(ApiToken, created["id"])
    assert row.last_used_at is not None
    assert row.last_used_ip
    token_usage.reset_for_tests()


def test_usage_interval_defaults_and_clamps(monkeypatch):
    monkeypatch.delenv("NDR_API_TOKEN_USAGE_INTERVAL", raising=False)
    assert token_usage.usage_interval() == 60.0
    monkeypatch.setenv("NDR_API_TOKEN_USAGE_INTERVAL", "not-a-number")
    assert token_usage.usage_interval() == 60.0
    monkeypatch.setenv("NDR_API_TOKEN_USAGE_INTERVAL", "0")
    assert token_usage.usage_interval() == 1.0
    monkeypatch.setenv("NDR_API_TOKEN_USAGE_INTERVAL", "99999")
    assert token_usage.usage_interval() == 3600.0
