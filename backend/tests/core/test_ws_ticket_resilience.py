"""t19/t31: ws tickets stay usable while the database is write-locked, audit is bounded."""
from __future__ import annotations

import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta

import pytest
from sqlalchemy import func, select

from app.core import ws_tickets
from app.core.db import SessionLocal, engine
from app.core.time import utcnow
from app.domains.auth import service as auth_service
from app.models.auth import AuditLog, User, WsTicket
from tests.conftest import pg_connection, recv_json


@pytest.fixture(autouse=True)
def _clean_ticket_store():
    ws_tickets.reset_ticket_store()
    yield
    ws_tickets.reset_ticket_store()


def _issue(**overrides):
    kwargs = dict(
        user_id=7,
        auth_kind="jwt",
        role="viewer",
        scopes=["alerts"],
        api_token_id=None,
        token_version=0,
        access_exp=utcnow() + timedelta(minutes=5),
    )
    kwargs.update(overrides)
    return ws_tickets.issue_ticket(**kwargs)


def _auth_headers(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _audit_count() -> int:
    with SessionLocal() as db:
        return int(
            db.scalar(
                select(func.count()).select_from(AuditLog).where(
                    AuditLog.action == "auth.ws_ticket"
                )
            )
            or 0,
        )


def test_ticket_store_single_use_returns_copy_and_rejects_bad_input():
    plain, expires_at = _issue(scopes=["alerts", "logs"], api_token_id=42, token_version=3)
    assert plain.startswith("wst_")
    assert expires_at.tzinfo is not None
    payload = ws_tickets.consume_ticket(plain)
    assert payload is not None
    assert payload["user_id"] == 7
    assert payload["scopes"] == ["alerts", "logs"]
    assert payload["api_token_id"] == 42
    assert payload["token_version"] == 3
    # Returned scopes are a copy: mutating them cannot alter stored state (and
    # the ticket is already gone anyway).
    payload["scopes"].append("admin")
    assert ws_tickets.consume_ticket(plain) is None
    for bad in (None, "", "not-a-ticket", "x" * 257, plain + "tamper"):
        assert ws_tickets.consume_ticket(bad) is None
    status = ws_tickets.ticket_store_status()
    assert status["backend"] == "memory"
    assert status["outstanding"] == 0
    assert status["issued"] == 1 and status["consumed"] == 1


def test_ticket_store_ttl_expires_and_counts():
    plain, _ = _issue(ttl_seconds=0.05)
    time.sleep(0.09)
    assert ws_tickets.consume_ticket(plain) is None
    status = ws_tickets.ticket_store_status()
    assert status["outstanding"] == 0
    assert status["expired"] == 1 and status["consumed"] == 0


def test_ticket_store_bounds_and_env_validation(monkeypatch):
    monkeypatch.setenv("NDR_WS_TICKET_MAX_ENTRIES", "2")
    first, _ = _issue()
    second, _ = _issue()
    third, _ = _issue()
    status = ws_tickets.ticket_store_status()
    assert status["max_entries"] == 2
    assert status["outstanding"] == 2
    assert status["issued"] == 3 and status["evicted"] == 1
    assert ws_tickets.consume_ticket(first) is None
    assert ws_tickets.consume_ticket(second) is not None
    assert ws_tickets.consume_ticket(third) is not None
    monkeypatch.setenv("NDR_WS_TICKET_MAX_ENTRIES", "not-a-number")
    assert ws_tickets.max_entries() == ws_tickets.DEFAULT_MAX_ENTRIES
    monkeypatch.setenv("NDR_WS_TICKET_MAX_ENTRIES", "0")
    assert ws_tickets.max_entries() == 1
    monkeypatch.setenv("NDR_WS_TICKET_MAX_ENTRIES", "9999999")
    assert ws_tickets.max_entries() == ws_tickets.MAX_ENTRIES_LIMIT


def test_ticket_store_concurrent_consume_has_one_winner():
    plain, _ = _issue()
    barrier = threading.Barrier(8)

    def worker():
        barrier.wait(timeout=5)
        return ws_tickets.consume_ticket(plain)

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(lambda _i: worker(), range(8)))
    assert sum(item is not None for item in results) == 1
    assert ws_tickets.ticket_store_status()["consumed"] == 1


def test_ticket_store_rejects_nonpositive_ttl():
    with pytest.raises(ValueError):
        _issue(ttl_seconds=0)


def test_ws_ticket_issue_persists_audit_without_db_ticket(client, viewer_token):
    r = client.post("/api/v1/auth/ws-ticket", headers=_auth_headers(viewer_token))
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["token_type"] == "ws-ticket" and body["expires_in_seconds"] == 30
    assert body["ticket"].startswith("wst_")
    with SessionLocal() as db:
        audits = db.scalars(
            select(AuditLog).where(AuditLog.action == "auth.ws_ticket")
        ).all()
        assert len(audits) == 1
        assert audits[0].status_code == 201
        assert body["ticket"] not in str(audits[0].detail)
        assert db.scalar(select(func.count()).select_from(WsTicket)) == 0
    status = ws_tickets.ticket_store_status()
    assert status["issued"] == 1 and status["outstanding"] == 1
    health = client.get("/api/v1/health")
    assert health.status_code == 200
    server = health.json()["components"]["websocket"]["server"]
    assert server["ticket_store"]["backend"] == "memory"
    assert server["ticket_store"]["outstanding"] >= 1


def test_ticket_audit_uses_transaction_local_lock_timeout(client, users, monkeypatch):
    seen = {}
    original_audit = auth_service._audit

    def failing_audit(db, request, *args, **kwargs):
        seen["during"] = db.connection().exec_driver_sql("SHOW lock_timeout").scalar()
        raise RuntimeError("simulated audit failure")

    monkeypatch.setattr(auth_service, "_audit", failing_audit)
    with SessionLocal() as db:
        user = db.get(User, users["viewer"].id)
        assert user is not None
        initial = db.connection().exec_driver_sql("SHOW lock_timeout").scalar()
        plain, _ = auth_service.create_ws_ticket(
            db, user=user, auth_kind="jwt", role="viewer", scopes=["*"],
            api_token_id=None, token_version=0, access_exp=None, request=None,
        )
        assert plain.startswith("wst_")
        # The audit INSERT runs with a bounded lock wait inside its transaction.
        assert seen["during"] == f"{auth_service._WS_TICKET_AUDIT_BUSY_TIMEOUT_MS}ms"
        db.rollback()
        # SET LOCAL must not leak into the pooled connection.
        restored = db.connection().exec_driver_sql("SHOW lock_timeout").scalar()
        assert restored == initial
        db.rollback()
    monkeypatch.setattr(auth_service, "_audit", original_audit)


def test_ticket_issue_and_ws_handshake_survive_database_lock(client, viewer_token):
    headers = _auth_headers(viewer_token)
    first = client.post("/api/v1/auth/ws-ticket", headers=headers)
    assert first.status_code == 201, first.text
    baseline_audits = _audit_count()
    assert baseline_audits >= 1
    # A separate connection blocks every write to audit_logs.  The request path
    # itself only reads users, so ticket issuance must still answer quickly.
    holder = pg_connection(str(engine.url))
    try:
        holder.execute("LOCK TABLE audit_logs IN ACCESS EXCLUSIVE MODE")
        started = time.perf_counter()
        locked = client.post("/api/v1/auth/ws-ticket", headers=headers)
        elapsed = time.perf_counter() - started
        assert locked.status_code == 201, locked.text
        # The old code waited for the 30s busy timeout and returned 500.
        assert elapsed < 8.0, f"ws-ticket waited {elapsed:.2f}s behind a write lock"
        ticket = locked.json()["ticket"]
        with client.websocket_connect(f"/api/v1/ws?ticket={ticket}") as ws:
            ws.send_json({"action": "ping"})
            assert recv_json(ws, timeout=8.0)["type"] == "pong"
    finally:
        holder.rollback()
        holder.close()
    # The bounded audit attempt gave up, so the ticket was issued without one.
    assert _audit_count() == baseline_audits
    after = client.post("/api/v1/auth/ws-ticket", headers=headers)
    assert after.status_code == 201, after.text
    assert _audit_count() == baseline_audits + 1
