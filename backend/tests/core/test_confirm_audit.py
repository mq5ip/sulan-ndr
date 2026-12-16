"""Regression tests for confirm token consumption under SQLite locking.

require_confirm_token must persist the single-use consumption and release the
SQLite write lock before writing the independent confirm.use audit record;
otherwise a second connection waits on the write lock until busy timeout.
"""
from __future__ import annotations

import time
from datetime import timedelta

from app.core.confirm import issue_confirm_token, require_confirm_token
from app.core.errors import AppError
from app.core.time import utcnow
from app.models.auth import User
from app.models.system import ConfirmationToken


def _make_token(db, user, action="network.apply", target="routes"):
    token, row = issue_confirm_token(db, user, action, target, purpose="regression")
    db.commit()
    return token, row


def _admin(db_session, users):
    return db_session.get(User, users["admin"].id)


def test_confirm_consumption_success_is_fast_and_audited(client, db_session, users, admin_headers):
    admin = _admin(db_session, users)
    token, row = _make_token(db_session, admin)
    token_id = row.id

    started = time.monotonic()
    consumed = require_confirm_token(db_session, token, "network.apply", "routes", user=admin)
    elapsed = time.monotonic() - started
    db_session.commit()

    assert elapsed < 5.0, f"token consumption stalled for {elapsed:.1f}s (SQLite lock deadlock?)"
    assert consumed.id == token_id
    assert consumed.used_at is not None

    db_session.expire_all()
    fresh = db_session.get(ConfirmationToken, token_id)
    assert fresh is not None and fresh.used_at is not None

    logs = client.get(
        "/api/v1/audit-logs",
        headers=admin_headers,
        params={"action": "confirm.use", "page_size": 50},
    )
    assert logs.status_code == 200, logs.text
    items = logs.json()["items"]
    assert any(
        it.get("outcome") == "success"
        and (it.get("detail") or {}).get("confirm_action") == "network.apply"
        and (it.get("detail") or {}).get("target") == "routes"
        for it in items
    ), items


def test_confirm_token_single_use_after_commit(client, db_session, users, admin_headers):
    admin = _admin(db_session, users)
    token, row = _make_token(db_session, admin, "service.restart", "ndr-api")
    token_id = row.id

    require_confirm_token(db_session, token, "service.restart", "ndr-api", user=admin)
    db_session.commit()

    started = time.monotonic()
    try:
        require_confirm_token(db_session, token, "service.restart", "ndr-api", user=admin)
        raise AssertionError("second consumption must fail")
    except AppError as exc:
        assert exc.status_code == 428
        assert exc.details["reason"] == "used"
    assert time.monotonic() - started < 5.0
    db_session.rollback()

    fresh = db_session.get(ConfirmationToken, token_id)
    assert fresh is not None and fresh.used_at is not None
    logs = client.get(
        "/api/v1/audit-logs",
        headers=admin_headers,
        params={"action": "confirm.use", "page_size": 50},
    ).json()
    assert any(
        it.get("outcome") == "denied" and (it.get("detail") or {}).get("reason") == "used" for it in logs["items"]
    )
    assert any(
        it.get("outcome") == "success" and (it.get("detail") or {}).get("confirm_action") == "service.restart"
        for it in logs["items"]
    )


def test_expired_token_rejected_and_audited(db_session, users):
    admin = _admin(db_session, users)
    token, row = _make_token(db_session, admin, "host.reboot", "host")
    row.expires_at = utcnow() - timedelta(seconds=5)
    db_session.commit()

    try:
        require_confirm_token(db_session, token, "host.reboot", "host", user=admin)
        raise AssertionError("expired token must fail")
    except AppError as exc:
        assert exc.status_code == 428
        assert exc.details["reason"] == "expired"
    db_session.rollback()
    db_session.expire_all()
    fresh = db_session.get(ConfirmationToken, row.id)
    assert fresh is not None and fresh.used_at is None

    token2, _ = _make_token(db_session, admin, "host.reboot", "host")
    started = time.monotonic()
    require_confirm_token(db_session, token2, "host.reboot", "host", user=admin)
    db_session.commit()
    assert time.monotonic() - started < 5.0


def test_confirm_mismatch_does_not_consume(db_session, users):
    admin = _admin(db_session, users)
    token, row = _make_token(db_session, admin, "network.apply", "eth0")
    try:
        require_confirm_token(db_session, token, "network.apply", "eth1", user=admin)
        raise AssertionError("mismatch must fail")
    except AppError as exc:
        assert exc.status_code == 422
        assert exc.details["reason"] == "mismatch"
    db_session.rollback()
    db_session.expire_all()
    fresh = db_session.get(ConfirmationToken, row.id)
    assert fresh is not None and fresh.used_at is None

    require_confirm_token(db_session, token, "network.apply", "eth0", user=admin)
    db_session.commit()
    db_session.expire_all()
    assert db_session.get(ConfirmationToken, row.id).used_at is not None
