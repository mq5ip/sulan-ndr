"""Authentication flows: bootstrap admin, login, lockout, refresh rotation, logout."""
from __future__ import annotations

from datetime import timedelta

from sqlalchemy import select

from app.core.db import SessionLocal
from app.core.time import utcnow
from app.domains.auth import captcha as captcha_module
from app.models.auth import AuditLog, RefreshToken, User
from tests.conftest import (
    DEFAULT_ADMIN_PASSWORD,
    DEFAULT_ADMIN_USERNAME,
    TEST_PASSWORD,
    login,
)


def test_default_admin_first_login_flow(client):
    r = login(client, DEFAULT_ADMIN_USERNAME, DEFAULT_ADMIN_PASSWORD)
    assert r.status_code == 200, r.text
    data = r.json()
    assert data["token_type"] == "bearer"
    assert data["must_change_password"] is True
    assert data["user"]["username"] == "admin"
    assert data["user"]["role"] == "admin"
    assert data["user"]["must_change_password"] is True
    assert data["expires_in"] > 0
    assert data["refresh_expires_in"] > 0
    assert data["user"]["created_at"].endswith("Z")
    assert data["access_token"] != data["refresh_token"]

    token = data["access_token"]
    refresh = data["refresh_token"]
    headers = {"Authorization": f"Bearer {token}"}

    me = client.get("/api/v1/auth/me", headers=headers)
    assert me.status_code == 200
    assert me.json()["username"] == "admin"
    assert "password_hash" not in me.json()

    # Everything except the allow-list is blocked until the password is changed.
    for method, path in (
        ("get", "/api/v1/users"),
        ("get", "/api/v1/system/settings"),
        ("get", "/api/v1/audit-logs"),
    ):
        rr = getattr(client, method)(path, headers=headers)
        assert rr.status_code == 403, path
        assert rr.json()["error"]["code"] == "FORBIDDEN"
        assert rr.json()["error"]["details"]["reason"] == "password_change_required"

    # Wrong current password -> 400
    rr = client.post(
        "/api/v1/auth/change-password",
        headers=headers,
        json={"current_password": "not-the-password", "new_password": "NewAdmin@2026"},
    )
    assert rr.status_code == 400
    assert rr.json()["error"]["details"]["reason"] == "invalid_current_password"

    # Weak new password -> 422
    rr = client.post(
        "/api/v1/auth/change-password",
        headers=headers,
        json={"current_password": DEFAULT_ADMIN_PASSWORD, "new_password": "123"},
    )
    assert rr.status_code == 422
    assert rr.json()["error"]["code"] == "VALIDATION_ERROR"

    # Reusing the same password -> 422
    rr = client.post(
        "/api/v1/auth/change-password",
        headers=headers,
        json={"current_password": DEFAULT_ADMIN_PASSWORD, "new_password": DEFAULT_ADMIN_PASSWORD},
    )
    assert rr.status_code == 422

    # Success
    rr = client.post(
        "/api/v1/auth/change-password",
        headers=headers,
        json={"current_password": DEFAULT_ADMIN_PASSWORD, "new_password": "NewAdmin@2026"},
    )
    assert rr.status_code == 200, rr.text
    assert rr.json() == {"ok": True}

    # Old refresh token is revoked after the password change.
    rr = client.post("/api/v1/auth/refresh", json={"refresh_token": refresh})
    assert rr.status_code == 401

    # Login with the new password: flag cleared and normal endpoints work.
    r2 = login(client, "admin", "NewAdmin@2026")
    assert r2.status_code == 200
    data2 = r2.json()
    assert data2["must_change_password"] is False
    headers2 = {"Authorization": f"Bearer {data2['access_token']}"}
    assert client.get("/api/v1/users", headers=headers2).status_code == 200

    # Old password no longer works.
    assert login(client, "admin", DEFAULT_ADMIN_PASSWORD).status_code == 401



def _captcha_payload(client, answer="ABCDE"):
    r = client.get("/api/v1/auth/captcha")
    assert r.status_code == 200, r.text
    return {"captcha_id": r.json()["captcha_id"], "captcha_code": answer}


def _login_with_captcha(client, username, password, answer="ABCDE"):
    return client.post(
        "/api/v1/auth/login",
        json={"username": username, "password": password, **_captcha_payload(client, answer)},
    )


def test_login_invalid_credentials_and_lockout(client, users, monkeypatch):
    monkeypatch.setattr(captcha_module, "generate_captcha_answer", lambda length=5: "ABCDE")
    username = users["analyst"].username
    for attempt in range(3):
        r = login(client, username, "WrongPassword!1")
        assert r.status_code == 401, attempt
        assert r.json()["error"]["code"] == "UNAUTHENTICATED"
        details = r.json()["error"]["details"]
        assert details["reason"] == "invalid_credentials"
        assert ("captcha_required" in details) == (attempt == 2)

    # After 3 failures the captcha is mandatory; the 5th failure locks the account
    # (security.login.max_failures default 5). T30 F-07: the response stays generic —
    # it must not reveal lock state or locked_until.
    r = None
    for _ in range(2):
        r = _login_with_captcha(client, username, "WrongPassword!1")
        assert r.status_code == 401
        assert r.json()["error"]["code"] == "UNAUTHENTICATED"
    details = r.json()["error"]["details"]
    assert details["reason"] == "invalid_credentials"
    assert details["captcha_required"] is True
    assert "locked_until" not in details and "locked" not in details

    # Correct password is rejected while locked, with the same generic error.
    r = _login_with_captcha(client, username, TEST_PASSWORD)
    assert r.status_code == 401
    assert r.json()["error"]["details"]["reason"] == "invalid_credentials"
    assert "locked_until" not in r.json()["error"]["details"]

    db = SessionLocal()
    try:
        row = db.scalar(select(User).where(User.id == users["analyst"].id))
        assert row.failed_login_count == 5
        assert row.locked_until is not None
        row.locked_until = utcnow() - timedelta(seconds=5)
        db.commit()
    finally:
        db.close()

    # After the lock expires a correct login succeeds and resets the counters.
    r = _login_with_captcha(client, username, TEST_PASSWORD)
    assert r.status_code == 200
    db = SessionLocal()
    try:
        row = db.scalar(select(User).where(User.id == users["analyst"].id))
        assert row.failed_login_count == 0
        assert row.locked_until is None
    finally:
        db.close()


def test_unknown_user_login_is_generic_401(client):
    r = login(client, "ghost-user", "Whatever@123")
    assert r.status_code == 401
    assert r.json()["error"]["details"]["reason"] == "invalid_credentials"


def test_login_rate_limit(client):
    last = None
    for i in range(11):
        last = login(client, "rate-limited-user", "Bad@12345")
        if last.status_code == 429:
            break
    assert last is not None and last.status_code == 429
    assert last.json()["error"]["code"] == "RATE_LIMITED"
    assert "Retry-After" in last.headers


def test_refresh_rotation_and_replay_detection(client, users):
    r = login(client, users["analyst"].username, TEST_PASSWORD)
    assert r.status_code == 200
    tokens1 = r.json()

    r2 = client.post("/api/v1/auth/refresh", json={"refresh_token": tokens1["refresh_token"]})
    assert r2.status_code == 200, r2.text
    tokens2 = r2.json()
    assert tokens2["refresh_token"] != tokens1["refresh_token"]
    assert tokens2["access_token"] != tokens1["access_token"]
    assert tokens2["user"]["username"] == users["analyst"].username

    # New access token works.
    rr = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {tokens2['access_token']}"})
    assert rr.status_code == 200

    # Replaying the rotated refresh token is detected -> 401 and all refresh tokens revoked.
    rr = client.post("/api/v1/auth/refresh", json={"refresh_token": tokens1["refresh_token"]})
    assert rr.status_code == 401
    assert rr.json()["error"]["details"]["reason"] == "token_replayed"

    rr = client.post("/api/v1/auth/refresh", json={"refresh_token": tokens2["refresh_token"]})
    assert rr.status_code == 401

    # A fresh login works again.
    r3 = login(client, users["analyst"].username, TEST_PASSWORD)
    assert r3.status_code == 200


def test_refresh_rejects_access_token_and_garbage(client, users):
    r = login(client, users["viewer"].username, TEST_PASSWORD)
    tokens = r.json()
    rr = client.post("/api/v1/auth/refresh", json={"refresh_token": tokens["access_token"]})
    assert rr.status_code == 401
    rr = client.post("/api/v1/auth/refresh", json={"refresh_token": "garbage-token-value"})
    assert rr.status_code == 401


def test_logout_revokes_refresh_token(client, users):
    r = login(client, users["viewer"].username, TEST_PASSWORD)
    tokens = r.json()
    headers = {"Authorization": f"Bearer {tokens['access_token']}"}
    out = client.post("/api/v1/auth/logout", headers=headers, json={"refresh_token": tokens["refresh_token"]})
    assert out.status_code == 204
    assert out.content == b""
    rr = client.post("/api/v1/auth/refresh", json={"refresh_token": tokens["refresh_token"]})
    assert rr.status_code == 401
    # T30 F-06: the already-issued access token is revoked as well (token_version bump).
    me = client.get("/api/v1/auth/me", headers=headers)
    assert me.status_code == 401
    assert me.json()["error"]["code"] == "UNAUTHENTICATED"

    # Logout without a body also revokes the remaining refresh tokens.
    r2 = login(client, users["viewer"].username, TEST_PASSWORD)
    tokens2 = r2.json()
    out2 = client.post("/api/v1/auth/logout", headers={"Authorization": f"Bearer {tokens2['access_token']}"})
    assert out2.status_code == 204
    rr = client.post("/api/v1/auth/refresh", json={"refresh_token": tokens2["refresh_token"]})
    assert rr.status_code == 401


def test_missing_and_invalid_credentials(client):
    r = client.get("/api/v1/auth/me")
    assert r.status_code == 401
    assert r.json()["error"]["code"] == "UNAUTHENTICATED"
    assert r.json()["error"]["details"]["reason"] == "missing_credentials"
    assert "Bearer" in r.headers.get("WWW-Authenticate", "")

    r = client.get("/api/v1/auth/me", headers={"Authorization": "Bearer not-a-jwt"})
    assert r.status_code == 401
    assert r.json()["error"]["code"] == "UNAUTHENTICATED"

    r = client.get("/api/v1/auth/me", headers={"Authorization": "Basic dXNlcjpwYXNz"})
    assert r.status_code == 401


def test_inactive_user_cannot_login(client, users, admin_headers):
    target = users["viewer"]
    rr = client.patch(f"/api/v1/users/{target.id}", headers=admin_headers, json={"is_active": False})
    assert rr.status_code == 200
    assert rr.json()["is_active"] is False

    r = login(client, target.username, TEST_PASSWORD)
    assert r.status_code == 401
    assert r.json()["error"]["details"]["reason"] == "invalid_credentials"


def test_login_writes_audit(client, users):
    r = login(client, users["viewer"].username, "Wrong@12345")
    assert r.status_code == 401
    r = login(client, users["viewer"].username, TEST_PASSWORD)
    assert r.status_code == 200

    db = SessionLocal()
    try:
        rows = db.scalars(
            select(AuditLog).where(AuditLog.action == "auth.login").order_by(AuditLog.id)
        ).all()
        assert len(rows) == 2
        assert rows[0].outcome == "failure"
        assert rows[1].outcome == "success"
        assert rows[1].username == users["viewer"].username
        assert rows[1].request_id
        assert rows[1].status_code == 200
    finally:
        db.close()
