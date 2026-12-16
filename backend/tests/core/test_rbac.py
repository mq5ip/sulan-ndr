"""RBAC, user administration and role hierarchy tests."""
from __future__ import annotations

from datetime import timedelta

from sqlalchemy import select

from app.core.db import SessionLocal
from app.core.time import utcnow
from app.models.auth import User
from tests.conftest import TEST_PASSWORD, headers_for, login


def test_users_admin_only(client, users, admin_headers, analyst_headers, viewer_headers):
    for h in (viewer_headers, analyst_headers):
        assert client.get("/api/v1/users", headers=h).status_code == 403
        assert client.get("/api/v1/users", headers=h).json()["error"]["code"] == "FORBIDDEN"
        assert client.get("/api/v1/users/1", headers=h).status_code == 403
    r = client.get("/api/v1/users", headers=admin_headers)
    assert r.status_code == 200
    body = r.json()
    assert body["total"] == 4  # bootstrap admin + 3 seeded users
    assert set(body.keys()) >= {"items", "total", "page", "page_size", "pages"}
    names = {u["username"] for u in body["items"]}
    assert {"admin", "t_admin", "t_analyst", "t_viewer"} <= names
    assert all("password_hash" not in u for u in body["items"])
    assert all(u["created_at"].endswith("Z") for u in body["items"])


def test_users_pagination_and_filters(client, users, admin_headers):
    r = client.get("/api/v1/users?page=1&page_size=2", headers=admin_headers)
    assert r.status_code == 200
    body = r.json()
    assert body["page"] == 1 and body["page_size"] == 2
    assert body["total"] == 4
    assert body["pages"] == 2
    assert len(body["items"]) == 2

    r = client.get("/api/v1/users?page=2&page_size=2", headers=admin_headers)
    assert len(r.json()["items"]) == 2

    r = client.get("/api/v1/users?page_size=500", headers=admin_headers)
    assert r.status_code == 422

    r = client.get("/api/v1/users?role=analyst", headers=admin_headers)
    assert r.status_code == 200
    assert [u["username"] for u in r.json()["items"]] == ["t_analyst"]

    r = client.get("/api/v1/users?q=t_view", headers=admin_headers)
    assert [u["username"] for u in r.json()["items"]] == ["t_viewer"]

    r = client.get("/api/v1/users?is_active=false", headers=admin_headers)
    assert r.json()["total"] == 0


def test_user_create_validation(client, admin_headers):
    r = client.post(
        "/api/v1/users",
        headers=admin_headers,
        json={"username": "new.analyst", "password": TEST_PASSWORD, "role": "analyst"},
    )
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["username"] == "new.analyst"
    assert body["role"] == "analyst"
    assert body["must_change_password"] is True
    assert body["is_active"] is True

    # Duplicate username (case-insensitive) -> 409 with existing_id
    r = client.post(
        "/api/v1/users",
        headers=admin_headers,
        json={"username": "NEW.analyst", "password": TEST_PASSWORD, "role": "viewer"},
    )
    assert r.status_code == 409
    assert r.json()["error"]["code"] == "CONFLICT"
    assert r.json()["error"]["details"]["existing_id"] == body["id"]

    # Invalid role / weak password / invalid username -> 422
    r = client.post(
        "/api/v1/users",
        headers=admin_headers,
        json={"username": "someone", "password": TEST_PASSWORD, "role": "superuser"},
    )
    assert r.status_code == 422
    r = client.post(
        "/api/v1/users",
        headers=admin_headers,
        json={"username": "someone", "password": "123", "role": "viewer"},
    )
    assert r.status_code == 422
    r = client.post(
        "/api/v1/users",
        headers=admin_headers,
        json={"username": "bad name!", "password": TEST_PASSWORD, "role": "viewer"},
    )
    assert r.status_code == 422


def test_user_update_self_protection_and_last_admin(client, users, admin_headers):
    # Cannot change own role or deactivate self.
    r = client.patch(
        f"/api/v1/users/{users['admin'].id}", headers=admin_headers, json={"role": "viewer"}
    )
    assert r.status_code == 409
    assert r.json()["error"]["details"]["reason"] == "self_modification"

    r = client.patch(
        f"/api/v1/users/{users['admin'].id}", headers=admin_headers, json={"is_active": False}
    )
    assert r.status_code == 409
    assert r.json()["error"]["details"]["reason"] == "self_modification"

    r = client.delete(f"/api/v1/users/{users['admin'].id}", headers=admin_headers)
    assert r.status_code == 409
    assert r.json()["error"]["details"]["reason"] == "self_delete"

    # Promote the viewer to analyst and reset the password.
    r = client.patch(
        f"/api/v1/users/{users['viewer'].id}",
        headers=admin_headers,
        json={"role": "analyst", "password": "ResetPass@2026", "must_change_password": False},
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["role"] == "analyst"
    assert body["must_change_password"] is False
    assert login(client, users["viewer"].username, "ResetPass@2026").status_code == 200
    # Old password no longer valid.
    assert login(client, users["viewer"].username, TEST_PASSWORD).status_code == 401

    # Second admin can demote the first admin (not the last admin).
    r = client.post(
        "/api/v1/users",
        headers=admin_headers,
        json={"username": "admin2", "password": "Admin2@2026", "role": "admin", "must_change_password": False},
    )
    assert r.status_code == 201
    admin2_id = r.json()["id"]
    # admin2 logs in and demotes t_admin
    tok = login(client, "admin2", "Admin2@2026").json()["access_token"]
    h2 = {"Authorization": f"Bearer {tok}"}
    r = client.patch(f"/api/v1/users/{users['admin'].id}", headers=h2, json={"role": "viewer"})
    assert r.status_code == 200
    assert r.json()["role"] == "viewer"
    assert admin2_id > 0
    # h2 (active admin) still works
    assert client.get("/api/v1/users", headers=h2).status_code == 200
    # admin2 can now also change the first admin's role back.
    r = client.patch(f"/api/v1/users/{users['admin'].id}", headers=h2, json={"role": "admin"})
    assert r.status_code == 200 and r.json()["role"] == "admin"


def test_unlock_user(client, users, admin_headers, viewer_headers):
    target = users["viewer"]
    db = SessionLocal()
    try:
        row = db.scalar(select(User).where(User.id == target.id))
        row.failed_login_count = 5
        row.locked_until = utcnow() + timedelta(minutes=15)
        db.commit()
    finally:
        db.close()

    assert login(client, target.username, TEST_PASSWORD).status_code == 401
    r = client.post(f"/api/v1/users/{target.id}/unlock", headers=viewer_headers)
    assert r.status_code == 403
    r = client.post(f"/api/v1/users/{target.id}/unlock", headers=admin_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["failed_login_count"] == 0
    assert body["locked_until"] is None
    assert login(client, target.username, TEST_PASSWORD).status_code == 200


def test_delete_user_deactivates_and_revokes_tokens(client, users, admin_headers):
    target = users["viewer"]
    tok = login(client, target.username, TEST_PASSWORD).json()
    r = client.delete(f"/api/v1/users/{target.id}", headers=admin_headers)
    assert r.status_code == 204
    # Deactivated: refresh token revoked, login fails, token unusable.
    assert client.post("/api/v1/auth/refresh", json={"refresh_token": tok["refresh_token"]}).status_code == 401
    assert login(client, target.username, TEST_PASSWORD).status_code == 401
    assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {tok['access_token']}"}).status_code == 401
    r = client.get(f"/api/v1/users/{target.id}", headers=admin_headers)
    assert r.status_code == 200
    assert r.json()["is_active"] is False


def test_unknown_user_404(client, admin_headers):
    assert client.get("/api/v1/users/99999", headers=admin_headers).status_code == 404
    r = client.get("/api/v1/users/99999", headers=admin_headers)
    assert r.json()["error"]["code"] == "NOT_FOUND"
