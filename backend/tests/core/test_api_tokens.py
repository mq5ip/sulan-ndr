"""API token lifecycle, scope enforcement and role capping."""
from __future__ import annotations

from tests.conftest import headers_for, login, TEST_PASSWORD, wait_until


def _create_token(client, headers, **body):
    r = client.post("/api/v1/api-tokens", headers=headers, json=body)
    assert r.status_code == 201, r.text
    return r.json()


def test_create_list_and_use_token(client, users, admin_headers):
    created = _create_token(
        client, admin_headers, name="soar-integration", scopes=["alerts:read", "users:write"], role="admin", expires_in_days=30
    )
    plain = created["token"]
    assert plain.startswith("tj_")
    assert created["token_prefix"] and created["token_prefix"] in plain
    assert created["role"] == "admin"
    assert created["scopes"] == ["alerts:read", "users:write"]
    assert created["is_active"] is True
    assert created["expires_at"].endswith("Z")
    assert created["username"] == users["admin"].username

    listed = client.get("/api/v1/api-tokens", headers=admin_headers)
    assert listed.status_code == 200
    body = listed.json()
    assert body["total"] == 1
    item = body["items"][0]
    assert item["id"] == created["id"]
    assert "token" not in item
    assert "token_hash" not in item
    assert plain not in listed.text

    # Bearer style
    r = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {plain}"})
    assert r.status_code == 200
    assert r.json()["username"] == users["admin"].username
    # X-API-Key style
    r = client.get("/api/v1/auth/me", headers={"X-API-Key": plain})
    assert r.status_code == 200

    # users:write implies users:read
    assert client.get("/api/v1/users", headers={"X-API-Key": plain}).status_code == 200
    # Creating a user is allowed (users:write + admin role).
    r = client.post(
        "/api/v1/users",
        headers={"X-API-Key": plain},
        json={"username": "token-made", "password": TEST_PASSWORD, "role": "viewer"},
    )
    assert r.status_code == 201, r.text
    # audit-logs is not covered by the granted scopes
    r = client.get("/api/v1/audit-logs", headers={"X-API-Key": plain})
    assert r.status_code == 403
    assert r.json()["error"]["details"]["reason"] == "insufficient_scope"

    # t21: last_used_at is persisted asynchronously (never on the request path).
    def _usage_persisted() -> bool:
        items = client.get("/api/v1/api-tokens", headers=admin_headers).json()["items"]
        return bool(items) and items[0]["last_used_at"] is not None

    assert wait_until(_usage_persisted, timeout=5.0)


def test_scope_restricts_write(client, users, admin_headers):
    created = _create_token(client, admin_headers, name="read-only-users", scopes=["users:read"], role="admin")
    plain = created["token"]
    assert client.get("/api/v1/users", headers={"X-API-Key": plain}).status_code == 200
    r = client.post(
        "/api/v1/users",
        headers={"X-API-Key": plain},
        json={"username": "nope", "password": TEST_PASSWORD, "role": "viewer"},
    )
    assert r.status_code == 403
    assert r.json()["error"]["code"] == "FORBIDDEN"


def test_role_capping_and_self_service(client, users, viewer_headers, analyst_headers, admin_headers):
    # Viewer can create a token for themselves with role viewer.
    created = _create_token(client, viewer_headers, name="my-viewer-token", scopes=["*"])
    plain = created["token"]
    assert created["role"] == "viewer"
    assert plain.startswith("tj_")
    r = client.get("/api/v1/users", headers={"X-API-Key": plain})
    assert r.status_code == 403

    # Viewer cannot create a token with a higher role or for someone else.
    r = client.post("/api/v1/api-tokens", headers=viewer_headers, json={"role": "admin", "scopes": ["*"]})
    assert r.status_code == 403
    assert r.json()["error"]["details"]["reason"] == "role_exceeds_creator"
    r = client.post(
        "/api/v1/api-tokens", headers=viewer_headers, json={"user_id": users["admin"].id, "scopes": ["*"]}
    )
    assert r.status_code == 403

    # Analyst token with analyst role cannot access admin-only endpoints even with "*".
    created = _create_token(client, analyst_headers, name="analyst-token", scopes=["*"])
    plain = created["token"]
    assert created["role"] == "analyst"
    assert client.get("/api/v1/users", headers={"X-API-Key": plain}).status_code == 403

    # Admin token created for self lists only its own tokens when non-admin asks.
    mine = client.get("/api/v1/api-tokens", headers=viewer_headers).json()
    assert all(t["user_id"] == users["viewer"].id for t in mine["items"])
    assert all("token" not in t for t in mine["items"])


def test_invalid_token_requests(client, admin_headers):
    r = client.post("/api/v1/api-tokens", headers=admin_headers, json={"scopes": ["users:admin"]})
    assert r.status_code == 422
    r = client.post("/api/v1/api-tokens", headers=admin_headers, json={"scopes": ["nonsense"]})
    assert r.status_code == 422
    r = client.post("/api/v1/api-tokens", headers=admin_headers, json={"scopes": []})
    assert r.status_code == 422
    r = client.post(
        "/api/v1/api-tokens",
        headers=admin_headers,
        json={"expires_in_days": 10, "expires_at": "2099-01-01T00:00:00Z"},
    )
    assert r.status_code == 422
    r = client.post("/api/v1/api-tokens", headers=admin_headers, json={"expires_in_days": 0})
    assert r.status_code == 422
    r = client.post("/api/v1/api-tokens", headers=admin_headers, json={"role": "root"})
    assert r.status_code == 422


def test_revoke_token(client, users, admin_headers, viewer_headers):
    created = _create_token(client, admin_headers, name="temp", scopes=["*"], role="admin")
    plain = created["token"]
    assert client.get("/api/v1/auth/me", headers={"X-API-Key": plain}).status_code == 200

    # A viewer cannot revoke someone else's token (404 to avoid leaking existence).
    r = client.delete(f"/api/v1/api-tokens/{created['id']}", headers=viewer_headers)
    assert r.status_code == 404

    r = client.delete(f"/api/v1/api-tokens/{created['id']}", headers=admin_headers)
    assert r.status_code == 204
    r = client.get("/api/v1/auth/me", headers={"X-API-Key": plain})
    assert r.status_code == 401
    assert r.json()["error"]["code"] == "UNAUTHENTICATED"

    items = client.get("/api/v1/api-tokens", headers=admin_headers).json()["items"]
    row = next(t for t in items if t["id"] == created["id"])
    assert row["is_active"] is False
    assert row["revoked_at"] is not None
    # Revoking again is idempotent.
    assert client.delete(f"/api/v1/api-tokens/{created['id']}", headers=admin_headers).status_code == 204

    # Non-admin can revoke their own token.
    own = _create_token(client, viewer_headers, scopes=["*"])
    assert client.delete(f"/api/v1/api-tokens/{own['id']}", headers=viewer_headers).status_code == 204
