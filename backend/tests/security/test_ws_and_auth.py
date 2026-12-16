import csv
import io
from types import SimpleNamespace

import pytest
from fastapi import WebSocketDisconnect
from fastapi.testclient import TestClient

from app.core.audit import client_ip
from app.core.deps import (
    UNMAPPED_SCOPE_RESOURCE,
    can_access_topic,
    required_scope_for_request,
    scope_allows,
)
from app.core.security import create_access_token, generate_api_token, hash_password
from app.domains.auth import captcha as captcha_module
from app.models.auth import ApiToken, User
from tests.conftest import TEST_PASSWORD, login, recv_json


def _req(peer, xff=None):
    headers = {"x-forwarded-for": xff} if xff is not None else {}
    return SimpleNamespace(client=SimpleNamespace(host=peer), headers=headers)


def test_xff_ignored_from_untrusted_peer():
    assert client_ip(_req("203.0.113.9", "1.2.3.4")) == "203.0.113.9"
    assert client_ip(_req("198.51.100.20", "127.0.0.1")) == "198.51.100.20"


def test_xff_trusted_proxy_walks_right_to_left():
    assert client_ip(_req("127.0.0.1", "1.1.1.1, 203.0.113.7, 127.0.0.1")) == "203.0.113.7"
    assert client_ip(_req("127.0.0.1", "203.0.113.7")) == "203.0.113.7"
    # malformed right-most entry stops trusting the chain
    assert client_ip(_req("127.0.0.1", "203.0.113.7, garbage")) == "127.0.0.1"
    assert client_ip(_req("127.0.0.1", None)) == "127.0.0.1"


def _login_with_captcha(client, username, password):
    cap = client.get("/api/v1/auth/captcha")
    assert cap.status_code == 200, cap.text
    return client.post(
        "/api/v1/auth/login",
        json={
            "username": username,
            "password": password,
            "captcha_id": cap.json()["captcha_id"],
            "captcha_code": "ABCDE",
        },
    )


def test_login_failures_do_not_leak_account_state(client, users, monkeypatch):
    monkeypatch.setattr(captcha_module, "generate_captcha_answer", lambda length=5: "ABCDE")
    username = users["viewer"].username
    for attempt in range(5):
        if attempt < 3:
            r = login(client, username, "WrongPassword!1")
        else:
            r = _login_with_captcha(client, username, "WrongPassword!1")
        assert r.status_code == 401
        assert r.json()["error"]["details"]["reason"] == "invalid_credentials"
    # Account is now locked; the response still includes only the generic fields,
    # including the captcha hint that the identical unknown-user failure returns.
    r_locked = _login_with_captcha(client, username, TEST_PASSWORD)
    assert r_locked.status_code == 401
    locked_details = r_locked.json()["error"]["details"]
    for _ in range(3):
        r_unknown_early = login(client, "no-such-user-9c1f", "WrongPassword!1")
        assert r_unknown_early.status_code == 401
    r_unknown = _login_with_captcha(client, "no-such-user-9c1f", "WrongPassword!1")
    assert r_unknown.status_code == 401
    assert r_unknown.json()["error"]["details"] == locked_details
    assert locked_details["reason"] == "invalid_credentials"
    assert locked_details["captcha_required"] is True


def _make_user(db, username, *, must_change, role="viewer"):
    user = User(
        username=username,
        password_hash=hash_password(TEST_PASSWORD),
        role=role,
        is_active=True,
        must_change_password=must_change,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


def test_password_change_required_user_cannot_obtain_ws_ticket_or_connect(client, db_session):
    user = _make_user(db_session, "pending-pw-user", must_change=True)
    token = create_access_token(user, expires_minutes=5)
    r = client.post("/api/v1/auth/ws-ticket", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 403
    assert r.json()["error"]["details"]["reason"] == "password_change_required"
    with pytest.raises(WebSocketDisconnect) as excinfo:
        with client.websocket_connect("/api/v1/ws", headers={"Authorization": f"Bearer {token}"}) as ws:
            ws.receive_json()
    assert excinfo.value.code == 4401


def test_api_token_cannot_bypass_password_change_gate(client, db_session):
    user = _make_user(db_session, "pending-pw-api", must_change=True)
    plain, prefix, thash = generate_api_token()
    row = ApiToken(
        name="pending-token",
        token_prefix=prefix,
        token_hash=thash,
        user_id=user.id,
        role=user.role,
        scopes=["*"],
        is_active=True,
    )
    db_session.add(row)
    db_session.commit()
    r = client.get("/api/v1/assets", headers={"X-API-Key": plain})
    assert r.status_code == 403
    assert r.json()["error"]["details"]["reason"] == "password_change_required"


def _ws_ticket(client, headers):
    r = client.post("/api/v1/auth/ws-ticket", headers=headers)
    assert r.status_code == 201, r.text
    return "/api/v1/ws?ticket=" + r.json()["ticket"]


def test_ws_topics_limited_by_api_token_scopes(client, admin_headers):
    r = client.post(
        "/api/v1/api-tokens",
        headers=admin_headers,
        json={"name": "ws-alerts-only", "scopes": ["alerts:read"], "role": "viewer"},
    )
    assert r.status_code == 201, r.text
    plain = r.json()["token"]
    url = _ws_ticket(client, {"X-API-Key": plain})
    with client.websocket_connect(url) as ws:
        ws.send_json({"action": "subscribe", "topics": ["alerts", "logs", "capture", "nope"]})
        err = recv_json(ws)
        assert err["type"] == "error" and err["code"] == "FORBIDDEN", err
        assert set(err["denied"]) == {"logs", "capture"}
        ack = recv_json(ws)
        assert ack["type"] == "subscribed"
        assert ack["topics"] == ["alerts"]
        ws.send_json({"action": "ping"})
        assert recv_json(ws)["type"] == "pong"


def test_unmapped_scope_sentinel_is_never_granted():
    assert scope_allows(["*"], UNMAPPED_SCOPE_RESOURCE, "read") is False
    assert scope_allows(["*"], UNMAPPED_SCOPE_RESOURCE, "write") is False
    assert scope_allows(["*"], "alerts", "read") is True
    assert required_scope_for_request("/api/v1/not-mapped/thing", "GET") == (
        frozenset({UNMAPPED_SCOPE_RESOURCE}), "read",
    )
    assert can_access_topic("admin", ["*"], "unknown-topic") is False
    assert can_access_topic("admin", ["*"], "alerts") is True
    assert can_access_topic("admin", ["alerts:read"], "logs") is False


def test_require_role_multi_role_is_explicit_any_of():
    from app.core.deps import require_role
    from app.core.errors import ForbiddenError

    dep = require_role("analyst", "viewer")
    admin = SimpleNamespace(role="admin", id=1, username="a")
    admin_req = SimpleNamespace(state=SimpleNamespace(role="admin"))
    with pytest.raises(ForbiddenError):
        dep(request=admin_req, user=admin)
    viewer = SimpleNamespace(role="viewer", id=2, username="v")
    viewer_req = SimpleNamespace(state=SimpleNamespace(role="viewer"))
    assert dep(request=viewer_req, user=viewer) is viewer
    # single role keeps the hierarchical threshold semantics
    single = require_role("analyst")
    assert single(request=admin_req, user=admin) is admin


def test_admin_only_endpoint_rejects_analyst(client, analyst_headers):
    r = client.post("/api/v1/system/confirmations", headers=analyst_headers, json={"action": "service.restart", "target": "ndr-api"})
    assert r.status_code == 403


def test_production_disables_docs_and_sets_security_headers(monkeypatch, client, tmp_path):
    import app.main as main

    monkeypatch.setattr(main.settings, "ndr_env", "production")
    monkeypatch.setattr(main.settings, "enable_docs", None)
    # Point REPO_ROOT at an empty directory so the SPA fallback is not mounted
    # and /docs, /redoc and the OpenAPI schema must be genuinely absent (404).
    monkeypatch.setattr(main, "REPO_ROOT", tmp_path)
    fresh = main.create_app()
    c = TestClient(fresh)
    for path in ("/docs", "/redoc", "/api/v1/openapi.json"):
        r = c.get(path)
        assert r.status_code == 404, (path, r.status_code)
    r = c.get("/api/v1/health")
    assert r.status_code == 200, r.text
    assert r.headers.get("x-content-type-options") == "nosniff"
    assert r.headers.get("x-frame-options") == "DENY"
    assert r.headers.get("referrer-policy") == "no-referrer"
    csp = r.headers.get("content-security-policy", "")
    assert "default-src 'self'" in csp
    assert "frame-ancestors 'none'" in csp
    assert r.headers.get("strict-transport-security") is None
    # HSTS is emitted for TLS-terminated requests (direct https or trusted proxy header)
    r_tls = c.get("/api/v1/health", headers={"X-Forwarded-Proto": "https"})
    assert r_tls.status_code == 200
    assert r_tls.headers.get("strict-transport-security")


def test_ioc_csv_export_neutralises_formula_cells(client, analyst_headers):
    r = client.post(
        "/api/v1/intel/iocs",
        headers=analyst_headers,
        json={
            "ioc_type": "domain",
            "value": "csv-formula.example",
            "description": "=cmd|' /C calc'!A0",
            "tags": ["@tag", "plain"],
            "threat_level": "suspicious",
        },
    )
    assert r.status_code == 201, r.text
    exp = client.get("/api/v1/intel/iocs/export", params={"format": "csv"}, headers=analyst_headers)
    assert exp.status_code == 200, exp.text
    assert exp.headers["content-type"].startswith("text/csv")
    assert "attachment" in exp.headers.get("content-disposition", "").lower()
    assert exp.headers.get("x-content-type-options") == "nosniff"
    rows = list(csv.DictReader(io.StringIO(exp.text)))
    row = next(x for x in rows if x.get("value") == "csv-formula.example")
    assert row["description"].startswith("'=")
    assert row["tags"].startswith("'@")
    for cell in row.values():
        if cell:
            assert cell[0] not in ("=", "+", "-", "@", "\t", "\r"), cell
