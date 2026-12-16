"""Health/readiness/version/OpenAPI surface tests (core platform)."""
from __future__ import annotations

import pytest


def test_health_ok(client):
    r = client.get("/api/v1/health")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok"
    assert body["version"]
    assert isinstance(body["uptime_seconds"], (int, float))
    comps = body["components"]
    for name in ("database", "scheduler", "event_bus", "capture", "websocket"):
        assert name in comps, name
    assert comps["database"]["status"] == "ok"
    assert comps["scheduler"]["status"] == "running"
    assert comps["event_bus"]["status"] == "ok"
    assert r.headers.get("X-Request-ID")
    assert r.headers.get("X-Content-Type-Options") == "nosniff"
    assert r.headers.get("Referrer-Policy") == "no-referrer"


@pytest.mark.parametrize("path", ["/health", "/api/v1/health"])
def test_health_aliases(client, path):
    r = client.get(path)
    assert r.status_code == 200
    assert r.json()["status"] == "ok"


@pytest.mark.parametrize("path", ["/ready", "/api/v1/ready"])
def test_ready(client, path):
    r = client.get(path)
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ready"
    assert body["version"]


def test_version_endpoints(client):
    r = client.get("/api/v1/version")
    assert r.status_code == 200
    body = r.json()
    assert body["name"] == "Sulan NDR"
    assert body["api_version"] == "v1"
    assert body["version"]
    assert "python_version" in body and "build" in body and "git_commit" in body
    r2 = client.get("/api/v1/system/version")
    assert r2.status_code == 200
    assert r2.json()["version"] == body["version"]
    assert r2.json()["api_version"] == "v1"


def test_docs_and_openapi(client):
    docs = client.get("/docs")
    assert docs.status_code == 200
    assert "text/html" in docs.headers["content-type"]

    r = client.get("/api/v1/openapi.json")
    assert r.status_code == 200
    spec = r.json()
    assert spec["openapi"].startswith("3.")
    assert spec["info"]["title"]
    paths = spec["paths"]
    for expected in (
        "/api/v1/health",
        "/api/v1/ready",
        "/api/v1/version",
        "/api/v1/auth/login",
        "/api/v1/auth/refresh",
        "/api/v1/auth/change-password",
        "/api/v1/users",
        "/api/v1/api-tokens",
        "/api/v1/audit-logs",
        "/api/v1/system/settings",
        "/api/v1/system/version",
    ):
        assert expected in paths, expected
    assert "post" in paths["/api/v1/auth/login"]


def test_request_id_propagation(client):
    r = client.get("/api/v1/health", headers={"X-Request-ID": "my-trace-001"})
    assert r.status_code == 200
    assert r.headers["X-Request-ID"] == "my-trace-001"
    # Unsafe characters are replaced by a generated id.
    r2 = client.get("/api/v1/health", headers={"X-Request-ID": "bad id <script>"})
    assert r2.headers["X-Request-ID"] != "bad id <script>"
    assert r2.headers["X-Request-ID"].startswith("req_")


def test_error_envelope_carries_request_id(client):
    r = client.get("/api/v1/health", headers={"X-Request-ID": "trace-404"})
    assert r.status_code == 200
    missing = client.get("/api/v1/definitely-not-a-route", headers={"X-Request-ID": "trace-404"})
    assert missing.status_code == 404
    err = missing.json()["error"]
    assert err["code"] == "NOT_FOUND"
    assert err["request_id"] == "trace-404"


def test_unknown_api_paths_404(client):
    # Unknown API paths always return the standard JSON 404 envelope, whether
    # or not a built frontend SPA is being served.
    r = client.get("/api/v1/nope/nope")
    assert r.status_code == 404
    assert r.json()["error"]["code"] == "NOT_FOUND"
    r2 = client.post("/api/v1/nope", json={})
    assert r2.status_code == 404
    assert r2.json()["error"]["code"] == "NOT_FOUND"
    assert r2.json()["error"]["code"] != "SPA"

    # Non-API paths are never caught by the API fallback. Depending on whether
    # frontend/dist has been built, they either hit the SPA fallback (200 HTML)
    # or stay a plain 404. Both production behaviours are asserted in the
    # dedicated tests below using an isolated REPO_ROOT; here we only require
    # the response to match the currently mounted mode.
    r3 = client.get("/definitely-not-a-page")
    if getattr(client.app.state, "frontend_mounted", False):
        assert r3.status_code == 200
        assert r3.headers["content-type"].startswith("text/html")
    else:
        assert r3.status_code == 404


def _fresh_app_with_dist(monkeypatch, tmp_path, *, with_dist: bool):
    """Create an app whose REPO_ROOT points at an isolated temp directory."""
    import app.main as main_module
    from fastapi.testclient import TestClient

    if with_dist:
        dist = tmp_path / "frontend" / "dist"
        (dist / "assets").mkdir(parents=True)
        (dist / "index.html").write_text(
            '<!doctype html><html><body><div id="root">Sulan SPA</div></body></html>',
            encoding="utf-8",
        )
        (dist / "assets" / "app.js").write_text("console.log('spa');", encoding="utf-8")
    monkeypatch.setattr(main_module, "REPO_ROOT", tmp_path)
    fresh = main_module.create_app()
    return fresh, TestClient(fresh)


def test_non_api_path_without_dist_is_404(monkeypatch, tmp_path):
    fresh, c = _fresh_app_with_dist(monkeypatch, tmp_path, with_dist=False)
    assert fresh.state.frontend_mounted is False
    with c:
        r = c.get("/definitely-not-a-page")
        assert r.status_code == 404
        assert r.headers["content-type"].startswith("application/json")
        # API 404 semantics are unchanged.
        r2 = c.get("/api/v1/nope/nope")
        assert r2.status_code == 404
        assert r2.json()["error"]["code"] == "NOT_FOUND"


def test_non_api_path_with_dist_serves_spa_entry(monkeypatch, tmp_path):
    fresh, c = _fresh_app_with_dist(monkeypatch, tmp_path, with_dist=True)
    assert fresh.state.frontend_mounted is True
    with c:
        # Unknown non-API GET is served by the SPA fallback (history routing).
        r = c.get("/definitely-not-a-page")
        assert r.status_code == 200
        assert r.headers["content-type"].startswith("text/html")
        assert "Sulan SPA" in r.text
        # Nested client-side routes resolve to the SPA entry as well.
        r_nested = c.get("/events/123")
        assert r_nested.status_code == 200
        assert r_nested.headers["content-type"].startswith("text/html")
        assert "Sulan SPA" in r_nested.text
        # Real files under dist are served directly.
        r_asset = c.get("/assets/app.js")
        assert r_asset.status_code == 200
        assert "javascript" in r_asset.headers["content-type"]
        assert "console.log" in r_asset.text
        # Unknown /api/* paths still return JSON 404 NOT_FOUND (not the SPA).
        r_api = c.get("/api/v1/nope/nope")
        assert r_api.status_code == 404
        assert r_api.headers["content-type"].startswith("application/json")
        assert r_api.json()["error"]["code"] == "NOT_FOUND"
        r_post = c.post("/api/v1/nope", json={})
        assert r_post.status_code == 404
        assert r_post.json()["error"]["code"] == "NOT_FOUND"


def test_validation_error_shape(client):
    r = client.post("/api/v1/auth/login", json={"username": ""})
    assert r.status_code == 422
    err = r.json()["error"]
    assert err["code"] == "VALIDATION_ERROR"
    assert isinstance(err["details"], list) and err["details"]
    assert "request_id" in err
