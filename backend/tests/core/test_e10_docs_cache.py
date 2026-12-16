"""E-10 production hardening: docs/OpenAPI off + static asset cache headers (T47)."""
from __future__ import annotations

import pytest


def _fresh_app(monkeypatch, tmp_path, *, docs_enabled: bool, with_dist: bool = True):
    """Build an app against an isolated REPO_ROOT with toggled docs settings."""
    import app.main as main_module
    from fastapi.testclient import TestClient

    if with_dist:
        dist = tmp_path / "frontend" / "dist"
        (dist / "assets").mkdir(parents=True, exist_ok=True)
        (dist / "index.html").write_text(
            "<!doctype html><html><body><div id=\"root\">E10 SPA entry</div></body></html>",
            encoding="utf-8",
        )
        (dist / "assets" / "app.js").write_text("console.log('e10');", encoding="utf-8")
    monkeypatch.setattr(main_module, "REPO_ROOT", tmp_path)
    monkeypatch.setattr(main_module.settings, "enable_docs", docs_enabled)
    fresh = main_module.create_app()
    return fresh, TestClient(fresh)


@pytest.mark.parametrize("with_dist", [True, False])
def test_prod_docs_and_openapi_are_404_json(monkeypatch, tmp_path, with_dist):
    fresh, c = _fresh_app(monkeypatch, tmp_path, docs_enabled=False, with_dist=with_dist)
    assert fresh.docs_url is None
    assert fresh.redoc_url is None
    assert fresh.openapi_url is None
    with c:
        for path in ("/docs", "/docs/", "/redoc", "/redoc/"):
            r = c.get(path)
            assert r.status_code == 404, path
            assert r.headers["content-type"].startswith("application/json"), path
            err = r.json()["error"]
            assert err["code"] == "NOT_FOUND", path
            assert err["request_id"], path
        r = c.get("/api/v1/openapi.json")
        assert r.status_code == 404
        assert r.headers["content-type"].startswith("application/json")
        assert r.json()["error"]["code"] == "NOT_FOUND"
        # The old FastAPI docs URLs never leak through the SPA fallback either.
        assert c.get("/docs").text.strip().startswith("{")
        # Unknown API paths keep JSON 404 + no-store.
        r = c.get("/api/v1/e10-unknown/path")
        assert r.status_code == 404
        assert r.json()["error"]["code"] == "NOT_FOUND"
        assert r.headers.get("Cache-Control") == "no-store"


def test_prod_spa_and_assets_cache_headers(monkeypatch, tmp_path):
    fresh, c = _fresh_app(monkeypatch, tmp_path, docs_enabled=False, with_dist=True)
    assert fresh.state.frontend_mounted is True
    immutable = "public, max-age=31536000, immutable"
    no_cache = "no-cache, must-revalidate"
    with c:
        # SPA entry: unknown client route and the root both serve index.html with no-cache.
        for path in ("/", "/alerts", "/deep/link?x=1"):
            r = c.get(path)
            assert r.status_code == 200, path
            assert r.headers["content-type"].startswith("text/html"), path
            assert "E10 SPA entry" in r.text, path
            assert r.headers.get("Cache-Control") == no_cache, path
            assert r.headers.get("Pragma") == "no-cache", path
            assert r.headers.get("Expires") == "0", path
        # Direct static file in dist also stays revalidated (no immutable caching).
        r = c.get("/index.html")
        assert r.status_code == 200
        assert r.headers["content-type"].startswith("text/html")
        assert r.headers.get("Cache-Control") == no_cache
        assert r.headers.get("Pragma") == "no-cache"
        # Hashed build assets are immutable.
        for path in ("/assets/app.js", "/assets/app.js?v=1"):
            r = c.get(path)
            assert r.status_code == 200, path
            assert "javascript" in r.headers["content-type"], path
            assert r.headers.get("Cache-Control") == immutable, path
            assert "e10" in r.text
        # Security headers still applied by middleware alongside caching.
        assert r.headers.get("X-Content-Type-Options") == "nosniff"
        assert r.headers.get("X-Frame-Options") == "DENY"


def test_prod_without_dist_keeps_404_for_non_api(monkeypatch, tmp_path):
    fresh, c = _fresh_app(monkeypatch, tmp_path, docs_enabled=False, with_dist=False)
    assert fresh.state.frontend_mounted is False
    with c:
        r = c.get("/alerts")
        assert r.status_code == 404
        assert r.headers["content-type"].startswith("application/json")
        assert r.json()["error"]["code"] == "NOT_FOUND"
        assert c.get("/docs").status_code == 404
        assert c.get("/docs").json()["error"]["code"] == "NOT_FOUND"


def test_dev_docs_enabled_still_serves_docs_and_cache_rules(monkeypatch, tmp_path):
    fresh, c = _fresh_app(monkeypatch, tmp_path, docs_enabled=True, with_dist=True)
    assert fresh.docs_url == "/docs"
    immutable = "public, max-age=31536000, immutable"
    no_cache = "no-cache, must-revalidate"
    with c:
        docs = c.get("/docs")
        assert docs.status_code == 200
        assert docs.headers["content-type"].startswith("text/html")
        redoc = c.get("/redoc")
        assert redoc.status_code == 200
        assert redoc.headers["content-type"].startswith("text/html")
        spec = c.get("/api/v1/openapi.json")
        assert spec.status_code == 200
        body = spec.json()
        assert body["openapi"].startswith("3.")
        assert "/api/v1/health" in body["paths"]
        assert "/api/v1/capture/tasks" in body["paths"]
        # E-10 cache policy is independent of docs availability.
        r = c.get("/alerts")
        assert r.status_code == 200 and "E10 SPA entry" in r.text
        assert r.headers.get("Cache-Control") == no_cache
        r = c.get("/assets/app.js")
        assert r.status_code == 200
        assert r.headers.get("Cache-Control") == immutable
        r = c.get("/api/v1/e10-unknown/path")
        assert r.status_code == 404
        assert r.json()["error"]["code"] == "NOT_FOUND"
        assert r.headers.get("Cache-Control") == "no-store"

