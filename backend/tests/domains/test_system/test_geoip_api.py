"""API tests for GeoIP builtin/status/config/sources/upgrade/rollback (t34).

All network access is against a loopback mock HTTP server; tests never contact
the public Internet and set NDR_GEOIP_ALLOW_LOCAL=1 through conftest.
"""
from __future__ import annotations

import gzip
import hashlib
import json
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from sqlalchemy import select

from app.core.scheduler import scheduler
from app.domains.system import geoip_data
from app.models.auth import AuditLog

API = "/api/v1"
GEO = f"{API}/system/geoip"

V1_CSV = b"8.8.8.0,8.8.8.255,US\n1.1.1.0,1.1.1.255,AU\n"
V2_JSON = json.dumps(
    {
        "version": "json-2026-12",
        "records": [
            {"start_ip": "8.8.8.0", "end_ip": "8.8.8.255", "country_code": "US"},
            {"cidr": "1.1.1.0/24", "country": "AU"},
            {"cidr": "240.0.0.0/24", "country": "DE"},
        ],
    }
).encode("utf-8")
BAD_CSV = b"8.8.8.0,8.8.8.255,USA\n"


class _MockGeoServer:
    def __init__(self, routes: dict):
        self.routes = dict(routes)
        self.requests: list[str] = []
        self._lock = threading.Lock()
        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):  # noqa: D401 - silence test server
                pass

            def do_GET(self):  # noqa: N802 - stdlib naming
                path = urlsplit(self.path).path
                with outer._lock:
                    outer.requests.append(path)
                    spec = outer.routes.get(path)
                if spec is None:
                    body = b"not found"
                    self.send_response(404)
                    self.send_header("Content-Type", "text/plain")
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    try:
                        self.wfile.write(body)
                    except OSError:
                        pass
                    self.close_connection = True
                    return
                if callable(spec):
                    try:
                        spec(self)
                    except OSError:
                        pass
                    return
                status, headers, body = spec
                self.send_response(int(status))
                given = {str(k).lower() for k in (headers or {})}
                for key, value in (headers or {}).items():
                    self.send_header(key, value)
                if "content-length" not in given:
                    self.send_header("Content-Length", str(len(body)))
                if "connection" not in given:
                    self.send_header("Connection", "close")
                self.end_headers()
                try:
                    self.wfile.write(body)
                except OSError:
                    pass
                self.close_connection = True

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.thread = threading.Thread(
            target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        )

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.server.server_address[1]}"

    def url(self, path: str) -> str:
        return self.base_url + path

    def start(self):
        self.thread.start()
        return self

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)


@contextmanager
def mock_geo_server(routes: dict):
    server = _MockGeoServer(routes).start()
    try:
        yield server
    finally:
        server.close()


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _status(client, headers) -> dict:
    resp = client.get(f"{GEO}/status", headers=headers)
    assert resp.status_code == 200, resp.text
    return resp.json()


def _lookup(client, headers, ip: str) -> dict:
    resp = client.get(f"{GEO}/lookup", headers=headers, params={"ip": ip})
    assert resp.status_code == 200, resp.text
    return resp.json()


def _create_source(client, headers, **overrides):
    payload = {
        "name": "mock-source",
        "url": "https://geoip.example.test/data.csv",
        "format": "auto",
        "enabled": True,
    }
    payload.update(overrides)
    return client.post(f"{GEO}/sources", headers=headers, json=payload)


# ---------------------------------------------------------------------------
# Status / built-in lookup / permissions
# ---------------------------------------------------------------------------
def test_status_sources_lookup_and_permissions(client, viewer_headers, analyst_headers, admin_headers):
    assert client.get(f"{GEO}/status").status_code == 401
    assert client.get(f"{GEO}/sources").status_code == 401
    assert client.get(f"{GEO}/lookup", params={"ip": "8.8.8.8"}).status_code == 401

    for headers in (viewer_headers, analyst_headers):
        status = _status(client, headers)
        assert status["builtin"]["version"] == "2026-12"
        assert status["builtin"]["record_count"] == 711_225
        assert "DB-IP" in status["builtin"]["attribution"]
        assert "CC BY 4.0" in status["builtin"]["attribution"]
        current = status["current"]
        assert current["source"] == "builtin" and current["is_builtin"] is True
        assert current["version"] == "2026-12" and current["record_count"] == 711_225
        assert current["previous_available"] is False
        assert status["auto_update_enabled"] is False
        assert status["interval_minutes"] == 1440
        assert status["last_status"] is None and status["last_error"] is None
        assert len(status["sources"]) == 1
        assert status["sources"][0]["is_default"] is True

        listing = client.get(f"{GEO}/sources", headers=headers)
        assert listing.status_code == 200, listing.text
        body = listing.json()
        assert body["total"] == 1 and len(body["items"]) == 1
        assert body["items"][0]["id"] == 1

    us = _lookup(client, viewer_headers, "8.8.8.8")
    assert us["matched"] is True
    assert us["country_code"] == "US"
    assert us["country_name"] == "United States of America"
    assert us["cidr"] == "8.8.0.0/17"
    assert us["source"] == "builtin" and us["is_demo"] is False
    assert us["city"] is None and us["asn"] is None
    assert _lookup(client, viewer_headers, "1.1.1.1")["country_code"] == "AU"
    de6 = _lookup(client, viewer_headers, "2a00:1450:4001:80b::200e")
    assert de6["matched"] is True and de6["source"] == "builtin" and de6["country_code"] == "DE"
    missing = _lookup(client, viewer_headers, "240.0.0.1")
    assert missing["matched"] is False and missing["source"] is None and missing["cidr"] is None

    # Database manual records still win over the bundled dataset.
    resp = client.post(
        f"{API}/system/geoip/records",
        headers=admin_headers,
        json={"cidr": "8.8.8.0/24", "country_code": "CN", "country_name": "China"},
    )
    assert resp.status_code == 201, resp.text
    manual = _lookup(client, viewer_headers, "8.8.8.8")
    assert manual["matched"] is True
    assert manual["source"] == "manual" and manual["country_code"] == "CN"
    assert manual["cidr"] == "8.8.8.0/24" and manual["is_demo"] is False

    # Read endpoints are viewer+; all mutating endpoints are admin only.
    assert client.put(f"{GEO}/config", json={"auto_update_enabled": True}).status_code == 401
    assert _create_source(client, viewer_headers).status_code == 403
    assert _create_source(client, analyst_headers).status_code == 403
    for headers in (viewer_headers, analyst_headers):
        assert client.put(f"{GEO}/config", headers=headers, json={"auto_update_enabled": True}).status_code == 403
        assert client.patch(f"{GEO}/sources/1", headers=headers, json={"enabled": False}).status_code == 403
        assert client.delete(f"{GEO}/sources/1", headers=headers).status_code == 403
        assert client.post(f"{GEO}/sources/1/test", headers=headers).status_code == 403
        assert client.post(f"{GEO}/upgrade", headers=headers).status_code == 403
        assert client.post(f"{GEO}/rollback", headers=headers).status_code == 403
    assert client.post(f"{GEO}/upgrade").status_code == 401
    assert client.post(f"{GEO}/rollback").status_code == 401


# ---------------------------------------------------------------------------
# Config + scheduler
# ---------------------------------------------------------------------------
def test_config_update_validation_scheduler_and_audit(client, admin_headers, analyst_headers, viewer_headers, db_session):
    resp = client.put(
        f"{GEO}/config",
        headers=admin_headers,
        json={"auto_update_enabled": True, "interval_minutes": 30},
    )
    assert resp.status_code == 200, resp.text
    assert resp.json() == {"auto_update_enabled": True, "interval_minutes": 30}
    job = scheduler.get_job(geoip_data.SCHEDULER_JOB_NAME)
    assert job is not None
    assert job.func is geoip_data.auto_update_tick
    assert job.interval_seconds == 1800.0
    assert job.initial_delay == 1800.0
    status = _status(client, viewer_headers)
    assert status["auto_update_enabled"] is True and status["interval_minutes"] == 30

    resp = client.put(f"{GEO}/config", headers=admin_headers, json={"interval_minutes": 60})
    assert resp.status_code == 200, resp.text
    assert resp.json() == {"auto_update_enabled": True, "interval_minutes": 60}
    job = scheduler.get_job(geoip_data.SCHEDULER_JOB_NAME)
    assert job is not None and job.interval_seconds == 3600.0 and job.initial_delay == 3600.0

    resp = client.put(f"{GEO}/config", headers=admin_headers, json={"auto_update_enabled": False})
    assert resp.status_code == 200, resp.text
    assert resp.json() == {"auto_update_enabled": False, "interval_minutes": 60}
    assert scheduler.has_job(geoip_data.SCHEDULER_JOB_NAME) is False

    invalid_bodies = [
        {},
        {"interval_minutes": 4},
        {"interval_minutes": 10081},
        {"interval_minutes": "30"},
        {"interval_minutes": True},
        {"interval_minutes": 30.5},
        {"auto_update_enabled": "true"},
        {"auto_update_enabled": 1},
        {"auto_update_enabled": None},
        {"unknown": 1},
    ]
    for body in invalid_bodies:
        resp = client.put(f"{GEO}/config", headers=admin_headers, json=body)
        assert resp.status_code == 422, (body, resp.status_code, resp.text)
        assert resp.json()["error"]["code"] == "VALIDATION_ERROR"
    assert scheduler.has_job(geoip_data.SCHEDULER_JOB_NAME) is False
    assert _status(client, viewer_headers)["interval_minutes"] == 60

    # Boundary values are accepted and reflected in the job.
    for boundary in (5, 10080):
        resp = client.put(
            f"{GEO}/config",
            headers=admin_headers,
            json={"auto_update_enabled": True, "interval_minutes": boundary},
        )
        assert resp.status_code == 200, (boundary, resp.text)
        job = scheduler.get_job(geoip_data.SCHEDULER_JOB_NAME)
        assert job is not None and job.interval_seconds == boundary * 60.0
    assert client.put(
        f"{GEO}/config", headers=admin_headers, json={"auto_update_enabled": False}
    ).status_code == 200

    assert client.put(
        f"{GEO}/config", headers=analyst_headers, json={"auto_update_enabled": True}
    ).status_code == 403
    assert client.put(
        f"{GEO}/config", headers=viewer_headers, json={"auto_update_enabled": True}
    ).status_code == 403

    db_session.expire_all()
    rows = db_session.scalars(
        select(AuditLog)
        .where(AuditLog.action == "system.geoip.config.update")
        .order_by(AuditLog.id)
    ).all()
    assert len(rows) >= 5
    assert all(row.resource_type == "geoip_config" and row.outcome == "success" for row in rows)
    assert rows[0].detail["changes"] == {"auto_update_enabled": True, "interval_minutes": 30}
    assert rows[-1].detail["changes"]["auto_update_enabled"] is False


# ---------------------------------------------------------------------------
# Source CRUD
# ---------------------------------------------------------------------------
def test_sources_crud_validation_ssrf_and_audit(client, admin_headers, viewer_headers, analyst_headers, db_session):
    sha = ("AB" * 32)
    resp = _create_source(
        client,
        admin_headers,
        name="  Mock JSON  ",
        url=" https://geoip.example.test/geoip.json ",
        format="json",
        enabled=True,
        verify_tls=False,
        sha256=sha.upper(),
    )
    assert resp.status_code == 201, resp.text
    created = resp.json()
    source_id = created["id"]
    assert source_id >= 2
    assert created == {
        "id": source_id,
        "name": "Mock JSON",
        "url": "https://geoip.example.test/geoip.json",
        "format": "json",
        "enabled": True,
        "verify_tls": False,
        "sha256": "ab" * 32,
        "is_default": False,
    }

    listing = client.get(f"{GEO}/sources", headers=viewer_headers)
    assert listing.status_code == 200
    body = listing.json()
    assert body["total"] == 2
    assert [item["id"] for item in body["items"]] == [1, source_id]

    resp = client.patch(
        f"{GEO}/sources/{source_id}",
        headers=admin_headers,
        json={"name": "  Mock v2  ", "enabled": False, "sha256": "", "verify_tls": True, "format": "csv"},
    )
    assert resp.status_code == 200, resp.text
    updated = resp.json()
    assert updated["name"] == "Mock v2"
    assert updated["enabled"] is False
    assert updated["sha256"] is None
    assert updated["verify_tls"] is True
    assert updated["format"] == "csv"

    for change in (
        {"url": "http://169.254.169.254/latest/meta-data"},
        {"url": "http://100.100.100.200/latest"},
        {"url": "file:///etc/passwd"},
        {"url": "https://user:pass@geoip.example.test/x"},
        {"url": "geoip.example.test/x"},
        {"sha256": "xyz"},
        {"sha256": "a" * 63},
        {"format": "xml"},
        {"enabled": None},
        {"name": "   "},
        {"name": None},
        {"name": "x" * 129},
        {},
        {"unknown": 1},
    ):
        resp = client.patch(f"{GEO}/sources/{source_id}", headers=admin_headers, json=change)
        assert resp.status_code == 422, (change, resp.status_code, resp.text)
        assert resp.json()["error"]["code"] == "VALIDATION_ERROR"

    bad_payloads = [
        {"url": "https://geoip.example.test/x"},
        {"name": "x"},
        {"name": "   ", "url": "https://geoip.example.test/x"},
        {"name": "x" * 129, "url": "https://geoip.example.test/x"},
        {"name": "x", "url": "   "},
        {"name": "x", "url": "https://geoip.example.test/" + "a" * 2050},
        {"name": "x", "url": "https://geoip.example.test/x", "format": "xml"},
        {"name": "x", "url": "https://geoip.example.test/x", "enabled": "yes"},
        {"name": "x", "url": "https://geoip.example.test/x", "verify_tls": 1},
        {"name": "x", "url": "https://geoip.example.test/x", "sha256": "abc"},
        {"name": "x", "url": "http://169.254.169.254/x"},
        {"name": "x", "url": "ftp://geoip.example.test/x"},
        {"name": "x", "url": "https://geoip.example.test/x", "extra": 1},
    ]
    for payload in bad_payloads:
        resp = client.post(f"{GEO}/sources", headers=admin_headers, json=payload)
        assert resp.status_code == 422, (payload, resp.status_code, resp.text)
        assert resp.json()["error"]["code"] == "VALIDATION_ERROR"

    # Default source can be modified/disabled but never deleted.
    resp = client.patch(
        f"{GEO}/sources/1",
        headers=admin_headers,
        json={"enabled": False, "name": "DB-IP 自定义名"},
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["enabled"] is False and resp.json()["is_default"] is True
    resp = client.delete(f"{GEO}/sources/1", headers=admin_headers)
    assert resp.status_code == 409, resp.text
    err = resp.json()["error"]
    assert err["code"] == "CONFLICT" and err["details"]["reason"] == "default_source"
    listing = client.get(f"{GEO}/sources", headers=viewer_headers).json()
    assert listing["total"] == 2

    # Delete created source -> 204; repeat -> 404; unknown ids -> 404.
    resp = client.delete(f"{GEO}/sources/{source_id}", headers=admin_headers)
    assert resp.status_code == 204 and not resp.content
    assert client.delete(f"{GEO}/sources/{source_id}", headers=admin_headers).status_code == 404
    assert client.patch(f"{GEO}/sources/99999", headers=admin_headers, json={"name": "x"}).status_code == 404
    assert client.post(f"{GEO}/sources/99999/test", headers=admin_headers).status_code == 404
    assert client.get(f"{GEO}/sources", headers=viewer_headers).json()["total"] == 1

    assert _create_source(client, viewer_headers).status_code == 403
    assert _create_source(client, analyst_headers).status_code == 403

    db_session.expire_all()
    actions = {
        action: db_session.scalars(
            select(AuditLog).where(AuditLog.action == action).order_by(AuditLog.id)
        ).all()
        for action in (
            "system.geoip.source.create",
            "system.geoip.source.update",
            "system.geoip.source.delete",
        )
    }
    assert len(actions["system.geoip.source.create"]) == 1
    assert actions["system.geoip.source.create"][0].resource_id == str(source_id)
    assert actions["system.geoip.source.create"][0].status_code == 201
    assert len(actions["system.geoip.source.update"]) == 2
    assert actions["system.geoip.source.update"][0].detail["name"] == "Mock v2"
    assert sorted(actions["system.geoip.source.update"][0].detail["fields"]) == [
        "enabled", "format", "name", "sha256", "verify_tls",
    ]
    assert len(actions["system.geoip.source.delete"]) == 1
    assert actions["system.geoip.source.delete"][0].status_code == 204
    assert actions["system.geoip.source.delete"][0].detail["name"] == "Mock v2"


# ---------------------------------------------------------------------------
# Test-source endpoint
# ---------------------------------------------------------------------------
def test_source_test_endpoint_does_not_activate_or_mutate_status(client, admin_headers, viewer_headers, analyst_headers, db_session):
    good_gz = gzip.compress(V1_CSV)
    with mock_geo_server({
        "/good.csv.gz": (200, {"Content-Type": "application/gzip"}, good_gz),
        "/bad.csv": (200, {"Content-Type": "text/csv"}, BAD_CSV),
    }) as server:
        good = _create_source(
            client, admin_headers, name="test-good", url=server.url("/good.csv.gz"), format="auto"
        )
        assert good.status_code == 201, good.text
        bad = _create_source(
            client, admin_headers, name="test-bad", url=server.url("/bad.csv"), format="csv"
        )
        assert bad.status_code == 201, bad.text
        good_id = good.json()["id"]
        bad_id = bad.json()["id"]

        resp = client.post(f"{GEO}/sources/{good_id}/test", headers=admin_headers)
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert body["ok"] is True
        assert body["record_count"] == 2
        assert body["format"] == "csv"
        assert body["message"]
        assert "/good.csv.gz" in server.requests

        status = _status(client, viewer_headers)
        assert status["current"]["source"] == "builtin"
        assert status["current"]["previous_available"] is False
        assert status["last_check_at"] is None
        assert status["last_update_at"] is None
        assert status["last_status"] is None
        assert status["last_error"] is None
        assert not (geoip_data.geoip_data_dir() / "current").exists()
        assert not (geoip_data.geoip_data_dir() / "previous").exists()

        resp = client.post(f"{GEO}/sources/{bad_id}/test", headers=admin_headers)
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert body["ok"] is False and body["record_count"] == 0 and body["format"] is None
        assert body["message"]
        assert "/bad.csv" in server.requests
        status = _status(client, viewer_headers)
        assert status["last_status"] is None and status["last_error"] is None
        assert status["current"]["source"] == "builtin"

        assert client.post(f"{GEO}/sources/{good_id}/test", headers=viewer_headers).status_code == 403
        assert client.post(f"{GEO}/sources/{good_id}/test", headers=analyst_headers).status_code == 403

    db_session.expire_all()
    rows = db_session.scalars(
        select(AuditLog)
        .where(AuditLog.action == "system.geoip.source.test")
        .order_by(AuditLog.id)
    ).all()
    assert len(rows) == 2
    assert [row.outcome for row in rows] == ["success", "failed"]
    assert rows[0].detail == {"ok": True, "record_count": 2}
    assert rows[1].detail == {"ok": False, "record_count": 0}


# ---------------------------------------------------------------------------
# Upgrade / rollback lifecycle
# ---------------------------------------------------------------------------
def test_upgrade_lifecycle_atomic_rotation_failures_and_rollback(client, admin_headers, viewer_headers, db_session):
    routes = {
        "/v1/dbip-country-lite-2026-11.csv.gz": (200, {}, gzip.compress(V1_CSV)),
        "/v2/dbip-country-lite-2026-12.json": (200, {}, V2_JSON),
        "/bad/dbip-country-lite-2026-13.csv": (200, {}, BAD_CSV),
    }
    with mock_geo_server(routes) as server:
        resp = _create_source(
            client,
            admin_headers,
            name="mock-v1",
            url=server.url("/v1/dbip-country-lite-2026-11.csv.gz"),
            format="auto",
        )
        assert resp.status_code == 201, resp.text
        source_id = resp.json()["id"]
        resp = _create_source(
            client,
            admin_headers,
            name="mock-bad",
            url=server.url("/bad/dbip-country-lite-2026-13.csv"),
            format="csv",
        )
        assert resp.status_code == 201, resp.text
        bad_id = resp.json()["id"]

        # --- first successful upgrade activates the dataset
        resp = client.post(f"{GEO}/upgrade", headers=admin_headers, json={"source_id": source_id})
        assert resp.status_code == 200, resp.text
        result = resp.json()
        assert result["ok"] is True and result["updated"] is True
        assert result["version"] == "2026-11"
        assert result["record_count"] == 2
        assert result["source_id"] == source_id
        assert "2026-11" in result["message"]
        assert isinstance(result["duration_ms"], (int, float)) and result["duration_ms"] >= 0
        current_dir = geoip_data.geoip_data_dir() / "current"
        assert (current_dir / "data.csv.gz").is_file()
        assert (current_dir / "meta.json").is_file()
        assert not (geoip_data.geoip_data_dir() / "previous").exists()
        assert not list(geoip_data.geoip_data_dir().glob(".staging-*"))

        status = _status(client, viewer_headers)
        current = status["current"]
        assert current["source"] == "upgrade" and current["is_builtin"] is False
        assert current["version"] == "2026-11" and current["record_count"] == 2
        assert current["source_id"] == source_id and current["source_name"] == "mock-v1"
        assert current["previous_available"] is False
        assert current["updated_at"].endswith("Z")
        assert status["builtin"]["record_count"] == 711_225
        assert status["last_status"] == "success" and status["last_error"] is None
        assert status["last_check_at"] and status["last_update_at"]
        meta = geoip_data.effective_dataset_meta()
        assert meta["available"] is True and meta["source"] == "upgrade"
        assert meta["version"] == "2026-11" and meta["record_count"] == 2
        assert meta["source_name"] == "mock-v1"

        hit = _lookup(client, viewer_headers, "8.8.8.8")
        assert hit["matched"] is True and hit["source"] == "upgrade"
        assert hit["country_code"] == "US" and hit["cidr"] == "8.8.8.0/24"
        assert hit["is_demo"] is False
        assert _lookup(client, viewer_headers, "1.1.1.1")["source"] == "upgrade"
        # Range absent from the upgrade dataset falls back to builtin -> unmatched.
        assert _lookup(client, viewer_headers, "240.0.0.1")["matched"] is False

        # --- failed upgrade (invalid dataset) keeps the active dataset
        resp = client.post(f"{GEO}/upgrade", headers=admin_headers, json={"source_id": bad_id})
        assert resp.status_code == 200, resp.text
        result = resp.json()
        assert result["ok"] is False and result["updated"] is False
        assert result["version"] == "2026-11" and result["record_count"] == 2
        assert result["source_id"] == bad_id
        assert result["message"] and "country_code" in result["message"]
        status = _status(client, viewer_headers)
        assert status["last_status"] == "failed" and status["last_error"]
        assert status["current"]["version"] == "2026-11"
        assert status["current"]["record_count"] == 2
        assert status["current"]["previous_available"] is False
        assert _lookup(client, viewer_headers, "8.8.8.8")["source"] == "upgrade"
        assert _lookup(client, viewer_headers, "240.0.0.1")["matched"] is False
        assert not (geoip_data.geoip_data_dir() / "previous").exists()
        assert not list(geoip_data.geoip_data_dir().glob(".staging-*"))

        # --- second successful upgrade keeps the old dataset as previous
        resp = client.patch(
            f"{GEO}/sources/{source_id}",
            headers=admin_headers,
            json={"url": server.url("/v2/dbip-country-lite-2026-12.json"), "format": "json"},
        )
        assert resp.status_code == 200, resp.text
        resp = client.post(f"{GEO}/upgrade", headers=admin_headers, json={"source_id": source_id})
        assert resp.status_code == 200, resp.text
        result = resp.json()
        assert result["ok"] is True and result["updated"] is True
        assert result["version"] == "json-2026-12" and result["record_count"] == 3
        status = _status(client, viewer_headers)
        assert status["current"]["version"] == "json-2026-12"
        assert status["current"]["record_count"] == 3
        assert status["current"]["previous_available"] is True
        assert status["last_status"] == "success" and status["last_error"] is None
        de = _lookup(client, viewer_headers, "240.0.0.1")
        assert de["matched"] is True and de["source"] == "upgrade"
        assert de["country_code"] == "DE" and de["cidr"] == "240.0.0.0/24"
        assert (geoip_data.geoip_data_dir() / "previous" / "meta.json").is_file()

        # --- rollback swaps current/previous atomically
        resp = client.post(f"{GEO}/rollback", headers=admin_headers)
        assert resp.status_code == 200, resp.text
        result = resp.json()
        assert result["ok"] is True and result["rolled_back"] is True
        assert result["version"] == "2026-11" and result["record_count"] == 2
        assert result["source_id"] == source_id
        assert result["source_name"] == "mock-v1"
        assert result["previous_available"] is True
        assert "2026-11" in result["message"]
        status = _status(client, viewer_headers)
        assert status["current"]["version"] == "2026-11"
        assert status["current"]["record_count"] == 2
        assert status["current"]["previous_available"] is True
        assert status["last_status"] == "rolled_back" and status["last_error"] is None
        assert _lookup(client, viewer_headers, "240.0.0.1")["matched"] is False
        hit = _lookup(client, viewer_headers, "8.8.8.8")
        assert hit["source"] == "upgrade" and hit["country_code"] == "US"
        assert not list(geoip_data.geoip_data_dir().glob(".rollback-*"))

        # --- rolling back again returns to the newer dataset
        resp = client.post(f"{GEO}/rollback", headers=admin_headers)
        assert resp.status_code == 200, resp.text
        result = resp.json()
        assert result["version"] == "json-2026-12" and result["record_count"] == 3
        assert _lookup(client, viewer_headers, "240.0.0.1")["country_code"] == "DE"

        # --- validation errors are raised (not swallowed) as 4xx
        assert client.post(f"{GEO}/upgrade", headers=admin_headers, json={"source_id": 99999}).status_code == 404
        assert client.post(f"{GEO}/upgrade", headers=admin_headers, json={"source_id": 0}).status_code == 422
        assert client.post(f"{GEO}/upgrade", headers=admin_headers, json={"source_id": "abc"}).status_code == 422
        assert client.post(f"{GEO}/upgrade", headers=admin_headers, json={"extra": 1}).status_code == 422

    db_session.expire_all()
    upgrades = db_session.scalars(
        select(AuditLog).where(AuditLog.action == "system.geoip.upgrade").order_by(AuditLog.id)
    ).all()
    assert [row.outcome for row in upgrades] == ["success", "failed", "success"]
    assert [row.detail["trigger"] for row in upgrades] == ["manual", "manual", "manual"]
    assert upgrades[0].detail["version"] == "2026-11" and upgrades[0].detail["source_id"] == source_id
    assert upgrades[1].detail["source_id"] == bad_id and upgrades[1].detail["error"]
    assert upgrades[2].detail["version"] == "json-2026-12"
    assert all(row.resource_type == "geoip_upgrade" for row in upgrades)
    rollbacks = db_session.scalars(
        select(AuditLog).where(AuditLog.action == "system.geoip.rollback").order_by(AuditLog.id)
    ).all()
    assert [row.outcome for row in rollbacks] == ["success", "success"]
    assert [row.detail["version"] for row in rollbacks] == ["2026-11", "json-2026-12"]


def test_rollback_without_previous_and_upgrade_source_errors(client, admin_headers, analyst_headers, viewer_headers):
    resp = client.post(f"{GEO}/rollback", headers=admin_headers)
    assert resp.status_code == 409, resp.text
    err = resp.json()["error"]
    assert err["code"] == "CONFLICT" and err["details"]["reason"] == "no_previous"
    assert client.post(f"{GEO}/rollback", headers=viewer_headers).status_code == 403
    assert client.post(f"{GEO}/rollback", headers=analyst_headers).status_code == 403

    # Disable the only (default) source -> no available source.
    resp = client.patch(f"{GEO}/sources/1", headers=admin_headers, json={"enabled": False})
    assert resp.status_code == 200 and resp.json()["enabled"] is False
    resp = client.post(f"{GEO}/upgrade", headers=admin_headers)
    assert resp.status_code == 400, resp.text
    err = resp.json()["error"]
    assert err["details"]["reason"] == "no_sources"
    assert _status(client, viewer_headers)["current"]["source"] == "builtin"

    resp = client.post(f"{GEO}/upgrade", headers=admin_headers, json={"source_id": 1})
    assert resp.status_code == 400, resp.text
    err = resp.json()["error"]
    assert err["details"]["reason"] == "source_disabled"
    assert err["details"]["source_id"] == 1

    # A disabled explicit source is rejected even when another source exists.
    resp = _create_source(client, admin_headers, name="disabled", enabled=False, url="https://geoip.example.test/x.csv")
    assert resp.status_code == 201, resp.text
    disabled_id = resp.json()["id"]
    resp = client.post(f"{GEO}/upgrade", headers=admin_headers, json={"source_id": disabled_id})
    assert resp.status_code == 400 and resp.json()["error"]["details"]["reason"] == "source_disabled"


# ---------------------------------------------------------------------------
# URL template month fallback
# ---------------------------------------------------------------------------
def test_template_source_tries_current_month_then_previous_month(client, admin_headers, viewer_headers, monkeypatch):
    fixed_now = datetime(2026, 1, 15, 12, 0, 0, tzinfo=timezone.utc)
    monkeypatch.setattr(geoip_data, "utcnow", lambda: fixed_now)
    cur_path = "/free/dbip-country-lite-2026-01.csv.gz"
    prev_path = "/free/dbip-country-lite-2025-12.csv.gz"
    prev_gz = gzip.compress(b"203.0.113.0,203.0.113.255,DE\n")
    with mock_geo_server({prev_path: (200, {}, prev_gz)}) as server:
        resp = _create_source(
            client,
            admin_headers,
            name="template-source",
            url=server.url("/free/dbip-country-lite-{yyyy}-{mm}.csv.gz"),
            format="auto",
        )
        assert resp.status_code == 201, resp.text
        source_id = resp.json()["id"]
        resp = client.post(f"{GEO}/upgrade", headers=admin_headers, json={"source_id": source_id})
        assert resp.status_code == 200, resp.text
        result = resp.json()
        assert result["ok"] is True and result["updated"] is True
        assert result["version"] == "2025-12"
        assert result["record_count"] == 1
        assert server.requests == [cur_path, prev_path]
        status = _status(client, viewer_headers)
        assert status["current"]["source"] == "upgrade"
        assert status["current"]["version"] == "2025-12"
        assert status["current"]["record_count"] == 1
        assert status["last_status"] == "success"


# ---------------------------------------------------------------------------
# Download safety
# ---------------------------------------------------------------------------
def test_upgrade_rejects_redirect_sha_mismatch_and_malformed_content(client, admin_headers, viewer_headers):
    redirect_target = "/good.csv"
    routes = {
        "/redirect": (302, {"Location": redirect_target}, b""),
        "/good.csv": (200, {"Content-Type": "text/csv"}, V1_CSV),
    }
    with mock_geo_server(routes) as server:
        resp = _create_source(client, admin_headers, name="redir", url=server.url("/redirect"), format="csv")
        assert resp.status_code == 201, resp.text
        redir_id = resp.json()["id"]
        resp = client.post(f"{GEO}/upgrade", headers=admin_headers, json={"source_id": redir_id})
        assert resp.status_code == 200, resp.text
        result = resp.json()
        assert result["ok"] is False and result["updated"] is False
        assert "重定向" in result["message"]
        assert server.requests.count("/redirect") == 1
        assert server.requests.count(redirect_target) == 0
        status = _status(client, viewer_headers)
        assert status["current"]["source"] == "builtin"
        assert status["last_status"] == "failed" and "重定向" in status["last_error"]
        assert status["last_update_at"] is None

        # SHA-256 mismatch is rejected; failure once again keeps built-in active.
        server.requests.clear()
        resp = _create_source(
            client,
            admin_headers,
            name="sha-bad",
            url=server.url("/good.csv"),
            format="csv",
            sha256="0" * 64,
        )
        assert resp.status_code == 201, resp.text
        sha_bad_id = resp.json()["id"]
        resp = client.post(f"{GEO}/upgrade", headers=admin_headers, json={"source_id": sha_bad_id})
        result = resp.json()
        assert result["ok"] is False and "SHA-256" in result["message"]
        assert server.requests == [redirect_target]
        status = _status(client, viewer_headers)
        assert status["current"]["source"] == "builtin"
        assert status["last_status"] == "failed" and "SHA-256" in status["last_error"]

        # Matching SHA-256 (hex uppercase accepted) activates the dataset.
        sha = hashlib.sha256(V1_CSV).hexdigest()
        resp = _create_source(
            client,
            admin_headers,
            name="sha-good",
            url=server.url("/good.csv"),
            format="csv",
            sha256=sha.upper(),
        )
        assert resp.status_code == 201, resp.text
        sha_good_id = resp.json()["id"]
        resp = client.post(f"{GEO}/upgrade", headers=admin_headers, json={"source_id": sha_good_id})
        result = resp.json()
        assert result["ok"] is True and result["updated"] is True
        assert result["record_count"] == 2
        assert result["version"].startswith("upgrade-")
        status = _status(client, viewer_headers)
        assert status["current"]["source"] == "upgrade"
        assert status["current"]["source_id"] == sha_good_id
        active_version = status["current"]["version"]
        assert status["last_status"] == "success" and status["last_error"] is None

        # Malformed content for the declared format also preserves the active dataset.
        resp = _create_source(client, admin_headers, name="bad-format", url=server.url("/good.csv"), format="json")
        assert resp.status_code == 201, resp.text
        bad_fmt_id = resp.json()["id"]
        resp = client.post(f"{GEO}/upgrade", headers=admin_headers, json={"source_id": bad_fmt_id})
        result = resp.json()
        assert result["ok"] is False and result["updated"] is False
        assert "JSON" in result["message"]
        status = _status(client, viewer_headers)
        assert status["current"]["source"] == "upgrade"
        assert status["current"]["version"] == active_version
        assert status["current"]["record_count"] == 2
        assert status["current"]["previous_available"] is False
        assert status["last_status"] == "failed"


def test_upgrade_enforces_size_limit_and_runtime_outbound_revalidation(client, admin_headers, viewer_headers, monkeypatch):
    original_limit = geoip_data.MAX_DOWNLOAD_BYTES
    big_body = b"x" * 2048

    def stream_handler(handler):
        # No Content-Length: response body ends at connection close, exercising the stream cap.
        handler.send_response(200)
        handler.send_header("Content-Type", "text/csv")
        handler.send_header("Connection", "close")
        handler.end_headers()
        handler.wfile.write(big_body)
        handler.wfile.flush()
        handler.close_connection = True

    routes = {
        "/big": (200, {"Content-Length": str(len(big_body))}, big_body),
        "/stream": stream_handler,
        "/good.csv": (200, {}, V1_CSV),
    }
    with mock_geo_server(routes) as server:
        monkeypatch.setattr(geoip_data, "MAX_DOWNLOAD_BYTES", 1024)
        resp = _create_source(client, admin_headers, name="big-declared", url=server.url("/big"), format="csv")
        assert resp.status_code == 201, resp.text
        big_id = resp.json()["id"]
        resp = client.post(f"{GEO}/upgrade", headers=admin_headers, json={"source_id": big_id})
        result = resp.json()
        assert result["ok"] is False and result["updated"] is False
        assert "声明大小" in result["message"] and "超过上限" in result["message"]
        status = _status(client, viewer_headers)
        assert status["current"]["source"] == "builtin"

        resp = _create_source(client, admin_headers, name="big-stream", url=server.url("/stream"), format="csv")
        assert resp.status_code == 201, resp.text
        stream_id = resp.json()["id"]
        resp = client.post(f"{GEO}/upgrade", headers=admin_headers, json={"source_id": stream_id})
        result = resp.json()
        assert result["ok"] is False and result["updated"] is False
        assert "数据文件超过上限" in result["message"]
        assert "声明大小" not in result["message"]
        assert _status(client, viewer_headers)["current"]["source"] == "builtin"

        # Send-time outbound validation: source accepted while loopback is allowed,
        # but the request is refused once loopback permission is withdrawn.
        monkeypatch.setattr(geoip_data, "MAX_DOWNLOAD_BYTES", original_limit)
        server.requests.clear()
        resp = _create_source(client, admin_headers, name="late-ssrf", url=server.url("/good.csv"), format="csv")
        assert resp.status_code == 201, resp.text
        late_id = resp.json()["id"]
        monkeypatch.delenv("NDR_GEOIP_ALLOW_LOCAL", raising=False)
        resp = client.post(f"{GEO}/upgrade", headers=admin_headers, json={"source_id": late_id})
        assert resp.status_code == 200, resp.text
        result = resp.json()
        assert result["ok"] is False and result["updated"] is False
        assert "未通过出站校验" in result["message"]
        assert server.requests == []
        status = _status(client, viewer_headers)
        assert status["current"]["source"] == "builtin"
        assert status["last_status"] == "failed" and "出站校验" in status["last_error"]


# ---------------------------------------------------------------------------
# Scheduled auto update (offline local source)
# ---------------------------------------------------------------------------
def test_auto_update_tick_runs_via_scheduler_with_local_source(client, admin_headers, viewer_headers, db_session):
    routes = {"/auto.csv": (200, {}, V1_CSV)}
    with mock_geo_server(routes) as server:
        # Disable the default public source so the automatic run never leaves loopback.
        resp = client.patch(f"{GEO}/sources/1", headers=admin_headers, json={"enabled": False})
        assert resp.status_code == 200, resp.text
        resp = _create_source(client, admin_headers, name="auto-local", url=server.url("/auto.csv"), format="csv")
        assert resp.status_code == 201, resp.text
        local_id = resp.json()["id"]

        assert geoip_data.auto_update_tick()["skipped"] is True
        assert server.requests == []

        resp = client.put(
            f"{GEO}/config",
            headers=admin_headers,
            json={"auto_update_enabled": True, "interval_minutes": 5},
        )
        assert resp.status_code == 200, resp.text
        job = scheduler.get_job(geoip_data.SCHEDULER_JOB_NAME)
        assert job is not None and job.interval_seconds == 300.0

        assert scheduler.run_now(geoip_data.SCHEDULER_JOB_NAME) is True
        assert server.requests == ["/auto.csv"]
        status = _status(client, viewer_headers)
        assert status["current"]["source"] == "upgrade"
        assert status["current"]["source_id"] == local_id
        assert status["current"]["version"].startswith("upgrade-")
        assert status["current"]["record_count"] == 2
        assert status["last_status"] == "success" and status["last_error"] is None

        db_session.expire_all()
        auto_rows = db_session.scalars(
            select(AuditLog).where(AuditLog.action == "system.geoip.upgrade").order_by(AuditLog.id)
        ).all()
        assert len(auto_rows) == 1
        row = auto_rows[0]
        assert row.actor_type == "system"
        assert row.outcome == "success"
        assert row.detail["trigger"] == "auto"
        assert row.detail["source_id"] == local_id
        assert row.resource_id == str(local_id)

        # Turning auto update off removes the job and a tick becomes a no-op.
        resp = client.put(f"{GEO}/config", headers=admin_headers, json={"auto_update_enabled": False})
        assert resp.status_code == 200, resp.text
        assert scheduler.has_job(geoip_data.SCHEDULER_JOB_NAME) is False
        assert geoip_data.auto_update_tick()["skipped"] is True
        assert server.requests == ["/auto.csv"]
