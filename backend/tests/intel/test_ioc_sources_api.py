"""API tests for IOC feed sources: seeding gates, CRUD, RBAC and builtin guards."""
from __future__ import annotations

from sqlalchemy import func, select

from app.core import scheduler
from app.domains.intel import feed
from app.models import Ioc, IocSource
from app.models.auth import AuditLog

BASE = "/api/v1/intel/ioc-sources"


def _create(client, headers, **overrides):
    body = {
        "name": "Test Feed",
        "url": "https://example.com/feeds/domains.txt",
        "format": "domains",
        "auto_sync": False,
        "description": "unit test feed",
        "tags": ["test"],
    }
    body.update(overrides)
    return client.post(BASE, json=body, headers=headers)


def _count_audit(db, action):
    return int(db.scalar(select(func.count()).select_from(AuditLog).where(AuditLog.action == action)) or 0)


def test_seed_gate_environment_matrix(db_session, monkeypatch):
    monkeypatch.setenv("NDR_ENV", "test")
    assert feed.should_seed_builtin_sources() is False
    monkeypatch.setenv("NDR_ENV", "production")
    monkeypatch.setenv("NDR_DEMO_MODE", "true")
    assert feed.should_seed_builtin_sources() is False
    monkeypatch.setenv("NDR_DEMO_MODE", "false")
    assert feed.should_seed_builtin_sources() is True
    monkeypatch.setenv("NDR_ENV", "dev")
    assert feed.should_seed_builtin_sources() is False
    for env in ("test", "testing", "development", "demo"):
        monkeypatch.setenv("NDR_ENV", env)
        assert feed.should_seed_builtin_sources() is False
    monkeypatch.setenv("NDR_ENV", "production")
    monkeypatch.setenv("NDR_DEMO_MODE", "true")
    monkeypatch.setenv("NDR_EDITION", "release")
    assert feed.should_seed_builtin_sources() is True
    monkeypatch.delenv("NDR_EDITION", raising=False)
    # Auto-sync switch defaults to enabled and can be disabled dynamically.
    monkeypatch.delenv("NDR_INTEL_FEED_AUTO", raising=False)
    assert feed.auto_sync_enabled() is True
    for off in ("0", "false", "off", "no"):
        monkeypatch.setenv("NDR_INTEL_FEED_AUTO", off)
        assert feed.auto_sync_enabled() is False
    monkeypatch.setenv("NDR_INTEL_FEED_AUTO", "1")
    assert feed.auto_sync_enabled() is True


def test_seed_builtin_sources_idempotent_and_preserves_operator_fields(db_session):
    created = feed.seed_builtin_sources(db_session)
    assert created == 3
    db_session.commit()
    rows = db_session.scalars(select(IocSource).order_by(IocSource.id)).all()
    assert len(rows) == 3
    for row in rows:
        assert row.kind == "builtin"
        assert row.builtin_key
        assert row.enabled is True
        assert row.auto_sync is True
        assert row.interval_minutes == 360
        assert row.threat_level == "malicious"
        assert row.confidence == 85.0
        assert row.tlp == "amber"
        assert row.license
        assert row.license != ""
        assert row.last_sync_status == "never"
        assert row.next_due_at is None
        assert row.format in feed.FORMATS
    assert feed.seed_builtin_sources(db_session) == 0
    db_session.commit()
    assert int(db_session.scalar(select(func.count()).select_from(IocSource)) or 0) == 3

    target = rows[0]
    original_name = target.name
    target.enabled = False
    target.auto_sync = False
    target.interval_minutes = 60
    target.name = "operator renamed"
    target.threat_type = "custom-type"
    db_session.commit()
    assert feed.seed_builtin_sources(db_session) == 0
    db_session.commit()
    db_session.refresh(target)
    assert target.name == original_name  # descriptive metadata refreshed
    assert target.enabled is False  # operator-tunable fields preserved
    assert target.auto_sync is False
    assert target.interval_minutes == 60
    assert target.threat_type == "custom-type"


def test_bootstrap_gate_and_scheduler_switch(client, db_session, monkeypatch):
    monkeypatch.setenv("NDR_ENV", "test")
    assert feed.bootstrap_ioc_sources() == 0
    assert int(db_session.scalar(select(func.count()).select_from(IocSource)) or 0) == 0

    monkeypatch.setenv("NDR_ENV", "production")
    monkeypatch.setenv("NDR_DEMO_MODE", "false")
    assert feed.bootstrap_ioc_sources() == 3
    assert feed.bootstrap_ioc_sources() == 0
    assert int(db_session.scalar(select(func.count()).select_from(IocSource)) or 0) == 3

    try:
        monkeypatch.setenv("NDR_INTEL_FEED_AUTO", "0")
        feed.install_feed_hooks(None)
        assert scheduler.has_job(feed.JOB_NAME) is False
        monkeypatch.delenv("NDR_INTEL_FEED_AUTO", raising=False)
        feed.install_feed_hooks(None)
        assert scheduler.has_job(feed.JOB_NAME) is True
        job = scheduler.get_job(feed.JOB_NAME)
        assert job.interval_seconds == 60.0
    finally:
        monkeypatch.delenv("NDR_INTEL_FEED_AUTO", raising=False)
        feed.install_feed_hooks(None)


def test_crud_rbac_filters_audit_and_delete(
    client, admin_headers, analyst_headers, viewer_headers, db_session
):
    assert client.get(BASE).status_code == 401
    resp = client.get(BASE, headers=viewer_headers)
    assert resp.status_code == 200
    data = resp.json()
    assert data["items"] == [] and data["total"] == 0
    assert data["auto_sync_enabled"] is True

    assert _create(client, viewer_headers).status_code == 403
    assert _create(client, analyst_headers).status_code == 403
    created = _create(client, admin_headers)
    assert created.status_code == 201, created.text
    src = created.json()
    assert src["kind"] == "custom" and src["builtin"] is False
    assert src["builtin_key"] is None
    assert src["name"] == "Test Feed"
    assert src["format"] == "domains"
    assert src["enabled"] is True and src["auto_sync"] is False
    assert src["interval_minutes"] == 360
    assert src["threat_type"] == "unknown"
    assert src["threat_level"] == "malicious"
    assert src["confidence"] == 80.0
    assert src["tlp"] == "amber"
    assert src["tags"] == ["test"]
    assert src["last_sync_status"] == "never"
    assert src["last_sync_at"] is None and src["next_due_at"] is None
    assert src["parser_config"] == {}
    sid = src["id"]

    second = _create(
        client,
        admin_headers,
        name="Alpha Feed",
        url="https://example.org/feed/ips.txt",
        format="ips",
        enabled=False,
        threat_type="scanner",
    )
    assert second.status_code == 201
    second_id = second.json()["id"]

    # Detail access for viewers and analysts.
    assert client.get(f"{BASE}/{sid}", headers=viewer_headers).status_code == 200
    assert client.get(f"{BASE}/{sid}", headers=analyst_headers).json()["id"] == sid
    assert client.get(f"{BASE}/999999", headers=viewer_headers).status_code == 404

    # Writes require admin.
    assert client.patch(f"{BASE}/{sid}", json={"enabled": False}, headers=viewer_headers).status_code == 403
    assert client.patch(f"{BASE}/{sid}", json={"enabled": False}, headers=analyst_headers).status_code == 403
    assert client.delete(f"{BASE}/{sid}", headers=analyst_headers).status_code == 403

    patched = client.patch(
        f"{BASE}/{sid}",
        json={
            "interval_minutes": 120,
            "enabled": False,
            "auto_sync": True,
            "threat_level": "suspicious",
            "threat_type": "c2",
            "confidence": 66.5,
            "tlp": "green",
            "tags": ["a", "b"],
            "description": "updated",
            "parser_config": {"comment_prefixes": ["!"]},
        },
        headers=admin_headers,
    )
    assert patched.status_code == 200, patched.text
    body = patched.json()
    assert body["interval_minutes"] == 120
    assert body["enabled"] is False
    assert body["auto_sync"] is True
    assert body["threat_level"] == "suspicious"
    assert body["threat_type"] == "c2"
    assert body["confidence"] == 66.5
    assert body["tlp"] == "green"
    assert body["tags"] == ["a", "b"]
    assert body["description"] == "updated"
    assert body["parser_config"] == {"comment_prefixes": ["!"]}
    assert body["next_due_at"] is None

    empty = client.patch(f"{BASE}/{sid}", json={}, headers=admin_headers)
    assert empty.status_code == 200 and empty.json()["interval_minutes"] == 120
    assert client.patch(f"{BASE}/{sid}", json={"bogus": 1}, headers=admin_headers).status_code == 422
    for bad in ({"interval_minutes": 1}, {"interval_minutes": 10081}, {"confidence": 101}, {"threat_level": "bogus"}, {"tlp": "bogus"}, {"format": "bogus"}, {"url": "http://127.0.0.1:9/feed"}):
        assert client.patch(f"{BASE}/{sid}", json=bad, headers=admin_headers).status_code == 422, bad

    # Filters, search, sorting and pagination.
    listed = client.get(BASE, headers=viewer_headers).json()
    assert listed["total"] == 2
    assert [item["id"] for item in listed["items"]] == [second_id, sid]
    only_disabled = client.get(BASE, params={"enabled": "false"}, headers=viewer_headers).json()
    assert [item["id"] for item in only_disabled["items"]] == [second_id, sid]
    assert client.get(BASE, params={"kind": "custom"}, headers=viewer_headers).json()["total"] == 2
    assert client.get(BASE, params={"kind": "builtin"}, headers=viewer_headers).json()["total"] == 0
    assert client.get(BASE, params={"kind": "bogus"}, headers=viewer_headers).status_code == 422
    assert client.get(BASE, params={"auto_sync": "true"}, headers=viewer_headers).json()["total"] == 1
    found = client.get(BASE, params={"q": "alpha"}, headers=viewer_headers).json()
    assert [item["id"] for item in found["items"]] == [second_id]
    by_name = client.get(BASE, params={"sort": "name"}, headers=viewer_headers).json()
    assert [item["name"] for item in by_name["items"]] == ["Alpha Feed", "Test Feed"]
    assert client.get(BASE, params={"sort": "bogus"}, headers=viewer_headers).status_code == 422
    paged = client.get(BASE, params={"page": 2, "page_size": 1}, headers=viewer_headers).json()
    assert paged["total"] == 2 and len(paged["items"]) == 1 and paged["pages"] == 2

    assert _count_audit(db_session, "intel.ioc_source.create") == 2
    assert _count_audit(db_session, "intel.ioc_source.update") == 1
    assert _count_audit(db_session, "intel.ioc_source.delete") == 0

    gone = client.delete(f"{BASE}/{sid}", headers=admin_headers)
    assert gone.status_code == 204
    assert client.get(f"{BASE}/{sid}", headers=viewer_headers).status_code == 404
    assert client.delete(f"{BASE}/{sid}", headers=admin_headers).status_code == 404
    db_session.expire_all()
    assert _count_audit(db_session, "intel.ioc_source.delete") == 1
    # Deleting a source never deletes IOC rows owned by it.
    db_session.add(
        Ioc(
            ioc_type="domain",
            value="keep.example",
            normalized_value="keep.example",
            source="manual",
            threat_level="malicious",
            is_active=True,
        )
    )
    db_session.commit()
    assert int(db_session.scalar(select(func.count()).select_from(Ioc)) or 0) == 1


def test_create_validation_and_ssrf_rejection(client, admin_headers):
    local = _create(client, admin_headers, url="http://127.0.0.1:8000/feed.txt")
    assert local.status_code == 422, local.text
    err = local.json()["error"]
    assert err["details"]["field"] == "url"
    assert err["details"]["reason"] in ("ssrf_blocked", "invalid_url")

    meta = _create(client, admin_headers, url="http://169.254.169.254/latest/meta-data")
    assert meta.status_code == 422
    assert meta.json()["error"]["details"]["reason"] in ("ssrf_blocked", "invalid_url")

    for bad in (
        {"url": "ftp://example.com/feed"},
        {"url": "not-a-url"},
        {"name": ""},
        {"name": "n" * 200},
        {"format": "bogus"},
        {"interval_minutes": 1},
        {"interval_minutes": 10081},
        {"confidence": -1},
        {"confidence": 101},
        {"threat_level": "bogus"},
        {"tlp": "bogus"},
        {"parser_config": {"max_entries": 0}},
        {"parser_config": {"max_entries": 50001}},
    ):
        resp = _create(client, admin_headers, **bad)
        assert resp.status_code == 422, (bad, resp.text)


def test_builtin_sources_cannot_be_deleted_or_repointed(client, admin_headers, viewer_headers, db_session, monkeypatch):
    monkeypatch.setenv("NDR_ENV", "production")
    monkeypatch.setenv("NDR_DEMO_MODE", "false")
    assert feed.bootstrap_ioc_sources() == 3
    items = client.get(BASE, headers=viewer_headers).json()["items"]
    assert len(items) == 3
    assert all(item["kind"] == "builtin" and item["builtin"] is True for item in items)
    builtin = items[0]
    bid = builtin["id"]

    # Operator may still tune enabled / auto_sync / interval.
    allowed = client.patch(
        f"{BASE}/{bid}",
        json={"enabled": False, "auto_sync": False, "interval_minutes": 60},
        headers=admin_headers,
    )
    assert allowed.status_code == 200, allowed.text
    assert allowed.json()["enabled"] is False
    assert allowed.json()["interval_minutes"] == 60
    assert allowed.json()["url"] == builtin["url"]

    for bad in (
        {"url": "https://evil.example/feed.txt"},
        {"format": "lines"},
        {"kind": "custom"},
        {"builtin_key": "other-key"},
    ):
        resp = client.patch(f"{BASE}/{bid}", json=bad, headers=admin_headers)
        assert resp.status_code == 409, (bad, resp.text)
        err = resp.json()["error"]
        assert err["code"] == "BUILTIN_SOURCE"
        assert err["details"]["reason"] == "builtin_source"

    resp = client.delete(f"{BASE}/{bid}", headers=admin_headers)
    assert resp.status_code == 409
    assert resp.json()["error"]["code"] == "BUILTIN_SOURCE"
    db_session.expire_all()
    still = db_session.get(IocSource, bid)
    assert still is not None and still.url == builtin["url"]
