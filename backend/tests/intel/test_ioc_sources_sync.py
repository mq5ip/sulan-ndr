"""Synchronisation tests for IOC feed sources (deterministic local HTTP server)."""
from __future__ import annotations

import base64
import json
import threading
import time
from datetime import timedelta

import pytest
from sqlalchemy import func, select

from app.core import event_bus, scheduler, utcnow
from app.core.db import SessionLocal
from app.domains.intel import feed
from app.models import Alert, DnsRecord, Flow, Ioc, IocSource
from app.models.auth import AuditLog

BASE = "/api/v1/intel/ioc-sources"


@pytest.fixture(autouse=True)
def _allow_local_feed(monkeypatch):
    monkeypatch.setattr(feed, "_ALLOW_LOCAL_FOR_TESTS", True)


def _assembled_sample():
    return base64.b64decode(
        "WDVPIVAlQEFQWzRc"
        + "UFpYNTQoUF4pN0ND"
        + "KTd9JEVJQ0FSLVNU"
        + "QU5EQVJELUFOVElW"
        + "SVJVUy1URVNULUZJ"
        + "TEUhJEgrSCo="
    )


def _create(client, admin_headers, feed_server, path="/feed.txt", fmt="domains", **overrides):
    body = {
        "name": "Local Feed",
        "url": feed_server.url(path),
        "format": fmt,
        "auto_sync": False,
        "threat_type": "malware",
        "threat_level": "malicious",
        "confidence": 75.0,
        "tags": ["feedtest"],
        "description": "local test feed",
    }
    body.update(overrides)
    resp = client.post(BASE, json=body, headers=admin_headers)
    assert resp.status_code == 201, resp.text
    return resp.json()


def _sync(client, admin_headers, source_id):
    return client.post(f"{BASE}/{source_id}/sync", headers=admin_headers)


def _iocs(db, **filters):
    stmt = select(Ioc).order_by(Ioc.id)
    for key, value in filters.items():
        stmt = stmt.where(getattr(Ioc, key) == value)
    return db.scalars(stmt).all()


def _audit_count(db, action, outcome=None):
    stmt = select(func.count()).select_from(AuditLog).where(AuditLog.action == action)
    if outcome is not None:
        stmt = stmt.where(AuditLog.outcome == outcome)
    return int(db.scalar(stmt) or 0)


def test_sync_lifecycle_updates_deactivates_reactivates_and_delete_keeps_iocs(
    client, admin_headers, db_session, feed_server
):
    feed_server.routes["/feed.txt"] = {
        "body": "# header\nevil.example\ngood.example\n1.2.3.4\n",
        "etag": '"v1"',
    }
    src = _create(client, admin_headers, feed_server, fmt="lines")
    sid = src["id"]

    resp = _sync(client, admin_headers, sid)
    assert resp.status_code == 200, resp.text
    res = resp.json()
    assert res["ok"] is True and res["status"] == "success"
    assert res["source_id"] == sid and res["name"] == src["name"]
    assert res["http_status"] == 200 and res["not_modified"] is False
    assert res["parsed"] == 3 and res["created"] == 3 and res["updated"] == 0
    assert res["deactivated"] == 0 and res["reactivated"] == 0 and res["conflicts"] == 0
    assert res["invalid_lines"] == 0 and res["banned_lines"] == 0
    assert res["comments"] == 1 and res["duplicates"] == 0
    assert res["bytes"] > 0 and res["duration_ms"] >= 0
    assert "error" not in res and "warning" not in res

    rows = _iocs(db_session)
    assert [row.normalized_value for row in rows] == ["evil.example", "good.example", "1.2.3.4"]
    for row in rows:
        assert row.source == "feed"
        assert row.source_ref == f"ioc_source:{sid}"
        assert row.threat_type == "malware"
        assert row.threat_level == "malicious"
        assert row.confidence == 75.0
        assert row.tags == ["feedtest"]
        assert row.description == "local test feed"
        assert row.tlp == "amber"
        assert row.is_active is True
        assert row.first_seen is not None and row.last_seen is not None
        assert row.hit_count == 0

    detail = client.get(f"{BASE}/{sid}", headers=admin_headers).json()
    assert detail["last_sync_status"] == "success"
    assert detail["last_http_status"] == 200
    assert detail["last_error"] is None
    assert detail["last_sync_at"] is not None and detail["next_due_at"] is not None
    assert detail["etag"] == '"v1"'
    assert detail["last_sync_counts"]["parsed"] == 3
    assert detail["last_sync_counts"]["created"] == 3
    assert detail["last_duration_ms"] >= 0
    assert _audit_count(db_session, "intel.ioc_source.sync", "success") == 1

    # Second sync: conditional request yields 304, no IOC changes, still success.
    resp2 = _sync(client, admin_headers, sid)
    assert resp2.status_code == 200
    res2 = resp2.json()
    assert res2["ok"] is True and res2["not_modified"] is True
    assert res2["http_status"] == 304 and res2["parsed"] == 0
    assert res2["created"] == 0 and res2["updated"] == 0 and res2["deactivated"] == 0
    assert feed_server.requests[-1]["if_none_match"] == '"v1"'
    assert feed_server.requests[-1]["user_agent"] == feed.USER_AGENT
    detail2 = client.get(f"{BASE}/{sid}", headers=admin_headers).json()
    assert detail2["last_http_status"] == 304
    assert detail2["last_sync_status"] == "success"
    assert detail2["etag"] == '"v1"'
    db_session.expire_all()
    assert len(_iocs(db_session)) == 3
    assert all(row.is_active for row in _iocs(db_session))

    # Preserve hit_count while updating an owned IOC.
    evil = db_session.scalar(select(Ioc).where(Ioc.normalized_value == "evil.example"))
    evil.hit_count = 7
    evil.value = "Evil.Example"
    db_session.commit()

    # v2: new.example added, good.example drops out (deactivated), evil/ip updated.
    feed_server.routes["/feed.txt"] = {
        "body": "# v2\nnew.example\nevil.example\n1.2.3.4\n",
        "etag": '"v2"',
    }
    res3 = _sync(client, admin_headers, sid).json()
    assert res3["ok"] is True and res3["http_status"] == 200
    assert res3["parsed"] == 3 and res3["created"] == 1 and res3["updated"] == 2
    assert res3["deactivated"] == 1 and res3["reactivated"] == 0
    db_session.expire_all()
    by_norm = {row.normalized_value: row for row in _iocs(db_session)}
    assert set(by_norm) == {"new.example", "evil.example", "1.2.3.4", "good.example"}
    assert by_norm["good.example"].is_active is False
    assert by_norm["new.example"].is_active is True
    assert by_norm["evil.example"].is_active is True
    # Source-owned fields update; value / hit_count / ownership stay intact.
    assert by_norm["evil.example"].value == "Evil.Example"
    assert by_norm["evil.example"].hit_count == 7
    assert by_norm["evil.example"].source == "feed"
    assert by_norm["evil.example"].source_ref == f"ioc_source:{sid}"

    # Tuning the source metadata flows into subsequent syncs for owned rows.
    patch = client.patch(
        f"{BASE}/{sid}",
        json={"threat_type": "c2", "threat_level": "suspicious", "confidence": 55.0, "tags": ["tuned"], "tlp": "red", "description": "tuned desc"},
        headers=admin_headers,
    )
    assert patch.status_code == 200
    # v3: good.example returns (reactivated).
    feed_server.routes["/feed.txt"] = {
        "body": "# v3\nnew.example\nevil.example\n1.2.3.4\ngood.example\n",
        "etag": '"v3"',
    }
    res4 = _sync(client, admin_headers, sid).json()
    assert res4["ok"] is True and res4["parsed"] == 4
    assert res4["created"] == 0 and res4["updated"] == 4
    assert res4["reactivated"] == 1 and res4["deactivated"] == 0
    db_session.expire_all()
    by_norm = {row.normalized_value: row for row in _iocs(db_session)}
    assert by_norm["good.example"].is_active is True
    assert all(by_norm[k].threat_type == "c2" for k in by_norm)
    assert all(by_norm[k].threat_level == "suspicious" for k in by_norm)
    assert all(by_norm[k].confidence == 55.0 for k in by_norm)
    assert all(by_norm[k].tags == ["tuned"] for k in by_norm)
    assert all(by_norm[k].tlp == "red" for k in by_norm)
    assert all(by_norm[k].description == "tuned desc" for k in by_norm)
    detail3 = client.get(f"{BASE}/{sid}", headers=admin_headers).json()
    assert detail3["etag"] == '"v3"'

    # Deleting the source keeps previously imported IOC rows.
    assert client.delete(f"{BASE}/{sid}", headers=admin_headers).status_code == 204
    db_session.expire_all()
    rows_after = _iocs(db_session, source="feed")
    assert len(rows_after) == 4
    assert all(row.source_ref == f"ioc_source:{sid}" for row in rows_after)
    assert db_session.get(IocSource, sid) is None


def test_sync_conflict_preserves_non_owned_ioc(client, admin_headers, db_session, feed_server):
    manual = Ioc(
        ioc_type="domain",
        value="Known.Example",
        normalized_value="known.example",
        threat_type="phishing",
        threat_level="suspicious",
        confidence=42.0,
        source="manual",
        source_ref="case-123",
        description="analyst note",
        tags=["manual"],
        tlp="red",
        is_active=True,
    )
    db_session.add(manual)
    db_session.commit()
    db_session.refresh(manual)
    manual_snapshot = {
        "value": manual.value,
        "threat_type": manual.threat_type,
        "threat_level": manual.threat_level,
        "confidence": manual.confidence,
        "source": manual.source,
        "source_ref": manual.source_ref,
        "description": manual.description,
        "tags": list(manual.tags or []),
        "tlp": manual.tlp,
        "first_seen": manual.first_seen,
        "is_active": manual.is_active,
        "created_by": manual.created_by,
    }

    feed_server.routes["/feed.txt"] = {"body": "known.example\nfeedonly.example\n"}
    src = _create(client, admin_headers, feed_server)
    res = _sync(client, admin_headers, src["id"]).json()
    assert res["ok"] is True and res["parsed"] == 2
    assert res["created"] == 1 and res["conflicts"] == 1
    assert res["updated"] == 0 and res["deactivated"] == 0

    db_session.expire_all()
    existing = db_session.scalar(select(Ioc).where(Ioc.normalized_value == "known.example"))
    for key, expected in manual_snapshot.items():
        assert getattr(existing, key) == expected, key
    created = db_session.scalar(select(Ioc).where(Ioc.normalized_value == "feedonly.example"))
    assert created.source == "feed" and created.source_ref == f"ioc_source:{src['id']}"
    assert created.threat_type == "malware"

    # A later sync that drops known.example must not deactivate the manual IOC either.
    feed_server.routes["/feed.txt"] = {"body": "feedonly.example\n"}
    res2 = _sync(client, admin_headers, src["id"]).json()
    assert res2["ok"] is True and res2["parsed"] == 1
    assert res2["deactivated"] == 0
    db_session.expire_all()
    still = db_session.scalar(select(Ioc).where(Ioc.normalized_value == "known.example"))
    assert still is not None and still.is_active is True and still.source == "manual"


def test_failure_and_empty_feed_never_deactivate_existing_iocs(client, admin_headers, db_session, feed_server):
    feed_server.routes["/feed.txt"] = {"body": "a.example\nb.example\n"}
    src = _create(client, admin_headers, feed_server)
    sid = src["id"]
    assert _sync(client, admin_headers, sid).json()["created"] == 2

    feed_server.routes["/feed.txt"] = {"status": 503, "body": "service unavailable"}
    res = _sync(client, admin_headers, sid)
    assert res.status_code == 200
    body = res.json()
    assert body["ok"] is False and body["status"] == "failed"
    assert body["error_code"] == "http_status" and body["http_status"] == 503
    assert "503" in body["error"]
    detail = client.get(f"{BASE}/{sid}", headers=admin_headers).json()
    assert detail["last_sync_status"] == "failed"
    assert detail["last_http_status"] == 503
    assert detail["last_error"].startswith("http_status:")
    assert detail["last_sync_counts"]["error_code"] == "http_status"
    assert detail["next_due_at"] is not None
    db_session.expire_all()
    assert all(row.is_active for row in _iocs(db_session))
    assert len(_iocs(db_session)) == 2
    assert _audit_count(db_session, "intel.ioc_source.sync", "failure") == 1

    # Comment-only feed: successful sync but zero parsed -> keep active, warn.
    feed_server.routes["/feed.txt"] = {"body": "# header only\n\nnot a domain\n"}
    res2 = _sync(client, admin_headers, sid).json()
    assert res2["ok"] is True and res2["status"] == "success"
    assert res2["parsed"] == 0 and res2["invalid_lines"] == 1
    assert res2["deactivated"] == 0 and res2["created"] == 0
    assert res2["warning"] == "empty_feed_no_deactivation"
    detail2 = client.get(f"{BASE}/{sid}", headers=admin_headers).json()
    assert detail2["last_sync_status"] == "success"
    assert detail2["last_sync_counts"]["parsed"] == 0
    db_session.expire_all()
    assert all(row.is_active for row in _iocs(db_session))
    assert len(_iocs(db_session)) == 2

    # 404 from upstream is recorded as a failure and never deactivates.
    feed_server.routes.pop("/feed.txt")
    res3 = _sync(client, admin_headers, sid).json()
    assert res3["ok"] is False and res3["error_code"] == "http_status"
    assert res3["http_status"] == 404
    db_session.expire_all()
    assert all(row.is_active for row in _iocs(db_session))


def test_sync_too_many_entries_is_atomic(client, admin_headers, db_session, feed_server, monkeypatch):
    feed_server.routes["/feed.txt"] = {"body": "keep1.example\nkeep2.example\n"}
    src = _create(client, admin_headers, feed_server)
    sid = src["id"]
    assert _sync(client, admin_headers, sid).json()["created"] == 2

    patch = client.patch(f"{BASE}/{sid}", json={"parser_config": {"max_entries": 10}}, headers=admin_headers)
    assert patch.status_code == 200
    many = "\n".join(f"entry{i}.example" for i in range(25)) + "\n"
    feed_server.routes["/feed.txt"] = {"body": many}
    res = _sync(client, admin_headers, sid).json()
    assert res["ok"] is False and res["status"] == "failed"
    assert res["error_code"] == "too_many_entries"
    assert res["parsed"] == 0 and res["created"] == 0 and res["deactivated"] == 0
    detail = client.get(f"{BASE}/{sid}", headers=admin_headers).json()
    assert detail["last_sync_status"] == "failed"
    assert detail["last_error"].startswith("too_many_entries:")
    db_session.expire_all()
    rows = _iocs(db_session)
    assert sorted(row.normalized_value for row in rows) == ["keep1.example", "keep2.example"]
    assert all(row.is_active for row in rows)


def test_sync_redirect_ssrf_size_and_timeout_guards(client, admin_headers, db_session, feed_server, monkeypatch):
    # Redirect is never followed (would otherwise reach cloud metadata).
    feed_server.routes["/redirect.txt"] = {
        "redirect": "http://169.254.169.254/latest/meta-data/",
        "status": 302,
    }
    redir = _create(client, admin_headers, feed_server, path="/redirect.txt")
    res = _sync(client, admin_headers, redir["id"])
    assert res.status_code == 200
    body = res.json()
    assert body["ok"] is False and body["status"] == "failed"
    assert body["error_code"] == "redirect_blocked"
    assert body["http_status"] == 302
    assert [r["path"] for r in feed_server.requests] == ["/redirect.txt"]
    detail = client.get(f"{BASE}/{redir['id']}", headers=admin_headers).json()
    assert detail["last_sync_status"] == "failed" and detail["last_error"].startswith("redirect_blocked:")
    assert _iocs(db_session) == []

    # Same guard applies to the read-only test endpoint.
    probe = client.post(f"{BASE}/{redir['id']}/test", headers=admin_headers)
    assert probe.status_code == 200
    pbody = probe.json()
    assert pbody["ok"] is False and pbody["status"] == "failed"
    assert pbody["error_code"] == "redirect_blocked"
    assert [r["path"] for r in feed_server.requests] == ["/redirect.txt", "/redirect.txt"]

    # Sync-time SSRF check blocks loopback when local access is not allowed.
    feed_server.routes["/feed.txt"] = {"body": "ssrf.example\n"}
    local = _create(client, admin_headers, feed_server)
    before = len(feed_server.requests)
    monkeypatch.setattr(feed, "_ALLOW_LOCAL_FOR_TESTS", False)
    blocked = _sync(client, admin_headers, local["id"]).json()
    assert blocked["ok"] is False and blocked["status"] == "failed"
    assert blocked["error_code"] in ("ssrf_blocked", "invalid_url")
    assert blocked["http_status"] is None
    assert len(feed_server.requests) == before
    monkeypatch.setattr(feed, "_ALLOW_LOCAL_FOR_TESTS", True)
    detail = client.get(f"{BASE}/{local['id']}", headers=admin_headers).json()
    assert detail["last_sync_status"] == "failed"
    db_session.expire_all()
    assert _iocs(db_session) == []

    # Oversized response fails atomically under the configured byte cap.
    feed_server.routes["/big.txt"] = {"body": "big.example\n" + "x" * 200 + "\n"}
    big = _create(client, admin_headers, feed_server, path="/big.txt")
    monkeypatch.setattr(feed, "MAX_FEED_BYTES", 64)
    over = _sync(client, admin_headers, big["id"]).json()
    assert over["ok"] is False and over["error_code"] == "response_too_large"
    assert over["http_status"] == 200
    detail_big = client.get(f"{BASE}/{big['id']}", headers=admin_headers).json()
    assert detail_big["last_sync_status"] == "failed"
    assert detail_big["last_error"].startswith("response_too_large:")
    db_session.expire_all()
    assert _iocs(db_session) == []
    monkeypatch.setattr(feed, "MAX_FEED_BYTES", feed.MAX_FEED_BYTES)

    # Direct fetch: byte cap and timeout raise structured FeedFetchError.
    feed_server.routes["/big.txt"] = {"body": b"y" * 300}
    with pytest.raises(feed.FeedFetchError) as exc:
        feed.fetch_feed(feed_server.url("/big.txt"), max_bytes=100, allow_local=True, allow_private=True)
    assert exc.value.code == "response_too_large"
    assert exc.value.http_status == 200
    assert exc.value.details == {"limit": 100, "bytes": exc.value.details["bytes"]}
    assert exc.value.details["bytes"] > 100

    feed_server.routes["/slow.txt"] = {"body": "slow.example\n", "delay": 0.8}
    with pytest.raises(feed.FeedFetchError) as exc2:
        feed.fetch_feed(feed_server.url("/slow.txt"), timeout=0.2, allow_local=True, allow_private=True)
    assert exc2.value.code == "timeout"


def test_test_endpoint_is_read_only_and_audited(client, admin_headers, analyst_headers, viewer_headers, db_session, feed_server):
    feed_server.routes["/feed.txt"] = {
        "body": "# probe\nprobe.example\nprobe2.example\nbad domain\n",
        "etag": '"p1"',
    }
    src = _create(client, admin_headers, feed_server)
    sid = src["id"]

    assert client.post(f"{BASE}/{sid}/test").status_code == 401
    assert client.post(f"{BASE}/{sid}/test", headers=viewer_headers).status_code == 403
    assert client.post(f"{BASE}/{sid}/test", headers=analyst_headers).status_code == 403

    resp = client.post(f"{BASE}/{sid}/test", headers=admin_headers)
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["ok"] is True and data["status"] == "ok"
    assert data["source_id"] == sid and data["name"] == src["name"]
    assert data["http_status"] == 200 and data["parsed"] == 2
    assert data["invalid_lines"] == 1 and data["comments"] == 1
    assert data["banned_lines"] == 0 and data["duplicates"] == 0
    assert data["bytes"] > 0 and data["duration_ms"] >= 0
    assert data["checked_at"] and "解析到 2 条" in data["message"]
    # No conditional headers are sent by the probe.
    assert feed_server.requests[-1]["if_none_match"] is None

    # Probe does not mutate source state or create IOC rows.
    detail = client.get(f"{BASE}/{sid}", headers=admin_headers).json()
    assert detail["last_sync_status"] == "never"
    assert detail["last_sync_at"] is None and detail["next_due_at"] is None
    assert detail["last_http_status"] is None and detail["etag"] is None
    assert detail["last_sync_counts"] == {}
    db_session.expire_all()
    assert _iocs(db_session) == []
    assert _audit_count(db_session, "intel.ioc_source.test", "success") == 1

    assert client.post(f"{BASE}/999999/test", headers=admin_headers).status_code == 404

    feed_server.routes["/feed.txt"] = {"status": 500, "body": "err"}
    failed = client.post(f"{BASE}/{sid}/test", headers=admin_headers).json()
    assert failed["ok"] is False and failed["status"] == "failed"
    assert failed["http_status"] == 500 and failed["error_code"] == "http_status"
    detail2 = client.get(f"{BASE}/{sid}", headers=admin_headers).json()
    assert detail2["last_sync_status"] == "never"
    db_session.expire_all()
    assert _audit_count(db_session, "intel.ioc_source.test", "failure") == 1

    # Disabled sources can still be probed.
    client.patch(f"{BASE}/{sid}", json={"enabled": False}, headers=admin_headers)
    feed_server.routes["/feed.txt"] = {"body": "probe.example\n"}
    still = client.post(f"{BASE}/{sid}/test", headers=admin_headers).json()
    assert still["ok"] is True and still["parsed"] == 1
    assert _iocs(db_session) == []


def test_sync_lock_conflict_and_sync_all(client, admin_headers, analyst_headers, db_session, feed_server):
    feed_server.routes["/ok.txt"] = {"body": "ok1.example\nok2.example\n"}
    feed_server.routes["/bad.txt"] = {"status": 500, "body": "boom"}
    feed_server.routes["/off.txt"] = {"body": "off.example\n"}
    ok_src = _create(client, admin_headers, feed_server, path="/ok.txt")
    bad_src = _create(client, admin_headers, feed_server, path="/bad.txt", name="Bad Feed")
    off_src = _create(client, admin_headers, feed_server, path="/off.txt", name="Off Feed", enabled=False)

    assert client.post(f"{BASE}/sync-all", headers=analyst_headers).status_code == 403
    assert client.post(f"{BASE}/sync-all").status_code == 401

    # A concurrent sync on the same source is rejected with 409.
    lock = feed._acquire_sync_lock(ok_src["id"])
    try:
        conflict = _sync(client, admin_headers, ok_src["id"])
        assert conflict.status_code == 409, conflict.text
        err = conflict.json()["error"]
        assert err["code"] == "SYNC_IN_PROGRESS"
        assert err["details"]["reason"] == "sync_in_progress"
        assert err["details"]["source_id"] == ok_src["id"]
        assert not any(r["path"] == "/ok.txt" for r in feed_server.requests)
    finally:
        lock.release()

    # sync-all skips disabled sources, aggregates successes and failures.
    all_resp = client.post(f"{BASE}/sync-all", headers=admin_headers)
    assert all_resp.status_code == 200, all_resp.text
    data = all_resp.json()
    assert data["due_only"] is False
    assert data["total"] == 2 and data["succeeded"] == 1 and data["failed"] == 1
    summaries = {item["source_id"]: item for item in data["results"]}
    assert summaries[ok_src["id"]]["ok"] is True
    assert summaries[ok_src["id"]]["created"] == 2
    assert summaries[bad_src["id"]]["ok"] is False
    assert summaries[bad_src["id"]]["error_code"] == "http_status"
    assert off_src["id"] not in summaries
    assert not any(r["path"] == "/off.txt" for r in feed_server.requests)

    db_session.expire_all()
    assert sorted(row.normalized_value for row in _iocs(db_session)) == ["ok1.example", "ok2.example"]
    # Both sources now have a future next_due_at, so due_only skips them.
    due = client.post(f"{BASE}/sync-all", params={"due_only": "true"}, headers=admin_headers).json()
    assert due["total"] == 0 and due["due_only"] is True and due["results"] == []
    assert _audit_count(db_session, "intel.ioc_source.sync", "success") >= 1
    assert _audit_count(db_session, "intel.ioc_source.sync", "failure") >= 1


def test_run_due_sources_job_and_auto_sync_switch(client, admin_headers, db_session, feed_server, monkeypatch):
    feed_server.routes["/due.txt"] = {"body": "due1.example\ndue2.example\n"}
    feed_server.routes["/manual.txt"] = {"body": "manual.example\n"}
    due_src = _create(client, admin_headers, feed_server, path="/due.txt", name="Due Feed", auto_sync=True)
    _create(client, admin_headers, feed_server, path="/manual.txt", name="Manual Feed", auto_sync=False)

    assert scheduler.has_job(feed.JOB_NAME) is True

    monkeypatch.setenv(feed.AUTO_SYNC_ENV, "0")
    skipped = feed.run_due_sources_job()
    assert skipped["skipped"] is True and skipped["reason"] == "auto_sync_disabled"
    assert skipped["total"] == 0 and skipped["results"] == []
    assert feed_server.requests == []

    monkeypatch.delenv(feed.AUTO_SYNC_ENV, raising=False)
    ran = feed.run_due_sources_job()
    assert ran["skipped"] is False
    assert ran["total"] == 1 and ran["succeeded"] == 1 and ran["failed"] == 0
    assert ran["results"][0]["source_id"] == due_src["id"]
    assert ran["results"][0]["created"] == 2
    assert ran["checked_at"]
    assert [r["path"] for r in feed_server.requests] == ["/due.txt"]
    db_session.expire_all()
    assert sorted(row.normalized_value for row in _iocs(db_session)) == ["due1.example", "due2.example"]

    # Immediately after a sync nothing is due.
    again = feed.run_due_sources_job()
    assert again["total"] == 0 and again["results"] == []
    assert len(feed_server.requests) == 1

    # Force the source due and run again: updates existing and adds new entries.
    row = db_session.get(IocSource, due_src["id"])
    row.next_due_at = utcnow() - timedelta(minutes=5)
    db_session.commit()
    feed_server.routes["/due.txt"] = {"body": "due1.example\ndue3.example\n"}
    ran2 = feed.run_due_sources_job()
    assert ran2["total"] == 1 and ran2["succeeded"] == 1
    assert ran2["results"][0]["created"] == 1
    assert ran2["results"][0]["updated"] == 1
    assert ran2["results"][0]["deactivated"] == 1
    db_session.expire_all()
    by_norm = {r.normalized_value: r for r in _iocs(db_session)}
    assert by_norm["due2.example"].is_active is False
    assert by_norm["due1.example"].is_active is True
    assert by_norm["due3.example"].is_active is True
    # The manual (auto_sync off) source was never fetched.
    assert {r["path"] for r in feed_server.requests} == {"/due.txt"}


def test_sync_filters_banned_marker_lines(client, admin_headers, db_session, feed_server):
    marker = _assembled_sample().decode("ascii")
    b64 = base64.b64encode(marker.encode("ascii")).decode("ascii")
    feed_server.routes["/feed.txt"] = {
        "body": "# header\n" + marker + "\n" + b64 + "\nmalware.example\n"
    }
    src = _create(client, admin_headers, feed_server)
    res = _sync(client, admin_headers, src["id"]).json()
    assert res["ok"] is True and res["parsed"] == 1
    assert res["created"] == 1 and res["banned_lines"] == 2
    db_session.expire_all()
    rows = _iocs(db_session)
    assert len(rows) == 1 and rows[0].normalized_value == "malware.example"
    detail = client.get(f"{BASE}/{src['id']}", headers=admin_headers).json()
    assert detail["last_sync_counts"]["banned_lines"] == 2
    serialized = json.dumps(detail) + json.dumps([r.__dict__ for r in rows], default=str)
    assert marker not in serialized and b64 not in serialized
    assert feed._contains_banned_marker(marker) and feed._contains_banned_marker(b64)


def test_feed_sources_trigger_matcher_alerts_end_to_end(client, admin_headers, db_session, feed_server):
    feed_server.routes["/feed.txt"] = {
        "body": "evil-feed.example\n198.51.100.77\n",
        "etag": '"e2e"',
    }
    src = _create(client, admin_headers, feed_server, fmt="lines", threat_type="c2", confidence=90.0)
    res = _sync(client, admin_headers, src["id"]).json()
    assert res["ok"] is True and res["parsed"] == 2 and res["created"] == 2

    def _alerts():
        db = SessionLocal()
        try:
            return db.scalars(select(Alert).where(Alert.alert_type == "ioc_match").order_by(Alert.id)).all()
        finally:
            db.close()

    flow = Flow(
        src_ip="10.10.5.5",
        src_port=51000,
        dst_ip="198.51.100.77",
        dst_port=443,
        protocol="TCP",
        start_time=utcnow(),
        end_time=utcnow(),
    )
    db_session.add(flow)
    dns = DnsRecord(
        query_time=utcnow(),
        src_ip="10.10.5.5",
        src_port=52000,
        dst_ip="10.10.5.1",
        dst_port=53,
        query_name="sub.evil-feed.example",
        query_type="A",
    )
    db_session.add(dns)
    db_session.commit()
    flow_id, dns_id = flow.id, dns.id

    event_bus.emit("flow.created", {"flow_id": flow_id})
    event_bus.emit("dns.created", {"dns_record_id": dns_id})
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline and len(_alerts()) < 2:
        time.sleep(0.05)
    assert len(_alerts()) >= 2, "matcher did not create IOC alerts"
    alerts = _alerts()
    assert len(alerts) == 2
    by_type = {a.evidence["entity_type"]: a for a in alerts}
    assert set(by_type) == {"flow", "dns_record"}
    flow_alert = by_type["flow"]
    assert flow_alert.source == "intel" and flow_alert.engine == "intel"
    assert flow_alert.severity == "high"
    assert flow_alert.flow_id == flow_id
    assert flow_alert.dst_ip == "198.51.100.77"
    assert flow_alert.ioc_id is not None
    assert flow_alert.evidence["matched_value"] == "198.51.100.77"
    assert "c2" in flow_alert.evidence["ioc"]["threat_type"]
    dns_alert = by_type["dns_record"]
    assert dns_alert.dns_record_id == dns_id
    assert dns_alert.source == "intel"
    assert dns_alert.evidence["matched_value"] == "evil-feed.example"

    db_session.expire_all()
    feed_iocs = {row.normalized_value: row for row in _iocs(db_session, source="feed")}
    assert feed_iocs["198.51.100.77"].hit_count >= 1
    assert feed_iocs["198.51.100.77"].last_hit_at is not None
    assert feed_iocs["evil-feed.example"].hit_count >= 1
    assert feed_iocs["evil-feed.example"].last_hit_at is not None
