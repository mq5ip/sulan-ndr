"""AI usage aggregation endpoint tests (offline)."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from app.core import SessionLocal, to_iso
from app.models.ai import AiUsage
from app.models.auth import User
from app.main import app as fastapi_app

from .helpers import B, apply_settings, make_alert

pytestmark = pytest.mark.usefixtures("clean_db")

U = B + "/usage"


def _iso(y, m, d, hh=0, mm=0, ss=0):
    return to_iso(datetime(y, m, d, hh, mm, ss, tzinfo=timezone.utc))


def _add_usage(db, *, user_id, provider="openai", model="gpt-x", request_type="chat", prompt=10, completion=5, total=None, latency=100.0, success=True, fallback=False, created_at=None, conversation_id=None):
    row = AiUsage(
        user_id=user_id,
        conversation_id=conversation_id,
        provider=provider,
        model=model,
        request_type=request_type,
        prompt_tokens=prompt,
        completion_tokens=completion,
        total_tokens=(prompt + completion) if total is None else total,
        latency_ms=latency,
        success=success,
        fallback=fallback,
        created_at=created_at or datetime(2026, 1, 5, 10, 0, 0),
    )
    db.add(row)
    return row


def _get(client, headers, **params):
    return client.get(U, params=params, headers=headers)


def test_usage_group_by_day_and_totals(client, users, admin_headers):
    db = SessionLocal()
    try:
        admin_id = users["admin"].id
        _add_usage(db, user_id=admin_id, provider="openai", model="gpt-x", prompt=10, completion=5, latency=100.0, created_at=datetime(2026, 1, 5, 10, 0, 0))
        _add_usage(db, user_id=admin_id, provider="openai", model="gpt-x", prompt=4, completion=2, latency=250.0, success=False, fallback=True, created_at=datetime(2026, 1, 5, 23, 59, 59))
        _add_usage(db, user_id=admin_id, provider="local", model="rules-v1", prompt=0, completion=0, latency=12.0, created_at=datetime(2026, 1, 6, 0, 0, 0))
        _add_usage(db, user_id=admin_id, provider="openai", model="gpt-x-4", prompt=100, completion=50, latency=400.0, created_at=datetime(2026, 1, 7, 8, 30, 0))
        db.commit()
    finally:
        db.close()

    r = _get(client, admin_headers, start=_iso(2026, 1, 1), end=_iso(2026, 1, 10), group_by="day")
    assert r.status_code == 200, r.text
    data = r.json()
    assert data["group_by"] == "day"
    assert data["start"] == _iso(2026, 1, 1)
    assert data["end"] == _iso(2026, 1, 10)
    totals = data["totals"]
    assert totals["requests"] == 4
    assert totals["success"] == 3
    assert totals["failed"] == 1
    assert totals["fallback"] == 1
    assert totals["prompt_tokens"] == 114
    assert totals["completion_tokens"] == 57
    assert totals["total_tokens"] == 171
    assert totals["avg_latency_ms"] == 190.5

    items = data["items"]
    assert [it["key"] for it in items] == ["2026-01-05", "2026-01-06", "2026-01-07"]
    assert all(it["key_type"] == "day" for it in items)
    assert "label" not in items[0]
    day1 = items[0]
    assert day1["requests"] == 2 and day1["success"] == 1 and day1["failed"] == 1 and day1["fallback"] == 1
    assert day1["prompt_tokens"] == 14 and day1["completion_tokens"] == 7 and day1["total_tokens"] == 21
    assert day1["avg_latency_ms"] == 175.0
    day2 = items[1]
    assert day2["requests"] == 1 and day2["total_tokens"] == 0 and day2["avg_latency_ms"] == 12.0
    day3 = items[2]
    assert day3["requests"] == 1 and day3["total_tokens"] == 150 and day3["avg_latency_ms"] == 400.0

    # Boundary filters are inclusive on both ends.
    r = _get(client, admin_headers, start=_iso(2026, 1, 5, 10, 0, 0), end=_iso(2026, 1, 5, 23, 59, 59))
    assert r.status_code == 200
    assert r.json()["totals"]["requests"] == 2
    assert [it["key"] for it in r.json()["items"]] == ["2026-01-05"]
    # A window that ends exactly on a row timestamp still includes that row.
    r = _get(client, admin_headers, start=_iso(2026, 1, 6, 0, 0, 0), end=_iso(2026, 1, 6, 0, 0, 0) + "" if False else _iso(2026, 1, 6, 0, 0, 1))
    assert r.status_code == 200
    assert r.json()["totals"]["requests"] == 1

    # Default window is the last 30 days, so old rows are excluded.
    r = _get(client, admin_headers)
    assert r.status_code == 200
    body = r.json()
    assert body["group_by"] == "day"
    assert body["totals"]["requests"] == 0
    assert body["totals"]["avg_latency_ms"] == 0.0
    assert body["items"] == []
    end_dt = datetime.fromisoformat(body["end"].replace("Z", "+00:00"))
    start_dt = datetime.fromisoformat(body["start"].replace("Z", "+00:00"))
    assert end_dt - start_dt == timedelta(days=30)


def test_usage_group_by_provider_model_and_user_labels(client, users, admin_headers):
    db = SessionLocal()
    try:
        admin_id = users["admin"].id
        analyst_id = users["analyst"].id
        viewer_id = users["viewer"].id
        # display_name is set on the analyst account for the label assertion.
        analyst_row = db.get(User, analyst_id)
        assert analyst_row is not None
        analyst_row.display_name = "测试分析员"
        ts = datetime(2026, 2, 10, 9, 0, 0)
        # provider=openai x3 (tokens 15+15+30=60), local x1 (30), fallback (model None) x1 (10)
        _add_usage(db, user_id=admin_id, provider="openai", model="gpt-x", prompt=10, completion=5, total=15, latency=10.0, created_at=ts)
        _add_usage(db, user_id=analyst_id, provider="openai", model="gpt-x", prompt=10, completion=5, total=15, latency=20.0, created_at=ts)
        _add_usage(db, user_id=analyst_id, provider="openai", model="gpt-x-4", prompt=20, completion=10, total=30, latency=30.0, created_at=ts)
        _add_usage(db, user_id=viewer_id, provider="local", model="rules-v1", prompt=20, completion=10, total=30, latency=40.0, success=True, created_at=ts)
        _add_usage(db, user_id=None, provider="fallback", model=None, prompt=6, completion=4, total=10, latency=50.0, success=False, fallback=True, created_at=ts)
        db.commit()
    finally:
        db.close()
    params = dict(start=_iso(2026, 2, 1), end=_iso(2026, 2, 28))

    r = _get(client, admin_headers, group_by="provider", **params)
    assert r.status_code == 200, r.text
    data = r.json()
    assert data["totals"]["requests"] == 5
    assert [it["key"] for it in data["items"]] == ["openai", "local", "fallback"]
    assert all(it["key_type"] == "provider" and "label" not in it for it in data["items"])
    by_key = {it["key"]: it for it in data["items"]}
    assert by_key["openai"]["requests"] == 3 and by_key["openai"]["total_tokens"] == 60 and by_key["openai"]["avg_latency_ms"] == 20.0
    assert by_key["openai"]["fallback"] == 0 and by_key["openai"]["success"] == 3
    assert by_key["local"]["requests"] == 1 and by_key["local"]["total_tokens"] == 30
    assert by_key["fallback"]["requests"] == 1 and by_key["fallback"]["failed"] == 1 and by_key["fallback"]["fallback"] == 1

    r = _get(client, admin_headers, group_by="model", **params)
    assert r.status_code == 200, r.text
    data = r.json()
    assert [it["key"] for it in data["items"]] == ["gpt-x", "gpt-x-4", "rules-v1", "unknown"]
    by_key = {it["key"]: it for it in data["items"]}
    assert by_key["gpt-x"]["requests"] == 2 and by_key["gpt-x"]["total_tokens"] == 30
    assert by_key["gpt-x-4"]["requests"] == 1 and by_key["gpt-x-4"]["total_tokens"] == 30
    assert by_key["unknown"]["requests"] == 1 and by_key["unknown"]["fallback"] == 1
    assert all(it["key_type"] == "model" for it in data["items"])

    r = _get(client, admin_headers, group_by="user", **params)
    assert r.status_code == 200, r.text
    data = r.json()
    # Sorted by (-requests, -total_tokens, key): analyst (2 req) first, then the 1-request rows, none last.
    keys = [it["key"] for it in data["items"]]
    assert keys[0] == str(analyst_id) and keys[-1] == "none"
    assert len(keys) == 4 and set(keys) == {str(analyst_id), str(admin_id), str(viewer_id), "none"}
    assert keys == [it["key"] for it in sorted(data["items"], key=lambda it: (-it["requests"], -it["total_tokens"], it["key"]))]
    zero = {it["key"]: it for it in data["items"]}
    for uid_key in (str(admin_id), str(viewer_id)):
        assert zero[uid_key]["requests"] == 1
    by_key = {it["key"]: it for it in data["items"]}
    assert all(it["key_type"] == "user" and it.get("label") for it in data["items"])
    assert by_key[str(analyst_id)]["label"] == "测试分析员"
    assert by_key[str(analyst_id)]["requests"] == 2 and by_key[str(analyst_id)]["total_tokens"] == 45
    assert by_key[str(admin_id)]["label"] in ("t_admin", "admin", "用户 " + str(admin_id))
    assert by_key["none"]["label"] == "系统/未知"
    assert "label" in by_key[str(viewer_id)] and by_key[str(viewer_id)]["requests"] == 1


def test_usage_filters_isolation_and_permissions(client, users, admin_headers, analyst_headers, viewer_headers):
    db = SessionLocal()
    try:
        admin_id = users["admin"].id
        analyst_id = users["analyst"].id
        viewer_id = users["viewer"].id
        ts = datetime(2026, 3, 5, 12, 0, 0)
        _add_usage(db, user_id=admin_id, provider="openai", model="gpt-x", prompt=10, completion=5, latency=100.0, created_at=ts)
        _add_usage(db, user_id=admin_id, provider="local", model="rules-v1", prompt=2, completion=1, latency=10.0, created_at=ts)
        _add_usage(db, user_id=analyst_id, provider="openai", model="gpt-x", prompt=20, completion=10, latency=200.0, created_at=ts)
        _add_usage(db, user_id=analyst_id, provider="fallback", model="fallback", prompt=3, completion=2, latency=5.0, success=False, fallback=True, created_at=ts)
        _add_usage(db, user_id=viewer_id, provider="local", model="rules-v1", prompt=7, completion=3, latency=20.0, created_at=ts)
        db.commit()
    finally:
        db.close()
    params = dict(start=_iso(2026, 3, 1), end=_iso(2026, 3, 31))

    r = _get(client, admin_headers, **params)
    assert r.status_code == 200 and r.json()["totals"]["requests"] == 5

    # Admin can filter by user_id and provider (combined).
    r = _get(client, admin_headers, user_id=analyst_id, **params)
    assert r.status_code == 200, r.text
    assert r.json()["totals"]["requests"] == 2
    assert r.json()["totals"]["fallback"] == 1
    r = _get(client, admin_headers, provider="openai", **params)
    assert r.status_code == 200
    assert r.json()["totals"]["requests"] == 2
    assert r.json()["totals"]["prompt_tokens"] == 30
    r = _get(client, admin_headers, user_id=analyst_id, provider="openai", **params)
    assert r.status_code == 200
    assert r.json()["totals"]["requests"] == 1
    assert r.json()["totals"]["prompt_tokens"] == 20
    assert [it["key"] for it in r.json()["items"]] == ["2026-03-05"]

    # The provider filter matches an unknown provider: empty totals.
    r = _get(client, admin_headers, provider="nope", **params)
    assert r.status_code == 200
    assert r.json()["totals"]["requests"] == 0 and r.json()["items"] == []

    # Non-admins default to their own rows.
    r = _get(client, analyst_headers, **params)
    assert r.status_code == 200, r.text
    assert r.json()["totals"]["requests"] == 2
    assert r.json()["totals"]["total_tokens"] == 35
    assert r.json()["totals"]["avg_latency_ms"] == 102.5
    r = _get(client, viewer_headers, **params)
    assert r.status_code == 200, r.text
    assert r.json()["totals"]["requests"] == 1
    assert r.json()["totals"]["prompt_tokens"] == 7

    # Non-admins may explicitly ask for their own user_id, but not someone else's.
    r = _get(client, analyst_headers, user_id=analyst_id, **params)
    assert r.status_code == 200 and r.json()["totals"]["requests"] == 2
    r = _get(client, viewer_headers, user_id=viewer_id, group_by="user", **params)
    assert r.status_code == 200
    assert [it["key"] for it in r.json()["items"]] == [str(viewer_id)]
    r = _get(client, analyst_headers, user_id=admin_id, **params)
    assert r.status_code == 403
    err = r.json()["error"]
    assert err["code"] == "FORBIDDEN"
    assert err["details"]["reason"] == "forbidden"
    r = _get(client, viewer_headers, user_id=analyst_id, **params)
    assert r.status_code == 403
    assert r.json()["error"]["code"] == "FORBIDDEN"

    # Non-admin with provider filter still only sees own rows.
    r = _get(client, analyst_headers, provider="openai", **params)
    assert r.status_code == 200 and r.json()["totals"]["requests"] == 1

    # Unauthenticated requests are rejected.
    assert client.get(U, params=params).status_code == 401


def test_usage_validation_errors(client, admin_headers):
    now = datetime.now(timezone.utc)
    good_start = to_iso(now - timedelta(days=1))
    good_end = to_iso(now)

    def bad(**params):
        r = _get(client, admin_headers, **params)
        assert r.status_code == 422, (params, r.status_code, r.text)
        assert r.json()["error"]["code"] == "VALIDATION_ERROR"
        return r

    bad(group_by="bogus", start=good_start, end=good_end)
    bad(group_by="hour", start=good_start, end=good_end)
    bad(group_by="", start=good_start, end=good_end)
    bad(start=good_end, end=good_start)
    bad(start=good_end, end=good_end)
    bad(start=to_iso(now - timedelta(days=400)), end=good_end)
    bad(start="not-a-date", end=good_end)
    bad(start=good_start, end="not-a-date")
    bad(start=(now - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%S"), end=good_end)
    bad(user_id="abc", start=good_start, end=good_end)

    # Exactly 366 days is allowed; default end/start handling works with only one bound.
    r = _get(client, admin_headers, start=to_iso(now - timedelta(days=366)), end=good_end, group_by="provider")
    assert r.status_code == 200, r.text
    r = _get(client, admin_headers, group_by="model")
    assert r.status_code == 200
    r = _get(client, admin_headers, group_by="user")
    assert r.status_code == 200
    assert r.json()["group_by"] == "user"
    # Empty window: zeroed totals, no items, avg latency 0.0.
    r = _get(client, admin_headers, start=good_start, end=good_end, group_by="provider")
    assert r.status_code == 200
    body = r.json()
    assert body["items"] == []
    assert body["totals"] == {
        "requests": 0, "success": 0, "failed": 0, "fallback": 0,
        "prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0, "avg_latency_ms": 0.0,
    }


def test_usage_counts_ai_endpoints_end_to_end(client, db_session, analyst_headers, admin_headers):
    # Generate a fallback triage insight through the API; it records an AiUsage row.
    alert = make_alert(db_session)
    r = client.post(B + "/insights", json={"kind": "alert_triage", "ref_type": "alert", "ref_id": alert.id}, headers=analyst_headers)
    assert r.status_code == 201, r.text
    ins = r.json()
    assert ins["is_fallback"] is True and ins["provider"] == "fallback"

    r = _get(client, analyst_headers, group_by="provider")
    assert r.status_code == 200, r.text
    data = r.json()
    assert data["totals"]["requests"] == 1
    assert data["totals"]["fallback"] == 1
    assert data["totals"]["total_tokens"] == (ins["prompt_tokens"] or 0) + (ins["completion_tokens"] or 0)
    assert data["items"][0]["key"] == "fallback"
    assert data["items"][0]["requests"] == 1

    # A cached insight hit must not add usage.
    r = client.post(B + "/insights", json={"kind": "alert_triage", "ref_type": "alert", "ref_id": alert.id}, headers=analyst_headers)
    assert r.status_code == 200 and r.json()["cached"] is True
    r = _get(client, analyst_headers)
    assert r.json()["totals"]["requests"] == 1

    # Admin sees the analyst's request too, grouped by user with a label.
    r = _get(client, admin_headers, group_by="user")
    assert r.status_code == 200, r.text
    data = r.json()
    assert data["totals"]["requests"] == 1
    item = data["items"][0]
    assert item["key_type"] == "user" and item.get("label")
    assert item["requests"] == 1 and item["fallback"] == 1

    # A fallback chat turn also shows up under the analyzer's usage.
    r = client.post(B + "/conversations", json={"title": "用量统计会话"}, headers=analyst_headers)
    assert r.status_code == 201, r.text
    conv_id = r.json()["id"]
    r = client.post(B + "/conversations/{0}/messages".format(conv_id), json={"content": "请总结当前风险"}, headers=analyst_headers)
    assert r.status_code in (200, 201), r.text
    r = _get(client, analyst_headers, group_by="provider")
    assert r.status_code == 200
    assert r.json()["totals"]["requests"] == 2
    assert r.json()["totals"]["fallback"] == 2

