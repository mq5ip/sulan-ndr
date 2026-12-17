"""Audit log listing, filtering and export."""
from __future__ import annotations

import csv
import io
import json

from tests.conftest import TEST_PASSWORD, login


def test_audit_records_login_and_requests(client, users, admin_headers, viewer_headers):
    assert client.get("/api/v1/health").status_code == 200
    assert login(client, users["analyst"].username, TEST_PASSWORD).status_code == 200
    r = client.post(
        "/api/v1/users",
        headers={**admin_headers, "X-Request-ID": "create-user-rid"},
        json={"username": "audited-user", "password": TEST_PASSWORD, "role": "viewer"},
    )
    assert r.status_code == 201

    # viewer / analyst cannot read audit logs
    assert client.get("/api/v1/audit-logs", headers=viewer_headers).status_code == 403

    r = client.get("/api/v1/audit-logs", headers=admin_headers)
    assert r.status_code == 200
    body = r.json()
    assert body["total"] >= 2
    assert set(body.keys()) >= {"items", "total", "page", "page_size", "pages"}
    actions = [i["action"] for i in body["items"]]
    assert "user.create" in actions
    assert "auth.login" in actions

    # Filter by action + outcome
    r = client.get("/api/v1/audit-logs?action=user.create", headers=admin_headers)
    items = r.json()["items"]
    assert len(items) == 1
    row = items[0]
    assert row["resource_type"] == "user"
    assert row["status_code"] == 201
    assert row["request_id"] == "create-user-rid"
    assert row["username"] == users["admin"].username
    assert row["created_at"].endswith("Z")

    r = client.get("/api/v1/audit-logs?action=auth.login&outcome=success", headers=admin_headers)
    assert [i["action"] for i in r.json()["items"]] == ["auth.login"]

    # q searches action / path / username
    r = client.get("/api/v1/audit-logs?q=t_admin", headers=admin_headers)
    assert r.json()["items"], "q should match username"
    assert all(i["username"] == "t_admin" for i in r.json()["items"])
    r = client.get("/api/v1/audit-logs?q=/api/v1/auth/login", headers=admin_headers)
    assert r.json()["items"], "q should match path"
    assert all(i["path"] == "/api/v1/auth/login" for i in r.json()["items"])
    r = client.get("/api/v1/audit-logs?q=user.create", headers=admin_headers)
    assert r.json()["total"] == 1


def test_audit_export_csv_and_json(client, users, admin_headers, viewer_headers):
    login(client, users["viewer"].username, TEST_PASSWORD)
    login(client, users["viewer"].username, "Bad@12345")

    assert client.get("/api/v1/audit-logs/export", headers=viewer_headers).status_code == 403

    r = client.get("/api/v1/audit-logs/export?format=csv", headers=admin_headers)
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/csv")
    assert "attachment" in r.headers["content-disposition"]
    assert ".csv" in r.headers["content-disposition"]
    assert r.headers.get("X-Content-Type-Options") == "nosniff"
    assert int(r.headers["X-Export-Rows"]) >= 2
    rows = list(csv.DictReader(io.StringIO(r.text)))
    assert rows and {"id", "action", "outcome", "created_at"} <= set(rows[0].keys())

    r = client.get("/api/v1/audit-logs/export?format=json&action=auth.login", headers=admin_headers)
    assert r.status_code == 200
    assert "application/json" in r.headers["content-type"]
    assert "attachment" in r.headers["content-disposition"]
    data = json.loads(r.text)
    assert isinstance(data, list)
    assert all(item["action"] == "auth.login" for item in data)

    # The export itself is audited.
    r = client.get("/api/v1/audit-logs?action=audit.export", headers=admin_headers)
    assert r.json()["total"] >= 2

    r = client.get("/api/v1/audit-logs/export?format=xml", headers=admin_headers)
    assert r.status_code == 422
    assert r.json()["error"]["code"] == "VALIDATION_ERROR"


def test_audit_filters_by_time(client, admin_headers):
    r = client.get("/api/v1/audit-logs?start=2099-01-01T00:00:00Z", headers=admin_headers)
    assert r.status_code == 200
    assert r.json()["total"] == 0
    r = client.get("/api/v1/audit-logs?start=2000-01-01T00:00:00Z&end=2000-01-02T00:00:00Z", headers=admin_headers)
    assert r.json()["total"] == 0
    r = client.get("/api/v1/audit-logs?start=not-a-time", headers=admin_headers)
    assert r.status_code == 422


def test_audit_logs_are_paginated(client, users, admin_headers):
    for _ in range(5):
        assert login(client, users["analyst"].username, TEST_PASSWORD).status_code == 200
    first = client.get(
        "/api/v1/audit-logs", headers=admin_headers,
        params={"action": "auth.login", "page": 1, "page_size": 2, "sort": "-created_at"},
    )
    assert first.status_code == 200
    body1 = first.json()
    assert body1["page"] == 1 and body1["page_size"] == 2
    assert body1["total"] >= 5 and len(body1["items"]) == 2
    assert body1["pages"] == (body1["total"] + 1) // 2
    second = client.get(
        "/api/v1/audit-logs", headers=admin_headers,
        params={"action": "auth.login", "page": 2, "page_size": 2, "sort": "-created_at"},
    )
    body2 = second.json()
    assert len(body2["items"]) == 2
    ids1 = {item["id"] for item in body1["items"]}
    ids2 = {item["id"] for item in body2["items"]}
    assert ids1.isdisjoint(ids2)
    # Page size above the documented maximum is rejected rather than returning unbounded rows.
    too_big = client.get("/api/v1/audit-logs", headers=admin_headers, params={"page_size": 100000})
    assert too_big.status_code == 422
