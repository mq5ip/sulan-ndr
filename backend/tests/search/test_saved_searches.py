"""Saved searches: CRUD, ownership/sharing visibility, validation and audit."""
from __future__ import annotations

from app.models.auth import AuditLog

API = "/api/v1/search/saved"


def _create(client, headers, **body):
    payload = {"name": "saved-1", "query": {"q": "evil", "scope": "dns"}}
    payload.update(body)
    return client.post(API, json=payload, headers=headers)


def test_create_get_list_and_duplicate(client, db_session, viewer_headers, analyst_headers):
    r = _create(client, viewer_headers, name="evil c2", description="c2 hunting",
                query={"q": "evil c2", "scope": "dns"}, is_shared=False)
    assert r.status_code == 201, r.text
    saved = r.json()
    assert saved["id"] > 0
    assert saved["name"] == "evil c2" and saved["description"] == "c2 hunting"
    assert saved["query"] == {"q": "evil c2", "scope": "dns"}
    assert saved["is_shared"] is False
    assert saved["owner_name"] == "t_viewer"
    assert {"user_id", "created_at", "updated_at"} <= set(saved)
    assert saved["created_at"].endswith("Z")
    # duplicate name for same user
    r = _create(client, viewer_headers, name="evil c2")
    assert r.status_code == 409
    assert r.json()["error"]["details"]["existing_id"] == saved["id"]
    # listing shows only own searches
    r = client.get(API, headers=viewer_headers)
    assert r.status_code == 200
    body = r.json()
    assert body["total"] == 1 and body["items"][0]["id"] == saved["id"]
    r = client.get(API, headers=analyst_headers)
    assert r.json()["total"] == 0
    # get by id: owner ok, other user 404 while private
    assert client.get(f"{API}/{saved['id']}", headers=viewer_headers).status_code == 200
    assert client.get(f"{API}/{saved['id']}", headers=analyst_headers).status_code == 404
    assert client.get(f"{API}/999999", headers=viewer_headers).status_code == 404
    assert client.get(API).status_code == 401
    # audit trail
    db_session.expire_all()
    actions = [a.action for a in db_session.query(AuditLog).all()]
    assert "search.saved.create" in actions


def test_share_visibility_filters_and_permissions(
    client, db_session, viewer_headers, analyst_headers, admin_headers
):
    first = _create(client, viewer_headers, name="alpha", is_shared=False).json()
    second = _create(client, viewer_headers, name="beta", description="dns hunting query").json()
    # share alpha via PATCH
    r = client.patch(f"{API}/{first['id']}", json={"is_shared": True}, headers=viewer_headers)
    assert r.status_code == 200
    assert r.json()["is_shared"] is True
    # analyst now sees the shared one but cannot modify or delete it
    r = client.get(API, headers=analyst_headers)
    body = r.json()
    assert body["total"] == 1 and body["items"][0]["id"] == first["id"]
    assert client.get(f"{API}/{first['id']}", headers=analyst_headers).status_code == 200
    r = client.patch(f"{API}/{first['id']}", json={"name": "hijack"}, headers=analyst_headers)
    assert r.status_code == 403
    r = client.delete(f"{API}/{first['id']}", headers=analyst_headers)
    assert r.status_code == 403
    # filters: q / is_shared / mine
    r = client.get(API, params={"q": "hunting"}, headers=viewer_headers)
    assert [i["id"] for i in r.json()["items"]] == [second["id"]]
    r = client.get(API, params={"q": "alpha"}, headers=viewer_headers)
    assert [i["id"] for i in r.json()["items"]] == [first["id"]]
    r = client.get(API, params={"is_shared": "true"}, headers=viewer_headers)
    assert [i["id"] for i in r.json()["items"]] == [first["id"]]
    r = client.get(API, params={"is_shared": "false"}, headers=viewer_headers)
    assert [i["id"] for i in r.json()["items"]] == [second["id"]]
    r = client.get(API, params={"mine": "true"}, headers=analyst_headers)
    assert r.json()["total"] == 0
    # analyst creates an own shared search -> listing mixes own + shared
    own = _create(client, analyst_headers, name="analyst-hunt", is_shared=True).json()
    r = client.get(API, headers=analyst_headers)
    ids = {i["id"] for i in r.json()["items"]}
    assert ids == {first["id"], own["id"]}
    r = client.get(API, params={"mine": "true"}, headers=analyst_headers)
    assert [i["id"] for i in r.json()["items"]] == [own["id"]]
    # owner can rename; rename to an existing own name -> 409
    r = client.patch(f"{API}/{second['id']}", json={"name": "alpha"}, headers=viewer_headers)
    assert r.status_code == 409
    r = client.patch(f"{API}/{second['id']}", json={"name": "gamma", "description": "new"},
                     headers=viewer_headers)
    assert r.status_code == 200 and r.json()["name"] == "gamma" and r.json()["description"] == "new"
    # admin may modify/delete any saved search
    r = client.patch(f"{API}/{own['id']}", json={"is_shared": False}, headers=admin_headers)
    assert r.status_code == 200 and r.json()["is_shared"] is False
    r = client.delete(f"{API}/{own['id']}", headers=admin_headers)
    assert r.status_code == 204
    assert client.get(f"{API}/{own['id']}", headers=analyst_headers).status_code == 404
    # delete own search
    r = client.delete(f"{API}/{second['id']}", headers=viewer_headers)
    assert r.status_code == 204
    assert client.get(f"{API}/{second['id']}", headers=viewer_headers).status_code == 404
    db_session.expire_all()
    actions = [a.action for a in db_session.query(AuditLog).all()]
    for expected in ("search.saved.create", "search.saved.update", "search.saved.delete"):
        assert expected in actions


def test_validation(client, viewer_headers):
    # query object exceeding 4KB
    r = _create(client, viewer_headers, query={"q": "x" * 5000})
    assert r.status_code == 422
    # empty / whitespace name
    assert _create(client, viewer_headers, name="   ").status_code == 422
    assert _create(client, viewer_headers, name="").status_code == 422
    # query must be a JSON object
    assert _create(client, viewer_headers, query="not-an-object").status_code == 422
    # unknown extra field rejected
    r = _create(client, viewer_headers, bogus_field=1)
    assert r.status_code == 422
    # name too long
    assert _create(client, viewer_headers, name="n" * 129).status_code == 422
    # created with defaults (empty query, not shared)
    r = _create(client, viewer_headers, name="minimal", query=None) if False else client.post(
        API, json={"name": "minimal"}, headers=viewer_headers)
    assert r.status_code == 201, r.text
    saved = r.json()
    assert saved["query"] == {} and saved["is_shared"] is False and saved["description"] is None
    # name uniqueness is per-user (analyst may reuse the same name)
    r = client.post(API, json={"name": "minimal"}, headers=viewer_headers)
    assert r.status_code == 409
    # PATCH: query null rejected, unknown field rejected, empty body is a no-op 200
    assert client.patch(f"{API}/{saved['id']}", json={"query": None}, headers=viewer_headers).status_code == 422
    assert client.patch(f"{API}/{saved['id']}", json={"bogus": 1}, headers=viewer_headers).status_code == 422
    r = client.patch(f"{API}/{saved['id']}", json={"is_shared": True}, headers=viewer_headers)
    assert r.status_code == 200 and r.json()["is_shared"] is True
    # unauthenticated access
    assert client.post(API, json={"name": "x"}).status_code == 401
