"""IOC library tests: CRUD, validation, import/export round-trip, batch, stats, RBAC."""
from __future__ import annotations

import csv
import io
import json

import pytest
from sqlalchemy import select

from app.models import Ioc


def _create(client, headers, **body):
    payload = {"ioc_type": "ip", "value": "1.2.3.4"}
    payload.update(body)
    return client.post("/api/v1/intel/iocs", json=payload, headers=headers)


def test_ioc_create_defaults_and_normalization(client, analyst_headers, viewer_headers, db_session):
    r = _create(client, analyst_headers, ioc_type="domain", value="  EVIL.Example.COM. ")
    assert r.status_code == 201, r.text
    d = r.json()
    assert d["ioc_type"] == "domain"
    assert d["value"] == "  EVIL.Example.COM. " or d["value"] == "EVIL.Example.COM."
    assert d["normalized_value"] == "evil.example.com"
    assert d["threat_type"] == "unknown" or isinstance(d["threat_type"], str)
    assert d["threat_level"] == "malicious"
    assert float(d["confidence"]) == 80.0
    assert d["source"] == "manual"
    assert d["tlp"] == "amber"
    assert d["is_active"] is True
    assert d["hit_count"] == 0
    assert d["tags"] == []
    for key in ("id", "source_ref", "description", "first_seen", "last_seen", "expires_at", "last_hit_at",
                "created_by", "created_at", "updated_at"):
        assert key in d, key
    assert d["created_at"].endswith("Z")

    # URL normalization: lowercase scheme/host, strip default port
    r2 = _create(client, analyst_headers, ioc_type="url", value="HTTP://Bad.Example.COM:80/Path?q=1")
    assert r2.status_code == 201, r2.text
    assert r2.json()["normalized_value"] == "http://bad.example.com/Path?q=1"
    r3 = _create(client, analyst_headers, ioc_type="url", value="https://Bad.Example.com:443/x")
    assert r3.json()["normalized_value"] == "https://bad.example.com/x"
    # hash lowercase
    h = "A" * 32
    r4 = _create(client, analyst_headers, ioc_type="md5", value=h)
    assert r4.status_code == 201, r4.text
    assert r4.json()["normalized_value"] == "a" * 32
    # ip compressed lowercase
    r5 = _create(client, analyst_headers, ioc_type="ip", value="2001:0DB8:0000:0000:0000:0000:0000:0001")
    assert r5.status_code == 201, r5.text
    assert r5.json()["normalized_value"] == "2001:db8::1"
    # email lowercase
    r6 = _create(client, analyst_headers, ioc_type="email", value="Attacker@Evil.COM")
    assert r6.json()["normalized_value"] == "attacker@evil.com"
    # explicit metadata
    r7 = _create(client, analyst_headers, ioc_type="ja3", value="EB1D94DAA7E0344597E756A1FB6E7054",
                 threat_type="c2", threat_level="suspicious", confidence=55, description="ja3 c2",
                 tags=["c2", "tls"], tlp="red", source="demo", source_ref="unit-test",
                 expires_at="2030-01-01T00:00:00Z")
    assert r7.status_code == 201, r7.text
    d7 = r7.json()
    assert d7["normalized_value"] == "eb1d94daa7e0344597e756a1fb6e7054"
    assert d7["threat_type"] == "c2" and d7["threat_level"] == "suspicious"
    assert d7["confidence"] == 55.0 and d7["tags"] == ["c2", "tls"]
    assert d7["tlp"] == "red" and d7["source"] == "demo" and d7["source_ref"] == "unit-test"
    assert d7["expires_at"].startswith("2030-01-01T00:00:00")

    # viewer cannot create
    assert _create(client, viewer_headers, value="9.9.9.9").status_code == 403
    assert _create(client, {}, value="9.9.9.9").status_code == 401


@pytest.mark.parametrize("ioc_type,value", [
    ("ip", "not-an-ip"),
    ("ip", "999.1.1.1"),
    ("domain", "nodot"),
    ("domain", "-bad-.example.com"),
    ("md5", "abc123"),
    ("sha256", "z" * 64),
    ("url", "ftp://example.com/x"),
    ("url", "http://"),
    ("email", "not-an-email"),
    ("ja3", "xyz"),
    ("bogus", "1.2.3.4"),
])
def test_ioc_validation_errors(client, analyst_headers, ioc_type, value):
    r = _create(client, analyst_headers, ioc_type=ioc_type, value=value)
    assert r.status_code == 422, (ioc_type, value, r.text)
    assert r.json()["error"]["code"] == "VALIDATION_ERROR"


def test_ioc_invalid_levels_and_ranges(client, analyst_headers):
    assert _create(client, analyst_headers, value="1.1.1.1", threat_level="horrible").status_code == 422
    assert _create(client, analyst_headers, value="1.1.1.2", confidence=150).status_code == 422
    assert _create(client, analyst_headers, value="1.1.1.3", confidence=-1).status_code == 422
    assert _create(client, analyst_headers, value="1.1.1.4", tlp="purple").status_code == 422
    assert _create(client, analyst_headers, value="1.1.1.5", expires_at="2030-01-01T00:00:00").status_code == 422


def test_ioc_duplicate_conflict(client, analyst_headers):
    r1 = _create(client, analyst_headers, ioc_type="domain", value="dup.example.com")
    assert r1.status_code == 201
    r2 = _create(client, analyst_headers, ioc_type="domain", value="DUP.example.com.")
    assert r2.status_code == 409, r2.text
    err = r2.json()["error"]
    assert err["code"] == "CONFLICT"
    assert err["details"]["existing_id"] == r1.json()["id"]


def test_ioc_get_patch_delete(client, analyst_headers, viewer_headers):
    r = _create(client, analyst_headers, ioc_type="ip", value="45.9.148.1", threat_type="c2", tags=["a"])
    iid = r.json()["id"]
    g = client.get(f"/api/v1/intel/iocs/{iid}", headers=viewer_headers)
    assert g.status_code == 200 and g.json()["id"] == iid
    assert client.get("/api/v1/intel/iocs/999999", headers=viewer_headers).status_code == 404

    p = client.patch(f"/api/v1/intel/iocs/{iid}", json={
        "threat_type": "botnet", "threat_level": "suspicious", "confidence": 42.5,
        "description": "updated", "tags": ["x", "y"], "tlp": "green", "is_active": False,
        "expires_at": "2031-05-05T00:00:00Z", "source_ref": "ref-2",
    }, headers=analyst_headers)
    assert p.status_code == 200, p.text
    d = p.json()
    assert d["threat_type"] == "botnet" and d["threat_level"] == "suspicious"
    assert d["confidence"] == 42.5 and d["description"] == "updated" and d["tags"] == ["x", "y"]
    assert d["tlp"] == "green" and d["is_active"] is False and d["source_ref"] == "ref-2"
    assert d["expires_at"].startswith("2031-05-05T00:00:00")
    # clear expiry
    p2 = client.patch(f"/api/v1/intel/iocs/{iid}", json={"expires_at": None, "is_active": True}, headers=analyst_headers)
    assert p2.status_code == 200, p2.text
    assert p2.json()["expires_at"] is None and p2.json()["is_active"] is True
    # invalid patch value
    p3 = client.patch(f"/api/v1/intel/iocs/{iid}", json={"threat_level": "nope"}, headers=analyst_headers)
    assert p3.status_code == 422
    # viewer cannot patch/delete
    assert client.patch(f"/api/v1/intel/iocs/{iid}", json={"description": "x"}, headers=viewer_headers).status_code == 403
    assert client.delete(f"/api/v1/intel/iocs/{iid}", headers=viewer_headers).status_code == 403
    d1 = client.delete(f"/api/v1/intel/iocs/{iid}", headers=analyst_headers)
    assert d1.status_code == 204
    assert client.get(f"/api/v1/intel/iocs/{iid}", headers=viewer_headers).status_code == 404
    assert client.delete(f"/api/v1/intel/iocs/{iid}", headers=analyst_headers).status_code == 404


def test_ioc_list_filters_and_pagination(client, analyst_headers, viewer_headers):
    items = [
        ("ip", "10.9.9.1", {"threat_type": "c2", "threat_level": "malicious", "tags": ["t1"]}),
        ("ip", "10.9.9.2", {"threat_type": "scan", "threat_level": "suspicious", "tags": ["t2"]}),
        ("domain", "alpha.example.com", {"threat_type": "phishing", "threat_level": "malicious", "tags": ["t1", "t2"]}),
        ("md5", "b" * 32, {"threat_type": "malware", "threat_level": "malicious", "expires_at": "2020-01-01T00:00:00Z"}),
        ("url", "http://gamma.example.com/x", {"threat_type": "c2", "threat_level": "malicious", "source": "demo"}),
    ]
    ids = []
    for t, v, extra in items:
        r = _create(client, analyst_headers, ioc_type=t, value=v, **extra)
        assert r.status_code == 201, r.text
        ids.append(r.json()["id"])

    def get(qs):
        rr = client.get(f"/api/v1/intel/iocs?{qs}", headers=viewer_headers)
        assert rr.status_code == 200, rr.text
        return rr.json()

    # is_active is not part of the create body: disable via PATCH
    pr = client.patch(f"/api/v1/intel/iocs/{ids[1]}", json={"is_active": False}, headers=analyst_headers)
    assert pr.status_code == 200 and pr.json()["is_active"] is False

    assert get("")["total"] == 5
    assert get("ioc_type=domain")["items"][0]["value"] == "alpha.example.com"
    assert get("threat_type=c2")["total"] == 2
    assert get("threat_level=suspicious")["total"] == 1
    assert get("source=demo")["total"] == 1
    assert get("is_active=false")["total"] == 1
    assert get("tag=t2")["total"] == 2
    assert get("expired=true")["total"] == 1 and get("expired=false")["total"] == 4
    assert get("q=phishing")["total"] == 1
    assert get("q=alpha")["total"] == 1
    page = get("page=1&page_size=2&sort=created_at")
    assert page["total"] == 5 and len(page["items"]) == 2 and page["pages"] == 3
    assert page["items"][0]["id"] == ids[0]  # ascending by created_at
    assert get("page=3&page_size=2")["items"][0]["id"] == ids[0]  # default sort -created_at
    assert get("page=3&page_size=2&sort=created_at")["items"][0]["id"] == ids[4]
    # invalid filters
    assert client.get("/api/v1/intel/iocs?threat_level=bogus", headers=viewer_headers).status_code == 422
    assert client.get("/api/v1/intel/iocs?start=2026-01-01T00:00:00", headers=viewer_headers).status_code == 422
    assert client.get("/api/v1/intel/iocs?ioc_type=bogus", headers=viewer_headers).status_code == 422


def test_ioc_import_csv_json_txt(client, analyst_headers, viewer_headers, db_session):
    csv_content = (
        "ioc_type,value,threat_type,threat_level,confidence,description,tags,expires_at,source\n"
        "ip,8.8.4.4,c2,malicious,90,google dns c2,dns|google,,threatbook\n"
        "domain,BAD.example.com,phishing,malicious,70,,phish,,import\n"
        "ip,not-an-ip,c2,malicious,90,,,,\n"
        "domain,good.example.com,benign,benign,10,,,,\n"
        "ip,8.8.4.4,dup,malicious,50,,,,\n"
    )
    r = client.post("/api/v1/intel/iocs/import", json={"format": "csv", "content": csv_content}, headers=analyst_headers)
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["total"] == 5
    assert d["created"] == 3
    assert d["skipped"] == 1
    assert d["failed"] == 1
    assert len(d["errors"]) == 1 and d["errors"][0]["line"] >= 1
    # check created records incl. per-row source and pipe-separated tags
    g = client.get("/api/v1/intel/iocs?ioc_type=ip", headers=viewer_headers).json()
    row = [x for x in g["items"] if x["value"] == "8.8.4.4"][0]
    assert row["source"] == "threatbook"
    assert row["tags"] == ["dns", "google"]
    assert row["normalized_value"] == "8.8.4.4"
    assert row["confidence"] == 90.0
    dom = client.get("/api/v1/intel/iocs?q=bad.example.com", headers=viewer_headers).json()["items"][0]
    assert dom["normalized_value"] == "bad.example.com" and dom["source"] == "import"

    # upsert updates existing
    csv_up = "ioc_type,value,threat_type,threat_level,confidence\nip,8.8.4.4,updated-type,suspicious,33\n"
    r2 = client.post("/api/v1/intel/iocs/import", json={"format": "csv", "content": csv_up, "mode": "upsert"},
                     headers=analyst_headers)
    assert r2.status_code == 200, r2.text
    assert r2.json()["updated"] == 1 and r2.json()["created"] == 0
    g2 = client.get("/api/v1/intel/iocs?ioc_type=ip", headers=viewer_headers).json()
    row2 = [x for x in g2["items"] if x["value"] == "8.8.4.4"][0]
    assert row2["threat_type"] == "updated-type" and row2["threat_level"] == "suspicious" and row2["confidence"] == 33.0

    # JSON import: array or {"items": [...]}
    json_items = [
        {"ioc_type": "sha256", "value": "c" * 64, "threat_type": "ransomware", "threat_level": "malicious", "confidence": 95},
        {"ioc_type": "ip", "value": "bad value", "threat_level": "malicious"},
    ]
    r3 = client.post("/api/v1/intel/iocs/import", json={"format": "json", "content": json.dumps(json_items)},
                     headers=analyst_headers)
    assert r3.status_code == 200, r3.text
    assert r3.json()["created"] == 1 and r3.json()["failed"] == 1
    r4 = client.post("/api/v1/intel/iocs/import",
                     json={"format": "json", "content": json.dumps({"items": [{"ioc_type": "ip", "value": "31.13.64.1"}]})},
                     headers=analyst_headers)
    assert r4.status_code == 200 and r4.json()["created"] == 1
    # malformed JSON -> reported failure or 422, never 500
    r5 = client.post("/api/v1/intel/iocs/import", json={"format": "json", "content": "{not json"}, headers=analyst_headers)
    assert r5.status_code in (200, 422)
    if r5.status_code == 200:
        assert r5.json()["created"] == 0 and r5.json()["failed"] >= 1

    # TXT import with auto type inference and explicit "type value" lines
    txt = "# comment\n1.2.3.4\nhttp://txt.example.com/a\nuser@mail.example.com\n" + "d" * 40 + "\ndomain txt-domain.example.org\n"
    r6 = client.post("/api/v1/intel/iocs/import", json={"format": "txt", "content": txt, "source": "manual-txt"},
                     headers=analyst_headers)
    assert r6.status_code == 200, r6.text
    j6 = r6.json()
    assert j6["created"] == 5, j6
    items6 = client.get("/api/v1/intel/iocs?page_size=100", headers=viewer_headers).json()["items"]
    by_val = {x["normalized_value"]: x for x in items6}
    assert "1.2.3.4" in by_val and by_val["1.2.3.4"]["ioc_type"] == "ip"
    assert by_val["1.2.3.4"]["threat_level"] == "malicious" and by_val["1.2.3.4"]["threat_type"] == "unknown"
    assert by_val["http://txt.example.com/a"]["ioc_type"] == "url"
    assert by_val["user@mail.example.com"]["ioc_type"] == "email"
    assert ("d" * 40) in by_val and by_val["d" * 40]["ioc_type"] == "sha1"
    assert by_val["txt-domain.example.org"]["ioc_type"] == "domain"
    assert all(x["source"] == "manual-txt" for x in items6 if x["normalized_value"] in
               ("1.2.3.4", "http://txt.example.com/a", "user@mail.example.com", "d" * 40, "txt-domain.example.org"))

    # dry-run imports nothing
    before = client.get("/api/v1/intel/iocs?page_size=1", headers=viewer_headers).json()["total"]
    r7 = client.post("/api/v1/intel/iocs/import",
                     json={"format": "txt", "content": "50.60.70.80\n", "dry_run": True}, headers=analyst_headers)
    assert r7.status_code == 200, r7.text
    assert r7.json()["created"] == 1 and r7.json()["dry_run"] is True
    after = client.get("/api/v1/intel/iocs?page_size=1", headers=viewer_headers).json()["total"]
    assert after == before

    # viewer cannot import
    r8 = client.post("/api/v1/intel/iocs/import", json={"format": "txt", "content": "1.1.1.1"}, headers=viewer_headers)
    assert r8.status_code == 403
    # oversized payload -> 413
    big = "x" * (2 * 1024 * 1024 + 10)
    r9 = client.post("/api/v1/intel/iocs/import", json={"format": "txt", "content": big}, headers=analyst_headers)
    assert r9.status_code == 413, r9.text
    assert r9.json()["error"]["details"]["limit"] == "2MB"


def test_ioc_export_roundtrip_csv_and_json(client, analyst_headers, viewer_headers, db_session):
    now = "2026-06-01T12:00:00Z"
    seed = [
        {"ioc_type": "ip", "value": "203.0.113.55", "threat_type": "c2", "threat_level": "malicious",
         "confidence": 91.5, "description": "c2 server, with comma", "tags": ["c2", "apt"], "tlp": "red",
         "source": "threatbook", "source_ref": "tb-1", "expires_at": "2030-01-01T00:00:00Z"},
        {"ioc_type": "domain", "value": "Evil.Example.com", "threat_type": "dga", "threat_level": "suspicious",
         "confidence": 60, "description": "dga domain", "tags": ["dga"], "source": "manual",
         "first_seen": now, "last_seen": now},
        {"ioc_type": "url", "value": "http://Evil.example.com:80/payload.bin", "threat_type": "malware",
         "threat_level": "malicious", "confidence": 85, "tags": ["malware", "url"], "source": "urlhaus"},
        {"ioc_type": "sha256", "value": "E" * 64, "threat_type": "ransomware", "threat_level": "malicious",
         "confidence": 99, "tags": [], "source": "import"},
        {"ioc_type": "ja3", "value": "eb1d94daa7e0344597e756a1fb6e7054", "threat_type": "c2",
         "threat_level": "suspicious", "confidence": 70, "source": "demo"},
        {"ioc_type": "email", "value": "Bad@Guy.example", "threat_type": "phishing", "threat_level": "malicious",
         "confidence": 77, "source": "import"},
    ]
    for s in seed:
        rr = _create(client, analyst_headers, **s)
        assert rr.status_code == 201, rr.text
    before = {x["normalized_value"]: x for x in
              client.get("/api/v1/intel/iocs?page_size=100", headers=viewer_headers).json()["items"]}
    assert len(before) == 6

    csv_fields = ["ioc_type", "normalized_value", "threat_type", "threat_level", "confidence",
                  "description", "tags", "source", "expires_at"]
    json_fields = csv_fields + ["tlp", "source_ref", "is_active", "first_seen", "last_seen"]

    def cycle(fmt):
        compare_fields = csv_fields if fmt == "csv" else json_fields
        snapshot = {x["normalized_value"]: x for x in
                    client.get("/api/v1/intel/iocs?page_size=100", headers=viewer_headers).json()["items"]}
        e = client.get(f"/api/v1/intel/iocs/export?format={fmt}", headers=viewer_headers)
        assert e.status_code == 200, e.text
        cd = e.headers.get("content-disposition", "")
        assert "attachment" in cd and f".{fmt}" in cd
        assert e.headers.get("x-content-type-options") == "nosniff"
        body = e.content.decode("utf-8")
        # wipe the library
        all_items = client.get("/api/v1/intel/iocs?page_size=100", headers=analyst_headers).json()["items"]
        ids = [x["id"] for x in all_items]
        br = client.post("/api/v1/intel/iocs/batch", json={"action": "delete", "ids": ids}, headers=analyst_headers)
        assert br.status_code == 200 and br.json()["affected"] == len(ids)
        assert client.get("/api/v1/intel/iocs", headers=viewer_headers).json()["total"] == 0
        # import back
        im = client.post("/api/v1/intel/iocs/import", json={"format": fmt, "content": body}, headers=analyst_headers)
        assert im.status_code == 200, im.text
        j = im.json()
        assert j["created"] == 6 and j["failed"] == 0 and j["skipped"] == 0, j
        after = {x["normalized_value"]: x for x in
                 client.get("/api/v1/intel/iocs?page_size=100", headers=viewer_headers).json()["items"]}
        assert set(after) == set(snapshot)
        for key in snapshot:
            for f in compare_fields:
                assert after[key].get(f) == snapshot[key].get(f), (fmt, key, f, after[key].get(f), snapshot[key].get(f))
        if fmt == "csv":
            rows = list(csv.DictReader(io.StringIO(body)))
            assert list(rows[0].keys()) == ["ioc_type", "value", "threat_type", "threat_level", "confidence",
                                            "description", "tags", "expires_at", "source"]
            assert len(rows) == 6
        else:
            rows = json.loads(body)
            assert isinstance(rows, list) and len(rows) == 6
        return body

    csv_body = cycle("csv")
    json_body = cycle("json")
    # exporting again after JSON re-import must not drift
    e_again = client.get("/api/v1/intel/iocs/export?format=json&threat_type=c2", headers=viewer_headers)
    assert e_again.status_code == 200
    subset = json.loads(e_again.content.decode("utf-8"))
    assert {x["value"].lower().rstrip(".") for x in subset} == {"203.0.113.55", "eb1d94daa7e0344597e756a1fb6e7054"}
    assert "203.0.113.55" in csv_body and "203.0.113.55" in json_body
    # tag filter on export
    e_tag = client.get("/api/v1/intel/iocs/export?format=json&tag=dga", headers=viewer_headers)
    assert create_ids(e_tag) == {"evil.example.com"}
    # bad format -> 422; viewer can export; unauth denied
    assert client.get("/api/v1/intel/iocs/export?format=xml", headers=viewer_headers).status_code == 422
    assert client.get("/api/v1/intel/iocs/export", headers={}).status_code == 401


def create_ids(resp):
    data = json.loads(resp.content.decode("utf-8"))
    out = set()
    for x in data:
        v = str(x["value"]).strip().lower().rstrip(".")
        if "://" in v:
            v = v.replace(":80/", "/").replace(":443/", "/")
        out.add(v)
    return out


def test_ioc_batch_and_stats(client, analyst_headers, viewer_headers, db_session):
    ids = []
    for i in range(4):
        r = _create(client, analyst_headers, ioc_type="ip", value=f"198.51.100.{i + 1}",
                    threat_type="c2" if i < 2 else "scan",
                    threat_level="malicious" if i != 2 else "suspicious",
                    expires_at="2020-01-01T00:00:00Z" if i == 3 else None)
        ids.append(r.json()["id"])
    r = client.post("/api/v1/intel/iocs/batch", json={"action": "disable", "ids": [ids[0], ids[1], 999999]},
                    headers=analyst_headers)
    assert r.status_code == 200, r.text
    assert r.json()["affected"] == 2 and r.json()["missing_ids"] == [999999]
    r = client.post("/api/v1/intel/iocs/batch", json={"action": "enable", "ids": ids[:2]}, headers=analyst_headers)
    assert r.json()["affected"] == 2
    r = client.post("/api/v1/intel/iocs/batch", json={"action": "explode", "ids": ids}, headers=analyst_headers)
    assert r.status_code == 422
    r = client.post("/api/v1/intel/iocs/batch", json={"action": "delete", "ids": ids[:2]}, headers=analyst_headers)
    assert r.json()["affected"] == 2 and r.json()["missing_ids"] == []

    st = client.get("/api/v1/intel/stats", headers=viewer_headers)
    assert st.status_code == 200, st.text
    s = st.json()
    assert s["total"] == 2
    assert s["active"] == 1
    assert s["expired"] == 1
    assert s["by_type"].get("ip") == 2
    assert s["by_level"].get("malicious") == 1 and s["by_level"].get("suspicious") == 1
    assert {x["threat_type"]: x["count"] for x in s["by_threat_type"]} == {"scan": 2}
    assert s["hits_total"] in (0, None) or isinstance(s["hits_total"], int)
    assert isinstance(s["top_hit"], list)
    assert s["updated_at"].endswith("Z")

    # simulate hits to see top_hit listing
    rows = db_session.scalars(select(Ioc).where(Ioc.value == "198.51.100.3")).all()
    rows[0].hit_count = 5
    db_session.commit()
    s2 = client.get("/api/v1/intel/stats", headers=viewer_headers).json()
    assert s2["hits_total"] >= 5
    assert s2["top_hit"][0]["value"] == "198.51.100.3" and s2["top_hit"][0]["hit_count"] == 5
