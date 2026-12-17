"""Tests for /system/info and GeoIP management (system domain, t13)."""
from __future__ import annotations

import json

from sqlalchemy import select

from app.models.system import GeoIpRecord

API = "/api/v1"


def _geo_items(client, headers, **params):
    resp = client.get(f"{API}/system/geoip/records", headers=headers, params={"page_size": 200, **params})
    assert resp.status_code == 200, resp.text
    return resp.json()


# ---------------------------------------------------------------------------
# /system/info
# ---------------------------------------------------------------------------
def test_system_info_shape_and_permissions(client, viewer_headers, analyst_headers, admin_headers):
    assert client.get(f"{API}/system/info").status_code == 401
    for headers in (viewer_headers, analyst_headers, admin_headers):
        resp = client.get(f"{API}/system/info", headers=headers)
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert body["app"]["name"] == "溯澜 NDR"
        assert body["app"]["api_version"] == "v1"
        assert body["app"]["version"]
        assert body["app"]["started_at"].endswith("Z")
        assert isinstance(body["app"]["uptime_seconds"], (int, float))
        assert body["app"]["uptime_seconds"] >= 0

        platform_info = body["platform"]
        assert platform_info["system"]
        assert platform_info["python_version"]
        assert isinstance(platform_info["is_linux"], bool)
        assert platform_info["hostname"]

        host = body["host"]
        assert host["cpu_count"] >= 1
        assert isinstance(host["ip_addresses"], list)
        assert host["memory_total_bytes"] > 0
        assert host["disk_total_bytes"] > 0
        assert host["data_dir"]
        assert "hostname" in host

        features = body["features"]
        for key in (
            "demo_mode",
            "real_capture",
            "simulated_capture",
            "live_response",
            "host_ops",
            "raw_socket",
            "ai_remote",
            "ai_enabled",
            "tts_enabled",
            "notifications_enabled",
            "offline_signature_upgrade",
            "sandbox_dynamic",
        ):
            assert key in features, key
        assert features["sandbox_dynamic"] is False
        assert features["offline_signature_upgrade"] is True
        assert features["demo_mode"] is False
        assert features["host_ops"] is False  # env gate NDR_HOST_OPS_ENABLED=false in tests
        assert features["live_response"] is False
        assert features["real_capture"] == (features["raw_socket"] and not features["demo_mode"])
        assert features["simulated_capture"] is (not features["real_capture"])

        limits = body["limits"]
        assert limits["page_size_max"] == 200
        assert limits["request_body_max_mb"] == 10
        assert limits["pcap_extract_max_packets"] == 1000000

        time_info = body["time"]
        assert time_info["server_time"].endswith("Z")
        assert time_info["timezone"]
        assert time_info["utc_offset"] is None or time_info["utc_offset"][0] in "+-"


def test_system_info_reflects_settings(client, admin_headers, viewer_headers):
    resp = client.put(
        f"{API}/system/settings",
        headers=admin_headers,
        json={"items": [{"key": "site.timezone", "value": "UTC"}]},
    )
    assert resp.status_code == 200, resp.text
    info = client.get(f"{API}/system/info", headers=viewer_headers).json()
    assert info["time"]["timezone"] == "UTC"
    assert info["time"]["utc_offset"] == "+00:00"


# ---------------------------------------------------------------------------
# GeoIP
# ---------------------------------------------------------------------------
def test_geoip_demo_seed_and_lookup(client, viewer_headers):
    demo = _geo_items(client, viewer_headers, is_demo="true")
    assert demo["total"] >= 3
    cidrs = {item["cidr"] for item in demo["items"]}
    assert "203.0.113.0/24" in cidrs
    assert all(item["is_demo"] is True and item["source"] == "demo" for item in demo["items"])

    resp = client.get(f"{API}/system/geoip/lookup", headers=viewer_headers, params={"ip": "203.0.113.55"})
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["matched"] is True
    assert body["country_code"] == "NL"
    assert body["cidr"] == "203.0.113.0/24"
    assert body["is_demo"] is True
    assert body["ip"] == "203.0.113.55"

    resp = client.get(f"{API}/system/geoip/lookup", headers=viewer_headers, params={"ip": "8.8.8.8"})
    body = resp.json()
    # 8.8.8.8 is resolved by the bundled DB-IP Lite dataset (t34) when no DB
    # record covers it. Reserved 240.0.0.0/4 stays unmatched.
    assert body["matched"] is True
    assert body["country_code"] == "US"
    assert body["source"] == "builtin"
    assert body["is_demo"] is False
    assert body["cidr"]
    body = client.get(f"{API}/system/geoip/lookup", headers=viewer_headers, params={"ip": "240.0.0.1"}).json()
    assert body["matched"] is False
    assert body["country_code"] is None
    assert body["cidr"] is None

    # private demo ranges still take priority over the built-in dataset
    body = client.get(
        f"{API}/system/geoip/lookup", headers=viewer_headers, params={"ip": "192.168.10.20"}
    ).json()
    assert body["matched"] is True and body["country_code"] == "CN"

    # invalid ip -> 422
    resp = client.get(f"{API}/system/geoip/lookup", headers=viewer_headers, params={"ip": "not-an-ip"})
    assert resp.status_code == 422
    assert resp.json()["error"]["code"] == "VALIDATION_ERROR"

    # permissions
    assert client.get(f"{API}/system/geoip/lookup", params={"ip": "8.8.8.8"}).status_code == 401


def test_geoip_longest_prefix_match(client, admin_headers, viewer_headers):
    resp = client.post(
        f"{API}/system/geoip/records",
        headers=admin_headers,
        json={"cidr": "8.8.8.0/24", "country_code": "US", "country_name": "United States"},
    )
    assert resp.status_code == 201, resp.text
    body = client.get(
        f"{API}/system/geoip/lookup", headers=viewer_headers, params={"ip": "8.8.8.8"}
    ).json()
    assert body["matched"] is True and body["country_code"] == "US" and body["cidr"] == "8.8.8.0/24"
    # A record without coordinates falls back to the country's representative centroid.
    assert body["latitude"] == 39.5 and body["longitude"] == -99.06

    resp = client.post(
        f"{API}/system/geoip/records",
        headers=admin_headers,
        json={"cidr": "8.8.8.0/25", "country_code": "CA", "country_name": "Canada", "asn": "AS64500"},
    )
    assert resp.status_code == 201, resp.text
    body = client.get(
        f"{API}/system/geoip/lookup", headers=viewer_headers, params={"ip": "8.8.8.8"}
    ).json()
    assert body["country_code"] == "CA" and body["cidr"] == "8.8.8.0/25"
    # 8.8.8.200 is outside /25 -> falls back to /24
    body = client.get(
        f"{API}/system/geoip/lookup", headers=viewer_headers, params={"ip": "8.8.8.200"}
    ).json()
    assert body["country_code"] == "US" and body["cidr"] == "8.8.8.0/24"

    # deleting the more specific range restores /24
    items = _geo_items(client, viewer_headers, q="8.8.8.0/25")["items"]
    rid = next(item["id"] for item in items if item["cidr"] == "8.8.8.0/25")
    assert client.delete(f"{API}/system/geoip/records/{rid}", headers=admin_headers).status_code == 204
    body = client.get(
        f"{API}/system/geoip/lookup", headers=viewer_headers, params={"ip": "8.8.8.8"}
    ).json()
    assert body["country_code"] == "US"


def test_geoip_crud_validation_and_permissions(
    client, admin_headers, analyst_headers, viewer_headers, users, db_session
):
    assert client.get(f"{API}/system/geoip/records", headers=viewer_headers).status_code == 200
    assert client.get(f"{API}/system/geoip/records").status_code == 401
    assert client.post(
        f"{API}/system/geoip/records", headers=viewer_headers, json={"cidr": "1.2.3.0/24", "country_code": "US"}
    ).status_code == 403
    assert client.post(
        f"{API}/system/geoip/records", headers=analyst_headers, json={"cidr": "1.2.3.0/24", "country_code": "US"}
    ).status_code == 403

    payload = {
        "cidr": "192.0.2.128/25",
        "country_code": "us",
        "country_name": "United States",
        "region": "California",
        "city": "Los Angeles",
        "latitude": 34.05,
        "longitude": -118.24,
        "asn": "AS64533",
        "as_org": "Example Org",
    }
    resp = client.post(f"{API}/system/geoip/records", headers=admin_headers, json=payload)
    assert resp.status_code == 201, resp.text
    created = resp.json()
    assert created["cidr"] == "192.0.2.128/25"
    assert created["country_code"] == "US"  # normalized to upper case
    assert created["country_name"] == "United States"
    assert created["city"] == "Los Angeles"
    assert created["is_demo"] is False
    assert created["source"] == "manual"
    assert created["created_at"].endswith("Z")
    assert created["updated_at"] == created["created_at"]
    rid = created["id"]

    # duplicate CIDR -> 409
    resp = client.post(f"{API}/system/geoip/records", headers=admin_headers, json=payload)
    assert resp.status_code == 409
    err = resp.json()["error"]
    assert err["code"] == "CONFLICT"
    assert err["details"]["reason"] == "cidr_exists"

    # invalid payloads -> 422
    bad_payloads = [
        {"cidr": "not-a-cidr", "country_code": "US"},
        {"cidr": "10.1.2.0/24", "country_code": "USA"},
        {"cidr": "10.1.2.0/24", "country_code": "U1"},
        {"cidr": "10.1.2.0/24", "country_code": "US", "latitude": 91},
        {"cidr": "10.1.2.0/24", "country_code": "US", "longitude": -181},
        {"cidr": "10.1.2.0/24", "country_code": "US", "unknown_field": 1},
        {"cidr": "10.1.2.0/24"},
    ]
    for bad in bad_payloads:
        resp = client.post(f"{API}/system/geoip/records", headers=admin_headers, json=bad)
        assert resp.status_code == 422, (bad, resp.text)
        assert resp.json()["error"]["code"] == "VALIDATION_ERROR"

    # update (partial)
    resp = client.patch(
        f"{API}/system/geoip/records/{rid}",
        headers=admin_headers,
        json={"city": "San Diego", "as_org": "Updated Org"},
    )
    assert resp.status_code == 200, resp.text
    updated = resp.json()
    assert updated["city"] == "San Diego"
    assert updated["as_org"] == "Updated Org"
    assert updated["country_code"] == "US"
    assert updated["cidr"] == "192.0.2.128/25"

    # empty update -> 422; unknown id -> 404; analyst update -> 403
    assert client.patch(f"{API}/system/geoip/records/{rid}", headers=admin_headers, json={}).status_code == 422
    assert client.patch(
        f"{API}/system/geoip/records/999999", headers=admin_headers, json={"city": "X"}
    ).status_code == 404
    assert client.patch(
        f"{API}/system/geoip/records/{rid}", headers=analyst_headers, json={"city": "X"}
    ).status_code == 403

    # update to an existing CIDR -> 409
    resp = client.post(
        f"{API}/system/geoip/records",
        headers=admin_headers,
        json={"cidr": "10.99.0.0/16", "country_code": "DE"},
    )
    other_id = resp.json()["id"]
    resp = client.patch(
        f"{API}/system/geoip/records/{other_id}", headers=admin_headers, json={"cidr": "192.0.2.128/25"}
    )
    assert resp.status_code == 409
    assert resp.json()["error"]["details"]["reason"] == "cidr_exists"

    # audit trail
    logs = client.get(
        f"{API}/audit-logs", headers=admin_headers, params={"action": "system.geoip.create", "page_size": 50}
    )
    assert logs.status_code == 200, logs.text
    assert logs.json()["total"] >= 1

    # delete
    assert client.delete(f"{API}/system/geoip/records/{other_id}", headers=admin_headers).status_code == 204
    assert client.delete(f"{API}/system/geoip/records/{other_id}", headers=admin_headers).status_code == 404
    assert client.delete(
        f"{API}/system/geoip/records/{rid}", headers=analyst_headers
    ).status_code == 403
    assert client.delete(f"{API}/system/geoip/records/{rid}", headers=admin_headers).status_code == 204
    row = db_session.scalar(select(GeoIpRecord).where(GeoIpRecord.id == rid))
    assert row is None


def test_geoip_list_filters_sort_and_pagination(client, admin_headers, viewer_headers):
    resp = _geo_items(client, viewer_headers, country_code="nl")
    assert resp["total"] == 1
    assert resp["items"][0]["country_code"] == "NL"
    # filter by q (city / as_org / cidr)
    resp = _geo_items(client, viewer_headers, q="amsterdam")
    assert resp["total"] == 1
    resp = _geo_items(client, viewer_headers, q="203.0.113")
    assert resp["total"] == 1
    resp = _geo_items(client, viewer_headers, source="manual")
    assert resp["total"] == 0

    resp = client.get(
        f"{API}/system/geoip/records",
        headers=viewer_headers,
        params={"sort": "bogus"},
    )
    assert resp.status_code == 422
    assert resp.json()["error"]["code"] == "VALIDATION_ERROR"

    resp = client.get(
        f"{API}/system/geoip/records",
        headers=viewer_headers,
        params={"sort": "-id", "page": 1, "page_size": 2},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["page_size"] == 2
    assert len(body["items"]) <= 2
    assert body["pages"] >= 3
    ids = [item["id"] for item in body["items"]]
    assert ids == sorted(ids, reverse=True)

    # default sort by cidr asc
    resp = client.get(f"{API}/system/geoip/records", headers=viewer_headers, params={"page_size": 200}).json()
    cidrs = [item["cidr"] for item in resp["items"]]
    assert cidrs == sorted(cidrs)


def test_geoip_import_export_and_reload(client, admin_headers, analyst_headers, viewer_headers):
    # ---- JSON import
    records = [
        {"cidr": "198.18.0.0/15", "country_code": "jp", "country_name": "Japan", "city": "Tokyo"},
        {"cidr": "198.19.0.0/16", "country_code": "FR", "country_name": "France"},
        {"cidr": "bad-cidr", "country_code": "US"},
        {"cidr": "198.20.0.0/16", "country_code": "TOOLONG"},
    ]
    resp = client.post(
        f"{API}/system/geoip/import",
        headers=admin_headers,
        json={"format": "json", "content": json.dumps(records), "mode": "skip"},
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["total"] == 4
    assert body["created"] == 2
    assert body["updated"] == 0
    assert body["skipped"] == 0
    assert body["failed"] == 2
    assert len(body["errors"]) == 2
    assert {err["line"] for err in body["errors"]} == {3, 4}
    assert all(err["message"] for err in body["errors"])

    # skip mode re-import
    resp = client.post(
        f"{API}/system/geoip/import",
        headers=admin_headers,
        json={"format": "json", "content": json.dumps(records[:2]), "mode": "skip"},
    )
    body = resp.json()
    assert body["created"] == 0 and body["skipped"] == 2 and body["failed"] == 0

    # upsert mode updates existing
    updated_records = [{"cidr": "198.18.0.0/15", "country_code": "JP", "city": "Osaka"}]
    resp = client.post(
        f"{API}/system/geoip/import",
        headers=admin_headers,
        json={"format": "json", "content": json.dumps(updated_records), "mode": "upsert"},
    )
    body = resp.json()
    assert body["updated"] == 1 and body["created"] == 0
    lookup = client.get(
        f"{API}/system/geoip/lookup", headers=viewer_headers, params={"ip": "198.18.5.5"}
    ).json()
    assert lookup["matched"] is True and lookup["city"] == "Osaka"

    # malformed JSON body content -> 422
    resp = client.post(
        f"{API}/system/geoip/import",
        headers=admin_headers,
        json={"format": "json", "content": "{not-json", "mode": "skip"},
    )
    assert resp.status_code == 422
    assert resp.json()["error"]["code"] == "VALIDATION_ERROR"

    # ---- CSV import
    csv_text = (
        "cidr,country_code,country_name,region,city,latitude,longitude,asn,as_org\n"
        "198.51.100.0/25,US,United States,California,Test City,34.1,-118.2,AS64999,Test Org\n"
        "198.51.101.0/24,DE,Germany,,,,,,\n"
        "198.51.102.0/24,DEU,Germany,,,,,,\n"
    )
    resp = client.post(
        f"{API}/system/geoip/import",
        headers=admin_headers,
        json={"format": "csv", "content": csv_text, "mode": "skip"},
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["total"] == 3
    assert body["created"] == 2
    assert body["failed"] == 1
    assert body["errors"][0]["line"] == 4

    # import permissions
    assert client.post(
        f"{API}/system/geoip/import",
        headers=viewer_headers,
        json={"format": "json", "content": "[]", "mode": "skip"},
    ).status_code == 403

    # ---- export CSV
    resp = client.get(f"{API}/system/geoip/export", headers=admin_headers, params={"format": "csv"})
    assert resp.status_code == 200, resp.text
    assert resp.headers["content-type"].startswith("text/csv")
    assert "attachment" in resp.headers["content-disposition"]
    assert resp.headers["content-disposition"].endswith('.csv"')
    assert resp.headers["x-content-type-options"] == "nosniff"
    rows_count = int(resp.headers["x-export-rows"])
    assert rows_count >= 8
    lines = resp.text.strip().splitlines()
    assert lines[0] == "cidr,country_code,country_name,region,city,latitude,longitude,asn,as_org"
    assert len(lines) == rows_count + 1
    assert any(line.startswith("198.51.100.0/25,US,United States,California,Test City,34.1,-118.2,AS64999,Test Org") for line in lines)

    # ---- export JSON
    resp = client.get(f"{API}/system/geoip/export", headers=admin_headers, params={"format": "json"})
    assert resp.status_code == 200, resp.text
    assert resp.headers["content-type"].startswith("application/json")
    assert "attachment" in resp.headers["content-disposition"]
    data = json.loads(resp.text)
    assert isinstance(data, list) and len(data) == rows_count
    assert {"cidr", "country_code", "country_name", "city", "asn", "as_org"} <= set(data[0].keys())
    assert "id" not in data[0]

    # invalid export format / permissions
    assert client.get(f"{API}/system/geoip/export", headers=admin_headers, params={"format": "xml"}).status_code == 422
    assert client.get(f"{API}/system/geoip/export", headers=viewer_headers).status_code == 403
    assert client.get(f"{API}/system/geoip/export", headers=analyst_headers).status_code == 403

    # ---- reload
    resp = client.post(f"{API}/system/geoip/reload", headers=admin_headers)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["reloaded"] is True
    assert body["records"] == rows_count
    assert body["demo_records"] >= 3
    assert isinstance(body["duration_ms"], (int, float))
    assert client.post(f"{API}/system/geoip/reload", headers=viewer_headers).status_code == 403
    assert client.post(f"{API}/system/geoip/reload", headers=analyst_headers).status_code == 403
