"""Reference GeoIP catalogue tests: country names/centroids and major places.

The place catalogue is static reference geography. These tests ensure it is
valid, isolated from IP results, additive, and never claims city precision for
a country-only IP lookup. No external network is used.
"""
from __future__ import annotations

import ipaddress
import json
import math
import re

from app.domains.system import geoip, geoip_data

GEO = "/api/v1/system/geoip"
_COUNTRY_CODE = re.compile(r"^[A-Z]{2}$")


def _places_document() -> dict:
    return json.loads(geoip_data.places_metadata_path().read_text(encoding="utf-8"))


def test_country_reference_covers_every_catalogue_code_with_zh_and_centroid():
    path = geoip_data.countries_metadata_path()
    countries = json.loads(path.read_text(encoding="utf-8"))
    assert len(countries) == 250
    assert geoip_data.country_name_zh(" us ") == "美国"
    assert geoip_data.country_name_zh("XX") is None
    assert geoip_data.country_name_zh(None) is None
    assert geoip_data.country_name_zh(123) is None
    expected_zh = {
        "CN": "中国", "HK": "中国香港", "TW": "中国台湾", "MO": "中国澳门",
        "SG": "新加坡", "XK": "科索沃", "US": "美国", "AQ": "南极洲",
    }
    zh_names: set[str] = set()
    for code, item in countries.items():
        assert _COUNTRY_CODE.fullmatch(code) and code == code.upper(), code
        name = item["name"]
        name_zh = item["name_zh"]
        lat, lon = item["latitude"], item["longitude"]
        assert isinstance(name, str) and name.strip() and name == name.strip()
        assert isinstance(name_zh, str) and name_zh.strip() and name_zh == name_zh.strip()
        assert all(ord(ch) >= 128 for ch in name_zh), (code, name_zh)
        assert isinstance(lat, (int, float)) and not isinstance(lat, bool)
        assert isinstance(lon, (int, float)) and not isinstance(lon, bool)
        assert math.isfinite(lat) and math.isfinite(lon)
        assert -90 <= lat <= 90 and -180 <= lon <= 180
        zh_names.add(name_zh)
        assert geoip_data._country_info(code) == (name, float(lat), float(lon))
        assert geoip_data.country_name_zh(code) == name_zh
    assert len(zh_names) == 250
    assert all(countries[code]["name_zh"] == label for code, label in expected_zh.items())
    # Adding display names did not change existing English/centroid semantics.
    assert geoip_data._country_info("EU") == ("EU", None, None)
    assert geoip_data._country_info("__") == ("__", None, None)
    assert "Natural Earth" in geoip_data.GEO_REFERENCE_ATTRIBUTION
    assert "public domain" in geoip_data.GEO_REFERENCE_ATTRIBUTION


def test_curated_places_are_valid_sorted_and_cover_major_cities():
    countries = json.loads(geoip_data.countries_metadata_path().read_text(encoding="utf-8"))
    doc = _places_document()
    source_bytes = geoip_data.places_metadata_path().read_bytes()
    places = doc["places"]
    assert doc["schema"] == 1
    assert "1:10m" in doc["source"]
    assert doc["source_url"].startswith("https://raw.githubusercontent.com/nvkelso/natural-earth-vector/")
    assert doc["source_url"].endswith("/geojson/ne_10m_populated_places_simple.geojson")
    assert re.fullmatch(r"[0-9a-f]{64}", doc["source_sha256"])
    # Provenance hash is for the Natural Earth source file consumed at build time
    # (not for this derived, filtered catalogue).
    assert doc["source_sha256"] == "fd3fa867a320cbd5c5b6bb5bc550afeec2939fb2cef688e508007282a55ac42f"
    assert "adm0cap=1" in doc["selection"] and "top-3" in doc["selection"]
    assert len(places) == 849 and len(source_bytes) < 200_000
    covered = {item["country_code"] for item in places}
    assert len(covered) == 225
    uncovered = sorted(set(countries) - covered)
    assert len(uncovered) == 25
    assert {"AI", "AQ", "BV", "HM", "NR", "NU", "TF", "UM"}.issubset(uncovered)
    assert "AQ" not in covered  # research stations are deliberately not presented as cities
    keys = set()
    for index, place in enumerate(places):
        assert set(place) == {
            "country_code", "name", "name_ascii", "region", "latitude", "longitude", "capital", "population",
        }
        code = place["country_code"]
        assert code in countries and code != "AQ"
        for field in ("name", "name_ascii"):
            value = place[field]
            assert isinstance(value, str) and value.strip() and value == value.strip()
        region = place["region"]
        assert region is None or (isinstance(region, str) and region.strip() and region == region.strip())
        lat, lon = place["latitude"], place["longitude"]
        assert isinstance(lat, (int, float)) and not isinstance(lat, bool)
        assert isinstance(lon, (int, float)) and not isinstance(lon, bool)
        assert math.isfinite(lat) and math.isfinite(lon) and -90 <= lat <= 90 and -180 <= lon <= 180
        assert isinstance(place["capital"], bool)
        assert type(place["population"]) is int and place["population"] >= 0
        key = (code, place["name"], region, lat, lon)
        assert key not in keys
        keys.add(key)
        if index:
            previous = places[index - 1]
            assert (previous["country_code"], not previous["capital"], -previous["population"], previous["name"], previous["region"] or "") <= (
                code, not place["capital"], -place["population"], place["name"], region or "",
            )
    assert sum(1 for item in places if item["capital"]) == 199
    assert len({(item["country_code"], item["name"]) for item in places}) == 849
    by_code: dict[str, list[dict]] = {}
    for item in places:
        by_code.setdefault(item["country_code"], []).append(item)
    names = lambda code: [item["name"] for item in by_code[code]]
    assert names("US")[:2] == ["Washington, D.C.", "New York"]
    assert names("CN")[:4] == ["Beijing", "Shanghai", "Guangzhou", "Shenzhen"]
    assert names("SG") == ["Singapore"] and by_code["SG"][0]["capital"] is True
    assert names("HK") == ["Hong Kong"] and names("MO") == ["Macau"]
    assert names("TW")[:2] == ["Taipei", "New Taipei"]
    assert names("XK")[0] == "Pristina" and by_code["XK"][0]["capital"] is True
    # The conflicting Natural Earth record is excluded, while actual Niamey remains.
    assert [(item["name"], item["name_ascii"], item["region"]) for item in by_code["NE"] if item["name"] == "Niamey"] == [
        ("Niamey", "Niamey", "Niamey"),
    ]


def test_reference_catalog_and_status_expose_counts_and_deep_copies(monkeypatch):
    catalog = geoip_data.get_reference_catalog()
    assert catalog["country_count"] == 250
    assert catalog["countries_with_zh"] == 250
    assert catalog["place_count"] == 849
    assert catalog["countries_with_places"] == 225
    assert len(catalog["countries_without_places"]) == 25
    assert catalog["attribution"] == geoip_data.GEO_REFERENCE_ATTRIBUTION
    assert [item["country_code"] for item in catalog["countries"]] == sorted(item["country_code"] for item in catalog["countries"])
    assert len(catalog["countries"]) == 250
    cn = next(item for item in catalog["countries"] if item["country_code"] == "CN")
    assert cn["country_name_zh"] == "中国"
    assert cn["latitude"] == 36.61 and cn["longitude"] == 103.87
    assert len(cn["cities"]) == 40 and cn["cities"][0]["name"] == "Beijing"
    assert cn["cities"][0]["capital"] is True
    # Mutating returned data must not poison the cache or future requests.
    cn["cities"].clear()
    cn["cities"].append({"name": "fabricated"})
    cn["country_name_zh"] = "mutated"
    fresh = geoip_data.get_reference_catalog()
    fresh_cn = next(item for item in fresh["countries"] if item["country_code"] == "CN")
    assert len(fresh_cn["cities"]) == 40 and fresh_cn["cities"][0]["name"] == "Beijing"
    assert fresh_cn["country_name_zh"] == "中国"
    status = geoip_data.get_status()
    assert status["builtin"]["record_count"] == 711_225
    reference = status["builtin"]["reference"]
    assert reference == {
        "country_count": 250,
        "countries_with_zh": 250,
        "place_count": 849,
        "countries_with_places": 225,
        "countries_without_places": catalog["countries_without_places"],
        "attribution": geoip_data.GEO_REFERENCE_ATTRIBUTION,
    }
    # The summary is cheap to reuse and still isolated from caller mutation.
    reference["countries_without_places"].append("ZZ")
    assert len(geoip_data.get_status()["builtin"]["reference"]["countries_without_places"]) == 25


def test_places_failure_is_reported_without_breaking_country_lookup(monkeypatch, tmp_path):
    bad = tmp_path / "bad_places.json"
    bad.write_text(json.dumps({
        "schema": 1,
        "places": [{"country_code": "US", "name": "Bad", "name_ascii": "Bad", "region": None,
                    "latitude": 91, "longitude": 0, "capital": True, "population": 1}],
    }), encoding="utf-8")
    with monkeypatch.context() as patch:
        patch.setattr(geoip_data, "places_metadata_path", lambda: bad)
        geoip_data.reset_caches(include_builtin=True)
        try:
            degraded = geoip_data.get_reference_catalog()
            assert degraded["country_count"] == 250 and degraded["countries_with_zh"] == 250
            assert degraded["place_count"] == 0 and degraded["countries_with_places"] == 0
            assert len(degraded["countries_without_places"]) == 250
            assert all(item["cities"] == [] for item in degraded["countries"])
            assert geoip_data.country_name_zh("US") == "美国"
            assert geoip_data.lookup_network(ipaddress.ip_address("8.8.8.8"))["country_name_zh"] == "美国"
        finally:
            geoip_data.reset_caches(include_builtin=True)
    # Restored path loads the shipped catalogue again; a corrupt file never stays cached.
    assert geoip_data.get_reference_catalog()["place_count"] == 849
    with monkeypatch.context() as patch:
        patch.setattr(geoip_data, "places_metadata_path", lambda: tmp_path / "absent.json")
        geoip_data.reset_caches(include_builtin=True)
        try:
            missing = geoip_data.get_reference_catalog()
            assert missing["country_count"] == 250 and missing["place_count"] == 0
        finally:
            geoip_data.reset_caches(include_builtin=True)
    assert geoip_data.get_reference_catalog()["place_count"] == 849
    # A truthy non-boolean capital flag is corrupt input, not silently coerced.
    bad.write_text(json.dumps({
        "schema": 1,
        "places": [{"country_code": "US", "name": "Bad", "name_ascii": "Bad", "region": None,
                    "latitude": 0, "longitude": 0, "capital": "true", "population": 1}],
    }), encoding="utf-8")
    with monkeypatch.context() as patch:
        patch.setattr(geoip_data, "places_metadata_path", lambda: bad)
        geoip_data.reset_caches(include_builtin=True)
        try:
            invalid_capital = geoip_data.get_reference_catalog()
            assert invalid_capital["place_count"] == 0 and invalid_capital["countries_with_places"] == 0
        finally:
            geoip_data.reset_caches(include_builtin=True)
    assert geoip_data.get_reference_catalog()["place_count"] == 849


def test_lookup_adds_zh_name_without_promoting_reference_cities_to_ip_results():
    ds = geoip_data.parse_dataset_bytes(
        b"8.8.8.0,8.8.8.255,US\n1.1.1.0,1.1.1.255,AU\n",
        fmt="csv", version="reference-unit", source="upgrade",
    )
    us = geoip_data._dataset_lookup(ds, ipaddress.ip_address("8.8.8.8"))
    assert us is not None
    assert us["country_code"] == "US" and us["country_name_zh"] == "美国"
    assert us["country_name"] == "United States of America"
    assert us["city"] is None and us["region"] is None
    assert "cities" not in us
    assert us["latitude"] == 39.5 and us["longitude"] == -99.06
    assert geoip_data._dataset_lookup(ds, ipaddress.ip_address("8.8.8.9"))["country_name_zh"] == "美国"
    au = geoip_data._dataset_lookup(ds, ipaddress.ip_address("1.1.1.1"))
    assert au["country_name_zh"] == "澳大利亚" and au["city"] is None
    assert geoip_data._dataset_lookup(ds, ipaddress.ip_address("9.9.9.9")) is None
    builtin = geoip_data.lookup_network(ipaddress.ip_address("8.8.8.8"))
    assert builtin["source"] == "builtin" and builtin["country_name_zh"] == "美国"
    assert builtin["city"] is None and builtin["region"] is None
    empty = geoip._empty_lookup("203.0.113.9")
    assert empty["country_name_zh"] is None and empty["city"] is None


def test_geoip_countries_api_permissions_contract_and_lookup_names(client, viewer_headers, analyst_headers, admin_headers):
    assert client.get(f"{GEO}/countries").status_code == 401
    for headers in (viewer_headers, analyst_headers, admin_headers):
        response = client.get(f"{GEO}/countries", headers=headers)
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["country_count"] == 250 and len(body["countries"]) == 250
        assert body["countries_with_zh"] == 250
        assert body["place_count"] == 849 and body["countries_with_places"] == 225
        assert len(body["countries_without_places"]) == 25 and "AQ" in body["countries_without_places"]
        assert body["attribution"] == geoip_data.GEO_REFERENCE_ATTRIBUTION
        index = {item["country_code"]: item for item in body["countries"]}
        assert index["CN"]["country_name_zh"] == "中国"
        assert index["US"]["latitude"] == 39.5 and index["US"]["longitude"] == -99.06
        assert index["US"]["cities"][0]["name"] == "Washington, D.C." and index["US"]["cities"][0]["capital"] is True
        assert index["SG"]["cities"] == [{"name": "Singapore", "name_ascii": "Singapore", "region": None,
                                          "latitude": 1.294979, "longitude": 103.853875,
                                          "capital": True, "population": 5183700}]
        assert index["XK"]["country_name_zh"] == "科索沃"
        assert index["AQ"]["cities"] == []
        assert index["TW"]["country_name_zh"] == "中国台湾" and index["HK"]["country_name_zh"] == "中国香港"
    status = client.get(f"{GEO}/status", headers=viewer_headers)
    assert status.status_code == 200, status.text
    status_body = status.json()
    assert status_body["builtin"]["record_count"] == 711_225
    assert status_body["builtin"]["reference"]["place_count"] == 849
    assert status_body["builtin"]["reference"]["countries_with_zh"] == 250
    # Country-only built-in hit: display name is available, city/region stay absent.
    lookup = client.get(f"{GEO}/lookup", headers=viewer_headers, params={"ip": "8.8.8.8"})
    assert lookup.status_code == 200, lookup.text
    us = lookup.json()
    assert us["country_code"] == "US" and us["country_name_zh"] == "美国"
    assert us["city"] is None and us["region"] is None and us["cidr"] == "8.8.0.0/17"
    missing = client.get(f"{GEO}/lookup", headers=viewer_headers, params={"ip": "240.0.0.1"}).json()
    assert missing["matched"] is False and missing["country_name_zh"] is None
    # Manual record path also derives Chinese name and centroid without inheriting cities.
    created = client.post(
        f"{GEO}/records", headers=admin_headers,
        json={"cidr": "8.8.8.0/24", "country_code": "CN", "country_name": "China"},
    )
    assert created.status_code == 201, created.text
    manual = client.get(f"{GEO}/lookup", headers=viewer_headers, params={"ip": "8.8.8.8"}).json()
    assert manual["matched"] is True and manual["source"] == "manual"
    assert manual["country_code"] == "CN" and manual["country_name_zh"] == "中国"
    assert manual["city"] is None and manual["region"] is None
    assert manual["latitude"] == 36.61 and manual["longitude"] == 103.87
    assert "cities" not in manual
