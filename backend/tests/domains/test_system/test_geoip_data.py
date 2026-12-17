"""Unit tests for the bundled DB-IP Lite dataset and dataset parsers (t34)."""
from __future__ import annotations

import gzip
import ipaddress
import json

import pytest

from app.domains.system import geoip_data


BASE_CSV = (
    "0.0.0.0,0.255.255.255,ZZ\n"
    "1.1.1.0,1.1.1.255,AU\n"
    "8.8.8.0,8.8.8.255,US\n"
    "2001:db8::,2001:db8:ffff:ffff:ffff:ffff:ffff:ffff,JP\n"
)


def _ip(value: str):
    return ipaddress.ip_address(value)


def _lookup(ds, value: str):
    return geoip_data._dataset_lookup(ds, _ip(value))


# ---------------------------------------------------------------------------
# Bundled dataset
# ---------------------------------------------------------------------------
def test_builtin_dataset_metadata_and_lookup():
    path = geoip_data.builtin_dataset_path()
    assert path.is_file()
    assert path.name == "geoip_builtin.csv.gz"
    assert path.stat().st_size > 1_000_000
    assert geoip_data.countries_metadata_path().is_file()
    assert geoip_data.BUILTIN_GEOIP_VERSION == "2026-12"
    assert "DB-IP" in geoip_data.BUILTIN_ATTRIBUTION
    assert "CC BY 4.0" in geoip_data.BUILTIN_ATTRIBUTION

    status = geoip_data.get_status()
    assert status["builtin"]["version"] == "2026-12"
    assert status["builtin"]["record_count"] == 711_225
    assert status["builtin"]["attribution"] == geoip_data.BUILTIN_ATTRIBUTION
    assert status["builtin"]["updated_at"] == "2026-12-01T00:00:00Z"
    current = status["current"]
    assert current["source"] == "builtin"
    assert current["is_builtin"] is True
    assert current["previous_available"] is False
    assert current["version"] == "2026-12"
    assert current["record_count"] == 711_225
    assert status["auto_update_enabled"] is False
    assert status["interval_minutes"] == 1440
    assert status["last_check_at"] is None
    assert status["last_update_at"] is None
    assert status["last_status"] is None
    assert status["last_error"] is None
    assert len(status["sources"]) == 1
    default_source = status["sources"][0]
    assert default_source["id"] == 1
    assert default_source["is_default"] is True
    assert default_source["enabled"] is True
    assert default_source["format"] == "auto"
    assert default_source["verify_tls"] is True
    assert default_source["sha256"] is None
    assert "{yyyy}" in default_source["url"] and "{mm}" in default_source["url"]
    assert default_source["url"].startswith("https://download.db-ip.com/")

    us = geoip_data.lookup_builtin(_ip("8.8.8.8"))
    assert us is not None
    assert us["country_code"] == "US"
    assert us["country_name"] == "United States of America"
    assert us["cidr"] == "8.8.0.0/17"
    assert us["latitude"] == 39.5 and us["longitude"] == -99.06
    assert us["region"] is None and us["city"] is None
    assert us["asn"] is None and us["as_org"] is None
    assert us["is_demo"] is False
    assert us["source"] == "builtin"

    au = geoip_data.lookup_builtin(_ip("1.1.1.1"))
    assert au is not None and au["country_code"] == "AU" and au["cidr"] == "1.1.1.0/24"
    ca6 = geoip_data.lookup_builtin(_ip("2001:4860:4860::8888"))
    assert ca6 is not None and ca6["country_code"] == "CA"
    assert ca6["cidr"] == "2001:4860:4000::/35"
    de6 = geoip_data.lookup_builtin(_ip("2a00:1450:4001:80b::200e"))
    assert de6 is not None and de6["country_code"] == "DE"
    assert de6["cidr"] == "2a00:1450:4001::/48"

    for unmatched in ("240.0.0.1", "192.0.2.1", "198.51.100.5", "10.0.0.1", "::1", "2001:db8::1"):
        assert geoip_data.lookup_builtin(_ip(unmatched)) is None, unmatched

    # lookup_network prefers an upgraded dataset (none yet) then falls back to builtin.
    assert geoip_data.lookup_network(_ip("8.8.8.8"))["source"] == "builtin"
    assert geoip_data.lookup_network(_ip("198.51.100.5")) is None
    # Country metadata: small states such as SG now carry a representative centroid.
    assert geoip_data._country_info("SG") == ("Singapore", 1.3667, 103.8)
    # Unknown country codes still return null coordinates rather than fabricated ones.
    assert geoip_data._country_info("EU") == ("EU", None, None)


# ---------------------------------------------------------------------------
# CSV parser
# ---------------------------------------------------------------------------
def test_parse_csv_plain_and_gzip_auto():
    ds = geoip_data.parse_dataset_bytes(
        BASE_CSV.encode("utf-8"),
        fmt="csv",
        version="unit-2026-01",
        source="upgrade",
        source_id=7,
        source_name="unit-source",
    )
    assert ds.record_count == 3  # ZZ row skipped
    assert ds.version == "unit-2026-01"
    assert ds.source == "upgrade" and ds.source_id == 7 and ds.source_name == "unit-source"
    assert ds.format == "csv" and ds.gzipped is False
    assert ds.updated_at.endswith("Z")
    assert _lookup(ds, "8.8.8.8")["country_code"] == "US"
    assert _lookup(ds, "1.1.1.1")["country_code"] == "AU"
    jp = _lookup(ds, "2001:db8::1")
    assert jp["country_code"] == "JP" and jp["cidr"] == "2001:db8::/32"
    assert _lookup(ds, "9.9.9.9") is None
    assert _lookup(ds, "203.0.113.1") is None

    gz_data = gzip.compress(BASE_CSV.encode("utf-8"))
    gz_ds = geoip_data.parse_dataset_bytes(gz_data, fmt="auto", version="unit-gz")
    assert gz_ds.format == "csv" and gz_ds.gzipped is True
    assert gz_ds.record_count == 3 and gz_ds.version == "unit-gz"
    us = _lookup(gz_ds, "8.8.8.8")
    assert us["country_code"] == "US" and us["cidr"] == "8.8.8.0/24"
    assert us["country_name"] == "United States of America"
    assert us["latitude"] == 39.5 and us["longitude"] == -99.06
    assert us["is_demo"] is False and us["source"] == "upgrade"


def test_parse_csv_headers_cidr_and_two_column_form():
    with_header = "cidr,country\n8.8.8.0/24,us\n2001:db8::/32,JP\n"
    ds = geoip_data.parse_dataset_bytes(with_header.encode("utf-8"), fmt="csv", version="hdr")
    assert ds.record_count == 2 and ds.format == "csv"
    assert _lookup(ds, "8.8.8.8")["country_code"] == "US"
    assert _lookup(ds, "8.8.8.8")["cidr"] == "8.8.8.0/24"
    assert _lookup(ds, "2001:db8::1")["country_code"] == "JP"

    no_header = "8.8.8.0/24,US\n2001:db8::/32,JP\n"
    ds2 = geoip_data.parse_dataset_bytes(no_header.encode("utf-8"), fmt="auto", version="two-col")
    assert ds2.record_count == 2 and ds2.format == "csv"
    assert _lookup(ds2, "8.8.8.200")["country_code"] == "US"
    assert _lookup(ds2, "2001:db8::5")["country_code"] == "JP"

    reordered = "country_code,end_ip,start_ip\nDE,5.5.5.255,5.5.5.0\n"
    ds3 = geoip_data.parse_dataset_bytes(reordered.encode("utf-8"), fmt="csv", version="reordered")
    assert _lookup(ds3, "5.5.5.5")["country_code"] == "DE"


# ---------------------------------------------------------------------------
# JSON parser
# ---------------------------------------------------------------------------
def test_parse_json_variants_version_and_gzip():
    records = [
        {"start_ip": "8.8.8.0", "end_ip": "8.8.8.255", "country_code": "us"},
        {"cidr": "1.1.1.0/24", "country": "AU"},
        {"start_ip": "2001:db8::", "end_ip": "2001:db8::ffff", "country_code": "JP"},
        {"start_ip": "9.9.9.0", "end_ip": "9.9.9.255", "country_code": "ZZ"},
    ]
    ds = geoip_data.parse_dataset_bytes(
        json.dumps(records).encode("utf-8"), fmt="auto", version="arg-version"
    )
    assert ds.format == "json" and ds.gzipped is False and ds.record_count == 3
    assert ds.version == "arg-version"
    assert _lookup(ds, "8.8.8.10")["country_code"] == "US"
    assert _lookup(ds, "1.1.1.1")["country_code"] == "AU"
    assert _lookup(ds, "2001:db8::5")["country_code"] == "JP"
    assert _lookup(ds, "9.9.9.9") is None

    wrapped = {"version": "wrapper-2026-13", "records": records[:2]}
    ds2 = geoip_data.parse_dataset_bytes(
        json.dumps(wrapped).encode("utf-8"), fmt="json", version="arg-version"
    )
    assert ds2.version == "wrapper-2026-13"
    assert ds2.record_count == 2
    assert _lookup(ds2, "8.8.8.1")["country_code"] == "US"

    gz = gzip.compress(json.dumps(wrapped).encode("utf-8"))
    ds3 = geoip_data.parse_dataset_bytes(gz, fmt="auto", version="ignored")
    assert ds3.format == "json" and ds3.gzipped is True and ds3.version == "wrapper-2026-13"
    assert ds3.record_count == 2

    # Single record object without a wrapper is accepted.
    single = {"start_ip": "5.5.5.0", "end_ip": "5.5.5.255", "country_code": "DE"}
    ds4 = geoip_data.parse_dataset_bytes(json.dumps(single).encode("utf-8"), fmt="auto", version="single")
    assert ds4.record_count == 1
    assert _lookup(ds4, "5.5.5.5")["country_code"] == "DE"


@pytest.mark.parametrize("key", ["records", "data", "items"])
def test_parse_json_wrapper_list_keys(key):
    payload = {key: [{"cidr": "8.8.8.0/24", "country_code": "US"}]}
    ds = geoip_data.parse_dataset_bytes(json.dumps(payload).encode("utf-8"), fmt="json", version="k")
    assert ds.record_count == 1 and _lookup(ds, "8.8.8.8")["country_code"] == "US"


@pytest.mark.parametrize(
    ("data", "fmt", "needle"),
    [
        (b"", "auto", "数据内容为空"),
        (b"   \n", "csv", "数据集内容为空"),
        (b"onlyonecol\n", "csv", "列数不足"),
        (b"8.8.8.0,8.8.8.255,USA\n", "csv", "非法 country_code"),
        (b"8.8.8.0,8.8.8.255,ZZ\n", "csv", "不包含任何有效记录"),
        (b"8.8.8.0,8.8.8.255,US\n8.8.8.10,8.8.8.20,CA\n", "csv", "区间重叠"),
        (b"2001:db8::5,2001:db8::1,JP\n", "csv", "非法 IP 区间"),
        (b"8.8.8.0,2001:db8::1,US\n", "csv", "非法 IP 区间"),
        (b"bad-cidr,US\n", "csv", "非法 IP 区间"),
        (b"8.8.8.0,8.8.8.255,US\n", "xml", "format 必须"),
        (b"\xff\xfe\x00", "csv", "UTF-8"),
        (b'{"records": [', "json", "JSON 解析失败"),
        (b'{"foo": []}', "json", "必须包含 records/data/items"),
        (b"[1, 2]", "json", "JSON 第 1 条记录必须为对象"),
        (b'{"start_ip": "8.8.8.0", "end_ip": "8.8.8.255"}', "json", "必须包含 records/data/items"),
        (
            b'{"records": [{"start_ip": "8.8.8.0", "end_ip": "8.8.8.255"}]}',
            "json",
            "缺少有效的 country_code",
        ),
        (b"[]", "json", "不包含任何有效记录"),
        (b"\x1f\x8b\x08\x00broken", "auto", "gzip 解压失败"),
    ],
)
def test_parse_rejects_malformed_datasets(data, fmt, needle):
    with pytest.raises(geoip_data.DatasetError) as exc:
        geoip_data.parse_dataset_bytes(data, fmt=fmt, version="bad")
    assert needle in str(exc.value)


def test_parse_size_limits_and_country_centroid_fallback(monkeypatch):
    monkeypatch.setattr(geoip_data, "MAX_DOWNLOAD_BYTES", 64)
    with pytest.raises(geoip_data.DatasetError) as exc:
        geoip_data.parse_dataset_bytes(b"a" * 65, fmt="csv")
    assert "超过上限" in str(exc.value)

    monkeypatch.setattr(geoip_data, "MAX_DOWNLOAD_BYTES", 4096)
    monkeypatch.setattr(geoip_data, "MAX_DECOMPRESSED_BYTES", 16)
    bomb = gzip.compress(("8.8.8.0,8.8.8.255,US\n" * 20).encode("utf-8"))
    with pytest.raises(geoip_data.DatasetError) as exc:
        geoip_data.parse_dataset_bytes(bomb, fmt="auto")
    assert "解压后数据超过上限" in str(exc.value)

    # SG resolves to its country centroid; an unknown code still gets nulls, never fabricated.
    ds = geoip_data.parse_dataset_bytes(
        b"203.0.113.0,203.0.113.255,SG\n", fmt="csv", version="sg"
    )
    hit = _lookup(ds, "203.0.113.10")
    assert hit["country_code"] == "SG" and hit["country_name"] == "Singapore"
    assert hit["latitude"] == 1.3667 and hit["longitude"] == 103.8
    ds2 = geoip_data.parse_dataset_bytes(
        b"203.0.113.0,203.0.113.255,EU\n", fmt="csv", version="eu"
    )
    hit2 = _lookup(ds2, "203.0.113.10")
    assert hit2["latitude"] is None and hit2["longitude"] is None
    assert hit["cidr"] == "203.0.113.0/24"
    assert hit["source"] == "upgrade" and hit["is_demo"] is False
