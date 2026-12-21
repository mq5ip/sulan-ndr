"""Offline GeoIP datasets: built-in DB-IP Lite country ranges and upgradeable datasets.

Built-in dataset
----------------
backend/app/domains/system/data/geoip_builtin.csv.gz is DB-IP Lite 2026-12
country-lite (CSV.GZ, columns start_ip,end_ip,country_code, IPv4 and IPv6),
licensed under CC BY 4.0. Attribution: "IP Geolocation by DB-IP
(https://db-ip.com)". The dataset is country-level only: it has no city,
region, ASN or organisation precision. Country names and representative
country centroids come from backend/app/domains/system/data/geoip_countries.json
(ISO 3166 names / Natural Earth 1:110m largest-polygon centroids); a missing
centroid is reported as null and never fabricated. Optional Chinese display
names and the separate curated major-place reference catalogue are derived from
Natural Earth snapshots (1:10m Populated Places; see data/README.md); they are reference
geography, not IP-level city or region geolocation.

Lookup priority is: database records (manual/demo) > upgraded dataset >
built-in dataset. The built-in and upgraded indexes are lazy in-memory
structures; nothing is copied into the database.

Upgrade datasets
----------------
The preset source is the DB-IP Lite monthly URL template
https://download.db-ip.com/free/dbip-country-lite-{yyyy}-{mm}.csv.gz (when the
current month is unavailable the previous month is tried). Users may add
sources returning CSV, CSV.GZ, JSON arrays or wrapped JSON objects. Downloads
are validated with the core outbound URL guard (SSRF checks, HTTPS by default,
redirects rejected, size limit ~30MB), an optional SHA-256 check and strict
dataset validation. A failed download/parse never replaces the active dataset.
Datasets are stored as files under <data_dir>/geoip/{current,previous} with a
config.json file; activation and rollback are atomic directory swaps. No
database model/table is added. Automatic updates are disabled by default and
when enabled are scheduled with the core scheduler (the first run waits one
interval, so startup never calls out synchronously). Tests must use local mock
HTTP servers and never contact the public Internet.
"""
from __future__ import annotations

import bisect
import csv
import gzip
import hashlib
import io
import ipaddress
import json
import logging
import math
import os
import re
import shutil
import socket
import ssl
import threading
import time
import urllib.error
import urllib.request
import uuid
import zlib
from array import array
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from app.core.config import settings
from app.core.errors import AppError, ConflictError, NotFoundError, ValidationAppError
from app.core.outbound import check_outbound_url, validate_outbound_url
from app.core.scheduler import scheduler
from app.core.time import to_iso, utcnow

logger = logging.getLogger("ndr.system.geoip.data")

BUILTIN_GEOIP_VERSION = "2026-12"
BUILTIN_GEOIP_UPDATED_AT = "2026-12-01T00:00:00Z"
BUILTIN_ATTRIBUTION = (
    "IP Geolocation by DB-IP (https://db-ip.com) - DB-IP Lite 2026-12 country, "
    "licensed under CC BY 4.0 (https://creativecommons.org/licenses/by/4.0/)"
)
GEO_REFERENCE_ATTRIBUTION = (
    "Country centroids and curated major places: Natural Earth Admin 0 Countries / "
    "1:10m Populated Places (public domain, https://www.naturalearthdata.com/); "
    "Chinese display names: Sulan NDR ISO 3166-1 UI mapping (XK supplemented)."
)
DEFAULT_SOURCE_URL_TEMPLATE = (
    "https://download.db-ip.com/free/dbip-country-lite-{yyyy}-{mm}.csv.gz"
)
DEFAULT_INTERVAL_MINUTES = 1440
MIN_INTERVAL_MINUTES = 5
MAX_INTERVAL_MINUTES = 10080
MAX_DOWNLOAD_BYTES = 30 * 1024 * 1024
MAX_DECOMPRESSED_BYTES = 128 * 1024 * 1024
MAX_RECORDS = 2_000_000
DOWNLOAD_TIMEOUT_SECONDS = 30.0
SCHEDULER_JOB_NAME = "system.geoip_auto_update"
VALID_FORMATS = ("auto", "csv", "json")

_COUNTRY_RE = re.compile(r"^[A-Z]{2}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_DBIP_VERSION_RE = re.compile(r"dbip-country-lite-(\d{4}-\d{2})")

_START_KEYS = ("start_ip", "start", "from_ip", "ip_start", "range_start", "begin_ip", "startip")
_END_KEYS = ("end_ip", "end", "to_ip", "ip_end", "range_end", "finish_ip", "endip")
_COUNTRY_KEYS = (
    "country_code",
    "country",
    "country_iso_code",
    "iso_code",
    "cc",
    "countrycode",
)
_CIDR_KEYS = ("cidr", "network", "prefix", "subnet")

_START_ARRAY_TYPE = "I" if array("I").itemsize >= 4 else "L"


class DatasetError(Exception):
    """Invalid GeoIP dataset content; the existing active dataset is kept."""


class DownloadError(Exception):
    """A GeoIP source could not be downloaded (HTTP/network/limit/redirect)."""


class SourceError(Exception):
    """A source could not be fetched and parsed into a valid dataset."""


# ---------------------------------------------------------------------------
# Paths and environment switches
# ---------------------------------------------------------------------------
def data_files_dir() -> Path:
    return Path(__file__).resolve().parent / "data"


def builtin_dataset_path() -> Path:
    return data_files_dir() / "geoip_builtin.csv.gz"


def countries_metadata_path() -> Path:
    return data_files_dir() / "geoip_countries.json"


def places_metadata_path() -> Path:
    return data_files_dir() / "geoip_places.json"


_GEO_DIR_CACHE: dict[str, Path] = {}


def geoip_data_dir() -> Path:
    """Return (and lazily create) the GeoIP data directory.

    Lookup paths call this for every address, so avoid a filesystem mkdir
    syscall per lookup: cache the created directory per configured data_dir.
    """
    key = str(settings.data_dir)
    cached = _GEO_DIR_CACHE.get(key)
    if cached is not None:
        return cached
    directory = Path(settings.data_dir) / "geoip"
    directory.mkdir(parents=True, exist_ok=True)
    _GEO_DIR_CACHE[key] = directory
    return directory


def _current_dir() -> Path:
    return geoip_data_dir() / "current"


def _previous_dir() -> Path:
    return geoip_data_dir() / "previous"


def _config_path() -> Path:
    return geoip_data_dir() / "config.json"


def _env_truthy(name: str) -> bool:
    value = os.environ.get(name, "")
    return str(value).strip().lower() in ("1", "true", "yes", "on")


def _allow_local() -> bool:
    return _env_truthy("NDR_GEOIP_ALLOW_LOCAL")


def _allow_private() -> bool:
    return _env_truthy("NDR_GEOIP_ALLOW_PRIVATE")


def _require_https() -> bool:
    # HTTPS is mandatory unless an operator explicitly unlocks loopback/private
    # addresses for development or local testing.
    return not (_allow_local() or _allow_private())


# ---------------------------------------------------------------------------
# Country metadata
# ---------------------------------------------------------------------------
_countries_lock = threading.RLock()
_countries_cache: dict[str, dict[str, Any]] | None = None


def _country_metadata() -> dict[str, dict[str, Any]]:
    global _countries_cache
    cached = _countries_cache
    if cached is not None:
        return cached
    with _countries_lock:
        if _countries_cache is not None:
            return _countries_cache
        path = countries_metadata_path()
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(raw, dict):
                raise ValueError("metadata root must be an object")
            _countries_cache = raw
        except Exception as exc:  # pragma: no cover - defensive
            logger.warning("failed to load GeoIP country metadata: %s", exc)
            _countries_cache = {}
        return _countries_cache


def country_centroid(code: str | None) -> tuple[float | None, float | None]:
    """Representative coordinates for an ISO country code (None when unknown)."""
    if not code:
        return None, None
    _name, lat, lon = _country_info(str(code).strip().upper())
    return lat, lon


def _country_info(code: str) -> tuple[str, float | None, float | None]:
    item = _country_metadata().get(code)
    if not isinstance(item, dict):
        return code, None, None
    name = item.get("name")
    name = name.strip() if isinstance(name, str) and name.strip() else code
    lat = item.get("latitude")
    lon = item.get("longitude")
    if isinstance(lat, bool) or not isinstance(lat, (int, float)):
        lat = None
    if isinstance(lon, bool) or not isinstance(lon, (int, float)):
        lon = None
    return name, (float(lat) if lat is not None else None), (float(lon) if lon is not None else None)


def country_name_zh(code: str | None) -> str | None:
    """Chinese display name for a code, or None when the reference has no mapping."""
    if not isinstance(code, str):
        return None
    item = _country_metadata().get(code.strip().upper())
    if not isinstance(item, dict):
        return None
    name = item.get("name_zh")
    return name.strip() if isinstance(name, str) and name.strip() else None


_places_lock = threading.RLock()
_places_cache: dict[str, list[dict[str, Any]]] | None = None


def _country_places() -> dict[str, list[dict[str, Any]]]:
    """Load the bundled major-place reference grouped by country code.

    This catalogue is static display/reference geography only. It never turns a
    country-level IP hit into a city-level result. A missing or corrupt file is
    reported as zero places instead of fabricating locations or failing lookup.
    """
    global _places_cache
    cached = _places_cache
    if cached is not None:
        return cached
    with _places_lock:
        if _places_cache is not None:
            return _places_cache
        grouped: dict[str, list[dict[str, Any]]] = {}
        try:
            raw = json.loads(places_metadata_path().read_text(encoding="utf-8"))
            if not isinstance(raw, dict) or raw.get("schema") != 1 or not isinstance(raw.get("places"), list):
                raise ValueError("places reference root/schema is invalid")
            countries = _country_metadata()
            for item in raw["places"]:
                if not isinstance(item, dict):
                    raise ValueError("place entry must be an object")
                code = item.get("country_code")
                if not isinstance(code, str) or not _COUNTRY_RE.fullmatch(code) or code not in countries:
                    raise ValueError("place entry has an unknown country_code")
                name = item.get("name")
                name_ascii = item.get("name_ascii")
                region = item.get("region")
                lat, lon = item.get("latitude"), item.get("longitude")
                if not isinstance(name, str) or not name.strip() or not isinstance(name_ascii, str):
                    raise ValueError("place entry has an invalid name")
                if isinstance(lat, bool) or not isinstance(lat, (int, float)) or not math.isfinite(lat) or not -90 <= lat <= 90:
                    raise ValueError("place entry has an invalid latitude")
                if isinstance(lon, bool) or not isinstance(lon, (int, float)) or not math.isfinite(lon) or not -180 <= lon <= 180:
                    raise ValueError("place entry has an invalid longitude")
                if region is not None and not isinstance(region, str):
                    raise ValueError("place entry has an invalid region")
                population = item.get("population")
                if isinstance(population, bool) or not isinstance(population, int) or population < 0:
                    raise ValueError("place entry has an invalid population")
                capital = item.get("capital")
                if not isinstance(capital, bool):
                    raise ValueError("place entry has an invalid capital flag")
                grouped.setdefault(code, []).append({
                    "name": name.strip(),
                    "name_ascii": name_ascii.strip(),
                    "region": region.strip() if isinstance(region, str) and region.strip() else None,
                    "latitude": float(lat),
                    "longitude": float(lon),
                    "capital": capital,
                    "population": population,
                })
            _places_cache = grouped
        except Exception as exc:
            logger.warning("failed to load GeoIP places reference: %s", exc)
            _places_cache = {}
        return _places_cache


def _reference_summary() -> dict[str, Any]:
    countries = _country_metadata()
    places = _country_places()
    with_zh = sum(1 for code in countries if country_name_zh(code) is not None)
    countries_with_places = sum(1 for code in countries if places.get(code))
    return {
        "country_count": len(countries),
        "countries_with_zh": with_zh,
        "place_count": sum(len(items) for items in places.values()),
        "countries_with_places": countries_with_places,
        "countries_without_places": sorted(code for code in countries if not places.get(code)),
        "attribution": GEO_REFERENCE_ATTRIBUTION,
    }


def get_reference_catalog() -> dict[str, Any]:
    """Return country metadata plus static major-place coordinates for UI/reference.

    Only two-letter catalogued codes are emitted. Cities are reference points for
    map labels or selectors; they must not be attached to country-level IP hits.
    """
    countries = _country_metadata()
    places = _country_places()
    summary = _reference_summary()
    items: list[dict[str, Any]] = []
    for code in sorted(countries):
        name, latitude, longitude = _country_info(code)
        cities = [dict(place) for place in places.get(code, ())]
        items.append({
            "country_code": code,
            "country_name": name,
            "country_name_zh": country_name_zh(code),
            "latitude": latitude,
            "longitude": longitude,
            "cities": cities,
        })
    return {**summary, "countries": items}


# ---------------------------------------------------------------------------
# Dataset representation and parsing
# ---------------------------------------------------------------------------
class GeoDataset:
    """Sorted non-overlapping IPv4/IPv6 range index with two-letter country codes."""

    __slots__ = (
        "version",
        "source",
        "source_id",
        "source_name",
        "updated_at",
        "format",
        "gzipped",
        "v4_starts",
        "v4_ends",
        "v4_codes",
        "v6_starts",
        "v6_ends",
        "v6_codes",
        "record_count",
    )

    def __init__(
        self,
        *,
        version: str,
        source: str,
        source_id: int | None,
        source_name: str | None,
        updated_at: str,
        fmt: str,
        gzipped: bool,
        v4_starts: Any,
        v4_ends: Any,
        v4_codes: bytearray,
        v6_starts: list[int],
        v6_ends: list[int],
        v6_codes: bytearray,
    ) -> None:
        self.version = version
        self.source = source
        self.source_id = source_id
        self.source_name = source_name
        self.updated_at = updated_at
        self.format = fmt
        self.gzipped = gzipped
        self.v4_starts = v4_starts
        self.v4_ends = v4_ends
        self.v4_codes = v4_codes
        self.v6_starts = v6_starts
        self.v6_ends = v6_ends
        self.v6_codes = v6_codes
        self.record_count = len(v4_starts) + len(v6_starts)

    def match(self, version: int, value: int) -> tuple[int, int, str] | None:
        if version == 4:
            starts = self.v4_starts
            ends = self.v4_ends
            codes = self.v4_codes
        else:
            starts = self.v6_starts
            ends = self.v6_ends
            codes = self.v6_codes
        idx = bisect.bisect_right(starts, value) - 1
        if idx < 0 or value > ends[idx]:
            return None
        code = codes[2 * idx : 2 * idx + 2].decode("ascii")
        return int(starts[idx]), int(ends[idx]), code


def _ip_int(value: str) -> tuple[int, int]:
    """Parse an IPv4/IPv6 literal into (version, integer).

    Uses the C-level inet_pton parser for both address families: parsing the
    711k-row bundled dataset through the pure-Python ipaddress module was the
    dominant cost of the first Geo page load (about 7s on Windows). Leading
    zeros and other non-canonical forms are rejected just like ipaddress."""
    text = str(value).strip()
    if not text:
        raise ValueError("empty IP")
    if ":" in text:
        try:
            packed = socket.inet_pton(socket.AF_INET6, text)
        except OSError:
            raise ValueError("invalid IPv6 address") from None
        return 6, int.from_bytes(packed, "big")
    if "." in text:
        try:
            packed = socket.inet_pton(socket.AF_INET, text)
        except OSError:
            raise ValueError("invalid IPv4 address") from None
        return 4, int.from_bytes(packed, "big")
    raise ValueError("invalid IP address")


def _int_to_ip(value: int, version: int) -> str:
    if version == 4:
        return socket.inet_ntoa(int(value).to_bytes(4, "big"))
    return str(ipaddress.IPv6Address(int(value)))


def _append_record(
    rows4: list[tuple[int, int, str]],
    rows6: list[tuple[int, int, str]],
    *,
    country_raw: Any,
    start_raw: Any = None,
    end_raw: Any = None,
    cidr_raw: Any = None,
    where: str,
) -> bool:
    if not isinstance(country_raw, str):
        raise DatasetError(f"{where}: 缺少有效的 country_code")
    code = country_raw.strip().upper()
    if not _COUNTRY_RE.fullmatch(code):
        raise DatasetError(f"{where}: 非法 country_code {country_raw!r}（必须为 2 位字母代码）")
    if code == "ZZ":
        return False
    if len(rows4) + len(rows6) >= MAX_RECORDS:
        raise DatasetError(f"记录数超过上限 {MAX_RECORDS}")
    try:
        if cidr_raw is not None and not (isinstance(cidr_raw, str) and not cidr_raw.strip()):
            if not isinstance(cidr_raw, str):
                raise ValueError("CIDR 必须为字符串")
            network = ipaddress.ip_network(cidr_raw.strip(), strict=False)
            start_int = int(network.network_address)
            end_int = int(network.broadcast_address)
            version = network.version
        else:
            if not isinstance(start_raw, str) or not isinstance(end_raw, str):
                raise ValueError("缺少 start_ip/end_ip")
            v1, start_int = _ip_int(start_raw)
            v2, end_int = _ip_int(end_raw)
            if v1 != v2:
                raise ValueError("start_ip 与 end_ip 地址族不一致")
            if start_int > end_int:
                raise ValueError("start_ip 大于 end_ip")
            version = v1
    except DatasetError:
        raise
    except (ValueError, TypeError) as exc:
        raise DatasetError(f"{where}: 非法 IP 区间/CIDR（{exc}）") from None
    if version == 4:
        rows4.append((start_int, end_int, code))
    else:
        rows6.append((start_int, end_int, code))
    return True


def _parse_csv_rows(text: str) -> tuple[list[tuple[int, int, str]], list[tuple[int, int, str]]]:
    rows4: list[tuple[int, int, str]] = []
    rows6: list[tuple[int, int, str]] = []
    reader = csv.reader(io.StringIO(text))
    header_checked = False
    header_map: dict[str, int | None] | None = None
    try:
        for raw_row in reader:
            if not raw_row or all(not str(cell).strip() for cell in raw_row):
                continue
            cells = [str(cell).strip() for cell in raw_row]
            line_no = reader.line_num
            if not header_checked:
                header_checked = True
                norm = [cell.lower() for cell in cells]

                def find(keys: tuple[str, ...]) -> int | None:
                    for key in keys:
                        if key in norm:
                            return norm.index(key)
                    return None

                start_idx = find(_START_KEYS)
                end_idx = find(_END_KEYS)
                country_idx = find(_COUNTRY_KEYS)
                cidr_idx = find(_CIDR_KEYS)
                if country_idx is not None and (
                    (start_idx is not None and end_idx is not None) or cidr_idx is not None
                ):
                    header_map = {
                        "start": start_idx,
                        "end": end_idx,
                        "country": country_idx,
                        "cidr": cidr_idx,
                    }
                    continue
            if header_map is not None:
                country_idx = header_map["country"]
                assert country_idx is not None
                country_raw = cells[country_idx] if country_idx < len(cells) else None
                cidr_idx = header_map["cidr"]
                if cidr_idx is not None:
                    cidr_raw = cells[cidr_idx] if cidr_idx < len(cells) else None
                    _append_record(
                        rows4,
                        rows6,
                        country_raw=country_raw,
                        cidr_raw=cidr_raw,
                        where=f"CSV 第 {line_no} 行",
                    )
                else:
                    start_idx = header_map["start"]
                    end_idx = header_map["end"]
                    assert start_idx is not None and end_idx is not None
                    start_raw = cells[start_idx] if start_idx < len(cells) else None
                    end_raw = cells[end_idx] if end_idx < len(cells) else None
                    _append_record(
                        rows4,
                        rows6,
                        country_raw=country_raw,
                        start_raw=start_raw,
                        end_raw=end_raw,
                        where=f"CSV 第 {line_no} 行",
                    )
                continue
            # No header: DB-IP style start_ip,end_ip,country_code (also allow cidr,country)
            if len(cells) >= 3:
                _append_record(
                    rows4,
                    rows6,
                    country_raw=cells[2],
                    start_raw=cells[0],
                    end_raw=cells[1],
                    where=f"CSV 第 {line_no} 行",
                )
            elif len(cells) == 2:
                _append_record(
                    rows4,
                    rows6,
                    country_raw=cells[1],
                    cidr_raw=cells[0],
                    where=f"CSV 第 {line_no} 行",
                )
            else:
                raise DatasetError(f"CSV 第 {line_no} 行: 列数不足（需要 start_ip,end_ip,country_code）")
    except csv.Error as exc:
        raise DatasetError(f"CSV 解析失败: {exc}") from None
    return rows4, rows6


def _parse_json_rows(
    obj: Any,
) -> tuple[list[tuple[int, int, str]], list[tuple[int, int, str]], str | None]:
    rows4: list[tuple[int, int, str]] = []
    rows6: list[tuple[int, int, str]] = []
    version: str | None = None
    if isinstance(obj, list):
        items: Any = obj
    elif isinstance(obj, dict):
        version_val = obj.get("version")
        if version_val is None:
            version_val = obj.get("data_version")
        if isinstance(version_val, str) and version_val.strip():
            version = version_val.strip()[:64]
        items = None
        for key in ("records", "data", "items"):
            if isinstance(obj.get(key), list):
                items = obj[key]
                break
        if items is None:
            norm_obj = {str(k).strip().lower(): v for k, v in obj.items() if isinstance(k, str)}
            has_country = any(k in norm_obj for k in _COUNTRY_KEYS)
            has_range = any(k in norm_obj for k in _START_KEYS) and any(
                k in norm_obj for k in _END_KEYS
            )
            has_cidr = any(k in norm_obj for k in _CIDR_KEYS)
            if has_country and (has_range or has_cidr):
                items = [obj]
            else:
                raise DatasetError("JSON 对象必须包含 records/data/items 记录数组")
    else:
        raise DatasetError("JSON 内容必须为记录数组或包装对象")
    if not isinstance(items, list):
        raise DatasetError("JSON 记录列表格式非法")
    for idx, item in enumerate(items, 1):
        if not isinstance(item, dict):
            raise DatasetError(f"JSON 第 {idx} 条记录必须为对象")
        norm = {str(k).strip().lower(): v for k, v in item.items() if isinstance(k, str)}
        country_raw = next(
            (norm[k] for k in _COUNTRY_KEYS if k in norm and norm[k] is not None), None
        )
        cidr_raw = next(
            (norm[k] for k in _CIDR_KEYS if k in norm and norm[k] not in (None, "")), None
        )
        start_raw = next(
            (norm[k] for k in _START_KEYS if k in norm and norm[k] not in (None, "")), None
        )
        end_raw = next(
            (norm[k] for k in _END_KEYS if k in norm and norm[k] not in (None, "")), None
        )
        _append_record(
            rows4,
            rows6,
            country_raw=country_raw,
            start_raw=start_raw,
            end_raw=end_raw,
            cidr_raw=cidr_raw,
            where=f"JSON 第 {idx} 条记录",
        )
    return rows4, rows6, version


def _decompress_limited(data: bytes) -> bytes:
    out = bytearray()
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(data)) as gz:
            while True:
                chunk = gz.read(65536)
                if not chunk:
                    break
                out.extend(chunk)
                if len(out) > MAX_DECOMPRESSED_BYTES:
                    raise DatasetError(f"gzip 解压后数据超过上限 {MAX_DECOMPRESSED_BYTES} 字节")
    except DatasetError:
        raise
    except (OSError, EOFError, zlib.error) as exc:
        raise DatasetError(f"gzip 解压失败: {exc}") from None
    return bytes(out)


def _build_dataset(
    rows4: list[tuple[int, int, str]],
    rows6: list[tuple[int, int, str]],
    *,
    version: str,
    source: str,
    source_id: int | None,
    source_name: str | None,
    updated_at: str,
    fmt: str,
    gzipped: bool,
) -> GeoDataset:
    if not rows4 and not rows6:
        raise DatasetError("数据集不包含任何有效记录")
    if len(rows4) + len(rows6) > MAX_RECORDS:
        raise DatasetError(f"记录数超过上限 {MAX_RECORDS}")

    def finalize4(rows: list[tuple[int, int, str]]) -> tuple[Any, Any, bytearray]:
        rows.sort(key=lambda item: item[0])
        codes = bytearray()
        prev_end: int | None = None
        for start_int, end_int, code in rows:
            if prev_end is not None and start_int <= prev_end:
                raise DatasetError("IPv4 记录区间重叠或未按范围排序（存在重叠区间）")
            prev_end = end_int
            codes.extend(code.encode("ascii"))
        starts_arr = array(_START_ARRAY_TYPE, (item[0] for item in rows))
        ends_arr = array(_START_ARRAY_TYPE, (item[1] for item in rows))
        return starts_arr, ends_arr, codes

    def finalize6(rows: list[tuple[int, int, str]]) -> tuple[list[int], list[int], bytearray]:
        rows.sort(key=lambda item: item[0])
        codes = bytearray()
        starts: list[int] = []
        ends: list[int] = []
        prev_end: int | None = None
        for start_int, end_int, code in rows:
            if prev_end is not None and start_int <= prev_end:
                raise DatasetError("IPv6 记录区间重叠或未按范围排序（存在重叠区间）")
            prev_end = end_int
            starts.append(start_int)
            ends.append(end_int)
            codes.extend(code.encode("ascii"))
        return starts, ends, codes

    v4_starts, v4_ends, v4_codes = finalize4(rows4)
    v6_starts, v6_ends, v6_codes = finalize6(rows6)
    return GeoDataset(
        version=version,
        source=source,
        source_id=source_id,
        source_name=source_name,
        updated_at=updated_at,
        fmt=fmt,
        gzipped=gzipped,
        v4_starts=v4_starts,
        v4_ends=v4_ends,
        v4_codes=v4_codes,
        v6_starts=v6_starts,
        v6_ends=v6_ends,
        v6_codes=v6_codes,
    )


def parse_dataset_bytes(
    data: bytes,
    *,
    fmt: str = "auto",
    version: str | None = None,
    source: str = "upgrade",
    source_id: int | None = None,
    source_name: str | None = None,
    updated_at: str | None = None,
) -> GeoDataset:
    """Parse CSV / CSV.GZ / JSON bytes into an in-memory dataset (no I/O side effects)."""
    if not isinstance(data, (bytes, bytearray)) or len(data) == 0:
        raise DatasetError("数据内容为空")
    if len(data) > MAX_DOWNLOAD_BYTES:
        raise DatasetError(f"数据文件大小超过上限 {MAX_DOWNLOAD_BYTES} 字节（约 30MB）")
    if fmt not in VALID_FORMATS:
        raise DatasetError("format 必须为 auto、csv 或 json")
    raw_bytes = bytes(data)
    gzipped = raw_bytes[:2] == b"\x1f\x8b"
    content_bytes = _decompress_limited(raw_bytes) if gzipped else raw_bytes
    try:
        text = content_bytes.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise DatasetError("GeoIP 数据不是有效的 UTF-8 文本") from None
    if not text.strip():
        raise DatasetError("数据集内容为空")
    json_mode = fmt == "json" or (
        fmt == "auto" and text.lstrip().startswith(("{", "["))
    )
    if json_mode:
        try:
            obj = json.loads(text)
        except json.JSONDecodeError as exc:
            raise DatasetError(f"JSON 解析失败: {exc.msg}（行 {exc.lineno} 列 {exc.colno}）") from None
        rows4, rows6, json_version = _parse_json_rows(obj)
        resolved_version = json_version or version
        content_format = "json"
    else:
        if fmt == "json":
            raise DatasetError("内容不是有效的 JSON")
        rows4, rows6 = _parse_csv_rows(text)
        resolved_version = version
        content_format = "csv"
    final_version = str(
        resolved_version or f"upgrade-{utcnow().strftime('%Y%m%d%H%M%S')}"
    )[:64]
    return _build_dataset(
        rows4,
        rows6,
        version=final_version,
        source=source,
        source_id=source_id,
        source_name=source_name,
        updated_at=updated_at or to_iso(utcnow()),
        fmt=content_format,
        gzipped=gzipped,
    )


# ---------------------------------------------------------------------------
# Dataset lookup
# ---------------------------------------------------------------------------
def _matched_cidr(start_int: int, end_int: int, version: int, target_int: int) -> str | None:
    if version == 4:
        start_ip: Any = ipaddress.IPv4Address(start_int)
        end_ip: Any = ipaddress.IPv4Address(end_int)
        target: Any = ipaddress.IPv4Address(target_int)
    else:
        start_ip = ipaddress.IPv6Address(start_int)
        end_ip = ipaddress.IPv6Address(end_int)
        target = ipaddress.IPv6Address(target_int)
    if start_ip.version != end_ip.version or start_ip > end_ip:
        return None
    for network in ipaddress.summarize_address_range(start_ip, end_ip):
        if target in network:
            return str(network)
    return None


def _dataset_lookup(ds: GeoDataset, addr: Any) -> dict[str, Any] | None:
    version = addr.version
    value = int(addr)
    hit = ds.match(version, value)
    if hit is None:
        return None
    start_int, end_int, code = hit
    name, latitude, longitude = _country_info(code)
    return {
        "country_code": code,
        "country_name": name,
        "country_name_zh": country_name_zh(code),
        "region": None,
        "city": None,
        "latitude": latitude,
        "longitude": longitude,
        "asn": None,
        "as_org": None,
        "cidr": _matched_cidr(start_int, end_int, version, value),
        "is_demo": False,
        "source": ds.source,
    }


_builtin_lock = threading.RLock()
_builtin_cache: GeoDataset | None = None
_builtin_error: str | None = None


def _load_builtin() -> GeoDataset:
    global _builtin_cache, _builtin_error
    with _builtin_lock:
        if _builtin_cache is not None:
            return _builtin_cache
        path = builtin_dataset_path()
        if not path.is_file():
            _builtin_error = f"内置 GeoIP 数据集文件缺失: {path.name}"
            raise DatasetError(_builtin_error)
        try:
            data = path.read_bytes()
            dataset = parse_dataset_bytes(
                data,
                fmt="auto",
                version=BUILTIN_GEOIP_VERSION,
                source="builtin",
                source_id=None,
                source_name="DB-IP Lite",
                updated_at=BUILTIN_GEOIP_UPDATED_AT,
            )
        except Exception as exc:
            _builtin_error = str(exc)
            raise DatasetError(f"内置 GeoIP 数据集加载失败: {exc}") from None
        _builtin_cache = dataset
        _builtin_error = None
        return dataset


_warmup_lock = threading.Lock()
_warmup_started = False


def start_warmup() -> None:
    """Warm the built-in/upgraded datasets in a daemon thread.

    The bundled 711k-row country dataset takes about 2.4s to parse on first
    use. Loading it in the background after startup means the first Geo page
    open does not pay that cost while keeping startup non-blocking."""
    global _warmup_started
    with _warmup_lock:
        if _warmup_started or _builtin_cache is not None:
            return
        _warmup_started = True

    def _run() -> None:
        global _warmup_started
        try:
            _load_builtin()
            _load_upgrade_dataset()
        except Exception:  # pragma: no cover - warmup must never fail startup
            logger.debug("GeoIP background warmup failed", exc_info=True)
        finally:
            with _warmup_lock:
                _warmup_started = False

    thread = threading.Thread(target=_run, name="geoip-warmup", daemon=True)
    thread.start()


_upgrade_lock = threading.RLock()
_upgrade_cache: dict[str, Any] = {"key": None, "dataset": None, "checked_at": 0.0}
_UPGRADE_META_TTL_SECONDS = 1.0


def _invalidate_upgrade_cache() -> None:
    with _upgrade_lock:
        _upgrade_cache["key"] = None
        _upgrade_cache["dataset"] = None
        _upgrade_cache["checked_at"] = 0.0


def reset_caches(*, include_builtin: bool = False) -> None:
    """Clear in-memory caches (tests / maintenance)."""
    global _builtin_cache, _builtin_error, _countries_cache, _places_cache
    _invalidate_upgrade_cache()
    if include_builtin:
        with _builtin_lock:
            _builtin_cache = None
            _builtin_error = None
        with _countries_lock:
            _countries_cache = None
        with _places_lock:
            _places_cache = None


def _section_meta(directory: Path) -> dict[str, Any] | None:
    meta_path = directory / "meta.json"
    data_path = directory / "data.csv.gz"
    if not meta_path.is_file() or not data_path.is_file():
        return None
    try:
        raw = json.loads(meta_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError):
        return None
    if not isinstance(raw, dict) or not raw.get("version"):
        return None
    return raw


def _load_upgrade_dataset() -> GeoDataset | None:
    # Geo lookups happen per IP (thousands per dashboard build).  Checking
    # meta.json (stat + read_text) on every lookup dominated geo snapshot CPU;
    # cache the checked state briefly.  Apply/rollback call
    # _invalidate_upgrade_cache() so deliberate changes are immediate.
    now = time.monotonic()
    with _upgrade_lock:
        checked_at = float(_upgrade_cache.get("checked_at") or 0.0)
        if checked_at and (now - checked_at) < _UPGRADE_META_TTL_SECONDS:
            return _upgrade_cache.get("dataset")
    current = _current_dir()
    meta = _section_meta(current)
    if meta is None:
        with _upgrade_lock:
            _upgrade_cache["key"] = None
            _upgrade_cache["dataset"] = None
            _upgrade_cache["checked_at"] = time.monotonic()
        return None
    key = (str(meta.get("version")), str(meta.get("updated_at")), int(meta.get("record_count") or 0))
    with _upgrade_lock:
        if _upgrade_cache.get("key") == key and _upgrade_cache.get("checked_at"):
            _upgrade_cache["checked_at"] = time.monotonic()
            return _upgrade_cache.get("dataset")
        try:
            data = (current / "data.csv.gz").read_bytes()
            dataset = parse_dataset_bytes(
                data,
                fmt="auto",
                version=str(meta.get("version")),
                source="upgrade",
                source_id=meta.get("source_id"),
                source_name=meta.get("source_name"),
                updated_at=str(meta.get("updated_at") or to_iso(utcnow())),
            )
        except Exception as exc:
            logger.warning("failed to load GeoIP upgrade dataset: %s", exc)
            _upgrade_cache["key"] = key
            _upgrade_cache["dataset"] = None
            _upgrade_cache["checked_at"] = time.monotonic()
            return None
        _upgrade_cache["key"] = key
        _upgrade_cache["dataset"] = dataset
        _upgrade_cache["checked_at"] = time.monotonic()
        return dataset


def lookup_network(addr: Any) -> dict[str, Any] | None:
    """Lookup an ipaddress object: upgraded dataset first, then built-in dataset.

    Database-backed records are checked by the caller (geoip.lookup_ip) before
    this function so that manual/demo records always win.
    """
    try:
        dataset = _load_upgrade_dataset()
        if dataset is not None:
            hit = _dataset_lookup(dataset, addr)
            if hit is not None:
                return hit
    except Exception as exc:  # pragma: no cover - defensive
        logger.warning("GeoIP upgrade dataset lookup failed: %s", exc)
    try:
        dataset = _load_builtin()
        return _dataset_lookup(dataset, addr)
    except Exception as exc:
        logger.warning("GeoIP builtin dataset lookup failed: %s", exc)
        return None


def lookup_builtin(addr: Any) -> dict[str, Any] | None:
    try:
        return _dataset_lookup(_load_builtin(), addr)
    except Exception as exc:
        logger.warning("GeoIP builtin dataset lookup failed: %s", exc)
        return None


# ---------------------------------------------------------------------------
# Configuration and sources (file-based under <data_dir>/geoip/config.json)
# ---------------------------------------------------------------------------
_config_lock = threading.RLock()


def _default_source() -> dict[str, Any]:
    return {
        "id": 1,
        "name": "DB-IP Lite 月度源",
        "url": DEFAULT_SOURCE_URL_TEMPLATE,
        "format": "auto",
        "enabled": True,
        "verify_tls": True,
        "sha256": None,
        "is_default": True,
    }


def _default_config() -> dict[str, Any]:
    return {
        "config_version": 1,
        "auto_update_enabled": False,
        "interval_minutes": DEFAULT_INTERVAL_MINUTES,
        "next_source_id": 2,
        "sources": [_default_source()],
        "last_check_at": None,
        "last_update_at": None,
        "last_status": None,
        "last_error": None,
    }


def _normalize_source(item: dict[str, Any], sid: int) -> dict[str, Any]:
    name = item.get("name")
    name = str(name).strip()[:128] if isinstance(name, str) else ""
    url = item.get("url")
    url = str(url).strip()[:2048] if isinstance(url, str) else ""
    fmt = item.get("format")
    if fmt not in VALID_FORMATS:
        fmt = "auto"
    enabled = item.get("enabled")
    verify_tls = item.get("verify_tls")
    sha = item.get("sha256")
    sha_norm: str | None = None
    if isinstance(sha, str):
        candidate = sha.strip().lower()
        if _SHA256_RE.fullmatch(candidate):
            sha_norm = candidate
    is_default = item.get("is_default")
    return {
        "id": sid,
        "name": name or f"GeoIP 源 {sid}",
        "url": url or DEFAULT_SOURCE_URL_TEMPLATE,
        "format": fmt,
        "enabled": bool(enabled) if isinstance(enabled, bool) else True,
        "verify_tls": bool(verify_tls) if isinstance(verify_tls, bool) else True,
        "sha256": sha_norm,
        "is_default": bool(is_default) if isinstance(is_default, bool) else sid == 1,
    }


def _normalize_config(raw: Any) -> dict[str, Any]:
    cfg = _default_config()
    if not isinstance(raw, dict):
        return cfg
    if isinstance(raw.get("auto_update_enabled"), bool):
        cfg["auto_update_enabled"] = raw["auto_update_enabled"]
    interval = raw.get("interval_minutes")
    if isinstance(interval, int) and not isinstance(interval, bool):
        if MIN_INTERVAL_MINUTES <= interval <= MAX_INTERVAL_MINUTES:
            cfg["interval_minutes"] = interval
    for key in ("last_check_at", "last_update_at", "last_status", "last_error"):
        value = raw.get(key)
        if isinstance(value, str) and value.strip():
            cfg[key] = value.strip()[: (1000 if key == "last_error" else 64)]
        elif value is None:
            cfg[key] = None
    sources_raw = raw.get("sources")
    if isinstance(sources_raw, list):
        sources: list[dict[str, Any]] = []
        seen: set[int] = set()
        for item in sources_raw:
            if not isinstance(item, dict):
                continue
            try:
                sid = int(item.get("id"))
            except (TypeError, ValueError):
                continue
            if sid <= 0 or sid in seen:
                continue
            seen.add(sid)
            sources.append(_normalize_source(item, sid))
        if sources:
            default_found = False
            for src in sources:
                if src.get("is_default"):
                    if default_found:
                        src["is_default"] = False
                    default_found = True
            if not default_found:
                existing_id1 = next((s for s in sources if s["id"] == 1), None)
                if existing_id1 is not None:
                    existing_id1["is_default"] = True
                else:
                    sources.insert(0, _default_source())
            cfg["sources"] = sources
    max_id = max((int(s["id"]) for s in cfg["sources"]), default=1)
    next_src = raw.get("next_source_id")
    if not isinstance(next_src, int) or isinstance(next_src, bool):
        next_src = max_id + 1
    cfg["next_source_id"] = max(next_src, max_id + 1, 2)
    return cfg


def _atomic_write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    try:
        with open(tmp_path, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False, indent=2)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass


def _write_config(cfg: dict[str, Any]) -> None:
    with _config_lock:
        _atomic_write_json(_config_path(), cfg)


def load_config() -> dict[str, Any]:
    geo_dir = geoip_data_dir()
    path = geo_dir / "config.json"
    with _config_lock:
        if not path.is_file():
            cfg = _default_config()
            _write_config(cfg)
            return cfg
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
            logger.warning("failed to read GeoIP config, falling back to defaults: %s", exc)
            return _default_config()
        return _normalize_config(raw)


def _update_config_fields(fields: dict[str, Any]) -> dict[str, Any]:
    with _config_lock:
        cfg = load_config()
        cfg.update(fields)
        _write_config(cfg)
        return cfg


def source_to_public(source: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": int(source["id"]),
        "name": str(source.get("name") or ""),
        "url": str(source.get("url") or ""),
        "format": str(source.get("format") or "auto"),
        "enabled": bool(source.get("enabled", True)),
        "verify_tls": bool(source.get("verify_tls", True)),
        "sha256": source.get("sha256"),
        "is_default": bool(source.get("is_default", False)),
    }


def list_sources() -> list[dict[str, Any]]:
    return [source_to_public(src) for src in load_config()["sources"]]


def get_source(source_id: int) -> dict[str, Any] | None:
    for src in load_config()["sources"]:
        if int(src["id"]) == int(source_id):
            return src
    return None


def get_source_or_404(source_id: int) -> dict[str, Any]:
    source = get_source(source_id)
    if source is None:
        raise NotFoundError("GeoIP 升级源不存在", details={"source_id": int(source_id)})
    return source


def _validation_error(field: str, message: str, reason: str | None = None) -> ValidationAppError:
    item: dict[str, Any] = {"field": field, "message": message}
    if reason:
        item["reason"] = reason
    return ValidationAppError(f"字段校验失败: {field}", details=[item])


def _validate_source_url(url: Any) -> str:
    if not isinstance(url, str) or not url.strip():
        raise _validation_error("url", "url 不能为空")
    value = url.strip()
    if len(value) > 2048:
        raise _validation_error("url", "url 长度不能超过 2048 个字符")
    try:
        return validate_outbound_url(
            value,
            allow_local=_allow_local(),
            allow_private=_allow_private(),
            field="url",
            max_length=2048,
            resolve=False,
            require_https=_require_https(),
            message_prefix="源 URL ",
        )
    except ValidationAppError as exc:
        reason = None
        if isinstance(exc.details, dict):
            reason = exc.details.get("reason")
        raise _validation_error("url", exc.message, reason) from None


def _normalize_sha256(value: Any) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise _validation_error("sha256", "sha256 必须为 64 位十六进制字符串")
    candidate = value.strip().lower()
    if candidate == "":
        return None
    if not _SHA256_RE.fullmatch(candidate):
        raise _validation_error("sha256", "sha256 必须为 64 位十六进制字符串")
    return candidate


def _validate_source_fields(payload: dict[str, Any], *, partial: bool) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise ValidationAppError("请求体必须为对象")
    out: dict[str, Any] = {}
    if "name" in payload or not partial:
        value = payload.get("name")
        if not isinstance(value, str) or not value.strip():
            raise _validation_error("name", "name 不能为空")
        value = value.strip()
        if len(value) > 128:
            raise _validation_error("name", "name 长度不能超过 128 个字符")
        out["name"] = value
    if "url" in payload or not partial:
        out["url"] = _validate_source_url(payload.get("url"))
    if "format" in payload or not partial:
        value = payload.get("format", "auto")
        if value not in VALID_FORMATS:
            raise _validation_error("format", "format 必须为 auto、csv 或 json")
        out["format"] = value
    for bool_field in ("enabled", "verify_tls"):
        if bool_field in payload:
            value = payload.get(bool_field)
            if not isinstance(value, bool):
                raise _validation_error(bool_field, f"{bool_field} 必须为布尔值")
            out[bool_field] = value
        elif not partial:
            out[bool_field] = True
    if "sha256" in payload:
        out["sha256"] = _normalize_sha256(payload.get("sha256"))
    elif not partial:
        out["sha256"] = None
    return out


def create_source(payload: dict[str, Any]) -> dict[str, Any]:
    fields = _validate_source_fields(payload, partial=False)
    with _config_lock:
        cfg = load_config()
        ids = [int(src["id"]) for src in cfg["sources"]]
        next_id = max(int(cfg.get("next_source_id") or 1), (max(ids) + 1) if ids else 1, 2)
        source = {"id": next_id, **fields, "is_default": False}
        cfg["sources"].append(source)
        cfg["next_source_id"] = next_id + 1
        _write_config(cfg)
        return source_to_public(source)


def update_source(source_id: int, changes: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(changes, dict) or not changes:
        raise ValidationAppError("没有可更新的字段")
    unknown = set(changes) - {"name", "url", "format", "enabled", "verify_tls", "sha256"}
    if unknown:
        raise ValidationAppError(
            "请求包含不支持的字段",
            details=[{"field": sorted(unknown)[0], "message": "不支持的字段"}],
        )
    fields = _validate_source_fields(changes, partial=True)
    with _config_lock:
        cfg = load_config()
        target = next((src for src in cfg["sources"] if int(src["id"]) == int(source_id)), None)
        if target is None:
            raise NotFoundError("GeoIP 升级源不存在", details={"source_id": int(source_id)})
        target.update(fields)
        _write_config(cfg)
        return source_to_public(target)


def delete_source(source_id: int) -> dict[str, Any]:
    with _config_lock:
        cfg = load_config()
        idx = next(
            (i for i, src in enumerate(cfg["sources"]) if int(src["id"]) == int(source_id)), None
        )
        if idx is None:
            raise NotFoundError("GeoIP 升级源不存在", details={"source_id": int(source_id)})
        source = cfg["sources"][idx]
        if bool(source.get("is_default")):
            raise ConflictError(
                "默认预设源不可删除，可修改或停用",
                details={"reason": "default_source", "source_id": int(source_id)},
            )
        removed = cfg["sources"].pop(idx)
        _write_config(cfg)
        return source_to_public(removed)


def update_config(changes: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(changes, dict) or not changes:
        raise ValidationAppError("没有可更新的字段")
    allowed = {"auto_update_enabled", "interval_minutes"}
    unknown = set(changes) - allowed
    if unknown:
        raise ValidationAppError(
            "请求包含不支持的字段",
            details=[{"field": sorted(unknown)[0], "message": "不支持的字段"}],
        )
    normalized: dict[str, Any] = {}
    if "auto_update_enabled" in changes:
        value = changes["auto_update_enabled"]
        if not isinstance(value, bool):
            raise _validation_error("auto_update_enabled", "auto_update_enabled 必须为布尔值")
        normalized["auto_update_enabled"] = value
    if "interval_minutes" in changes:
        value = changes["interval_minutes"]
        if isinstance(value, bool) or not isinstance(value, int):
            raise _validation_error("interval_minutes", "interval_minutes 必须为整数")
        if value < MIN_INTERVAL_MINUTES or value > MAX_INTERVAL_MINUTES:
            raise _validation_error(
                "interval_minutes",
                f"interval_minutes 必须在 {MIN_INTERVAL_MINUTES} 到 {MAX_INTERVAL_MINUTES} 之间",
            )
        normalized["interval_minutes"] = value
    with _config_lock:
        cfg = load_config()
        cfg.update(normalized)
        _write_config(cfg)
        apply_schedule(cfg)
    return {
        "auto_update_enabled": bool(cfg["auto_update_enabled"]),
        "interval_minutes": int(cfg["interval_minutes"]),
    }


def apply_schedule(cfg: dict[str, Any] | None = None) -> dict[str, Any]:
    """Register or remove the periodic auto-update job according to config."""
    if cfg is None:
        cfg = load_config()
    interval_minutes = int(cfg.get("interval_minutes") or DEFAULT_INTERVAL_MINUTES)
    interval_seconds = float(interval_minutes * 60)
    if bool(cfg.get("auto_update_enabled")):
        scheduler.register(
            SCHEDULER_JOB_NAME,
            auto_update_tick,
            interval_seconds,
            initial_delay=interval_seconds,
            jitter=0.0,
        )
    else:
        scheduler.unregister(SCHEDULER_JOB_NAME)
    return cfg


def on_startup(app: Any = None) -> None:
    """Startup hook: ensure config exists and synchronise the auto-update job."""
    try:
        cfg = load_config()
        apply_schedule(cfg)
    except Exception:  # pragma: no cover - startup must not fail on geo data config
        logger.exception("GeoIP data startup hook failed")


# ---------------------------------------------------------------------------
# Downloading
# ---------------------------------------------------------------------------
class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: Any, msg: Any, headers: Any, newurl: Any) -> None:
        return None


def _unverified_ssl_context() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _short_exc(exc: BaseException) -> str:
    text = str(exc).strip() or type(exc).__name__
    return text[:300]


def _error_message(exc: BaseException) -> str:
    message = getattr(exc, "message", None)
    if isinstance(message, str) and message:
        return message
    return _short_exc(exc)


def _download_bytes(url: str, *, verify_tls: bool = True, timeout: float = DOWNLOAD_TIMEOUT_SECONDS) -> bytes:
    allow_local = _allow_local()
    allow_private = _allow_private()
    require_https = _require_https()
    try:
        checked = check_outbound_url(
            url,
            allow_local=allow_local,
            allow_private=allow_private,
            field="url",
            require_https=require_https,
        )
    except AppError as exc:
        raise DownloadError(f"源 URL 未通过出站校验: {exc.message}") from None
    context = ssl.create_default_context() if verify_tls else _unverified_ssl_context()
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        _NoRedirectHandler(),
        urllib.request.HTTPSHandler(context=context),
        urllib.request.HTTPHandler(),
    )
    request = urllib.request.Request(
        checked,
        headers={"User-Agent": "sulan-ndr/1.0 (geoip-upgrade)", "Accept": "*/*"},
    )
    try:
        response = opener.open(request, timeout=timeout)
    except urllib.error.HTTPError as exc:
        code = int(getattr(exc, "code", 0) or 0)
        try:
            exc.close()
        except Exception:
            pass
        if 300 <= code < 400:
            raise DownloadError(f"源返回 HTTP {code} 重定向，已拒绝（禁止重定向）") from None
        raise DownloadError(f"源下载失败: HTTP {code}") from None
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        raise DownloadError(f"源下载失败: {_short_exc(exc)}") from None
    try:
        with response:
            status = int(getattr(response, "status", 200) or 200)
            if status >= 300:
                raise DownloadError(f"源下载失败: HTTP {status}")
            final_url = response.geturl()
            if final_url and final_url != checked:
                raise DownloadError("源发生重定向，已拒绝（禁止重定向）")
            headers = response.headers
            length_header = headers.get("Content-Length") if headers is not None else None
            if length_header:
                try:
                    declared = int(str(length_header).strip())
                except ValueError:
                    declared = None
                if declared is not None and declared > MAX_DOWNLOAD_BYTES:
                    raise DownloadError(
                        f"数据文件声明大小 {declared} 字节超过上限 {MAX_DOWNLOAD_BYTES} 字节（约 30MB）"
                    )
            chunks: list[bytes] = []
            total = 0
            while True:
                chunk = response.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_DOWNLOAD_BYTES:
                    raise DownloadError(
                        f"数据文件超过上限 {MAX_DOWNLOAD_BYTES} 字节（约 30MB）"
                    )
                chunks.append(chunk)
            if total == 0:
                raise DownloadError("源返回空内容")
            return b"".join(chunks)
    except DownloadError:
        raise
    except (OSError, ValueError, TimeoutError) as exc:
        raise DownloadError(f"源下载中断: {_short_exc(exc)}") from None


def _expand_source_urls(source: dict[str, Any]) -> list[tuple[str, str | None]]:
    url = str(source.get("url") or "")
    now = utcnow()
    if "{yyyy}" not in url and "{mm}" not in url:
        return [(url, _guess_version(url))]
    def render(year: int, month: int) -> str:
        return url.replace("{yyyy}", f"{year:04d}").replace("{mm}", f"{month:02d}")
    year, month = now.year, now.month
    prev_year, prev_month = (year - 1, 12) if month == 1 else (year, month - 1)
    return [
        (render(year, month), f"{year:04d}-{month:02d}"),
        (render(prev_year, prev_month), f"{prev_year:04d}-{prev_month:02d}"),
    ]


def _guess_version(url: str) -> str | None:
    match = _DBIP_VERSION_RE.search(url)
    return match.group(1) if match else None


def _download_and_parse_source(source: dict[str, Any]) -> GeoDataset:
    candidates = _expand_source_urls(source)
    fmt = str(source.get("format") or "auto")
    verify_tls = bool(source.get("verify_tls", True))
    expected_sha = source.get("sha256")
    errors: list[str] = []
    for url, version_hint in candidates:
        try:
            data = _download_bytes(url, verify_tls=verify_tls)
        except DownloadError as exc:
            errors.append(str(exc))
            continue
        if expected_sha:
            actual = hashlib.sha256(data).hexdigest().lower()
            if actual != str(expected_sha).lower():
                errors.append(
                    f"SHA-256 校验失败：期望 {str(expected_sha)[:16]}…，实际 {actual[:16]}…"
                )
                continue
        fallback_version = version_hint or f"upgrade-{utcnow().strftime('%Y%m%d%H%M%S')}"
        try:
            return parse_dataset_bytes(
                data,
                fmt=fmt,
                version=fallback_version,
                source="upgrade",
                source_id=int(source["id"]),
                source_name=str(source.get("name") or ""),
                updated_at=to_iso(utcnow()),
            )
        except DatasetError as exc:
            errors.append(str(exc))
            continue
    message = "; ".join(errors[-2:]) if errors else "源不可用"
    raise SourceError(message[:1000])


# ---------------------------------------------------------------------------
# Activation / rollback
# ---------------------------------------------------------------------------
def _write_standard_csv(gz_path: Path, dataset: GeoDataset) -> None:
    with gzip.open(gz_path, "wt", encoding="utf-8", newline="\n") as fh:
        for index in range(len(dataset.v4_starts)):
            code = dataset.v4_codes[2 * index : 2 * index + 2].decode("ascii")
            fh.write(
                f"{_int_to_ip(int(dataset.v4_starts[index]), 4)},"
                f"{_int_to_ip(int(dataset.v4_ends[index]), 4)},{code}\n"
            )
        for index in range(len(dataset.v6_starts)):
            code = dataset.v6_codes[2 * index : 2 * index + 2].decode("ascii")
            fh.write(
                f"{_int_to_ip(dataset.v6_starts[index], 6)},"
                f"{_int_to_ip(dataset.v6_ends[index], 6)},{code}\n"
            )


def _rotate_current(staging: Path) -> None:
    current = _current_dir()
    previous = _previous_dir()
    geo_dir = geoip_data_dir()
    trash = geo_dir / f".previous-old-{uuid.uuid4().hex}"
    had_previous = previous.exists()
    had_current = current.exists()
    if had_previous:
        os.rename(previous, trash)
    try:
        if had_current:
            os.rename(current, previous)
    except Exception:
        if had_previous and trash.exists() and not previous.exists():
            os.rename(trash, previous)
        raise
    try:
        os.rename(staging, current)
    except Exception:
        if had_current and previous.exists() and not current.exists():
            os.rename(previous, current)
        if had_previous and trash.exists() and not previous.exists():
            os.rename(trash, previous)
        raise
    if trash.exists():
        shutil.rmtree(trash, ignore_errors=True)


def _activate_dataset(dataset: GeoDataset) -> dict[str, Any]:
    geo_dir = geoip_data_dir()
    staging = geo_dir / f".staging-{os.getpid()}-{uuid.uuid4().hex}"
    staging.mkdir(parents=False, exist_ok=False)
    try:
        _write_standard_csv(staging / "data.csv.gz", dataset)
        meta = {
            "version": dataset.version,
            "record_count": dataset.record_count,
            "source": "upgrade",
            "source_id": dataset.source_id,
            "source_name": dataset.source_name,
            "updated_at": dataset.updated_at,
            "format": dataset.format,
        }
        _atomic_write_json(staging / "meta.json", meta)
        with _upgrade_lock:
            _rotate_current(staging)
            _invalidate_upgrade_cache()
        return meta
    except Exception:
        if staging.exists():
            shutil.rmtree(staging, ignore_errors=True)
        raise


def _effective_current() -> tuple[str, int]:
    meta = _section_meta(_current_dir())
    if meta is not None:
        try:
            count = int(meta.get("record_count") or 0)
        except (TypeError, ValueError):
            count = 0
        return str(meta.get("version") or "upgrade"), count
    try:
        dataset = _load_builtin()
        return BUILTIN_GEOIP_VERSION, dataset.record_count
    except Exception:
        return BUILTIN_GEOIP_VERSION, 0


def _builtin_summary() -> dict[str, Any]:
    try:
        dataset = _load_builtin()
        count = dataset.record_count
    except Exception as exc:
        logger.warning("builtin GeoIP dataset unavailable for status: %s", exc)
        count = 0
    return {
        "version": BUILTIN_GEOIP_VERSION,
        "record_count": count,
        "attribution": BUILTIN_ATTRIBUTION,
        "updated_at": BUILTIN_GEOIP_UPDATED_AT,
        "reference": _reference_summary(),
    }


def get_status() -> dict[str, Any]:
    cfg = load_config()
    builtin = _builtin_summary()
    current_meta = _section_meta(_current_dir())
    previous_available = _section_meta(_previous_dir()) is not None
    if current_meta is not None:
        try:
            count = int(current_meta.get("record_count") or 0)
        except (TypeError, ValueError):
            count = 0
        current = {
            "version": str(current_meta.get("version") or "upgrade"),
            "record_count": count,
            "source": "upgrade",
            "source_id": current_meta.get("source_id"),
            "source_name": current_meta.get("source_name"),
            "updated_at": current_meta.get("updated_at"),
            "is_builtin": False,
            "previous_available": previous_available,
        }
    else:
        current = {
            "version": builtin["version"],
            "record_count": builtin["record_count"],
            "source": "builtin",
            "source_id": None,
            "source_name": "DB-IP Lite",
            "updated_at": builtin["updated_at"],
            "is_builtin": True,
            "previous_available": False,
        }
    return {
        "builtin": builtin,
        "current": current,
        "auto_update_enabled": bool(cfg.get("auto_update_enabled")),
        "interval_minutes": int(cfg.get("interval_minutes") or DEFAULT_INTERVAL_MINUTES),
        "last_check_at": cfg.get("last_check_at"),
        "last_update_at": cfg.get("last_update_at"),
        "last_status": cfg.get("last_status"),
        "last_error": cfg.get("last_error"),
        "sources": [source_to_public(src) for src in cfg["sources"]],
    }


def effective_dataset_meta() -> dict[str, Any]:
    """Lightweight summary of the GeoIP dataset that lookups will actually use.

    Unlike *get_status* this never parses the upgraded dataset and only loads
    the built-in dataset when its file exists (the lookup index is cached after
    the first load).  Dashboards use it to distinguish "GeoIP data is missing"
    from "GeoIP data is ready but the selected window has no public traffic".
    """
    current_meta = _section_meta(_current_dir())
    if current_meta is not None:
        try:
            count: int | None = int(current_meta.get("record_count") or 0)
        except (TypeError, ValueError):
            count = 0
        return {
            "available": True,
            "source": "upgrade",
            "version": str(current_meta.get("version") or "upgrade"),
            "record_count": count,
            "source_name": current_meta.get("source_name") or "upgrade",
            "updated_at": current_meta.get("updated_at"),
        }
    builtin = _builtin_summary()
    available = bool(builtin.get("record_count"))
    return {
        "available": available,
        "source": "builtin" if available else None,
        "version": builtin.get("version"),
        "record_count": builtin.get("record_count") or 0,
        "source_name": "DB-IP Lite" if available else None,
        "updated_at": builtin.get("updated_at"),
    }


def _audit_result(
    action: str,
    resource_type: str,
    resource_id: int | None,
    outcome: str,
    detail: dict[str, Any],
    *,
    db: Any = None,
    request: Any = None,
    user: Any = None,
    trigger: str | None = None,
) -> None:
    from app.core.audit import write_audit

    payload = dict(detail)
    if trigger:
        payload.setdefault("trigger", trigger)
    try:
        if db is not None:
            write_audit(
                db,
                request=request,
                user=user,
                action=action,
                resource_type=resource_type,
                resource_id=resource_id,
                outcome=outcome,
                status_code=200,
                detail=payload,
            )
            db.commit()
        else:
            from app.core.db import session_scope

            with session_scope() as audit_db:
                write_audit(
                    audit_db,
                    action=action,
                    resource_type=resource_type,
                    resource_id=resource_id,
                    outcome=outcome,
                    status_code=200,
                    detail=payload,
                    actor_type="system",
                    username="system",
                )
    except Exception:  # pragma: no cover - audit must never break upgrade flow
        logger.exception("failed to write audit for %s", action)


def test_source(source_id: int) -> dict[str, Any]:
    """Download and parse a source without activating or mutating any state."""
    source = get_source_or_404(source_id)
    try:
        dataset = _download_and_parse_source(source)
        return {
            "ok": True,
            "record_count": dataset.record_count,
            "format": dataset.format,
            "message": f"源可用，解析 {dataset.record_count} 条记录（版本 {dataset.version}）",
        }
    except Exception as exc:
        logger.warning("GeoIP source test failed source_id=%s: %s", source_id, _error_message(exc))
        return {
            "ok": False,
            "record_count": 0,
            "format": None,
            "message": _error_message(exc)[:1000],
        }


def run_upgrade(
    *,
    source_id: int | None = None,
    trigger: str = "manual",
    db: Any = None,
    request: Any = None,
    user: Any = None,
) -> dict[str, Any]:
    started = time.perf_counter()
    cfg = load_config()
    source: dict[str, Any] | None = None
    if source_id is not None:
        source = get_source_or_404(int(source_id))
        if not bool(source.get("enabled", True)):
            raise AppError(
                400,
                "BAD_REQUEST",
                "指定的 GeoIP 升级源已停用",
                details={"reason": "source_disabled", "source_id": int(source_id)},
            )
    else:
        source = next((src for src in cfg["sources"] if bool(src.get("enabled", True))), None)
        if source is None:
            raise AppError(
                400,
                "BAD_REQUEST",
                "没有可用的 GeoIP 升级源",
                details={"reason": "no_sources"},
            )
    sid = int(source["id"])
    source_name = str(source.get("name") or "")
    attempt_iso = to_iso(utcnow())
    _update_config_fields({"last_check_at": attempt_iso})
    try:
        dataset = _download_and_parse_source(source)
        dataset.updated_at = to_iso(utcnow())
        meta = _activate_dataset(dataset)
        duration_ms = round((time.perf_counter() - started) * 1000.0, 2)
        _update_config_fields(
            {
                "last_check_at": attempt_iso,
                "last_status": "success",
                "last_error": None,
                "last_update_at": meta["updated_at"],
            }
        )
        result = {
            "ok": True,
            "updated": True,
            "version": str(meta["version"]),
            "record_count": int(meta["record_count"]),
            "source_id": sid,
            "message": f"GeoIP 升级数据集已更新为 {meta['version']}（{meta['record_count']} 条记录）",
            "duration_ms": duration_ms,
        }
        _audit_result(
            "system.geoip.upgrade",
            "geoip_upgrade",
            sid,
            "success",
            {
                "source_id": sid,
                "source_name": source_name,
                "version": result["version"],
                "record_count": result["record_count"],
                "duration_ms": duration_ms,
            },
            db=db,
            request=request,
            user=user,
            trigger=trigger,
        )
        return result
    except Exception as exc:
        message = _error_message(exc)[:1000]
        duration_ms = round((time.perf_counter() - started) * 1000.0, 2)
        version, count = _effective_current()
        _update_config_fields(
            {
                "last_check_at": attempt_iso,
                "last_status": "failed",
                "last_error": message,
            }
        )
        logger.warning(
            "GeoIP upgrade failed trigger=%s source_id=%s: %s", trigger, sid, message
        )
        result = {
            "ok": False,
            "updated": False,
            "version": version,
            "record_count": count,
            "source_id": sid,
            "message": message,
            "duration_ms": duration_ms,
        }
        _audit_result(
            "system.geoip.upgrade",
            "geoip_upgrade",
            sid,
            "failed",
            {
                "source_id": sid,
                "source_name": source_name,
                "error": message,
                "duration_ms": duration_ms,
            },
            db=db,
            request=request,
            user=user,
            trigger=trigger,
        )
        return result


def rollback(
    *,
    db: Any = None,
    request: Any = None,
    user: Any = None,
) -> dict[str, Any]:
    current = _current_dir()
    previous = _previous_dir()
    geo_dir = geoip_data_dir()
    with _upgrade_lock:
        prev_meta = _section_meta(previous)
        if not previous.exists() or prev_meta is None:
            raise ConflictError(
                "没有可回滚的上一版 GeoIP 升级数据集",
                details={"reason": "no_previous"},
            )
        swap = geo_dir / f".rollback-swap-{uuid.uuid4().hex}"
        had_current = current.exists()
        try:
            if had_current:
                os.rename(current, swap)
            try:
                os.rename(previous, current)
            except Exception:
                if had_current and swap.exists() and not current.exists():
                    os.rename(swap, current)
                raise
            try:
                if swap.exists():
                    os.rename(swap, previous)
            except Exception:
                # Restore the original layout: previous -> current, swap -> previous.
                try:
                    if current.exists() and not previous.exists():
                        os.rename(current, previous)
                    if swap.exists() and not current.exists():
                        os.rename(swap, current)
                except Exception:  # pragma: no cover - best effort
                    logger.exception("failed to restore directory layout after rollback error")
                raise
        except Exception:
            if swap.exists() and not previous.exists() and not current.exists():
                try:
                    os.rename(swap, current)
                except Exception:  # pragma: no cover
                    pass
            raise
        _invalidate_upgrade_cache()
        new_meta = _section_meta(current) or prev_meta
    now_iso = to_iso(utcnow())
    _update_config_fields(
        {
            "last_status": "rolled_back",
            "last_error": None,
            "last_update_at": now_iso,
        }
    )
    version = str(new_meta.get("version") or "upgrade")
    count = int(new_meta.get("record_count") or 0)
    result = {
        "ok": True,
        "rolled_back": True,
        "version": version,
        "record_count": count,
        "source_id": new_meta.get("source_id"),
        "source_name": new_meta.get("source_name"),
        "message": f"已回滚到上一版 GeoIP 升级数据集 {version}（{count} 条记录）",
        "previous_available": True,
    }
    _audit_result(
        "system.geoip.rollback",
        "geoip_upgrade",
        new_meta.get("source_id"),
        "success",
        {"version": version, "record_count": count, "source_name": new_meta.get("source_name")},
        db=db,
        request=request,
        user=user,
    )
    return result


def auto_update_tick() -> dict[str, Any]:
    """Scheduler entry: check enabled sources and upgrade when auto-update is on."""
    try:
        cfg = load_config()
        if not bool(cfg.get("auto_update_enabled")):
            return {"ok": False, "updated": False, "skipped": True, "message": "自动更新未开启"}
        return run_upgrade(source_id=None, trigger="auto")
    except AppError as exc:
        attempt_iso = to_iso(utcnow())
        try:
            _update_config_fields(
                {
                    "last_check_at": attempt_iso,
                    "last_status": "failed",
                    "last_error": exc.message[:1000],
                }
            )
        except Exception:  # pragma: no cover - defensive
            pass
        logger.warning("GeoIP auto update skipped: %s", exc.message)
        return {"ok": False, "updated": False, "message": exc.message}
    except Exception as exc:  # pragma: no cover - scheduler must never crash
        logger.exception("GeoIP auto update failed unexpectedly")
        return {"ok": False, "updated": False, "message": _error_message(exc)}
