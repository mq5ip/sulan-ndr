"""GeoIP records: CRUD, offline import/export, lookup and in-memory index."""
from __future__ import annotations

import csv
import io
import ipaddress
import json
import logging
import re
import threading
import time
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.errors import AppError, ConflictError, NotFoundError, ValidationAppError
from app.core.outbound import safe_csv_cell
from app.core.settings_service import demo_setting_disabled, get_setting
from app.core.time import to_iso, utcnow
from app.models.system import GeoIpRecord
from app.core import config as config_module

from . import geoip_data

logger = logging.getLogger("ndr.system.geoip")

MAX_CONTENT_BYTES = 5 * 1024 * 1024
MAX_IMPORT_ERRORS = 200
EXPORT_COLUMNS = (
    "cidr",
    "country_code",
    "country_name",
    "region",
    "city",
    "latitude",
    "longitude",
    "asn",
    "as_org",
)
_COUNTRY_RE = re.compile(r"^[A-Z]{2}$")

DEMO_RANGES: tuple[dict[str, Any], ...] = (
    {
        "cidr": "198.51.100.0/24",
        "country_code": "US",
        "country_name": "United States",
        "region": "California",
        "city": "Los Angeles",
        "latitude": 34.0522,
        "longitude": -118.2437,
        "asn": "AS64500",
        "as_org": "Demo US Backbone",
    },
    {
        "cidr": "203.0.113.0/24",
        "country_code": "NL",
        "country_name": "Netherlands",
        "region": "North Holland",
        "city": "Amsterdam",
        "latitude": 52.3676,
        "longitude": 4.9041,
        "asn": "AS64501",
        "as_org": "Demo EU Transit",
    },
    {
        "cidr": "192.0.2.0/24",
        "country_code": "SG",
        "country_name": "Singapore",
        "region": "Singapore",
        "city": "Singapore",
        "latitude": 1.3521,
        "longitude": 103.8198,
        "asn": "AS64502",
        "as_org": "Demo APAC Transit",
    },
    {
        "cidr": "10.0.0.0/8",
        "country_code": "CN",
        "country_name": "中国",
        "region": "北京",
        "city": "北京",
        "latitude": 39.9042,
        "longitude": 116.4074,
        "asn": "AS64510",
        "as_org": "内网示例段",
    },
    {
        "cidr": "172.16.0.0/12",
        "country_code": "CN",
        "country_name": "中国",
        "region": "上海",
        "city": "上海",
        "latitude": 31.2304,
        "longitude": 121.4737,
        "asn": "AS64511",
        "as_org": "内网示例段",
    },
    {
        "cidr": "192.168.0.0/16",
        "country_code": "CN",
        "country_name": "中国",
        "region": "广东",
        "city": "深圳",
        "latitude": 22.5431,
        "longitude": 114.0579,
        "asn": "AS64512",
        "as_org": "内网示例段",
    },
)

_index_lock = threading.RLock()
# by_prefix[version][prefixlen][network_int] = record dict; plens[version] is
# sorted from longest to shortest so lookup is O(number of distinct prefix
# lengths) instead of scanning every network. "networks" is kept for
# backwards compatibility with diagnostics/tests that inspect the index.
_index_cache: dict[str, Any] = {
    "fingerprint": None,
    "networks": [],
    "by_prefix": {4: {}, 6: {}},
    "plens": {4: [], 6: []},
}


def _v_error(field: str, message: str) -> ValidationAppError:
    return ValidationAppError(f"字段校验失败: {field}", details=[{"field": field, "message": message}])


def record_to_dict(row: GeoIpRecord) -> dict[str, Any]:
    created = to_iso(row.created_at)
    return {
        "id": row.id,
        "cidr": row.cidr,
        "country_code": row.country_code,
        "country_name": row.country_name,
        "region": row.region,
        "city": row.city,
        "latitude": row.latitude,
        "longitude": row.longitude,
        "asn": row.asn,
        "as_org": row.as_org,
        "is_demo": bool(row.is_demo),
        "source": row.source,
        "created_at": created,
        "updated_at": created,
    }


def normalize_cidr(value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        raise _v_error("cidr", "必须为合法的 CIDR（如 203.0.113.0/24）")
    try:
        network = ipaddress.ip_network(value.strip(), strict=False)
    except ValueError:
        raise _v_error("cidr", "必须为合法的 CIDR（如 203.0.113.0/24）") from None
    return str(network)


def normalize_country_code(value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        raise _v_error("country_code", "必须为 2 位 ISO 3166-1 alpha-2 国家代码")
    code = value.strip().upper()
    if not _COUNTRY_RE.match(code):
        raise _v_error("country_code", "必须为 2 位 ISO 3166-1 alpha-2 国家代码")
    return code


def _text_field(data: dict[str, Any], key: str, max_len: int, out: dict[str, Any]) -> None:
    if key not in data:
        return
    value = data.get(key)
    if value is None:
        out[key] = None
        return
    if not isinstance(value, str):
        value = str(value)
    value = value.strip()
    if len(value) > max_len:
        raise _v_error(key, f"长度不能超过 {max_len} 个字符")
    out[key] = value or None


def _coord(data: dict[str, Any], key: str, limit: float, out: dict[str, Any]) -> None:
    if key not in data:
        return
    value = data.get(key)
    if value is None or (isinstance(value, str) and not value.strip()):
        out[key] = None
        return
    try:
        number = float(value)
    except (TypeError, ValueError):
        raise _v_error(key, "必须为数字") from None
    if number != number or number < -limit or number > limit:
        raise _v_error(key, f"必须在 -{int(limit)} 到 {int(limit)} 之间")
    out[key] = number


def validate_geo_fields(data: dict[str, Any], *, creating: bool = True) -> dict[str, Any]:
    """Validate and normalize a GeoIP record payload (API body or import row)."""
    if not isinstance(data, dict):
        raise ValidationAppError("记录必须为对象")
    allowed = {
        "cidr",
        "country_code",
        "country_name",
        "region",
        "city",
        "latitude",
        "longitude",
        "asn",
        "as_org",
        "source",
        "is_demo",
    }
    out: dict[str, Any] = {}
    if creating or "cidr" in data:
        out["cidr"] = normalize_cidr(data.get("cidr"))
    if creating or "country_code" in data:
        out["country_code"] = normalize_country_code(data.get("country_code"))
    _text_field(data, "country_name", 128, out)
    _text_field(data, "region", 128, out)
    _text_field(data, "city", 128, out)
    _text_field(data, "asn", 32, out)
    _text_field(data, "as_org", 255, out)
    _text_field(data, "source", 32, out)
    _coord(data, "latitude", 90.0, out)
    _coord(data, "longitude", 180.0, out)
    if "is_demo" in data:
        value = data.get("is_demo")
        if value is None:
            out["is_demo"] = False
        elif isinstance(value, bool):
            out["is_demo"] = value
        elif isinstance(value, str) and value.strip().lower() in ("true", "1", "yes"):
            out["is_demo"] = True
        elif isinstance(value, str) and value.strip().lower() in ("false", "0", "no", ""):
            out["is_demo"] = False
        else:
            raise _v_error("is_demo", "必须为 true 或 false")
    if out.get("is_demo") is True and getattr(config_module.settings, "is_release", False):
        raise demo_setting_disabled(
            "geoip_demo_record",
            "正式版已禁用演示 GeoIP 记录（is_demo=true）",
            cidr=out.get("cidr"),
        )
    # Unknown keys are ignored (export/import round trips carry extra columns).
    return out


def _find_by_cidr(db: Session, cidr: str, exclude_id: int | None = None) -> GeoIpRecord | None:
    stmt = select(GeoIpRecord).where(GeoIpRecord.cidr == cidr)
    if exclude_id is not None:
        stmt = stmt.where(GeoIpRecord.id != exclude_id)
    return db.scalars(stmt).first()


def create_record(db: Session, data: dict[str, Any]) -> GeoIpRecord:
    values = validate_geo_fields(data, creating=True)
    if _find_by_cidr(db, values["cidr"]) is not None:
        raise ConflictError("CIDR 已存在", details={"reason": "cidr_exists", "cidr": values["cidr"]})
    row = GeoIpRecord(
        cidr=values["cidr"],
        country_code=values["country_code"],
        country_name=values.get("country_name"),
        region=values.get("region"),
        city=values.get("city"),
        latitude=values.get("latitude"),
        longitude=values.get("longitude"),
        asn=values.get("asn"),
        as_org=values.get("as_org"),
        is_demo=bool(values.get("is_demo", False)),
        source=values.get("source") or "manual",
        created_at=utcnow(),
    )
    db.add(row)
    db.flush()
    invalidate_index()
    return row


def update_record(db: Session, row: GeoIpRecord, data: dict[str, Any]) -> GeoIpRecord:
    if bool(row.is_demo) and getattr(config_module.settings, "is_release", False):
        raise demo_setting_disabled(
            "geoip_demo_record",
            "正式版下历史演示 GeoIP 记录为只读，请删除后导入真实数据",
            record_id=row.id,
        )
    values = validate_geo_fields(data, creating=False)
    if "cidr" in values:
        other = _find_by_cidr(db, values["cidr"], exclude_id=row.id)
        if other is not None:
            raise ConflictError("CIDR 已存在", details={"reason": "cidr_exists", "cidr": values["cidr"]})
    for key, value in values.items():
        setattr(row, key, value)
    if "source" in values and not row.source:
        row.source = "manual"
    db.flush()
    invalidate_index()
    return row


def delete_record(db: Session, row: GeoIpRecord) -> None:
    db.delete(row)
    db.flush()
    invalidate_index()


def batch_delete_records(db: Session, record_ids: list[int]) -> dict[str, Any]:
    ids: list[int] = []
    for raw in record_ids:
        try:
            value = int(raw)
        except (TypeError, ValueError):
            continue
        if value > 0 and value not in ids:
            ids.append(value)
    if not ids:
        raise ValidationAppError("ids 不能为空", details=[{"field": "ids", "message": "至少包含一项"}])
    found = {r.id: r for r in db.scalars(select(GeoIpRecord).where(GeoIpRecord.id.in_(ids))).all()}
    deleted_ids: list[int] = []
    missing_ids: list[int] = []
    for rid in ids:
        row = found.get(rid)
        if row is None:
            missing_ids.append(rid)
            continue
        db.delete(row)
        deleted_ids.append(rid)
    db.flush()
    if deleted_ids:
        invalidate_index()
    return {"deleted": len(deleted_ids), "deleted_ids": deleted_ids, "missing_ids": missing_ids}


def get_record_or_404(db: Session, record_id: int) -> GeoIpRecord:
    row = db.get(GeoIpRecord, record_id)
    if row is None:
        raise NotFoundError("GeoIP 记录不存在", details={"record_id": record_id})
    return row


# ---------------------------------------------------------------------------
# In-memory index (longest-prefix match)
# ---------------------------------------------------------------------------
def _row_tuple(row: GeoIpRecord) -> tuple[Any, ...]:
    return (
        row.id,
        row.cidr,
        row.country_code,
        row.country_name,
        row.region,
        row.city,
        row.latitude,
        row.longitude,
        row.asn,
        row.as_org,
        bool(row.is_demo),
        row.source,
    )


def _db_fingerprint(db: Session) -> str:
    """Cheap change token for the geoip_records table.

    Previously every lookup loaded every row and hashed repr(row), so a Geo
    page with N public IPs paid N full-table scans. This aggregate query is
    O(1) for empty/small tables and catches inserts/deletes; in-process
    create/update/delete/import all call invalidate_index() as well."""
    row = db.execute(
        select(
            func.count(GeoIpRecord.id),
            func.coalesce(func.max(GeoIpRecord.id), 0),
            # Do not COALESCE a DateTime column with a string: SQLAlchemy
            # applies the DateTime result processor, and an empty string value
            # raised "Invalid isoformat string: ''" on an empty geo table.
            func.max(GeoIpRecord.created_at),
        )
    ).one()
    return f"{int(row[0] or 0)}:{int(row[1] or 0)}:{row[2] or ''}"


def invalidate_index() -> None:
    with _index_lock:
        _index_cache["fingerprint"] = None
        _index_cache["networks"] = []
        _index_cache["by_prefix"] = {4: {}, 6: {}}
        _index_cache["plens"] = {4: [], 6: []}


def reload_index(db: Session, *, fingerprint: str | None = None) -> int:
    rows = list(db.scalars(select(GeoIpRecord).order_by(GeoIpRecord.id)).all())
    entries: list[tuple[Any, dict[str, Any]]] = []
    by_prefix: dict[int, dict[int, dict[int, dict[str, Any]]]] = {4: {}, 6: {}}
    for row in rows:
        try:
            network = ipaddress.ip_network(row.cidr, strict=False)
        except ValueError:  # pragma: no cover - invalid rows should not exist
            continue
        rec = record_to_dict(row)
        entries.append((network, rec))
        version = network.version
        plen = network.prefixlen
        by_prefix[version].setdefault(plen, {})[int(network.network_address)] = rec
    entries.sort(key=lambda item: item[0].prefixlen, reverse=True)
    plens = {
        version: sorted(layers.keys(), reverse=True)
        for version, layers in by_prefix.items()
    }
    if fingerprint is None:
        fingerprint = _db_fingerprint(db)
    with _index_lock:
        _index_cache["networks"] = entries
        _index_cache["by_prefix"] = by_prefix
        _index_cache["plens"] = plens
        _index_cache["fingerprint"] = fingerprint
    return len(rows)


def _ensure_index(db: Session) -> None:
    fingerprint = _db_fingerprint(db)
    with _index_lock:
        if _index_cache["fingerprint"] == fingerprint:
            return
    # _ensure_index already paid for the fingerprint on this request; pass it
    # through so a cold index refresh is one check + one full load, not two.
    reload_index(db, fingerprint=fingerprint)


def _empty_lookup(ip: str) -> dict[str, Any]:
    return {
        "ip": ip,
        "matched": False,
        "country_code": None,
        "country_name": None,
        "country_name_zh": None,
        "region": None,
        "city": None,
        "latitude": None,
        "longitude": None,
        "asn": None,
        "as_org": None,
        "cidr": None,
        "is_demo": None,
        "source": None,
    }


def _lookup_addr(addr: ipaddress._BaseAddress) -> dict[str, Any]:
    """Resolve an already parsed address against the ensured index."""
    version = addr.version
    bits = 32 if version == 4 else 128
    addr_int = int(addr)
    with _index_lock:
        layers = _index_cache["by_prefix"].get(version) or {}
        plens = _index_cache["plens"].get(version) or []
        matched_rec = None
        for plen in plens:
            mask = ((1 << bits) - 1) ^ ((1 << (bits - plen)) - 1) if plen else 0
            matched_rec = layers.get(plen, {}).get(addr_int & mask)
            if matched_rec is not None:
                break
    if matched_rec is not None:
        result = _empty_lookup(str(addr))
        result["matched"] = True
        for key in (
            "country_code",
            "country_name",
            "country_name_zh",
            "region",
            "city",
            "latitude",
            "longitude",
            "asn",
            "as_org",
            "cidr",
            "is_demo",
            "source",
        ):
            result[key] = matched_rec.get(key)
        # A record may carry only a country code (manual/import rows without
        # coordinates). Fill missing coordinates from the country centroid so
        # the location still appears on the Geo map instead of being dropped.
        if result.get("latitude") is None or result.get("longitude") is None:
            lat, lon = geoip_data.country_centroid(result.get("country_code"))
            if lat is not None and lon is not None:
                result["latitude"] = lat
                result["longitude"] = lon
        # Chinese names are a display lookup over the bundled ISO mapping; they
        # work for manual/upgraded/built-in hits without storing another DB column.
        zh_name = geoip_data.country_name_zh(result.get("country_code"))
        if zh_name is not None:
            result["country_name_zh"] = zh_name
        return result
    # No manual/demo database record: fall back to the upgraded dataset and
    # then to the bundled DB-IP Lite dataset (lazy in-memory indexes).
    try:
        dataset_match = geoip_data.lookup_network(addr)
    except Exception as exc:  # pragma: no cover - defensive
        logger.warning("GeoIP dataset lookup failed: %s", exc)
        dataset_match = None
    if dataset_match:
        result = _empty_lookup(str(addr))
        result["matched"] = True
        for key in (
            "country_code",
            "country_name",
            "country_name_zh",
            "region",
            "city",
            "latitude",
            "longitude",
            "asn",
            "as_org",
            "cidr",
            "is_demo",
            "source",
        ):
            if key in dataset_match:
                result[key] = dataset_match.get(key)
        return result
    return _empty_lookup(str(addr))


def lookup_ips(
    db: Session, ip_values: Any, *, skip_invalid: bool = False
) -> dict[str, dict[str, Any]]:
    """Resolve many IPs with one index-freshness check and one snapshot lock.

    The geo dashboard calls this for all public endpoints in a window. Without
    batching every address executed its own fingerprint SELECT, so a page with
    N public IPs paid N aggregate queries. Invalid values still raise by
    default (same contract as lookup_ip); callers with fail-open data can opt
    into skip_invalid and treat missing entries as unmatched."""
    parsed: list[tuple[str, Any]] = []
    seen: set[str] = set()
    for ip_value in ip_values:
        if not isinstance(ip_value, str):
            if skip_invalid:
                continue
            raise _v_error("ip", "必须为合法的 IP 地址")
        original = ip_value
        if original in seen:
            continue
        seen.add(original)
        try:
            addr = ipaddress.ip_address(ip_value.strip())
        except ValueError:
            if skip_invalid:
                continue
            raise _v_error("ip", "必须为合法的 IP 地址") from None
        parsed.append((original, addr))
    if not parsed:
        return {}
    _ensure_index(db)
    return {original: _lookup_addr(addr) for original, addr in parsed}


def lookup_ip(db: Session, ip_value: str) -> dict[str, Any]:
    if not isinstance(ip_value, str) or not ip_value.strip():
        raise _v_error("ip", "必须为合法的 IP 地址")
    try:
        addr = ipaddress.ip_address(ip_value.strip())
    except ValueError:
        raise _v_error("ip", "必须为合法的 IP 地址") from None
    # Keep the single-address API exact: validation happens before any index
    # probe, then reuse the shared resolver.
    return lookup_ips(db, [ip_value])[ip_value]


def dataset_summary() -> dict[str, Any]:
    """Summary of the currently effective offline/upgraded GeoIP dataset."""
    try:
        return geoip_data.effective_dataset_meta()
    except Exception as exc:  # pragma: no cover - defensive
        logger.warning("GeoIP dataset summary failed: %s", exc)
        return {
            "available": False,
            "source": None,
            "version": None,
            "record_count": 0,
            "source_name": None,
            "updated_at": None,
        }


# ---------------------------------------------------------------------------
# Import / export
# ---------------------------------------------------------------------------
def _apply_values(row: GeoIpRecord, values: dict[str, Any]) -> None:
    for key in (
        "cidr",
        "country_code",
        "country_name",
        "region",
        "city",
        "latitude",
        "longitude",
        "asn",
        "as_org",
        "is_demo",
        "source",
    ):
        if key in values:
            setattr(row, key, values[key])


def import_records(db: Session, *, fmt: str, content: str, mode: str) -> dict[str, Any]:
    if fmt not in ("csv", "json"):
        raise _v_error("format", "必须为 csv 或 json")
    if mode not in ("skip", "upsert"):
        raise _v_error("mode", "必须为 skip 或 upsert")
    if not isinstance(content, str) or not content.strip():
        raise ValidationAppError("导入内容不能为空")
    if len(content.encode("utf-8")) > MAX_CONTENT_BYTES:
        raise AppError(413, "PAYLOAD_TOO_LARGE", "导入内容超过 5MB 上限", details={"max_bytes": MAX_CONTENT_BYTES})

    rows: list[tuple[int, Any]] = []
    if fmt == "json":
        try:
            parsed = json.loads(content)
        except json.JSONDecodeError as exc:
            raise ValidationAppError("JSON 解析失败", details=[{"field": "content", "message": str(exc)}]) from None
        if not isinstance(parsed, list):
            raise ValidationAppError("JSON 内容必须为记录数组")
        rows = [(idx + 1, item) for idx, item in enumerate(parsed)]
    else:
        try:
            reader = csv.DictReader(io.StringIO(content.lstrip("\ufeff")))
            fieldnames = [str(name).strip().lower() for name in (reader.fieldnames or [])]
            if "cidr" not in fieldnames or "country_code" not in fieldnames:
                raise ValidationAppError(
                    "CSV 缺少必要表头", details=[{"field": "content", "message": "表头必须包含 cidr,country_code"}]
                )
            reader.fieldnames = fieldnames
            for row in reader:
                line = reader.line_num
                rows.append((line, row))
        except ValidationAppError:
            raise
        except csv.Error as exc:
            raise ValidationAppError("CSV 解析失败", details=[{"field": "content", "message": str(exc)}]) from None

    existing = {row.cidr: row for row in db.scalars(select(GeoIpRecord)).all()}
    errors: list[dict[str, Any]] = []
    created = updated = skipped = failed = 0
    total = 0
    now = utcnow()
    for line, item in rows:
        total += 1
        if not isinstance(item, dict):
            failed += 1
            if len(errors) < MAX_IMPORT_ERRORS:
                errors.append({"line": line, "message": "记录必须为对象"})
            continue
        try:
            values = validate_geo_fields(item, creating=True)
        except ValidationAppError as exc:
            failed += 1
            if len(errors) < MAX_IMPORT_ERRORS:
                errors.append({"line": line, "message": exc.message})
            continue
        current = existing.get(values["cidr"])
        if current is not None:
            if mode == "skip":
                skipped += 1
                continue
            _apply_values(current, values)
            if not current.source:
                current.source = "manual"
            updated += 1
            continue
        row = GeoIpRecord(
            cidr=values["cidr"],
            country_code=values["country_code"],
            country_name=values.get("country_name"),
            region=values.get("region"),
            city=values.get("city"),
            latitude=values.get("latitude"),
            longitude=values.get("longitude"),
            asn=values.get("asn"),
            as_org=values.get("as_org"),
            is_demo=bool(values.get("is_demo", False)),
            source=values.get("source") or "manual",
            created_at=now,
        )
        db.add(row)
        existing[row.cidr] = row
        created += 1
    db.flush()
    invalidate_index()
    return {
        "total": total,
        "created": created,
        "updated": updated,
        "skipped": skipped,
        "failed": failed,
        "errors": errors,
    }


def export_records(db: Session, fmt: str) -> dict[str, Any]:
    if fmt not in ("csv", "json"):
        raise _v_error("format", "必须为 csv 或 json")
    rows = list(db.scalars(select(GeoIpRecord).order_by(GeoIpRecord.cidr, GeoIpRecord.id)).all())
    stamp = utcnow().strftime("%Y%m%d_%H%M%S")
    if fmt == "json":
        exported = []
        for row in rows:
            item = record_to_dict(row)
            item.pop("id", None)
            item.pop("updated_at", None)
            exported.append(item)
        content = json.dumps(exported, ensure_ascii=False, indent=2)
        return {
            "content": content,
            "media_type": "application/json; charset=utf-8",
            "filename": f"geoip_{stamp}.json",
            "rows": len(rows),
        }
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(EXPORT_COLUMNS)
    for row in rows:
        writer.writerow(
            [
                safe_csv_cell(v)
                for v in (
                    row.cidr,
                    row.country_code or "",
                    row.country_name or "",
                    row.region or "",
                    row.city or "",
                    "" if row.latitude is None else row.latitude,
                    "" if row.longitude is None else row.longitude,
                    row.asn or "",
                    row.as_org or "",
                )
            ]
        )
    return {
        "content": buffer.getvalue(),
        "media_type": "text/csv; charset=utf-8",
        "filename": f"geoip_{stamp}.csv",
        "rows": len(rows),
    }


# ---------------------------------------------------------------------------
# Demo seed / reload / startup hook
# ---------------------------------------------------------------------------
def ensure_demo_seed(db: Session) -> int:
    if getattr(config_module.settings, "is_release", False):
        return 0
    try:
        enabled = bool(get_setting(db, "geo.demo_seed_enabled", True))
    except Exception:  # pragma: no cover - defensive
        enabled = True
    if not enabled:
        return 0
    demo_count = int(
        db.scalar(
            select(func.count()).select_from(GeoIpRecord).where(GeoIpRecord.is_demo.is_(True))
        )
        or 0
    )
    if demo_count > 0:
        return 0
    existing = set(db.scalars(select(GeoIpRecord.cidr)).all())
    added = 0
    now = utcnow()
    for item in DEMO_RANGES:
        if item["cidr"] in existing:
            continue
        db.add(
            GeoIpRecord(
                cidr=item["cidr"],
                country_code=item["country_code"],
                country_name=item["country_name"],
                region=item["region"],
                city=item["city"],
                latitude=item["latitude"],
                longitude=item["longitude"],
                asn=item["asn"],
                as_org=item["as_org"],
                is_demo=True,
                source="demo",
                created_at=now,
            )
        )
        added += 1
    if added:
        db.flush()
    return added


def reload_geoip(db: Session) -> dict[str, Any]:
    started = time.perf_counter()
    total = int(db.scalar(select(func.count()).select_from(GeoIpRecord)) or 0)
    if total == 0:
        ensure_demo_seed(db)
        db.flush()
    reload_index(db)
    total = int(db.scalar(select(func.count()).select_from(GeoIpRecord)) or 0)
    demo = int(
        db.scalar(
            select(func.count()).select_from(GeoIpRecord).where(GeoIpRecord.is_demo.is_(True))
        )
        or 0
    )
    duration_ms = round((time.perf_counter() - started) * 1000.0, 3)
    return {"reloaded": True, "records": total, "demo_records": demo, "duration_ms": duration_ms}


def on_startup(app: Any = None) -> None:
    """Startup hook: seed built-in demo ranges and build the lookup index."""
    try:
        from app.core.db import session_scope

        with session_scope() as db:
            ensure_demo_seed(db)
            reload_index(db)
        # Preload the bundled country dataset in the background so the first
        # Geo screen open is fast (the 711k-row parse is ~2s otherwise).
        geoip_data.start_warmup()
    except Exception:  # pragma: no cover - startup must not fail on geo data
        logger.exception("geoip startup seed/reload failed")
