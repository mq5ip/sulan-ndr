"""IP / CIDR classification helpers and network settings for the assets domain.

Network settings are persisted in the shared `system_settings` table under the
assets-owned keys `assets.internal_cidrs` and `assets.exclude_cidrs`. They are
intentionally NOT part of the global settings registry (owned by the system
domain); see docs/CONTRACT_CHANGES.md.
"""
from __future__ import annotations

import ipaddress
from typing import Any, Iterable

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core import ValidationAppError, to_iso, utcnow, write_audit
from app.models.system import SystemSetting

INTERNAL_KEY = "assets.internal_cidrs"
EXCLUDE_KEY = "assets.exclude_cidrs"

DEFAULT_INTERNAL_CIDRS: list[str] = [
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "fc00::/7",
    "fe80::/10",
]
DEFAULT_EXCLUDE_CIDRS: list[str] = []

MAX_CIDRS = 256


def parse_ip(value: Any) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    if value is None:
        return None
    if isinstance(value, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
        return value
    text = str(value).strip()
    if not text:
        return None
    # tolerate a bracketed IPv6 literal or :port suffix
    if text.startswith("[") and "]" in text:
        text = text[1 : text.index("]")]
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        return None


def is_valid_ip(value: Any) -> bool:
    return parse_ip(value) is not None


def normalize_ip(value: Any) -> str | None:
    addr = parse_ip(value)
    return str(addr) if addr is not None else None


def parse_cidrs(values: Iterable[Any], field: str) -> list[str]:
    """Validate and normalise a list of CIDR strings (also accepts single IPs -> /32 or /128)."""
    if values is None:
        return []
    if isinstance(values, (str, bytes)) or not hasattr(values, "__iter__"):
        raise ValidationAppError(
            f"{field} 必须是 CIDR 字符串数组",
            details=[{"field": field, "message": "必须为字符串数组"}],
        )
    out: list[str] = []
    seen: set[str] = set()
    for raw in values:
        if not isinstance(raw, str) or not raw.strip():
            raise ValidationAppError(
                f"{field} 包含非法网段",
                details=[{"field": field, "value": str(raw)[:64], "message": "必须为非空 CIDR 字符串"}],
            )
        text = raw.strip()
        try:
            net = ipaddress.ip_network(text, strict=False)
        except ValueError:
            raise ValidationAppError(
                f"{field} 包含非法网段: {text[:64]}",
                details=[{"field": field, "value": text[:64], "message": "必须为合法 CIDR，如 10.0.0.0/8"}],
            ) from None
        canon = str(net)
        if canon not in seen:
            seen.add(canon)
            out.append(canon)
        if len(out) > MAX_CIDRS:
            raise ValidationAppError(
                f"{field} 最多支持 {MAX_CIDRS} 个网段",
                details=[{"field": field, "limit": MAX_CIDRS}],
            )
    return out


def _networks(cidrs: Iterable[str]):
    nets = []
    for raw in cidrs or []:
        try:
            nets.append(ipaddress.ip_network(str(raw), strict=False))
        except ValueError:
            continue
    return nets


def _in_nets(addr, nets) -> bool:
    for net in nets:
        if addr.version == net.version and addr in net:
            return True
    return False


def infer_is_internal(ip: Any, internal_cidrs: Iterable[str] | None = None) -> bool:
    """Classify an IP as internal/external based on the configured internal CIDR list."""
    addr = parse_ip(ip)
    if addr is None:
        return False
    cidrs = DEFAULT_INTERNAL_CIDRS if internal_cidrs is None else internal_cidrs
    return _in_nets(addr, _networks(cidrs))


def is_excluded(ip: Any, exclude_cidrs: Iterable[str] | None = None) -> bool:
    """True for addresses that must never become an asset candidate."""
    addr = parse_ip(ip)
    if addr is None:
        return True
    if (
        addr.is_multicast
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_reserved
        or addr.is_unspecified
    ):
        return True
    if isinstance(addr, ipaddress.IPv4Address):
        if str(addr) == "255.255.255.255" or str(addr) == "0.0.0.0":
            return True
    if exclude_cidrs and _in_nets(addr, _networks(exclude_cidrs)):
        return True
    return False


def is_discoverable(
    ip: Any,
    internal_cidrs: Iterable[str] | None = None,
    exclude_cidrs: Iterable[str] | None = None,
) -> bool:
    """Discovery only proposes internal, non-excluded unicast addresses."""
    addr = parse_ip(ip)
    if addr is None:
        return False
    if is_excluded(addr, exclude_cidrs):
        return False
    cidrs = DEFAULT_INTERNAL_CIDRS if internal_cidrs is None else internal_cidrs
    return _in_nets(addr, _networks(cidrs))


def _read_list_setting(db: Session, key: str, default: list[str]) -> list[str]:
    row = db.scalar(select(SystemSetting).where(SystemSetting.key == key))
    if row is None:
        return list(default)
    value = row.value
    if not isinstance(value, list):
        return list(default)
    cleaned: list[str] = []
    for item in value:
        try:
            cleaned.append(str(ipaddress.ip_network(str(item), strict=False)))
        except ValueError:
            continue
    return cleaned


def get_network_settings(db: Session) -> dict[str, Any]:
    """Effective internal/exclude CIDR settings (defaults applied when unset)."""
    internal = _read_list_setting(db, INTERNAL_KEY, DEFAULT_INTERNAL_CIDRS)
    exclude = _read_list_setting(db, EXCLUDE_KEY, DEFAULT_EXCLUDE_CIDRS)
    rows = {
        row.key: row
        for row in db.scalars(
            select(SystemSetting).where(SystemSetting.key.in_([INTERNAL_KEY, EXCLUDE_KEY]))
        ).all()
    }
    updated_candidates = [r.updated_at for r in rows.values() if getattr(r, "updated_at", None)]
    updated_at = max(updated_candidates) if updated_candidates else None
    for r in rows.values():
        if getattr(r, "updated_at", None) is not None and (updated_at is None or r.updated_at > updated_at):
            updated_at = r.updated_at
    return {
        "internal_cidrs": internal,
        "exclude_cidrs": exclude,
        "default_internal_cidrs": list(DEFAULT_INTERNAL_CIDRS),
        "default_exclude_cidrs": list(DEFAULT_EXCLUDE_CIDRS),
        "max_cidrs": MAX_CIDRS,
        "updated_at": to_iso(updated_at),
    }


def _upsert_setting(db: Session, key: str, value: list[str], description: str, user_id: int | None) -> None:
    row = db.scalar(select(SystemSetting).where(SystemSetting.key == key))
    now = utcnow()
    if row is None:
        row = SystemSetting(
            key=key,
            value=value,
            category="network",
            description=description,
            is_secret=False,
            updated_by=user_id,
            updated_at=now,
        )
        db.add(row)
    else:
        row.value = value
        row.category = row.category or "network"
        row.updated_by = user_id
        row.updated_at = now


def update_network_settings(
    db: Session,
    *,
    internal_cidrs: list[str] | None,
    exclude_cidrs: list[str] | None,
    user_id: int | None,
    request: Any = None,
    user: Any = None,
) -> dict[str, Any]:
    if internal_cidrs is None and exclude_cidrs is None:
        raise ValidationAppError(
            "至少需要提供 internal_cidrs 或 exclude_cidrs 之一",
            details=[{"field": "internal_cidrs", "message": "不能同时为空"}],
        )
    if internal_cidrs is not None:
        parsed_internal = parse_cidrs(internal_cidrs, "internal_cidrs")
        _upsert_setting(
            db,
            INTERNAL_KEY,
            parsed_internal,
            "资产内外部判定使用的内部网段（CIDR 数组）",
            user_id,
        )
    if exclude_cidrs is not None:
        parsed_exclude = parse_cidrs(exclude_cidrs, "exclude_cidrs")
        _upsert_setting(
            db,
            EXCLUDE_KEY,
            parsed_exclude,
            "资产自动发现排除的网段（CIDR 数组）",
            user_id,
        )
    db.flush()
    detail: dict[str, Any] = {}
    if internal_cidrs is not None:
        detail["internal_cidrs"] = parsed_internal
    if exclude_cidrs is not None:
        detail["exclude_cidrs"] = parsed_exclude
    if user is not None or request is not None:
        write_audit(
            db,
            request=request,
            user=user,
            action="asset.network_settings.update",
            resource_type="system_setting",
            detail=detail,
        )
    db.commit()
    return get_network_settings(db)
