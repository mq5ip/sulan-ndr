"""Network domain business logic: interfaces, static routes and DNS.

Real system changes happen only on Linux and after a valid confirmation token;
every other platform returns explicit simulated results and persists config.
"""
from __future__ import annotations

import ipaddress
import logging
import os
import re
import socket
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.audit import write_audit
from app.core.confirm import require_confirm_token
from app.core.errors import ConflictError, NotFoundError, ValidationAppError
from app.core.pagination import paginate
from app.core.settings_service import get_setting, update_settings
from app.core.time import to_iso, utcnow
from app.domains.system import hostops
from app.models.network import NetworkInterface, StaticRoute

from . import executor

logger = logging.getLogger("ndr.network")

RESOLV_CONF_PATH: Path = Path("/etc/resolv.conf")

META_FIELDS = ("alias", "role", "capture_enabled", "promiscuous", "description", "is_management")
L3_FIELDS = ("mode", "ipv4_address", "prefix_len", "gateway", "dns_servers")
L3_ALL = EXECUTOR_L3 = ("mode", "ipv4_address", "prefix_len", "gateway", "dns_servers")
SESSION_KEYS = ("mode", "ipv4_address", "prefix_len", "gateway")

_MAC_RE = re.compile(r"^([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}$")

DEMO_INTERFACES: tuple[dict[str, Any], ...] = (
    {
        "name": "lo",
        "role": "other",
        "alias": "Loopback",
        "mac": "00:00:00:00:00:00",
        "is_up": True,
        "speed_mbps": None,
        "mtu": 65536,
        "mode": "static",
        "ipv4_address": "127.0.0.1",
        "prefix_len": 8,
        "gateway": None,
        "dns_servers": [],
        "is_management": False,
        "capture_enabled": False,
        "promiscuous": False,
        "description": "回环接口（演示数据）",
    },
    {
        "name": "eth0",
        "role": "management",
        "alias": "管理口",
        "mac": "02:00:00:00:00:01",
        "is_up": True,
        "speed_mbps": 1000,
        "mtu": 1500,
        "mode": "static",
        "ipv4_address": "192.168.1.10",
        "prefix_len": 24,
        "gateway": "192.168.1.1",
        "dns_servers": ["223.5.5.5", "119.29.29.29"],
        "is_management": True,
        "capture_enabled": False,
        "promiscuous": False,
        "description": "管理口（演示数据）",
    },
    {
        "name": "eth1",
        "role": "capture",
        "alias": "采集口",
        "mac": "02:00:00:00:00:02",
        "is_up": True,
        "speed_mbps": 10000,
        "mtu": 1500,
        "mode": "dhcp",
        "ipv4_address": None,
        "prefix_len": None,
        "gateway": None,
        "dns_servers": [],
        "is_management": False,
        "capture_enabled": True,
        "promiscuous": True,
        "description": "采集口（演示数据）",
    },
)


def _v_err(field: str, message: str) -> ValidationAppError:
    return ValidationAppError(message, details=[{"field": field, "message": message}])


def _raw_available() -> bool:
    try:
        from app.domains.capture.interfaces import raw_capture_available

        return bool(raw_capture_available())
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Interfaces
# ---------------------------------------------------------------------------
def _item_from_fields(
    fields: dict[str, Any],
    *,
    exists: bool,
    item_id: int | None = None,
    created_at: Any = None,
    updated_at: Any = None,
    last_seen: Any = None,
    state: str | None = None,
) -> dict[str, Any]:
    name = fields["name"]
    role = fields.get("role") or "other"
    if role == "unused":
        role = "other"
    alias = fields.get("alias")
    is_up = bool(fields.get("is_up", False))
    return {
        "id": item_id,
        "name": name,
        "role": role,
        "alias": alias,
        "mac": fields.get("mac"),
        "is_up": is_up,
        "speed_mbps": fields.get("speed_mbps"),
        "mtu": fields.get("mtu"),
        "mode": fields.get("mode") or "static",
        "ipv4_address": fields.get("ipv4_address"),
        "prefix_len": fields.get("prefix_len"),
        "gateway": fields.get("gateway"),
        "dns_servers": list(fields.get("dns_servers") or []),
        "is_management": bool(fields.get("is_management", False)),
        "capture_enabled": bool(fields.get("capture_enabled", False)),
        "promiscuous": bool(fields.get("promiscuous", True)),
        "description": fields.get("description"),
        "last_seen": to_iso(last_seen) if last_seen is not None else None,
        "created_at": to_iso(created_at),
        "updated_at": to_iso(updated_at),
        "exists": bool(exists),
        "display_name": alias or name,
        "state": state or ("up" if is_up else "down"),
    }


def _row_item(row: NetworkInterface, now: Any) -> dict[str, Any]:
    fields = {
        "name": row.name,
        "role": row.role,
        "alias": row.alias,
        "mac": row.mac,
        "is_up": row.is_up,
        "speed_mbps": row.speed_mbps,
        "mtu": row.mtu,
        "mode": row.mode,
        "ipv4_address": row.ipv4_address,
        "prefix_len": row.prefix_len,
        "gateway": row.gateway,
        "dns_servers": list(row.dns_servers or []),
        "is_management": row.is_management,
        "capture_enabled": row.capture_enabled,
        "promiscuous": row.promiscuous,
        "description": row.description,
    }
    return _item_from_fields(
        fields,
        exists=True,
        item_id=row.id,
        created_at=row.created_at,
        updated_at=row.updated_at,
        last_seen=row.last_seen or now,
        state="up" if row.is_up else "down",
    )


def _read_linux_interfaces(db: Session) -> list[dict[str, Any]]:
    """Build interface baselines from the live Linux host (psutil + ip route)."""
    rows = {row.name: row for row in db.scalars(select(NetworkInterface)).all()}
    addrs: dict[str, Any] = {}
    stats: dict[str, Any] = {}
    try:
        import psutil

        addrs = psutil.net_if_addrs()
        stats = psutil.net_if_stats()
    except Exception:  # pragma: no cover - psutil missing/broken
        addrs, stats = {}, {}
    default_gw = executor.default_routes()
    names = sorted(addrs.keys(), key=lambda n: (n != "lo", n))

    management_name: str | None = None
    for row in rows.values():
        if row.is_management and row.name in addrs:
            management_name = row.name
            break
    if management_name is None:
        for row in rows.values():
            if row.role == "management" and row.name in addrs:
                management_name = row.name
                break
    if management_name is None:
        for name in names:
            if name == "lo":
                continue
            if default_gw.get(name):
                management_name = name
                break

    baselines: list[dict[str, Any]] = []
    for name in names:
        mac: str | None = None
        ipv4: str | None = None
        prefix: int | None = None
        for addr in addrs.get(name, []):
            address = getattr(addr, "address", None)
            if not address:
                continue
            if mac is None and _MAC_RE.match(str(address)):
                mac = str(address).lower()
            elif ipv4 is None and getattr(addr, "family", None) == socket.AF_INET:
                ipv4 = str(address)
                netmask = getattr(addr, "netmask", None)
                try:
                    prefix = ipaddress.IPv4Network(f"0.0.0.0/{netmask}").prefixlen
                except Exception:
                    prefix = None
        st = stats.get(name)
        is_up = bool(getattr(st, "isup", False)) if st is not None else False
        speed = None
        if st is not None and getattr(st, "speed", 0) and getattr(st, "speed", 0) > 0:
            speed = int(st.speed)
        mtu = int(st.mtu) if st is not None and getattr(st, "mtu", None) else None
        row = rows.get(name)
        is_loopback = name == "lo" or bool(ipv4 and ipv4.startswith("127."))
        is_mgmt = bool(name == management_name) or bool(row.is_management if row else False)
        if row is not None and row.role != "unused":
            role = row.role
        elif is_mgmt:
            role = "management"
        else:
            role = "other"
        baselines.append(
            {
                "name": name,
                "role": role,
                "alias": (row.alias if row is not None and row.alias else None),
                "mac": (row.mac if row is not None and row.mac else mac),
                "is_up": is_up,
                "speed_mbps": speed,
                "mtu": mtu,
                "mode": "static" if ipv4 else "dhcp",
                "ipv4_address": ipv4,
                "prefix_len": prefix,
                "gateway": default_gw.get(name),
                "dns_servers": list(row.dns_servers or []) if row is not None else [],
                "is_management": is_mgmt,
                "capture_enabled": bool(row.capture_enabled) if row is not None else False,
                "promiscuous": bool(row.promiscuous) if row is not None else True,
                "description": row.description if row is not None else None,
                "is_loopback": is_loopback,
            }
        )
    return baselines


def _merge_linux_item(base: dict[str, Any], row: NetworkInterface | None, now: Any) -> dict[str, Any]:
    merged = dict(base)
    if row is not None:
        merged["alias"] = row.alias
        merged["role"] = row.role if row.role != "unused" else base.get("role")
        merged["dns_servers"] = list(row.dns_servers or [])
        merged["is_management"] = bool(base.get("is_management") or row.is_management)
        merged["capture_enabled"] = bool(row.capture_enabled)
        merged["promiscuous"] = bool(row.promiscuous)
        merged["description"] = row.description
        merged["mac"] = base.get("mac") or row.mac
    return _item_from_fields(
        merged,
        exists=row is not None,
        item_id=row.id if row is not None else None,
        created_at=row.created_at if row is not None else None,
        updated_at=row.updated_at if row is not None else None,
        last_seen=(row.last_seen or now) if row is not None else now,
        state="up" if base.get("is_up") else "down",
    )


def _merge_demo_item(base: dict[str, Any], row: NetworkInterface | None, now: Any) -> dict[str, Any]:
    if row is None:
        return _item_from_fields(
            base,
            exists=False,
            item_id=None,
            created_at=None,
            updated_at=None,
            last_seen=now,
            state="up",
        )
    merged = dict(base)
    merged.update(
        {
            "alias": row.alias,
            "role": row.role,
            "mode": row.mode,
            "ipv4_address": row.ipv4_address,
            "prefix_len": row.prefix_len,
            "gateway": row.gateway,
            "dns_servers": list(row.dns_servers or []),
            "is_management": bool(row.is_management),
            "capture_enabled": bool(row.capture_enabled),
            "promiscuous": bool(row.promiscuous),
            "description": row.description,
            "mac": row.mac or base.get("mac"),
        }
    )
    return _item_from_fields(
        merged,
        exists=True,
        item_id=row.id,
        created_at=row.created_at,
        updated_at=row.updated_at,
        last_seen=now,
        state="up",
    )


def list_network_interfaces(db: Session) -> dict[str, Any]:
    linux = hostops.is_linux()
    now = utcnow()
    rows = {row.name: row for row in db.scalars(select(NetworkInterface)).all()}
    items: list[dict[str, Any]] = []
    seen: set[str] = set()
    if linux:
        baselines = _read_linux_interfaces(db)
        for base in baselines:
            name = base["name"]
            seen.add(name)
            items.append(_merge_linux_item(base, rows.get(name), now))
    else:
        for base in DEMO_INTERFACES:
            name = base["name"]
            seen.add(name)
            items.append(_merge_demo_item(dict(base), rows.get(name), now))
    for name, row in rows.items():
        if name in seen:
            continue
        items.append(_row_item(row, now))
    platform_info = {
        "is_linux": linux,
        "raw_available": _raw_available(),
        "simulated": not linux,
    }
    return {
        "items": items,
        "platform": platform_info,
        "simulated": not linux,
        "generated_at": to_iso(now),
    }


def _find_item(listing: dict[str, Any], name: str) -> dict[str, Any] | None:
    for item in listing.get("items", []):
        if item.get("name") == name:
            return item
    return None


def _l3_snapshot(item: dict[str, Any]) -> dict[str, Any]:
    return {
        "mode": item.get("mode") or "static",
        "ipv4_address": item.get("ipv4_address"),
        "prefix_len": item.get("prefix_len"),
        "gateway": item.get("gateway"),
        "dns_servers": list(item.get("dns_servers") or []),
    }


def _validate_meta(changes: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    if "alias" in changes:
        value = changes["alias"]
        if value is not None:
            if not isinstance(value, str):
                raise _v_err("alias", "必须为字符串")
            value = value.strip()
            if len(value) > 128:
                raise _v_err("alias", "长度不能超过 128 个字符")
            value = value or None
        out["alias"] = value
    if "role" in changes:
        value = changes["role"]
        if value not in ("management", "capture", "other"):
            raise _v_err("role", "必须为 management、capture 或 other")
        out["role"] = value
    for key in ("capture_enabled", "promiscuous", "is_management"):
        if key in changes:
            value = changes[key]
            if not isinstance(value, bool):
                raise _v_err(key, "必须为 true 或 false")
            out[key] = value
    if "description" in changes:
        value = changes["description"]
        if value is not None:
            if not isinstance(value, str):
                raise _v_err("description", "必须为字符串")
            value = value.strip()
            if len(value) > 1000:
                raise _v_err("description", "长度不能超过 1000 个字符")
            value = value or None
        out["description"] = value
    return out


def _validate_l3(current: dict[str, Any], changes: dict[str, Any]) -> dict[str, Any]:
    mode = changes["mode"] if "mode" in changes else current.get("mode")
    if mode not in ("dhcp", "static"):
        raise _v_err("mode", "必须为 dhcp 或 static")
    dns_raw = changes["dns_servers"] if "dns_servers" in changes else current.get("dns_servers") or []
    if dns_raw is None:
        dns_raw = []
    if not isinstance(dns_raw, list) or len(dns_raw) > 8:
        raise _v_err("dns_servers", "必须为 IP 列表（最多 8 个）")
    dns: list[str] = []
    for item in dns_raw:
        if not isinstance(item, str) or not item.strip():
            raise _v_err("dns_servers", "必须为合法 IP 地址列表")
        try:
            addr = str(ipaddress.ip_address(item.strip()))
        except ValueError:
            raise _v_err("dns_servers", f"非法 IP 地址: {item[:40]}") from None
        if addr not in dns:
            dns.append(addr)
    if mode == "dhcp":
        return {"mode": "dhcp", "ipv4_address": None, "prefix_len": None, "gateway": None, "dns_servers": dns}

    ip_raw = changes["ipv4_address"] if "ipv4_address" in changes else current.get("ipv4_address")
    prefix_raw = changes["prefix_len"] if "prefix_len" in changes else current.get("prefix_len")
    gw_raw = changes["gateway"] if "gateway" in changes else current.get("gateway")
    if isinstance(ip_raw, str) and not ip_raw.strip():
        ip_raw = None
    if isinstance(gw_raw, str) and not gw_raw.strip():
        gw_raw = None
    if not ip_raw:
        raise _v_err("ipv4_address", "static 模式必须提供 ipv4_address")
    try:
        ip = executor.validate_ipv4(ip_raw, field="ipv4_address")
    except ValueError as exc:
        raise _v_err("ipv4_address", str(exc)) from None
    if prefix_raw is None or isinstance(prefix_raw, bool):
        raise _v_err("prefix_len", "static 模式必须提供 prefix_len（1-32）")
    try:
        prefix = int(prefix_raw)
    except (TypeError, ValueError):
        raise _v_err("prefix_len", "prefix_len 必须为 1-32 的整数") from None
    if prefix < 1 or prefix > 32:
        raise _v_err("prefix_len", "prefix_len 必须为 1-32 的整数")
    gateway = None
    if gw_raw is not None:
        try:
            gateway = executor.validate_ipv4_gateway(gw_raw)
        except ValueError as exc:
            raise _v_err("gateway", str(exc)) from None
        if gateway == ip:
            raise _v_err("gateway", "网关不能与接口 IP 相同")
        network = ipaddress.IPv4Network(f"{ip}/{prefix}", strict=False)
        if ipaddress.IPv4Address(gateway) not in network:
            raise _v_err("gateway", "网关必须与接口 IP 处于同一网段")
    return {"mode": "static", "ipv4_address": ip, "prefix_len": prefix, "gateway": gateway, "dns_servers": dns}


def _upsert_interface_row(
    db: Session,
    item: dict[str, Any],
    meta_changes: dict[str, Any],
    l3: dict[str, Any] | None,
) -> NetworkInterface:
    row = db.scalar(select(NetworkInterface).where(NetworkInterface.name == item["name"]))
    now = utcnow()
    if row is None:
        row = NetworkInterface(
            name=item["name"],
            role=item.get("role") if item.get("role") in ("management", "capture", "other") else "other",
            alias=item.get("alias"),
            mac=item.get("mac"),
            is_up=bool(item.get("is_up", False)),
            speed_mbps=item.get("speed_mbps"),
            mtu=item.get("mtu"),
            mode=item.get("mode") or "static",
            ipv4_address=item.get("ipv4_address"),
            prefix_len=item.get("prefix_len"),
            gateway=item.get("gateway"),
            dns_servers=list(item.get("dns_servers") or []),
            is_management=bool(item.get("is_management", False)),
            capture_enabled=bool(item.get("capture_enabled", False)),
            promiscuous=bool(item.get("promiscuous", True)),
            description=item.get("description"),
            last_seen=now,
            created_at=now,
            updated_at=now,
        )
        db.add(row)
    for key, value in meta_changes.items():
        setattr(row, key, value)
    if l3 is not None:
        row.mode = l3.get("mode") or "static"
        row.ipv4_address = l3.get("ipv4_address")
        row.prefix_len = l3.get("prefix_len")
        row.gateway = l3.get("gateway")
        row.dns_servers = list(l3.get("dns_servers") or [])
    row.updated_at = now
    db.flush()
    return row


def _audit_interface(
    db: Session,
    *,
    request: Any,
    user: Any,
    name: str,
    outcome: str,
    status_code: int,
    detail: dict[str, Any],
) -> None:
    write_audit(
        db,
        request=request,
        user=user,
        action="network.interface.update",
        resource_type="network_interface",
        resource_id=name,
        outcome=outcome,
        status_code=status_code,
        detail=detail,
    )


def update_interface(
    db: Session,
    name: str,
    changes: dict[str, Any],
    *,
    request: Any,
    user: Any,
    token_source: Any = None,
    dry_run: bool = False,
    allow_reconnect: bool = False,
    preview: bool = False,
) -> dict[str, Any]:
    if not isinstance(name, str) or not executor.IFNAME_RE.match(name):
        raise _v_err("name", "网卡名称非法")
    listing = list_network_interfaces(db)
    item = _find_item(listing, name)
    if item is None:
        raise NotFoundError("网卡不存在", details={"interface": name})
    if name == "lo" or (
        item.get("role") == "other" and str(item.get("ipv4_address") or "").startswith("127.")
    ):
        raise _v_err("name", "不允许修改回环接口")
    if not isinstance(changes, dict) or not changes:
        raise _v_err("body", "没有可更新的字段")
    allowed = set(META_FIELDS) | set(L3_FIELDS)
    unknown = [key for key in changes if key not in allowed]
    if unknown:
        raise _v_err("body", f"不支持的字段: {', '.join(sorted(unknown))}")
    meta_changes = _validate_meta({k: v for k, v in changes.items() if k in META_FIELDS})
    l3_changes = {k: v for k, v in changes.items() if k in L3_FIELDS}
    has_l3 = bool(l3_changes)
    current_l3 = _l3_snapshot(item)
    desired_l3 = _validate_l3(current_l3, l3_changes) if has_l3 else current_l3
    linux = hostops.is_linux()
    is_management = bool(item.get("is_management")) or item.get("role") == "management"
    session_changed = has_l3 and any(desired_l3.get(k) != current_l3.get(k) for k in SESSION_KEYS)

    if dry_run or preview:
        commands: list[list[str]] = []
        if has_l3:
            try:
                commands = executor.build_interface_commands(name, desired_l3, current_l3)
            except ValueError as exc:
                raise _v_err("body", str(exc)) from None
        return {
            "name": name,
            "interface": item,
            "dry_run": True,
            "valid": True,
            "simulated": not linux,
            "executed": False,
            "persisted": False,
            "current": current_l3,
            "desired": desired_l3,
            "applied": desired_l3 if has_l3 else None,
            "commands": commands,
            "changes": sorted(changes.keys()),
            "message": "演练模式：未校验确认令牌、未持久化、未执行任何命令",
        }

    if not linux:
        _upsert_interface_row(db, item, meta_changes, desired_l3 if has_l3 else None)
        if has_l3:
            _audit_interface(
                db,
                request=request,
                user=user,
                name=name,
                outcome="success",
                status_code=200,
                detail={
                    "fields": sorted(changes.keys()),
                    "applied": desired_l3,
                    "simulated": True,
                    "executed": False,
                },
            )
            db.commit()
            updated = _find_item(list_network_interfaces(db), name) or item
            return {
                "name": name,
                "interface": updated,
                "simulated": True,
                "executed": False,
                "applied": desired_l3,
                "message": "非 Linux 环境，已保存配置但未真实应用（模拟）",
            }
        _audit_interface(
            db,
            request=request,
            user=user,
            name=name,
            outcome="success",
            status_code=200,
            detail={"fields": sorted(meta_changes.keys()), "simulated": False, "executed": True, "metadata_only": True},
        )
        db.commit()
        updated = _find_item(list_network_interfaces(db), name) or item
        return {
            "name": name,
            "interface": updated,
            "simulated": False,
            "executed": True,
            "message": "网卡元数据已保存",
        }

    # Linux + metadata only: direct persist.
    if not has_l3:
        _upsert_interface_row(db, item, meta_changes, None)
        _audit_interface(
            db,
            request=request,
            user=user,
            name=name,
            outcome="success",
            status_code=200,
            detail={"fields": sorted(meta_changes.keys()), "simulated": False, "executed": True, "metadata_only": True},
        )
        db.commit()
        updated = _find_item(list_network_interfaces(db), name) or item
        return {
            "name": name,
            "interface": updated,
            "simulated": False,
            "executed": True,
            "message": "网卡元数据已保存",
        }

    # Linux + L3: protect the management session, then consume a token and apply.
    if is_management and session_changed and not allow_reconnect:
        raise ConflictError(
            "管理口配置变更可能中断当前管理会话",
            details={
                "reason": "management_session_protected",
                "interface": name,
                "hint": "确认可重新连接管理口后，携带 allow_reconnect=true 重试",
            },
        )
    try:
        commands = executor.build_interface_commands(name, desired_l3, current_l3)
    except ValueError as exc:
        raise _v_err("body", str(exc)) from None

    require_confirm_token(
        db, token_source if token_source is not None else request, "network.apply", name, user=user
    )
    db.commit()  # persist token consumption before executing

    errors: list[dict[str, Any]] = []
    for argv in commands:
        result = hostops.run_command(argv, timeout=15.0)
        if not result.ok:
            errors.append({"command": argv, "error": (result.error or result.stderr or "执行失败")[:300]})
            break
    requires_reconnect = bool(is_management and session_changed)
    if errors:
        rollback_attempted = False
        rollback_errors: list[dict[str, Any]] = []
        for argv in executor.build_rollback_commands(name, current_l3, desired_l3):
            rollback_attempted = True
            rb = hostops.run_command(argv, timeout=15.0)
            if not rb.ok:
                rollback_errors.append({"command": argv, "error": (rb.error or rb.stderr or "回滚失败")[:200]})
        detail = {
            "reason": "apply_failed",
            "fields": sorted(changes.keys()),
            "errors": errors,
            "rollback_attempted": rollback_attempted,
            "simulated": False,
            "executed": False,
        }
        _audit_interface(db, request=request, user=user, name=name, outcome="failure", status_code=409, detail=detail)
        db.commit()
        raise ConflictError(
            "网卡配置应用失败",
            details={
                "reason": "apply_failed",
                "errors": errors,
                "rollback_attempted": rollback_attempted,
                "rollback_errors": rollback_errors,
            },
        )

    _upsert_interface_row(db, item, meta_changes, desired_l3)
    _audit_interface(
        db,
        request=request,
        user=user,
        name=name,
        outcome="success",
        status_code=200,
        detail={
            "fields": sorted(changes.keys()),
            "applied": desired_l3,
            "commands": commands,
            "simulated": False,
            "executed": True,
            "requires_reconnect": requires_reconnect,
        },
    )
    db.commit()
    updated = _find_item(list_network_interfaces(db), name) or item
    body: dict[str, Any] = {
        "name": name,
        "interface": updated,
        "simulated": False,
        "executed": True,
        "applied": desired_l3,
        "message": "网卡配置已应用",
    }
    if requires_reconnect:
        body["requires_reconnect"] = True
    return body


def preview_interface(
    db: Session,
    name: str,
    changes: dict[str, Any],
    *,
    request: Any,
    user: Any,
) -> dict[str, Any]:
    return update_interface(db, name, changes, request=request, user=user, preview=True)


# ---------------------------------------------------------------------------
# Static routes
# ---------------------------------------------------------------------------
def route_to_dict(row: StaticRoute) -> dict[str, Any]:
    created = to_iso(row.created_at)
    return {
        "id": row.id,
        "destination": row.destination,
        "prefix_len": row.prefix_len,
        "gateway": row.gateway or None,
        "interface": row.interface,
        "metric": row.metric,
        "enabled": bool(row.enabled),
        "description": row.description,
        "created_by": row.created_by,
        "created_at": created,
        "updated_at": created,
    }


def _route_fields(data: dict[str, Any], *, creating: bool) -> dict[str, Any]:
    out: dict[str, Any] = {}
    if creating or "destination" in data:
        raw = data.get("destination")
        if not isinstance(raw, str) or not raw.strip():
            raise _v_err("destination", "必须为合法的 IPv4 地址")
        try:
            out["destination"] = str(ipaddress.IPv4Address(raw.strip()))
        except ValueError:
            raise _v_err("destination", "必须为合法的 IPv4 地址") from None
    if creating or "prefix_len" in data:
        raw = data.get("prefix_len")
        if raw is None or isinstance(raw, bool):
            raise _v_err("prefix_len", "prefix_len 必须为 0-32 的整数")
        try:
            prefix = int(raw)
        except (TypeError, ValueError):
            raise _v_err("prefix_len", "prefix_len 必须为 0-32 的整数") from None
        if prefix < 0 or prefix > 32:
            raise _v_err("prefix_len", "prefix_len 必须为 0-32 的整数")
        out["prefix_len"] = prefix
    if creating or "gateway" in data:
        raw = data.get("gateway")
        if raw is None or (isinstance(raw, str) and not raw.strip()):
            out["gateway"] = None
        else:
            try:
                out["gateway"] = executor.validate_ipv4_gateway(raw)
            except ValueError as exc:
                raise _v_err("gateway", str(exc)) from None
    if creating or "interface" in data:
        raw = data.get("interface")
        if raw is None or (isinstance(raw, str) and not raw.strip()):
            out["interface"] = None
        else:
            if not isinstance(raw, str) or not executor.IFNAME_RE.match(raw.strip()):
                raise _v_err("interface", "网卡名称非法")
            out["interface"] = raw.strip()
    if creating or "metric" in data:
        raw = data.get("metric")
        if raw is None or isinstance(raw, bool):
            raise _v_err("metric", "metric 必须为 0-65535 的整数")
        try:
            metric = int(raw)
        except (TypeError, ValueError):
            raise _v_err("metric", "metric 必须为 0-65535 的整数") from None
        if metric < 0 or metric > 65535:
            raise _v_err("metric", "metric 必须为 0-65535 的整数")
        out["metric"] = metric
    if creating or "enabled" in data:
        raw = data.get("enabled")
        if not isinstance(raw, bool):
            raise _v_err("enabled", "必须为 true 或 false")
        out["enabled"] = raw
    if creating or "description" in data:
        raw = data.get("description")
        if raw is None:
            out["description"] = None
        else:
            if not isinstance(raw, str):
                raise _v_err("description", "必须为字符串")
            text = raw.strip()
            if len(text) > 1000:
                raise _v_err("description", "长度不能超过 1000 个字符")
            out["description"] = text or None
    return out


def _validate_route_final(values: dict[str, Any]) -> dict[str, Any]:
    if not values.get("gateway") and not values.get("interface"):
        raise _v_err("gateway", "gateway 与 interface 至少提供一个")
    return values


def _route_dup(db: Session, values: dict[str, Any], exclude_id: int | None = None) -> StaticRoute | None:
    stmt = select(StaticRoute).where(
        StaticRoute.destination == values["destination"],
        StaticRoute.prefix_len == values["prefix_len"],
        StaticRoute.gateway == (values.get("gateway") or ""),
        StaticRoute.interface == values.get("interface"),
    )
    if exclude_id is not None:
        stmt = stmt.where(StaticRoute.id != exclude_id)
    return db.scalars(stmt).first()


def _route_audit_detail(row_or_values: dict[str, Any]) -> dict[str, Any]:
    return {
        "destination": row_or_values.get("destination"),
        "prefix_len": row_or_values.get("prefix_len"),
        "gateway": row_or_values.get("gateway"),
        "interface": row_or_values.get("interface"),
        "metric": row_or_values.get("metric"),
        "enabled": row_or_values.get("enabled"),
    }


def create_route(db: Session, data: dict[str, Any], *, request: Any, user: Any) -> dict[str, Any]:
    values = _validate_route_final(_route_fields(data, creating=True))
    if _route_dup(db, values) is not None:
        raise ConflictError("静态路由已存在", details={"reason": "route_exists"})
    row = StaticRoute(
        destination=values["destination"],
        prefix_len=values["prefix_len"],
        gateway=values.get("gateway") or "",
        interface=values.get("interface"),
        metric=values["metric"],
        enabled=values["enabled"],
        description=values.get("description"),
        created_by=getattr(user, "id", None),
        created_at=utcnow(),
    )
    db.add(row)
    db.flush()
    write_audit(
        db,
        request=request,
        user=user,
        action="network.route.create",
        resource_type="network_route",
        resource_id=row.id,
        outcome="success",
        status_code=201,
        detail=_route_audit_detail(values),
    )
    db.commit()
    db.refresh(row)
    return route_to_dict(row)


def get_route_or_404(db: Session, route_id: int) -> StaticRoute:
    row = db.get(StaticRoute, route_id)
    if row is None:
        raise NotFoundError("静态路由不存在", details={"route_id": route_id})
    return row


def update_route(
    db: Session, route_id: int, data: dict[str, Any], *, request: Any, user: Any
) -> dict[str, Any]:
    row = get_route_or_404(db, route_id)
    if not isinstance(data, dict) or not data:
        raise _v_err("body", "没有可更新的字段")
    parsed = _route_fields(data, creating=False)
    merged: dict[str, Any] = {
        "destination": row.destination,
        "prefix_len": row.prefix_len,
        "gateway": row.gateway or None,
        "interface": row.interface,
        "metric": row.metric,
        "enabled": row.enabled,
        "description": row.description,
    }
    merged.update(parsed)
    _validate_route_final(merged)
    if _route_dup(db, merged, exclude_id=row.id) is not None:
        raise ConflictError("静态路由已存在", details={"reason": "route_exists"})
    row.destination = merged["destination"]
    row.prefix_len = merged["prefix_len"]
    row.gateway = merged.get("gateway") or ""
    row.interface = merged.get("interface")
    row.metric = merged["metric"]
    row.enabled = merged["enabled"]
    row.description = merged.get("description")
    db.flush()
    write_audit(
        db,
        request=request,
        user=user,
        action="network.route.update",
        resource_type="network_route",
        resource_id=row.id,
        outcome="success",
        status_code=200,
        detail={"fields": sorted(parsed.keys()), **_route_audit_detail(merged)},
    )
    db.commit()
    db.refresh(row)
    return route_to_dict(row)


def delete_route(db: Session, route_id: int, *, request: Any, user: Any) -> None:
    row = get_route_or_404(db, route_id)
    snapshot = {
        "destination": row.destination,
        "prefix_len": row.prefix_len,
        "gateway": row.gateway or None,
        "interface": row.interface,
        "metric": row.metric,
        "enabled": row.enabled,
    }
    db.delete(row)
    db.flush()
    write_audit(
        db,
        request=request,
        user=user,
        action="network.route.delete",
        resource_type="network_route",
        resource_id=route_id,
        outcome="success",
        status_code=204,
        detail=_route_audit_detail(snapshot),
    )
    db.commit()


def batch_delete_routes(db: Session, route_ids: list[int], *, request: Any, user: Any) -> dict[str, Any]:
    ids: list[int] = []
    for raw in route_ids:
        try:
            value = int(raw)
        except (TypeError, ValueError):
            continue
        if value > 0 and value not in ids:
            ids.append(value)
    if not ids:
        raise ValidationAppError("ids 不能为空", details=[{"field": "ids", "message": "至少包含一项"}])
    found = {r.id: r for r in db.scalars(select(StaticRoute).where(StaticRoute.id.in_(ids))).all()}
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
    write_audit(
        db,
        request=request,
        user=user,
        action="network.route.batch_delete",
        resource_type="network_route",
        resource_id=None,
        outcome="success",
        status_code=200,
        detail={"deleted": len(deleted_ids), "deleted_ids": deleted_ids[:100], "missing_ids": missing_ids[:100]},
    )
    db.commit()
    return {"deleted": len(deleted_ids), "deleted_ids": deleted_ids, "missing_ids": missing_ids}


def list_routes(
    db: Session,
    params: Any,
    *,
    enabled: bool | None = None,
    interface: str | None = None,
    include_system: bool = False,
) -> dict[str, Any]:
    stmt = select(StaticRoute)
    if enabled is not None:
        stmt = stmt.where(StaticRoute.enabled.is_(bool(enabled)))
    if interface and interface.strip():
        stmt = stmt.where(StaticRoute.interface == interface.strip())
    stmt = stmt.order_by(StaticRoute.id.asc())
    result = paginate(db, stmt, params, route_to_dict)
    result["system_routes"] = executor.system_routes() if include_system else []
    return result


def _route_exec_dict(row: StaticRoute) -> dict[str, Any]:
    return {
        "destination": row.destination,
        "prefix_len": row.prefix_len,
        "gateway": row.gateway or None,
        "interface": row.interface,
        "metric": row.metric,
    }


def _select_routes(db: Session, route_ids: list[int] | None) -> list[StaticRoute]:
    if route_ids is None:
        return list(
            db.scalars(
                select(StaticRoute).where(StaticRoute.enabled.is_(True)).order_by(StaticRoute.id.asc())
            ).all()
        )
    if len(route_ids) == 0:
        raise _v_err("route_ids", "route_ids 不能为空数组；不传表示应用全部启用的路由")
    ids: list[int] = []
    for rid in route_ids:
        if not isinstance(rid, int) or isinstance(rid, bool):
            raise _v_err("route_ids", "route_ids 必须为整数数组")
        if rid not in ids:
            ids.append(rid)
    rows = list(
        db.scalars(select(StaticRoute).where(StaticRoute.id.in_(ids)).order_by(StaticRoute.id.asc())).all()
    )
    found = {row.id for row in rows}
    missing = [rid for rid in ids if rid not in found]
    if missing:
        raise NotFoundError("静态路由不存在", details={"route_ids": missing})
    return rows


def _plan_route_commands(rows: list[StaticRoute]) -> list[list[str]]:
    try:
        return executor.build_routes_commands([_route_exec_dict(row) for row in rows])
    except ValueError as exc:
        raise ValidationAppError(f"静态路由配置非法: {exc}") from None


def preview_routes(db: Session, route_ids: list[int] | None) -> dict[str, Any]:
    rows = _select_routes(db, route_ids)
    ids = [row.id for row in rows]
    commands = _plan_route_commands(rows)
    return {
        "simulated": not hostops.is_linux(),
        "executed": False,
        "dry_run": True,
        "route_ids": ids,
        "commands": commands,
        "message": "演练模式：未校验确认令牌、未执行任何命令",
    }


def apply_routes(
    db: Session,
    route_ids: list[int] | None,
    *,
    dry_run: bool,
    token_source: Any,
    request: Any,
    user: Any,
) -> dict[str, Any]:
    rows = _select_routes(db, route_ids)
    ids = [row.id for row in rows]
    linux = hostops.is_linux()
    commands = _plan_route_commands(rows)

    if dry_run:
        return {
            "simulated": not linux,
            "executed": False,
            "dry_run": True,
            "applied_route_ids": [],
            "planned_route_ids": ids,
            "commands": commands,
            "message": "演练模式：未校验确认令牌、未执行任何命令",
        }

    if not linux:
        write_audit(
            db,
            request=request,
            user=user,
            action="network.route.apply",
            resource_type="network_route",
            outcome="success",
            status_code=200,
            detail={"route_ids": ids, "simulated": True, "executed": False},
        )
        db.commit()
        return {
            "simulated": True,
            "executed": False,
            "applied_route_ids": ids,
            "message": "非 Linux 环境，已模拟应用静态路由（未真实执行）",
        }

    require_confirm_token(
        db, token_source if token_source is not None else request, "network.apply", "routes", user=user
    )
    db.commit()  # persist token consumption before executing

    errors: list[dict[str, Any]] = []
    executed_ids: list[int] = []
    for row in rows:
        try:
            route_commands = executor.build_route_commands(_route_exec_dict(row))
        except ValueError as exc:
            errors.append({"route_id": row.id, "error": str(exc)})
            continue
        failed: str | None = None
        for argv in route_commands:
            result = hostops.run_command(argv, timeout=15.0)
            if not result.ok:
                failed = (result.error or result.stderr or "执行失败")[:300]
                break
        if failed is not None:
            errors.append({"route_id": row.id, "error": failed})
        else:
            executed_ids.append(row.id)

    if errors:
        write_audit(
            db,
            request=request,
            user=user,
            action="network.route.apply",
            resource_type="network_route",
            outcome="failure",
            status_code=409,
            detail={
                "reason": "apply_failed",
                "route_ids": ids,
                "errors": errors,
                "simulated": False,
                "executed": False,
            },
        )
        db.commit()
        raise ConflictError(
            "静态路由应用失败",
            details={"reason": "apply_failed", "errors": errors, "applied_route_ids": executed_ids},
        )

    write_audit(
        db,
        request=request,
        user=user,
        action="network.route.apply",
        resource_type="network_route",
        outcome="success",
        status_code=200,
        detail={"route_ids": ids, "commands": commands, "simulated": False, "executed": True},
    )
    db.commit()
    return {
        "simulated": False,
        "executed": True,
        "applied_route_ids": ids,
        "message": "静态路由已应用",
    }


# ---------------------------------------------------------------------------
# DNS
# ---------------------------------------------------------------------------
def _dns_setting(db: Session) -> dict[str, Any]:
    value = get_setting(db, "network.dns", {"servers": [], "search_domains": []})
    servers: list[str] = []
    domains: list[str] = []
    if isinstance(value, dict):
        raw_servers = value.get("servers")
        if isinstance(raw_servers, list):
            servers = [str(item) for item in raw_servers if isinstance(item, str) and item.strip()]
        raw_domains = value.get("search_domains")
        if isinstance(raw_domains, list):
            domains = [str(item) for item in raw_domains if isinstance(item, str) and item.strip()]
    return {"servers": servers, "search_domains": domains}


def _read_system_dns() -> list[str]:
    if not hostops.is_linux():
        return []
    try:
        text = Path(RESOLV_CONF_PATH).read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return []
    servers: list[str] = []
    for line in text.splitlines():
        parts = line.strip().split()
        if len(parts) >= 2 and parts[0] == "nameserver":
            try:
                addr = str(ipaddress.ip_address(parts[1]))
            except ValueError:
                continue
            if addr not in servers:
                servers.append(addr)
    return servers[:10]


def get_dns(db: Session) -> dict[str, Any]:
    current = _dns_setting(db)
    return {
        "servers": current["servers"],
        "search_domains": current["search_domains"],
        "source": "settings",
        "system_dns": _read_system_dns(),
        "simulated": not hostops.is_linux(),
    }


def _validate_dns_payload(data: dict[str, Any]) -> tuple[list[str], list[str]]:
    servers_raw = data.get("servers")
    if not isinstance(servers_raw, list) or not (1 <= len(servers_raw) <= 5):
        raise _v_err("servers", "servers 必须为 1-5 个合法 IP 地址")
    servers: list[str] = []
    for item in servers_raw:
        if not isinstance(item, str) or not item.strip():
            raise _v_err("servers", "servers 必须为合法 IP 地址列表")
        try:
            addr = str(ipaddress.ip_address(item.strip()))
        except ValueError:
            raise _v_err("servers", f"非法 IP 地址: {item[:40]}") from None
        if addr not in servers:
            servers.append(addr)
    if not servers:
        raise _v_err("servers", "servers 必须为 1-5 个合法 IP 地址")
    domains_raw = data.get("search_domains")
    if domains_raw is None:
        domains_raw = []
    if not isinstance(domains_raw, list) or len(domains_raw) > 8:
        raise _v_err("search_domains", "search_domains 必须为域名数组（最多 8 个）")
    domains: list[str] = []
    for item in domains_raw:
        if not isinstance(item, str) or not item.strip():
            raise _v_err("search_domains", "search_domains 必须为合法域名")
        try:
            domain = executor.validate_domain(item)
        except ValueError as exc:
            raise _v_err("search_domains", str(exc)) from None
        if domain not in domains:
            domains.append(domain)
    return servers, domains


def preview_dns(data: dict[str, Any]) -> dict[str, Any]:
    servers, domains = _validate_dns_payload(data)
    linux = hostops.is_linux()
    content = executor.render_resolv_conf(servers, domains)
    return {
        "servers": servers,
        "search_domains": domains,
        "valid": True,
        "dry_run": True,
        "simulated": not linux,
        "executed": False,
        "content": content,
        "path": str(RESOLV_CONF_PATH) if linux else None,
        "message": "演练模式：未写入系统配置、未持久化设置",
    }


def _write_resolv_conf(path: Path, content: str) -> None:
    path = Path(path)
    directory = path.parent if str(path.parent) else Path(".")
    tmp_path = directory / f".{path.name}.ndr.tmp.{os.getpid()}"
    try:
        tmp_path.write_text(content, encoding="utf-8")
        os.replace(tmp_path, path)
    finally:
        try:
            if tmp_path.exists() and tmp_path.is_file():
                tmp_path.unlink()
        except OSError:  # pragma: no cover
            pass


def update_dns(
    db: Session,
    data: dict[str, Any],
    *,
    token_source: Any,
    request: Any,
    user: Any,
) -> dict[str, Any]:
    servers, domains = _validate_dns_payload(data)
    payload = {"servers": servers, "search_domains": domains}
    linux = hostops.is_linux()

    if not linux:
        update_settings(db, [{"key": "network.dns", "value": payload}], user=user)
        write_audit(
            db,
            request=request,
            user=user,
            action="network.dns.update",
            resource_type="network_dns",
            resource_id="system",
            outcome="success",
            status_code=200,
            detail={"servers": servers, "search_domains": domains, "simulated": True, "executed": False},
        )
        db.commit()
        return {
            "servers": servers,
            "search_domains": domains,
            "source": "settings",
            "system_dns": [],
            "simulated": True,
            "executed": False,
            "message": "非 Linux 环境，已保存 DNS 配置（模拟）",
        }

    require_confirm_token(
        db, token_source if token_source is not None else request, "dns.apply", "system", user=user
    )
    db.commit()  # persist token consumption before executing

    content = executor.render_resolv_conf(servers, domains)
    path = Path(RESOLV_CONF_PATH)
    backup: bytes | None = None
    existed = False
    try:
        if path.exists():
            backup = path.read_bytes()
            existed = True
    except OSError:
        backup = None
        existed = False
    try:
        _write_resolv_conf(path, content)
    except Exception as exc:
        if existed and backup is not None:
            try:
                path.write_bytes(backup)
            except Exception:  # pragma: no cover - best effort restore
                logger.exception("failed to restore resolv.conf backup")
        message = str(exc)[:300]
        write_audit(
            db,
            request=request,
            user=user,
            action="network.dns.update",
            resource_type="network_dns",
            resource_id="system",
            outcome="failure",
            status_code=409,
            detail={"reason": "apply_failed", "errors": [message], "simulated": False, "executed": False},
        )
        db.commit()
        raise ConflictError("DNS 配置应用失败", details={"reason": "apply_failed", "errors": [message]})

    update_settings(db, [{"key": "network.dns", "value": payload}], user=user)
    write_audit(
        db,
        request=request,
        user=user,
        action="network.dns.update",
        resource_type="network_dns",
        resource_id="system",
        outcome="success",
        status_code=200,
        detail={
            "servers": servers,
            "search_domains": domains,
            "simulated": False,
            "executed": True,
            "path": str(path),
        },
    )
    db.commit()
    return {
        "servers": servers,
        "search_domains": domains,
        "source": "settings",
        "system_dns": _read_system_dns(),
        "simulated": False,
        "executed": True,
        "message": "DNS 配置已应用",
        "restart_required": True,
    }
