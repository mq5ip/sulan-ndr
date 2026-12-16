"""Network interface enumeration, capture capability detection and DB sync.

The first physical NIC (excluding loopback / virtual adapters) is treated as the
management interface; the first remaining physical NIC is the default capture
interface (the classic "management port + mirror port" dual-NIC layout).
"""
from __future__ import annotations

import re
import socket
import sys
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

try:  # psutil is installed with the backend, but keep this module importable in isolation
    import psutil
except Exception:  # pragma: no cover - defensive
    psutil = None

from app.core import get_setting, utcnow
from app.core.config import settings
from app.models.network import NetworkInterface

_VIRTUAL_KEYWORDS = (
    "docker", "veth", "virbr", "br-", "vmnet", "vbox", "virtualbox", "vmware",
    "hyper-v", "vethernet", "wsl", "tun", "tap", "wg", "wireguard", "tailscale",
    "zerotier", "utun", "awdl", "llw", "bridge", "dummy", "bluetooth", "teredo",
    "isatap", "npcap", "openvpn", "vgate", "virtualnet", "local area connection*",
    "本地连接*", "蓝牙", "sangfor", "anyconnect", "hamachi", "radmin",
)
_LOOPBACK_NAMES = {"lo", "lo0", "loopback"}
PAIR = re.compile(r"(\d+)")


def current_platform() -> str:
    """Return one of linux / windows / other."""
    if sys.platform.startswith("linux"):
        return "linux"
    if sys.platform.startswith("win"):
        return "windows"
    return "other"


def _name_sort_key(name: str) -> list[Any]:
    return [int(part) if part.isdigit() else part.lower() for part in PAIR.split(name)]


def normalize_mac(value: str | None) -> str | None:
    if not value:
        return None
    cleaned = re.sub(r"[^0-9a-fA-F]", "", value)
    if len(cleaned) != 12:
        return value.lower()
    return ":".join(cleaned[i : i + 2].lower() for i in range(0, 12, 2))


def probe_raw_capture() -> bool:
    """Return True when this process can open a raw AF_PACKET socket.

    Live mirror capture is implemented on Linux AF_PACKET only; Windows hosts
    (and Linux without root / CAP_NET_RAW) automatically fall back to
    replay/demo mode.
    """
    return bool(probe_capture_capability()["available"])


def probe_capture_capability() -> dict[str, Any]:
    """Actually probe AF_PACKET/CAP_NET_RAW capability with a short-lived socket.

    Returns machine-readable facts: {available, reason, platform, note}.
    reason is None when available, otherwise one of: non_linux_platform,
    raw_socket_permission_denied, af_packet_unsupported, raw_socket_unavailable.
    """
    platform = current_platform()
    base: dict[str, Any] = {"available": False, "reason": None, "platform": platform, "note": None}
    if platform != "linux":
        base["reason"] = "non_linux_platform"
    else:
        try:
            sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
        except AttributeError:
            base["reason"] = "af_packet_unsupported"
        except PermissionError:
            base["reason"] = "raw_socket_permission_denied"
        except OSError:
            base["reason"] = "raw_socket_unavailable"
        else:
            try:
                sock.close()
            except OSError:  # pragma: no cover
                pass
            base["available"] = True
    if not base["available"]:
        base["note"] = raw_capture_note()
    return base


def raw_capture_available() -> bool:
    return probe_raw_capture()


def raw_capture_note() -> str | None:
    """Human readable reason when raw capture is unavailable (None if available)."""
    platform = current_platform()
    if platform == "windows":
        return "Windows 平台不支持 Linux AF_PACKET 旁路抓包；已自动降级为 PCAP 回放/演示模式"
    if platform != "linux":
        return "当前平台不支持 AF_PACKET 旁路抓包；已自动降级为 PCAP 回放/演示模式"
    try:
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
    except PermissionError:
        return "缺少 CAP_NET_RAW/root 权限，无法打开 AF_PACKET 原始套接字；已自动降级为 PCAP 回放/演示模式"
    except OSError as exc:
        return f"AF_PACKET 原始套接字不可用（{exc}）；已自动降级为 PCAP 回放/演示模式"
    except AttributeError:
        return "当前 Python/系统不支持 AF_PACKET 原始套接字；已自动降级为 PCAP 回放/演示模式"
    else:
        try:
            sock.close()
        except OSError:  # pragma: no cover
            pass
    return None


def _is_loopback(name: str, ipv4: str | None) -> bool:
    lowered = name.lower()
    if lowered in _LOOPBACK_NAMES or "loopback" in lowered or "pseudo-interface" in lowered:
        return True
    return bool(ipv4 and ipv4.startswith("127."))


def _is_virtual(name: str) -> bool:
    lowered = name.lower()
    return any(keyword in lowered for keyword in _VIRTUAL_KEYWORDS)


def _read_system_interfaces() -> list[dict[str, Any]]:
    """Collect interface facts from psutil (ordered: physical first, natural sort)."""
    if psutil is None:  # pragma: no cover
        return []
    try:
        addrs = psutil.net_if_addrs()
        stats = psutil.net_if_stats()
    except Exception:  # pragma: no cover - host without net access
        return []
    af_link = getattr(psutil, "AF_LINK", -1)
    out: list[dict[str, Any]] = []
    for name in sorted(addrs.keys(), key=_name_sort_key):
        mac = None
        ipv4 = None
        for addr in addrs.get(name, []):
            if addr.family == af_link and addr.address and mac is None:
                mac = normalize_mac(addr.address)
            elif addr.family == socket.AF_INET and addr.address and ipv4 is None:
                ipv4 = addr.address
        st = stats.get(name)
        loopback = _is_loopback(name, ipv4)
        virtual = (not loopback) and _is_virtual(name)
        out.append(
            {
                "name": name,
                "alias": name,
                "mac": mac,
                "ipv4_address": ipv4,
                "is_up": bool(st.isup) if st is not None else False,
                "speed_mbps": int(st.speed) if (st is not None and st.speed and st.speed > 0) else None,
                "mtu": int(st.mtu) if (st is not None and st.mtu) else None,
                "is_loopback": loopback,
                "is_virtual": virtual,
            }
        )
    return out


def _recommend(
    system: list[dict[str, Any]],
    *,
    configured: str | None,
    management: str | None,
) -> tuple[str | None, str | None]:
    """Pick management and recommended capture interface names."""
    physical = [i for i in system if not i["is_loopback"] and not i["is_virtual"]]
    management_name = management if (management and any(i["name"] == management for i in system)) else None
    if management_name is None and physical:
        management_name = physical[0]["name"]
    if configured and any(i["name"] == configured for i in system):
        return management_name, configured
    candidates = [i for i in physical if i["name"] != management_name and i["is_up"]]
    if not candidates:
        candidates = [i for i in physical if i["name"] != management_name]
    return management_name, (candidates[0]["name"] if candidates else None)


def capture_defaults(db: Session | None) -> tuple[str | None, str | None]:
    """Return (configured_default_interface, configured_management_interface)."""
    configured = (settings.capture_interface or "").strip() or None
    management = None
    if db is not None:
        try:
            value = get_setting(db, "capture.default_interface", "")
            if isinstance(value, str) and value.strip():
                configured = value.strip()
        except Exception:  # pragma: no cover - settings registry may be unavailable
            pass
        try:
            value = get_setting(db, "capture.management_interface", "")
            if isinstance(value, str) and value.strip():
                management = value.strip()
        except Exception:  # pragma: no cover
            pass
    return configured, management


def list_interfaces(db: Session | None = None, *, sync: bool = True) -> dict[str, Any]:
    """Enumerate interfaces and merge persisted NetworkInterface records.

    When db is given the network_interfaces table is synchronised (connectivity
    facts refreshed, new rows created). The caller owns the transaction.
    """
    configured, management = capture_defaults(db)
    system = _read_system_interfaces()
    management_name, recommended = _recommend(system, configured=configured, management=management)
    raw_available = raw_capture_available()
    rows: dict[str, NetworkInterface] = {}
    if db is not None:
        rows = {row.name: row for row in db.scalars(select(NetworkInterface)).all()}
    items: list[dict[str, Any]] = []
    now = utcnow()
    for info in system:
        name = info["name"]
        row = rows.get(name)
        is_management = (name == management_name) or bool(row and row.is_management)
        is_candidate = (
            not info["is_loopback"]
            and not info["is_virtual"]
            and not is_management
        )
        expected_enabled = bool(name == recommended)
        if db is not None:
            if row is None:
                row = NetworkInterface(
                    name=name,
                    role="management" if is_management else ("capture" if expected_enabled else "unused"),
                    alias=info["alias"],
                    mac=info["mac"],
                    is_up=info["is_up"],
                    speed_mbps=info["speed_mbps"],
                    mtu=info["mtu"],
                    ipv4_address=info["ipv4_address"],
                    is_management=is_management,
                    capture_enabled=expected_enabled and bool(raw_available),
                    promiscuous=True,
                    last_seen=now,
                )
                db.add(row)
                rows[name] = row
            else:
                row.is_up = info["is_up"]
                row.speed_mbps = info["speed_mbps"]
                row.mtu = info["mtu"]
                row.ipv4_address = info["ipv4_address"]
                if info["mac"]:
                    row.mac = info["mac"]
                if is_management:
                    row.is_management = True
                if expected_enabled:
                    row.capture_enabled = True
                row.last_seen = now
        capture_enabled = bool(row.capture_enabled) if row is not None else expected_enabled
        promiscuous = bool(row.promiscuous) if row is not None else True
        items.append(
            {
                "name": name,
                "alias": (row.alias if row is not None and row.alias else info["alias"]),
                "mac": info["mac"],
                "is_up": info["is_up"],
                "speed_mbps": info["speed_mbps"],
                "ipv4_address": info["ipv4_address"],
                "is_management": is_management,
                "is_loopback": info["is_loopback"],
                "is_virtual": info["is_virtual"],
                "is_capture_candidate": is_candidate,
                "capture_enabled": capture_enabled,
                "promiscuous": promiscuous,
                "mode": "live" if raw_available else ("unavailable" if getattr(settings, "is_release", False) else "demo"),
                "selected": bool(name == recommended),
            }
        )
    selected = recommended
    note_parts: list[str] = []
    base_note = raw_capture_note()
    if base_note:
        note_parts.append(base_note)
    elif not selected:
        if getattr(settings, "is_release", False):
            note_parts.append("未发现可用的第二物理网卡（排除管理口/回环/虚拟网卡）；正式版不会回退演示模式，请配置旁路镜像采集网卡")
        else:
            note_parts.append("未发现可用的第二物理网卡（排除管理口/回环/虚拟网卡），live 任务将回退 demo 模式")
    if db is not None:
        try:
            db.flush()
        except Exception:  # pragma: no cover - read-only callers
            pass
    result: dict[str, Any] = {
        "items": items,
        "recommended_interface": selected,
        "raw_capture_available": raw_available,
        "platform": current_platform(),
        "simulated": not raw_available,
    }
    if note_parts:
        result["note"] = "；".join(note_parts)
    return result


def resolve_capture_interface(db: Session | None, requested: str | None = None) -> tuple[str | None, dict[str, Any]]:
    """Resolve which interface a live task should use; returns (name, listing)."""
    listing = list_interfaces(db)
    if requested:
        return requested, listing
    _, management = capture_defaults(db) if db is not None else (None, None)
    system = _read_system_interfaces()
    configured, _mgmt = capture_defaults(db) if db is not None else (None, management)
    _mgmt_name, recommended = _recommend(system, configured=configured, management=management)
    return recommended, listing
