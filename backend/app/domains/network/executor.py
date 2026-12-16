"""Pure command-plan builders and parsers for the network domain.

Every builder validates its inputs and returns argv lists (never shell strings).
The service layer executes the plans through the allowlisted hostops runner.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Any

IFNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:@-]{0,62}\Z")
DOMAIN_RE = re.compile(
    r"^(?=.{1,253}\Z)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\Z"
)


def validate_ifname(name: Any) -> str:
    if not isinstance(name, str) or not IFNAME_RE.match(name):
        raise ValueError("网卡名称非法")
    return name


def validate_ipv4(value: Any, *, field: str = "ipv4_address") -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} 必须为合法的 IPv4 地址")
    try:
        addr = ipaddress.IPv4Address(value.strip())
    except ValueError:
        raise ValueError(f"{field} 必须为合法的 IPv4 地址") from None
    if addr.is_unspecified or addr.is_loopback or addr.is_multicast or addr.is_reserved:
        raise ValueError(f"{field} 不允许使用保留/回环/组播地址")
    return str(addr)


def validate_ipv4_gateway(value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("gateway 必须为合法的 IPv4 地址")
    try:
        addr = ipaddress.IPv4Address(value.strip())
    except ValueError:
        raise ValueError("gateway 必须为合法的 IPv4 地址") from None
    if addr.is_unspecified or addr.is_loopback or addr.is_multicast or addr.is_reserved:
        raise ValueError("gateway 不允许使用保留/回环/组播地址")
    return str(addr)


def validate_domain(value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("search_domains 必须为合法域名")
    text = value.strip().rstrip(".")
    if not DOMAIN_RE.match(text):
        raise ValueError("search_domains 必须为合法域名")
    return text


def build_interface_commands(
    name: str,
    desired: dict[str, Any],
    current: dict[str, Any] | None = None,
) -> list[list[str]]:
    """Build the argv plan to move interface <name> from current to desired L3."""
    iface = validate_ifname(name)
    mode = desired.get("mode") or "static"
    if mode not in ("dhcp", "static"):
        raise ValueError("mode 必须为 dhcp 或 static")
    commands: list[list[str]] = []
    if mode == "dhcp":
        commands.append(["ip", "link", "set", "dev", iface, "up"])
        commands.append(["dhclient", "-1", iface])
        return commands

    ip_raw = desired.get("ipv4_address")
    prefix_raw = desired.get("prefix_len")
    if ip_raw is None or prefix_raw is None:
        raise ValueError("static 模式需要 ipv4_address 与 prefix_len")
    ip = validate_ipv4(ip_raw)
    prefix = int(prefix_raw)
    if prefix < 1 or prefix > 32:
        raise ValueError("prefix_len 必须在 1-32 之间")
    gateway = desired.get("gateway")
    gw = validate_ipv4_gateway(gateway) if gateway else None

    old_ip = None
    old_prefix = None
    old_gw = None
    if current:
        if current.get("mode") == "static" and current.get("ipv4_address") and current.get("prefix_len") is not None:
            try:
                old_ip = validate_ipv4(current.get("ipv4_address"))
                old_prefix = int(current.get("prefix_len"))
            except (ValueError, TypeError):
                old_ip = None
                old_prefix = None
        if current.get("gateway"):
            try:
                old_gw = validate_ipv4_gateway(current.get("gateway"))
            except ValueError:
                old_gw = None

    commands.append(["ip", "addr", "replace", f"{ip}/{prefix}", "dev", iface])
    if old_ip and old_prefix is not None and (old_ip != ip or old_prefix != prefix):
        commands.append(["ip", "addr", "del", f"{old_ip}/{old_prefix}", "dev", iface])
    if gw:
        commands.append(["ip", "route", "replace", "default", "via", gw, "dev", iface])
    elif old_gw and old_gw != gw:
        commands.append(["ip", "route", "del", "default", "via", old_gw, "dev", iface])
    return commands


def build_rollback_commands(
    name: str,
    current: dict[str, Any],
    failed_desired: dict[str, Any],
) -> list[list[str]]:
    """Best-effort argv plan to restore the current L3 configuration."""
    try:
        if current.get("mode") == "dhcp":
            iface = validate_ifname(name)
            return [["ip", "addr", "flush", "dev", iface], ["ip", "link", "set", "dev", iface, "up"]]
        return build_interface_commands(name, current, failed_desired)
    except (ValueError, TypeError):
        return []


def build_route_commands(route: dict[str, Any]) -> list[list[str]]:
    """Build the argv plan for one static route (ip route replace ...)."""
    raw_destination = route.get("destination")
    if not isinstance(raw_destination, str) or not raw_destination.strip():
        raise ValueError("destination 必须为合法的 IPv4 地址")
    try:
        destination = str(ipaddress.IPv4Address(raw_destination.strip()))
    except ValueError:
        raise ValueError("destination 必须为合法的 IPv4 地址") from None
    prefix = int(route.get("prefix_len"))
    if prefix < 0 or prefix > 32:
        raise ValueError("prefix_len 必须在 0-32 之间")
    gateway = route.get("gateway")
    interface = route.get("interface")
    gw = validate_ipv4_gateway(gateway) if gateway else None
    iface = validate_ifname(interface) if interface else None
    if not gw and not iface:
        raise ValueError("gateway 与 interface 至少提供一个")
    command = ["ip", "route", "replace", f"{destination}/{prefix}"]
    if gw:
        command.extend(["via", gw])
    if iface:
        command.extend(["dev", iface])
    metric = route.get("metric")
    if metric is not None:
        command.extend(["metric", str(int(metric))])
    return [command]


def build_routes_commands(routes: list[dict[str, Any]]) -> list[list[str]]:
    commands: list[list[str]] = []
    for route in routes:
        commands.extend(build_route_commands(route))
    return commands


def render_resolv_conf(servers: list[str], search_domains: list[str] | None = None) -> str:
    lines = ["# Generated by Sulan NDR (network domain)"]
    for server in servers:
        try:
            addr = str(ipaddress.ip_address(str(server)))
        except ValueError:
            raise ValueError("DNS 服务器必须为合法 IP 地址") from None
        lines.append(f"nameserver {addr}")
    if search_domains:
        lines.append("search " + " ".join(validate_domain(d) for d in search_domains))
    return "\n".join(lines) + "\n"


def parse_ip_routes(text: str) -> list[dict[str, Any]]:
    """Parse output of 'ip -4 route show' into structured route dicts."""
    routes: list[dict[str, Any]] = []
    for line in (text or "").splitlines():
        tokens = line.split()
        if not tokens:
            continue
        raw_dest = tokens[0]
        if raw_dest == "default":
            destination, prefix = "0.0.0.0", 0
        else:
            try:
                network = ipaddress.ip_network(raw_dest, strict=False)
            except ValueError:
                continue
            if network.version != 4:
                continue
            destination, prefix = str(network.network_address), network.prefixlen
        gateway: str | None = None
        interface: str | None = None
        metric: int | None = None
        protocol: str | None = None
        flags: list[str] = []
        idx = 1
        while idx < len(tokens):
            token = tokens[idx]
            if token == "via" and idx + 1 < len(tokens):
                gateway = tokens[idx + 1]
                idx += 2
            elif token == "dev" and idx + 1 < len(tokens):
                interface = tokens[idx + 1]
                idx += 2
            elif token == "proto" and idx + 1 < len(tokens):
                protocol = tokens[idx + 1]
                idx += 2
            elif token == "metric" and idx + 1 < len(tokens):
                try:
                    metric = int(tokens[idx + 1])
                except ValueError:
                    metric = None
                idx += 2
            elif token in ("linkdown", "dead", "pervasive", "onlink", "offload", "trap", "rt_offload", "rt_trap"):
                if token not in flags:
                    flags.append(token)
                idx += 1
            else:
                idx += 1
        routes.append(
            {
                "destination": destination,
                "prefix_len": prefix,
                "gateway": gateway,
                "interface": interface,
                "metric": metric,
                "protocol": protocol,
                "flags": flags,
            }
        )
    return routes


def parse_default_routes(text: str) -> dict[str, str]:
    """Parse default routes into {interface: gateway} (first entry wins)."""
    result: dict[str, str] = {}
    for route in parse_ip_routes(text):
        if route["prefix_len"] == 0 and route["gateway"] and route["interface"]:
            result.setdefault(route["interface"], route["gateway"])
    return result


def system_routes() -> list[dict[str, Any]]:
    """Read the system IPv4 routing table on Linux (empty on other platforms)."""
    from app.domains.system import hostops

    if not hostops.is_linux():
        return []
    result = hostops.run_command(["ip", "-4", "route", "show"], timeout=5.0)
    if not result.ok:
        return []
    return parse_ip_routes(result.stdout)


def default_routes() -> dict[str, str]:
    from app.domains.system import hostops

    if not hostops.is_linux():
        return {}
    result = hostops.run_command(["ip", "-4", "route", "show", "default"], timeout=5.0)
    if not result.ok:
        return {}
    return parse_default_routes(result.stdout)
