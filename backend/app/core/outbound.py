"""Shared outbound URL validation (SSRF defence) and CSV safety helpers.

All user-configured outbound HTTP endpoints (AI providers, notification
webhooks, intel providers, firewall devices, ...) must pass through
``validate_outbound_url`` at configuration time and ``check_outbound_url``
before an actual request is sent.

Security rules:
- Only http/https URLs without embedded credentials (userinfo).
- Loopback / private / link-local / reserved / multicast / unspecified /
  CGNAT addresses are rejected unless explicitly allowed: ``allow_local``
  unlocks loopback only; ``allow_private`` unlocks private networks.
  Cloud metadata endpoints (169.254.169.254, 100.100.100.200, fd00:ec2::254,
  metadata.google.internal, ...) and link-local addresses are ALWAYS rejected.
- Non canonical IPv4 literals (127.1, 2130706433, 0x7f000001, 0177.0.0.1) are
  decoded with the legacy inet_aton rules and validated by the resulting IP.
- DNS names are resolved (all A/AAAA answers) and EVERY answer is validated.
  At configuration time an unresolvable name is tolerated (offline installs
  may configure a domain before DNS exists); ``check_outbound_url`` at send
  time requires at least one resolved address and applies the same checks.
- Redirects must never be followed by callers (allow_redirects=False);
  3xx responses are treated as failures by the calling adapters.
"""
from __future__ import annotations

import ipaddress
import socket
from typing import Any
from urllib.parse import urlsplit

from .errors import ValidationAppError

_BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
    "metadata",
    "metadata.google.internal",
    "metadata.goog",
    "metadata.azure.internal",
    "instance-data",
}
_BLOCKED_HOST_SUFFIXES = (".localhost", ".local", ".internal")
_METADATA_IPS = {
    ipaddress.ip_address("169.254.169.254"),
    ipaddress.ip_address("100.100.100.200"),
    ipaddress.ip_address("fd00:ec2::254"),
}
_LEGACY_IP_CHARS = set("0123456789abcdefABCDEFxX.")


def _err(reason: str, message: str, field: str, host: str | None = None) -> ValidationAppError:
    details: dict[str, Any] = {"reason": reason, "field": field}
    if host is not None:
        details["host"] = host
    return ValidationAppError(message, details=details)


def _parse_legacy_ipv4(host: str) -> ipaddress.IPv4Address | None:
    """Decode 127.1 / 2130706433 / 0x7f000001 / 0177.0.0.1 style IPv4 literals."""
    if not host or any(ch not in _LEGACY_IP_CHARS for ch in host):
        return None
    if not any(ch.isdigit() for ch in host):
        return None
    try:
        packed = socket.inet_aton(host)
    except OSError:
        return None
    try:
        return ipaddress.IPv4Address(packed)
    except ValueError:  # pragma: no cover
        return None


def _parse_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    candidate = host.strip("[]")
    try:
        ip = ipaddress.ip_address(candidate)
    except ValueError:
        return _parse_legacy_ipv4(candidate)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def blocked_ip_reason(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    allow_local: bool = False,
    allow_private: bool = False,
) -> str | None:
    """Return a short reason when the address must not be contacted."""
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if ip in _METADATA_IPS:
        return "metadata"
    if ip.is_link_local:
        return "link_local"
    if ip.is_multicast or ip.is_unspecified or ip.is_reserved:
        return "reserved"
    if ip.is_loopback:
        return None if allow_local else "loopback"
    # CGNAT 100.64.0.0/10 is not flagged private by ipaddress on some versions.
    if isinstance(ip, ipaddress.IPv4Address) and ip in ipaddress.ip_network("100.64.0.0/10"):
        return None if allow_private else "private"
    if ip.is_private:
        return None if allow_private else "private"
    return None


def _resolve_host(host: str, port: int | None) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    try:
        infos = socket.getaddrinfo(host, port or 0, type=socket.SOCK_STREAM)
    except (socket.gaierror, OSError, UnicodeError):
        return []
    out: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    for info in infos:
        addr = str(info[4][0])
        try:
            ip = ipaddress.ip_address(addr.split("%")[0])
        except ValueError:
            continue
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        if ip not in out:
            out.append(ip)
    return out


def validate_outbound_url(
    url: Any,
    *,
    allow_local: bool = False,
    allow_private: bool = False,
    field: str = "base_url",
    max_length: int = 512,
    resolve: bool = True,
    require_https: bool = False,
    require_resolved: bool = False,
    message_prefix: str = "URL ",
) -> str:
    """Validate an outbound URL and return it stripped.

    Raises ValidationAppError with details {"reason": "invalid_url"|"ssrf_blocked",
    "field": field, "host": host|None} (compatible with existing callers).
    """
    if not isinstance(url, str):
        raise _err("invalid_url", f"{message_prefix}必须为字符串", field)
    value = url.strip()
    if not value:
        raise _err("invalid_url", f"{message_prefix}不能为空", field)
    if len(value) > max_length:
        raise _err("invalid_url", f"{message_prefix}长度不能超过 {max_length}", field)
    if any(ch.isspace() or ord(ch) < 32 for ch in value):
        raise _err("invalid_url", f"{message_prefix}包含非法字符", field)
    try:
        parts = urlsplit(value)
    except ValueError:
        raise _err("invalid_url", f"{message_prefix}格式非法", field) from None
    scheme = (parts.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise _err("invalid_url", f"{message_prefix}仅支持 http/https", field)
    if require_https and scheme != "https":
        raise _err("invalid_url", f"{message_prefix}必须使用 https", field)
    if parts.username is not None or parts.password is not None:
        raise _err("invalid_url", f"{message_prefix}不允许包含用户信息", field)
    try:
        hostname = parts.hostname
        port = parts.port
    except ValueError:
        raise _err("invalid_url", f"{message_prefix}端口非法", field) from None
    if not hostname:
        raise _err("invalid_url", f"{message_prefix}缺少主机名", field)
    host = hostname.strip().strip("[]").rstrip(".").lower()
    if not host or len(host) > 253:
        raise _err("invalid_url", f"{message_prefix}主机名非法", field, host[:64] if host else None)
    host_for_idna = host
    try:
        host_for_idna = host.encode("idna").decode("ascii").lower()
    except UnicodeError:
        raise _err("invalid_url", f"{message_prefix}主机名非法", field, host[:64]) from None
    if host_for_idna in _BLOCKED_HOSTNAMES or host in _BLOCKED_HOSTNAMES:
        raise _err("ssrf_blocked", "目标为回环或云元数据地址，已拒绝（SSRF 防护）", field, host)
    if host_for_idna.endswith(".localhost"):
        if not allow_local:
            raise _err("ssrf_blocked", "目标为回环地址，已拒绝（SSRF 防护）", field, host)
    elif host_for_idna.endswith((".local", ".internal")):
        raise _err("ssrf_blocked", "目标为本地/内网保留域名，已拒绝（SSRF 防护）", field, host)
    literal = _parse_ip(host_for_idna)
    addresses: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    if literal is not None:
        addresses = [literal]
    elif resolve:
        addresses = _resolve_host(host_for_idna, port)
    if not addresses:
        if require_resolved:
            raise _err("ssrf_blocked", "主机名无法解析，已拒绝出站请求（SSRF 防护）", field, host)
        return value
    for ip in addresses:
        reason = blocked_ip_reason(ip, allow_local=allow_local, allow_private=allow_private)
        if reason:
            raise _err(
                "ssrf_blocked",
                f"目标地址 {ip} 属于受限网段（{reason}），已拒绝（SSRF 防护）",
                field, host,
            )
    return value


def check_outbound_url(
    url: str,
    *,
    allow_local: bool = False,
    allow_private: bool = False,
    field: str = "url",
    require_https: bool = False,
) -> str:
    """Send-time re-validation: DNS must resolve and every answer must be allowed."""
    return validate_outbound_url(
        url, allow_local=allow_local, allow_private=allow_private, field=field,
        max_length=2048, resolve=True, require_https=require_https,
        require_resolved=True,
    )


# ---------------------------------------------------------------------------
# CSV formula injection protection (T31 S-04)
# ---------------------------------------------------------------------------
_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def safe_csv_cell(value: Any) -> Any:
    """Neutralise spreadsheet formula injection while keeping numeric cells numeric."""
    if isinstance(value, str) and value and value.startswith(_CSV_FORMULA_PREFIXES):
        return "'" + value
    return value