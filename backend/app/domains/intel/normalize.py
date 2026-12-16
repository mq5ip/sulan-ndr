"""IOC validation and normalization helpers."""
from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit, urlunsplit

IOC_TYPES: tuple[str, ...] = ("ip", "domain", "url", "md5", "sha1", "sha256", "ja3", "email")
HASH_TYPES: dict[str, int] = {"md5": 32, "sha1": 40, "sha256": 64}
THREAT_LEVELS: tuple[str, ...] = ("malicious", "suspicious", "benign", "unknown")
TLP_LEVELS: tuple[str, ...] = ("clear", "white", "green", "amber", "amber+strict", "red")

_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$")
_HEX_RE = re.compile(r"^[0-9a-f]+$")
_EMAIL_RE = re.compile(r"^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)$")
_JA3_MD5_RE = re.compile(r"^[0-9a-f]{32}$")


class IocValidationError(ValueError):
    """Raised when an indicator value does not match its declared type."""


def _clean(value: object) -> str:
    if value is None:
        raise IocValidationError("指标值不能为空")
    if not isinstance(value, str):
        value = str(value)
    text = value.strip()
    if not text:
        raise IocValidationError("指标值不能为空")
    if len(text) > 2048:
        raise IocValidationError("指标值过长（最大 2048 字符）")
    return text


def normalize_ip(value: object) -> str:
    text = _clean(value)
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        raise IocValidationError(f"无效的 IP 地址: {text[:80]}")
    return str(addr)


def _to_ascii_domain(text: str) -> str:
    try:
        text.encode("ascii")
        return text
    except UnicodeEncodeError:
        try:
            return text.encode("idna").decode("ascii")
        except Exception:  # noqa: BLE001
            raise IocValidationError(f"无效的域名（IDNA 编码失败）: {text[:80]}")


def normalize_domain(value: object) -> str:
    text = _clean(value).lower().strip(".")
    if text.startswith("*."):
        text = text[2:]
    text = _to_ascii_domain(text)
    if text.startswith("http://") or text.startswith("https://"):
        raise IocValidationError("域名不能包含协议前缀")
    if "/" in text or " " in text or ":" in text:
        raise IocValidationError(f"无效的域名: {text[:80]}")
    if len(text) > 253 or "." not in text:
        raise IocValidationError(f"无效的域名: {text[:80]}")
    labels = text.split(".")
    for label in labels:
        if not label or len(label) > 63 or not _DOMAIN_LABEL_RE.match(label):
            raise IocValidationError(f"无效的域名标签: {label[:63]}")
    if labels[-1].isdigit():
        raise IocValidationError(f"无效的顶级域: {text[:80]}")
    return text


def normalize_url(value: object) -> str:
    text = _clean(value)
    try:
        parts = urlsplit(text)
    except ValueError:
        raise IocValidationError("无效的 URL")
    scheme = (parts.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise IocValidationError("URL 协议仅支持 http/https")
    if not parts.netloc:
        raise IocValidationError("URL 必须包含协议与主机")
    host = (parts.hostname or "").lower().rstrip(".")
    if not host:
        raise IocValidationError("URL 缺少主机")
    try:
        host = host.encode("idna").decode("ascii").lower()
    except Exception:  # noqa: BLE001
        pass
    port = parts.port
    netloc = host
    if ":" in host and not host.startswith("["):
        netloc = f"[{host}]"
    if port is not None:
        if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
            port = None
        else:
            netloc = f"{netloc}:{port}"
    if parts.username is not None:
        userinfo = parts.username
        if parts.password is not None:
            userinfo = f"{userinfo}:{parts.password}"
        netloc = f"{userinfo}@{netloc}"
    path = parts.path or ""
    return urlunsplit((scheme, netloc, path, parts.query, parts.fragment))


def normalize_hash(ioc_type: str, value: object) -> str:
    text = _clean(value).lower()
    expected = HASH_TYPES[ioc_type]
    if len(text) != expected or not _HEX_RE.match(text):
        raise IocValidationError(f"{ioc_type} 必须为 {expected} 位十六进制字符串")
    return text


def normalize_ja3(value: object) -> str:
    text = _clean(value).lower().replace(" ", "")
    if _JA3_MD5_RE.match(text):
        return text
    parts = text.split(",")
    if len(parts) >= 5 and _JA3_MD5_RE.match(parts[0]) and all(p == "" or p.replace("-", "").isdigit() for p in parts[1:]):
        return text
    raise IocValidationError("无效的 JA3 指纹（应为 32 位十六进制或 JA3 字符串）")


def normalize_email(value: object) -> str:
    text = _clean(value).lower()
    if len(text) > 320 or not _EMAIL_RE.match(text):
        raise IocValidationError(f"无效的邮箱地址: {text[:80]}")
    return text


def normalize_ioc(ioc_type: str, value: object) -> str:
    """Validate and normalize an indicator value for the given IOC type."""
    t = (ioc_type or "").strip().lower()
    if t not in IOC_TYPES:
        raise IocValidationError(f"不支持的 IOC 类型: {ioc_type!r}（支持 {', '.join(IOC_TYPES)}）")
    if t == "ip":
        return normalize_ip(value)
    if t == "domain":
        return normalize_domain(value)
    if t == "url":
        return normalize_url(value)
    if t in HASH_TYPES:
        return normalize_hash(t, value)
    if t == "ja3":
        return normalize_ja3(value)
    if t == "email":
        return normalize_email(value)
    raise IocValidationError(f"不支持的 IOC 类型: {ioc_type!r}")  # pragma: no cover


def infer_ioc_type(value: object, *, allow_ja3: bool = False) -> str | None:
    """Infer the IOC type from a raw indicator string; None when undetermined."""
    try:
        text = _clean(value)
    except IocValidationError:
        return None
    try:
        ipaddress.ip_address(text.strip("[]"))
        return "ip"
    except ValueError:
        pass
    if "://" in text:
        try:
            normalize_url(text)
            return "url"
        except IocValidationError:
            return None
    low = text.lower()
    if "@" in low and "." in low.split("@")[-1]:
        try:
            normalize_email(low)
            return "email"
        except IocValidationError:
            return None
    if _HEX_RE.match(low) and len(low) in (32, 40, 64):
        return {32: "md5", 40: "sha1", 64: "sha256"}[len(low)]
    if allow_ja3 and low.count(",") >= 5:
        try:
            normalize_ja3(low)
            return "ja3"
        except IocValidationError:
            pass
    try:
        normalize_domain(text)
        return "domain"
    except IocValidationError:
        return None


def is_valid_hash(value: object) -> bool:
    text = str(value or "").strip().lower()
    return len(text) in (32, 40, 64) and bool(_HEX_RE.match(text))
