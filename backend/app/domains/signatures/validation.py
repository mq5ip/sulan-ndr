"""Validation helpers shared by the signature and detection domains.

The functions here are deliberately free of database / FastAPI dependencies so
that they can be reused by the REST API, the offline package importer, the
upgrade worker and the builtin library loader.
"""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from app.core.errors import AppError, ValidationAppError

PACKAGE_FORMAT = "sulan-signature-package"
PACKAGE_FORMAT_VERSION = 1
KINDS = ("ips", "av", "app")
SEVERITIES = ("info", "low", "medium", "high", "critical")
IDS_PROTOCOLS = ("http", "dns", "tls", "generic", "any")
IDS_PATTERN_TYPES = ("contains", "regex", "exact", "prefix", "suffix")
AV_MATCH_TYPES = ("hash_md5", "hash_sha1", "hash_sha256", "byte_pattern", "string", "heuristic")
AV_HEURISTICS = (
    "elf_upx",
    "pe_packed",
    "script_obfuscated",
    "double_extension",
    "high_entropy",
    "embedded_exe",
)
PATTERN_ENCODINGS = ("hex", "ascii", "base64")
MAX_PACKAGE_RULES = 2000
# Application fingerprint ("app") signatures: protocol labels emitted by the capture
# analyzer. "any" is only accepted as the top-level label, never in match.protocols.
APP_PROTOCOLS = ("http", "tls", "dns", "ssh", "smtp", "ftp", "ftp-data", "smb", "modbus", "mqtt", "icmp", "any")
APP_MATCH_KEYS = {
    "protocols",
    "http_hosts",
    "http_host_suffixes",
    "http_user_agent_contains",
    "http_server_contains",
    "tls_sni",
    "tls_sni_suffixes",
    "tls_ja3",
    "dns_domains",
    "dns_suffixes",
    "dst_ports",
}

IDS_MATCH_KEYS = {
    "app_protocol",
    "direction",
    "methods",
    "path",
    "host",
    "status_codes",
    "content_types",
    "user_agents",
    "headers",
    "dst_ports",
    "src_ports",
    "dns_qtypes",
    "file_types",
    "flow_direction",
    "buffers",
    "case_sensitive",
}
IDS_DIRECTIONS = ("request", "response", "both")
FLOW_DIRECTIONS = ("internal", "inbound", "outbound", "lateral", "external")

IDS_RULE_FIELDS = (
    "name",
    "description",
    "category",
    "severity",
    "enabled",
    "action",
    "protocol",
    "pattern_type",
    "pattern",
    "match",
    "cve",
    "mitre_tactic",
    "mitre_technique",
    "kill_chain_phase",
    "alert_type",
    "confidence",
    "tags",
    "references",
)

APP_SIGNATURE_FIELDS = (
    "name",
    "description",
    "category",
    "protocol",
    "severity",
    "enabled",
    "confidence",
    "tags",
    "match",
)

AV_SIGNATURE_FIELDS = (
    "name",
    "description",
    "malware_family",
    "severity",
    "enabled",
    "match_type",
    "pattern",
    "pattern_encoding",
    "offset",
    "case_sensitive",
    "min_file_size",
    "max_file_size",
    "file_types",
    "alert_type",
    "confidence",
    "tags",
)

_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_HASH_LENGTHS = {"hash_md5": 32, "hash_sha1": 40, "hash_sha256": 64}
_WS_RE = re.compile(r"\s+")


def _vfail(field: str, message: str) -> None:
    raise ValidationAppError(message, details=[{"field": field, "message": message}])


def _pinvalid(message: str, details: Any = None) -> None:
    raise AppError(422, "SIGNATURE_INVALID", message, details or [])


def _need(data: dict, field: str) -> Any:
    if field not in data or data.get(field) is None:
        _vfail(field, "必填字段缺失")
    return data.get(field)


def _as_str(value: Any, field: str, *, max_len: int = 255) -> str:
    if value is None:
        _vfail(field, "不能为空")
    if not isinstance(value, str):
        value = str(value)
    value = value.strip()
    if not value:
        _vfail(field, "不能为空")
    if len(value) > max_len:
        _vfail(field, f"长度不能超过 {max_len}")
    return value


def _as_opt_str(data: dict, field: str, max_len: int = 4000) -> str | None:
    raw = data.get(field)
    if raw is None:
        return None
    if not isinstance(raw, str):
        raw = str(raw)
    raw = raw.strip()
    if len(raw) > max_len:
        _vfail(field, f"长度不能超过 {max_len}")
    return raw or None


def _as_bool(value: Any, field: str) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and value in (0, 1):
        return bool(value)
    if isinstance(value, str):
        low = value.strip().lower()
        if low in ("true", "1", "yes"):
            return True
        if low in ("false", "0", "no"):
            return False
    _vfail(field, "必须是布尔值")


def _as_int(value: Any, field: str, *, minimum: int | None = None, maximum: int | None = None) -> int:
    if isinstance(value, bool):
        _vfail(field, "必须是整数")
    if isinstance(value, str) and value.strip().lstrip("-").isdigit():
        value = int(value.strip())
    if isinstance(value, float) and value.is_integer():
        value = int(value)
    if not isinstance(value, int):
        _vfail(field, "必须是整数")
    if minimum is not None and value < minimum:
        _vfail(field, f"不能小于 {minimum}")
    if maximum is not None and value > maximum:
        _vfail(field, f"不能大于 {maximum}")
    return value


def _as_float(value: Any, field: str, *, minimum: float = 0.0, maximum: float = 100.0) -> float:
    if isinstance(value, bool):
        _vfail(field, "必须是数字")
    if isinstance(value, str):
        try:
            value = float(value.strip())
        except ValueError:
            _vfail(field, "必须是数字")
    if not isinstance(value, (int, float)):
        _vfail(field, "必须是数字")
    val = float(value)
    if val < minimum or val > maximum:
        _vfail(field, f"必须在 {minimum:g} 到 {maximum:g} 之间")
    return val


def _as_str_list(value: Any, field: str, *, lower: bool = False, upper: bool = False, max_items: int = 100, max_len: int = 255) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, (list, tuple)):
        _vfail(field, "必须是字符串数组")
    if len(value) > max_items:
        _vfail(field, f"最多 {max_items} 项")
    out: list[str] = []
    for idx, item in enumerate(value):
        if item is None:
            continue
        if not isinstance(item, str):
            item = str(item)
        item = item.strip()
        if not item:
            continue
        if len(item) > max_len:
            _vfail(f"{field}[{idx}]", f"长度不能超过 {max_len}")
        if lower:
            item = item.lower()
        if upper:
            item = item.upper()
        out.append(item)
    return out


def _as_int_list(value: Any, field: str, *, minimum: int = 0, maximum: int = 65535, max_items: int = 100) -> list[int]:
    if value is None:
        return []
    if isinstance(value, (str, int)):
        value = [value]
    if not isinstance(value, (list, tuple)):
        _vfail(field, "必须是整数数组")
    if len(value) > max_items:
        _vfail(field, f"最多 {max_items} 项")
    out: list[int] = []
    for idx, item in enumerate(value):
        out.append(_as_int(item, f"{field}[{idx}]", minimum=minimum, maximum=maximum))
    return out


def validate_match(match: Any) -> dict:
    """Validate the scope/conditions dict attached to an IDS rule."""
    if match is None:
        return {}
    if not isinstance(match, dict):
        _vfail("match", "match 必须是对象")
    for key in match:
        if key not in IDS_MATCH_KEYS:
            _vfail(f"match.{key}", f"match 包含不支持的键: {key}")
    out: dict[str, Any] = {}
    if match.get("app_protocol") is not None:
        out["app_protocol"] = _as_str_list(match["app_protocol"], "match.app_protocol", lower=True, max_items=20, max_len=32)
    if match.get("direction") is not None:
        direction = _as_str(match["direction"], "match.direction", max_len=16).lower()
        if direction not in IDS_DIRECTIONS:
            _vfail("match.direction", "match.direction 必须是 request/response/both 之一")
        out["direction"] = direction
    if match.get("methods") is not None:
        out["methods"] = _as_str_list(match["methods"], "match.methods", upper=True, max_items=20, max_len=16)
    if match.get("path") is not None:
        out["path"] = _as_str(match["path"], "match.path", max_len=1024)
    if match.get("host") is not None:
        out["host"] = _as_str(match["host"], "match.host", max_len=255)
    if match.get("status_codes") is not None:
        out["status_codes"] = _as_int_list(match["status_codes"], "match.status_codes", minimum=100, maximum=599, max_items=20)
    if match.get("content_types") is not None:
        out["content_types"] = _as_str_list(match["content_types"], "match.content_types", lower=True, max_items=20, max_len=128)
    if match.get("user_agents") is not None:
        out["user_agents"] = _as_str_list(match["user_agents"], "match.user_agents", lower=True, max_items=20, max_len=256)
    if match.get("headers") is not None:
        headers = match["headers"]
        if not isinstance(headers, dict):
            _vfail("match.headers", "match.headers 必须是对象")
        norm_headers: dict[str, str] = {}
        for hk, hv in headers.items():
            if not isinstance(hk, str) or not hk.strip():
                _vfail("match.headers", "match.headers 键必须是非空字符串")
            if hv is None:
                continue
            norm_headers[hk.strip()] = str(hv)
        if norm_headers:
            out["headers"] = norm_headers
    if match.get("dst_ports") is not None:
        out["dst_ports"] = _as_int_list(match["dst_ports"], "match.dst_ports", minimum=0, maximum=65535, max_items=50)
    if match.get("src_ports") is not None:
        out["src_ports"] = _as_int_list(match["src_ports"], "match.src_ports", minimum=0, maximum=65535, max_items=50)
    if match.get("dns_qtypes") is not None:
        out["dns_qtypes"] = _as_str_list(match["dns_qtypes"], "match.dns_qtypes", upper=True, max_items=20, max_len=16)
    if match.get("file_types") is not None:
        out["file_types"] = _as_str_list(match["file_types"], "match.file_types", lower=True, max_items=20, max_len=32)
    if match.get("flow_direction") is not None:
        fd = _as_str(match["flow_direction"], "match.flow_direction", max_len=16).lower()
        if fd not in FLOW_DIRECTIONS:
            _vfail("match.flow_direction", "match.flow_direction 必须是 internal/inbound/outbound/lateral/external 之一")
        out["flow_direction"] = fd
    if match.get("buffers") is not None:
        buffers = _as_str_list(match["buffers"], "match.buffers", lower=True, max_items=8, max_len=48)
        bad = [b for b in buffers if not (b == "http.body" or b.startswith("http.header") or b in (
            "http.uri", "http.path", "http.query", "http.host", "http.user_agent",
            "dns.query", "dns.query_name", "tls.sni", "generic",
        ))]
        if bad:
            _vfail("match.buffers", "match.buffers 含不支持的缓冲区: " + ", ".join(bad))
        if buffers:
            out["buffers"] = buffers
    if match.get("case_sensitive") is not None:
        out["case_sensitive"] = _as_bool(match["case_sensitive"], "match.case_sensitive")
    return out


def normalize_ids_rule(data: Any, *, require_sid: bool = False, allow_unsafe_regex: bool = False) -> dict:
    """Validate and normalize an IDS rule. Raises ValidationAppError(422).

    ``allow_unsafe_regex`` is only used for the bundled builtin library, whose
    two legacy option-parsing patterns predate the ReDoS guard.
    """
    if not isinstance(data, dict):
        _vfail("rule", "规则必须是 JSON 对象")
    out: dict[str, Any] = {}
    if require_sid:
        out["sid"] = _as_str(_need(data, "sid"), "sid", max_len=64)
    elif data.get("sid") is not None:
        sid = str(data.get("sid")).strip()
        if not sid:
            _vfail("sid", "sid 不能为空")
        if len(sid) > 64:
            _vfail("sid", "sid 长度不能超过 64")
        out["sid"] = sid

    out["name"] = _as_str(_need(data, "name"), "name", max_len=255)
    out["description"] = _as_opt_str(data, "description", max_len=8000)
    category = data.get("category")
    out["category"] = _as_str(category if category not in (None, "") else "generic", "category", max_len=64).lower()
    severity = _as_str(_need(data, "severity"), "severity", max_len=16).lower()
    if severity not in SEVERITIES:
        _vfail("severity", "severity 必须是 " + "/".join(SEVERITIES) + " 之一")
    out["severity"] = severity
    out["enabled"] = _as_bool(data.get("enabled", True), "enabled")
    action = data.get("action")
    out["action"] = _as_str(action if action not in (None, "") else "alert", "action", max_len=16).lower()
    protocol = _as_str(_need(data, "protocol"), "protocol", max_len=16).lower()
    if protocol not in IDS_PROTOCOLS:
        _vfail("protocol", "protocol 必须是 " + "/".join(IDS_PROTOCOLS) + " 之一")
    out["protocol"] = protocol
    pattern_type = _as_str(_need(data, "pattern_type"), "pattern_type", max_len=16).lower()
    if pattern_type == "pcre":
        _vfail("pattern_type", "pattern_type=pcre 不受支持，请使用 regex")
    if pattern_type not in IDS_PATTERN_TYPES:
        _vfail("pattern_type", "pattern_type 必须是 " + "/".join(IDS_PATTERN_TYPES) + " 之一")
    out["pattern_type"] = pattern_type
    pattern = _need(data, "pattern")
    if not isinstance(pattern, str):
        pattern = str(pattern)
    if not pattern:
        _vfail("pattern", "pattern 不能为空")
    if len(pattern) > 8192:
        _vfail("pattern", "pattern 长度不能超过 8192")
    if pattern_type == "regex":
        try:
            re.compile(pattern)
        except re.error as exc:
            _vfail("pattern", "正则表达式无法编译: " + str(exc))
        if not allow_unsafe_regex:
            from app.core.regex_safety import regex_safety_error

            reason = regex_safety_error(pattern)
            if reason is not None:
                _vfail("pattern", "正则表达式存在 ReDoS 风险：" + reason)
    out["pattern"] = pattern
    out["match"] = validate_match(data.get("match"))
    out["cve"] = _as_opt_str(data, "cve", max_len=64)
    out["mitre_tactic"] = _as_opt_str(data, "mitre_tactic", max_len=64)
    out["mitre_technique"] = _as_opt_str(data, "mitre_technique", max_len=128)
    kill_chain = _as_opt_str(data, "kill_chain_phase", max_len=32)
    out["kill_chain_phase"] = kill_chain.lower() if kill_chain else None
    out["alert_type"] = _as_opt_str(data, "alert_type", max_len=64)
    out["confidence"] = _as_float(data.get("confidence", 60.0) if data.get("confidence") is not None else 60.0, "confidence")
    out["tags"] = _as_str_list(data.get("tags"), "tags", max_items=50)
    out["references"] = _as_str_list(data.get("references"), "references", max_items=50, max_len=512)
    return out


def normalize_av_signature(data: Any, *, require_sid: bool = False) -> dict:
    """Validate and normalize an AV signature. Raises ValidationAppError(422)."""
    if not isinstance(data, dict):
        _vfail("signature", "特征必须是 JSON 对象")
    out: dict[str, Any] = {}
    if require_sid:
        out["signature_id"] = _as_str(_need(data, "signature_id"), "signature_id", max_len=64)
    elif data.get("signature_id") is not None:
        sid = str(data.get("signature_id")).strip()
        if not sid:
            _vfail("signature_id", "signature_id 不能为空")
        if len(sid) > 64:
            _vfail("signature_id", "signature_id 长度不能超过 64")
        out["signature_id"] = sid

    out["name"] = _as_str(_need(data, "name"), "name", max_len=255)
    out["description"] = _as_opt_str(data, "description", max_len=8000)
    family = data.get("malware_family")
    out["malware_family"] = _as_opt_str(data, "malware_family", max_len=128) if family is not None else None
    severity = _as_str(_need(data, "severity"), "severity", max_len=16).lower()
    if severity not in SEVERITIES:
        _vfail("severity", "severity 必须是 " + "/".join(SEVERITIES) + " 之一")
    out["severity"] = severity
    out["enabled"] = _as_bool(data.get("enabled", True), "enabled")
    match_type = _as_str(_need(data, "match_type"), "match_type", max_len=16).lower()
    if match_type not in AV_MATCH_TYPES:
        _vfail("match_type", "match_type 必须是 " + "/".join(AV_MATCH_TYPES) + " 之一")
    out["match_type"] = match_type
    encoding = data.get("pattern_encoding")
    encoding = _as_str(encoding if encoding not in (None, "") else "ascii", "pattern_encoding", max_len=16).lower()
    if encoding not in PATTERN_ENCODINGS:
        _vfail("pattern_encoding", "pattern_encoding 必须是 hex/ascii/base64 之一")
    raw_pattern = _need(data, "pattern")
    if not isinstance(raw_pattern, str):
        raw_pattern = str(raw_pattern)
    if not raw_pattern:
        _vfail("pattern", "pattern 不能为空")

    if match_type in _HASH_LENGTHS:
        pat = raw_pattern.strip().lower()
        expected_len = _HASH_LENGTHS[match_type]
        if len(pat) != expected_len or not _HEX_RE.match(pat):
            _vfail("pattern", match_type + " 必须是 " + str(expected_len) + " 位十六进制字符串")
    elif match_type == "byte_pattern":
        pat = _WS_RE.sub("", raw_pattern).lower()
        if not pat or len(pat) % 2 != 0 or not _HEX_RE.match(pat):
            _vfail("pattern", "byte_pattern 必须是十六进制字符串（允许空格）")
        try:
            decoded = bytes.fromhex(pat)
        except ValueError:
            _vfail("pattern", "byte_pattern 不是合法的十六进制")
        if not decoded:
            _vfail("pattern", "byte_pattern 不能为空")
        if len(decoded) > 4096:
            _vfail("pattern", "byte_pattern 解码后长度不能超过 4096 字节")
    elif match_type == "heuristic":
        pat = raw_pattern.strip().lower()
        if pat not in AV_HEURISTICS:
            _vfail("pattern", "heuristic 名称必须是 " + "/".join(AV_HEURISTICS) + " 之一")
    else:  # string
        pat = raw_pattern
        if len(pat.encode("utf-8")) > 512:
            _vfail("pattern", "string 特征长度不能超过 512 字节")
    out["pattern"] = pat
    out["pattern_encoding"] = encoding
    offset_raw = data.get("offset")
    out["offset"] = None if offset_raw is None else _as_int(offset_raw, "offset", minimum=0)
    out["case_sensitive"] = _as_bool(data.get("case_sensitive", False), "case_sensitive")
    min_size = data.get("min_file_size")
    max_size = data.get("max_file_size")
    out["min_file_size"] = None if min_size is None else _as_int(min_size, "min_file_size", minimum=0)
    out["max_file_size"] = None if max_size is None else _as_int(max_size, "max_file_size", minimum=0)
    if out["min_file_size"] is not None and out["max_file_size"] is not None and out["min_file_size"] > out["max_file_size"]:
        _vfail("min_file_size", "min_file_size 不能大于 max_file_size")
    if data.get("file_types") is not None:
        out["file_types"] = _as_str_list(data.get("file_types"), "file_types", lower=True, max_items=50, max_len=32)
    else:
        out["file_types"] = []
    alert_type = data.get("alert_type")
    out["alert_type"] = _as_str(alert_type if alert_type not in (None, "") else "malware", "alert_type", max_len=64)
    out["confidence"] = _as_float(data.get("confidence", 80.0) if data.get("confidence") is not None else 80.0, "confidence")
    out["tags"] = _as_str_list(data.get("tags"), "tags", max_items=50)
    return out


_APP_HOST_RE = re.compile(r"^[a-z0-9](?:[a-z0-9_.-]{0,251}[a-z0-9])?$")
_APP_JA3_RE = re.compile(r"^[0-9a-f]{32}$")


def _app_unique(values: list) -> list:
    seen: set = set()
    out: list = []
    for value in values:
        if value not in seen:
            seen.add(value)
            out.append(value)
    return out


def _app_host_values(match: dict, key: str, *, suffix: bool = False) -> list[str]:
    raw = _as_str_list(match.get(key), "match." + key, lower=True, max_items=100, max_len=253)
    out: list[str] = []
    for idx, value in enumerate(raw):
        value = value.rstrip(".")
        if suffix:
            if value.startswith("*."):
                value = value[2:]
            value = value.lstrip(".")
            if not value:
                _vfail(f"match.{key}[{idx}]", "后缀不能为空")
        if ".." in value or not _APP_HOST_RE.match(value):
            _vfail(f"match.{key}[{idx}]", "不是合法的主机名/域名（仅支持字母、数字、点、下划线和连字符）")
        out.append(value)
    return _app_unique(out)


def validate_app_match(match: Any) -> dict:
    """Validate/normalize the metadata conditions of an application fingerprint.

    All conditions inside one rule are AND-ed; entries inside a list are OR-ed.
    Host/SNI/DNS comparisons are case-insensitive. dst_ports is only ever an
    auxiliary narrowing condition and must be combined with a protocol or a
    content-derived signal.
    """
    if match is None:
        match = {}
    if not isinstance(match, dict):
        _vfail("match", "match 必须是对象")
    for key in match:
        if key not in APP_MATCH_KEYS:
            _vfail(f"match.{key}", f"match 包含不支持的键: {key}")
    out: dict[str, Any] = {}
    protocols = _app_unique(_as_str_list(match.get("protocols"), "match.protocols", lower=True, max_items=8, max_len=32))
    for proto in protocols:
        if proto not in APP_PROTOCOLS or proto == "any":
            _vfail("match.protocols", "match.protocols 必须是 " + "/".join(APP_PROTOCOLS[:-1]) + " 之一")
    if protocols:
        out["protocols"] = protocols
    for key, suffix in (
        ("http_hosts", False),
        ("http_host_suffixes", True),
        ("tls_sni", False),
        ("tls_sni_suffixes", True),
        ("dns_domains", False),
        ("dns_suffixes", True),
    ):
        values = _app_host_values(match, key, suffix=suffix)
        if values:
            out[key] = values
    for key in ("http_user_agent_contains", "http_server_contains"):
        values = _app_unique(_as_str_list(match.get(key), "match." + key, lower=True, max_items=100, max_len=512))
        if values:
            out[key] = values
    if match.get("tls_ja3") is not None:
        ja3 = _app_unique(_as_str_list(match.get("tls_ja3"), "match.tls_ja3", lower=True, max_items=100, max_len=64))
        for idx, value in enumerate(ja3):
            if not _APP_JA3_RE.match(value):
                _vfail(f"match.tls_ja3[{idx}]", "tls_ja3 必须是 32 位十六进制的 JA3 MD5 指纹")
        if ja3:
            out["tls_ja3"] = ja3
    if match.get("dst_ports") is not None:
        ports = _as_int_list(match.get("dst_ports"), "match.dst_ports", minimum=1, maximum=65535, max_items=32)
        ports = _app_unique(ports)
        if ports:
            out["dst_ports"] = ports
    return out


def normalize_app_signature(data: Any, *, require_app_id: bool = False) -> dict:
    """Validate and normalize an application fingerprint signature."""
    if not isinstance(data, dict):
        _vfail("signature", "应用特征必须是 JSON 对象")
    out: dict[str, Any] = {}
    app_id = data.get("app_id")
    if require_app_id:
        app_id = _need(data, "app_id")
    if app_id is not None:
        app_id = _as_str(app_id, "app_id", max_len=64)
        if not re.match(r"^[A-Za-z0-9][A-Za-z0-9_.:-]*$", app_id):
            _vfail("app_id", "app_id 仅允许字母数字开头，并可包含 . _ : -")
        out["app_id"] = app_id
    out["name"] = _as_str(_need(data, "name"), "name", max_len=255)
    out["description"] = _as_opt_str(data, "description", max_len=8000)
    category = data.get("category")
    out["category"] = _as_str(category if category not in (None, "") else "generic", "category", max_len=64).lower()
    severity = _as_str(_need(data, "severity"), "severity", max_len=16).lower()
    if severity not in SEVERITIES:
        _vfail("severity", "severity 必须是 " + "/".join(SEVERITIES) + " 之一")
    out["severity"] = severity
    protocol = _as_str(data.get("protocol") or "any", "protocol", max_len=32).lower()
    if protocol not in APP_PROTOCOLS:
        _vfail("protocol", "protocol 必须是 " + "/".join(APP_PROTOCOLS) + " 之一")
    out["enabled"] = _as_bool(data.get("enabled", True), "enabled")
    out["confidence"] = _as_float(data.get("confidence", 80.0) if data.get("confidence") is not None else 80.0, "confidence")
    out["tags"] = _as_str_list(data.get("tags"), "tags", max_items=50)
    match = validate_app_match(data.get("match"))
    protocols = list(match.get("protocols") or [])
    if protocol == "any" and protocols:
        protocol = protocols[0]
    elif protocol != "any":
        if protocols and protocol not in protocols:
            _vfail("match.protocols", "match.protocols 必须包含 protocol=" + protocol)
        if not protocols:
            protocols = [protocol]
    if protocol not in APP_PROTOCOLS:
        _vfail("protocol", "protocol 必须是 " + "/".join(APP_PROTOCOLS) + " 之一")
    if protocols:
        match["protocols"] = protocols
    out["protocol"] = protocol
    if not match or set(match) <= {"dst_ports"}:
        _vfail("match", "应用特征至少需要协议、域名/主机、UA、Server、SNI 或 JA3 等识别条件；端口不能单独作为识别依据")
    out["match"] = match
    return out


def canonical_rules_checksum(rules: list) -> str:
    """SHA256 over the canonical JSON serialization of the rules array."""
    blob = json.dumps(rules, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def validate_package_payload(
    payload: Any, *, expected_kind: str | None = None, allow_unsafe_regex: bool = False,
) -> dict:
    """Validate an offline / upgrade signature package document.

    Raises AppError 422 SIGNATURE_INVALID for format problems and
    AppError 422 CHECKSUM_MISMATCH when the internal rules checksum is wrong.
    """
    if not isinstance(payload, dict):
        _pinvalid("特征包必须是 JSON 对象")
    if payload.get("format") != PACKAGE_FORMAT:
        _pinvalid("特征包 format 字段必须是 " + PACKAGE_FORMAT)
    fv = payload.get("format_version")
    if fv not in (1, "1"):
        _pinvalid("不支持的 format_version，仅支持 1")
    kind = payload.get("kind")
    if kind not in KINDS:
        _pinvalid("特征包 kind 必须是 ips、av 或 app")
    if expected_kind and kind != expected_kind:
        _pinvalid("特征包 kind=" + str(kind) + " 与指定的 kind=" + str(expected_kind) + " 不一致")
    version = payload.get("version")
    if not isinstance(version, str) or not version.strip():
        _pinvalid("特征包缺少 version")
    version = version.strip()
    if len(version) > 32:
        _pinvalid("特征包 version 长度不能超过 32")
    rules = payload.get("rules")
    if not isinstance(rules, list):
        _pinvalid("特征包 rules 必须是数组")
    if len(rules) > MAX_PACKAGE_RULES:
        _pinvalid("特征包规则数量超过上限 " + str(MAX_PACKAGE_RULES))
    internal = payload.get("checksum_sha256")
    if not isinstance(internal, str) or not internal.strip():
        _pinvalid("特征包缺少 checksum_sha256")
    expected_checksum = canonical_rules_checksum(rules)
    if internal.strip().lower() != expected_checksum:
        raise AppError(
            422,
            "CHECKSUM_MISMATCH",
            "特征包 rules 校验和不匹配",
            details=[
                {
                    "field": "checksum_sha256",
                    "message": "rules 内容的 SHA256 与 checksum_sha256 不一致",
                    "expected": expected_checksum,
                    "actual": internal.strip().lower(),
                }
            ],
        )
    normalized: list[dict] = []
    errors: list[dict] = []
    for idx, rule in enumerate(rules):
        try:
            if not isinstance(rule, dict):
                _vfail("rule", "规则必须是 JSON 对象")
            if kind == "ips":
                if rule.get("sid") in (None, ""):
                    _vfail("sid", "必填字段缺失")
                normalized.append(normalize_ids_rule(rule, require_sid=True, allow_unsafe_regex=allow_unsafe_regex))
            elif kind == "av":
                if rule.get("signature_id") in (None, ""):
                    _vfail("signature_id", "必填字段缺失")
                normalized.append(normalize_av_signature(rule, require_sid=True))
            else:
                if rule.get("app_id") in (None, ""):
                    _vfail("app_id", "必填字段缺失")
                normalized.append(normalize_app_signature(rule, require_app_id=True))
        except ValidationAppError as exc:
            field = None
            if isinstance(exc.details, list) and exc.details:
                field = exc.details[0].get("field")
            errors.append({"index": idx, "field": field, "message": exc.message})
    if errors:
        _pinvalid("特征包规则校验失败", errors)
    return {
        "kind": kind,
        "version": version,
        "description": payload.get("description"),
        "created_at": payload.get("created_at"),
        "rules": normalized,
        "checksum_sha256": internal.strip().lower(),
    }
