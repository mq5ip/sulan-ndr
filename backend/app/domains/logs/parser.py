"""Log parsing and normalization (pure functions, no database access).

Supported formats: RFC3164, RFC5424, CEF, LEEF, JSON and generic key=value.
Log content is treated strictly as inert text: the parser never evaluates,
executes or dereferences anything found inside a log message.
"""
from __future__ import annotations

import ipaddress
import json
import math
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

from app.core import ensure_utc, utcnow

VALID_FORMATS: tuple[str, ...] = ("auto", "rfc3164", "rfc5424", "cef", "leef", "json", "kv")
CONCRETE_FORMATS: tuple[str, ...] = ("rfc3164", "rfc5424", "cef", "leef", "json", "kv")
VALID_SEVERITIES: tuple[str, ...] = ("critical", "high", "medium", "low", "info", "unknown")

MAX_FIELDS = 300
MAX_FIELD_STR = 4000
MAX_FIELD_DEPTH = 4
MAX_PARSE_ERROR = 500


@dataclass
class ParseResult:
    """Normalized fields extracted from one raw log record."""

    parse_status: str = "parsed"
    parse_error: str | None = None
    format: str | None = None
    event_time: datetime | None = None
    host: str | None = None
    device: str | None = None
    vendor: str | None = None
    product: str | None = None
    facility: str | None = None
    severity: str = "info"
    level_raw: str | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    src_port: int | None = None
    dst_port: int | None = None
    user_name: str | None = None
    action: str | None = None
    log_type: str | None = None
    message: str | None = None
    fields: dict[str, Any] = field(default_factory=dict)

    def as_kwargs(self, raw: str) -> dict[str, Any]:
        """Column kwargs for LogEntry (raw is stored verbatim)."""
        return {
            "parse_status": self.parse_status,
            "parse_error": self.parse_error,
            "format": self.format,
            "event_time": self.event_time or utcnow(),
            "host": self.host,
            "device": self.device,
            "vendor": self.vendor,
            "product": self.product,
            "facility": self.facility,
            "severity": self.severity,
            "level_raw": self.level_raw,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "user_name": self.user_name,
            "action": self.action,
            "log_type": self.log_type,
            "message": self.message if self.message is not None else raw,
            "raw": raw,
            "fields": self.fields,
        }


# ---------------------------------------------------------------------------
# Alias tables
# ---------------------------------------------------------------------------
_ALIAS_GROUPS: dict[str, tuple[str, ...]] = {
    "event_time": (
        "event_time", "eventtime", "timestamp", "time", "ts", "@timestamp", "datetime", "date",
        "rt", "receivetime", "received_at", "devtime", "starttime", "start", "logged_at",
        "event.created", "event.ingested", "event_time_utc", "eventtimeutc",
    ),
    "host": (
        "host", "hostname", "host_name", "host.name", "shost", "dvchost", "dvc", "devicehostname",
        "device_host", "src_host", "source_host", "computer", "computer_name", "machine",
        "host.ip", "host.hostname",
    ),
    "device": (
        "device", "device_name", "devname", "device_name", "log_source", "logger", "program",
        "app_name", "appname", "process", "tag", "programname", "source_name", "app",
    ),
    "vendor": ("vendor", "devicevendor", "dev_vendor", "manufacturer", "vendor_name"),
    "product": ("product", "deviceproduct", "dev_product", "product_name", "application"),
    "facility": ("facility", "facility_name", "facility_text"),
    "src_ip": (
        "src_ip", "srcip", "src", "source_ip", "sourceip", "sip", "source_address", "sourceaddress",
        "src_address", "srcaddress", "client_ip", "clientip", "cip", "srcaddr", "saddr",
        "src_addr", "src.ip", "source.ip", "src_addr_ip",
    ),
    "dst_ip": (
        "dst_ip", "dstip", "dst", "dest", "destination_ip", "destinationip", "dip",
        "destination_address", "destinationaddress", "dst_address", "dstaddress", "dest_ip",
        "destip", "server_ip", "serverip", "dstaddr", "daddr", "dst_addr", "dst.ip",
        "destination.ip",
    ),
    "src_port": (
        "src_port", "srcport", "spt", "sport", "source_port", "sourceport", "s_port",
        "src.port", "source.port",
    ),
    "dst_port": (
        "dst_port", "dstport", "dpt", "dport", "dest_port", "destination_port", "d_port",
        "dst.port", "destination.port",
    ),
    "user_name": (
        "user_name", "username", "user", "suser", "duser", "account", "login", "login_name",
        "usr", "user.name", "actor", "src_user", "dst_user", "target_user", "subject",
        "src.user", "dst.user",
    ),
    "action": (
        "action", "act", "event_type", "eventtype", "activity", "operation", "event_name",
        "event.action", "eventname", "event", "command", "cmd", "event.type", "eventtype_name",
    ),
    "log_type": ("log_type", "logtype", "category", "log_category", "event.category", "type"),
    "message": (
        "message", "msg", "summary", "text", "description", "name", "event.original",
        "full_message", "body", "content", "event.original_message",
    ),
    "severity_raw": (
        "severity", "sev", "level", "priority", "pri", "log.level", "event.severity", "risk", "criticality",
        "severity_name", "syslog_severity",
    ),
}
_ALIAS_TARGETS: dict[str, str] = {
    alias: target for target, aliases in _ALIAS_GROUPS.items() for alias in aliases
}


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------
def _text(value: Any, maxlen: int = 4096) -> str | None:
    if value is None:
        return None
    if isinstance(value, (dict, list, tuple, set)):
        return None
    try:
        s = str(value).strip()
    except Exception:  # pragma: no cover - defensive
        return None
    if not s:
        return None
    return s[:maxlen]


def _json_safe(value: Any, depth: int = 0) -> Any:
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else str(value)
    if isinstance(value, str):
        return value[:MAX_FIELD_STR]
    if isinstance(value, datetime):
        dt = ensure_utc(value) or value
        return dt.isoformat().replace("+00:00", "Z")
    if isinstance(value, dict):
        if depth >= MAX_FIELD_DEPTH:
            return _safe_repr(value)
        out: dict[str, Any] = {}
        for k, v in list(value.items())[:MAX_FIELDS]:
            out[str(k)[:128]] = _json_safe(v, depth + 1)
        return out
    if isinstance(value, (list, tuple, set)):
        if depth >= MAX_FIELD_DEPTH:
            return _safe_repr(value)
        return [_json_safe(v, depth + 1) for v in list(value)[:MAX_FIELDS]]
    return _safe_repr(value)


def _safe_repr(value: Any) -> str:
    try:
        return str(value)[:MAX_FIELD_STR]
    except Exception:  # pragma: no cover
        return "<unrepresentable>"


def _to_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def _to_float(value: Any) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return float(str(value).strip())
    except (TypeError, ValueError):
        return None


def _to_port(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        p = int(float(str(value).strip()))
    except (TypeError, ValueError):
        return None
    if 0 <= p <= 65535:
        return p
    return None


def clean_ip(value: Any) -> str | None:
    """Normalize an IPv4/IPv6 literal; returns None for non-IP values."""
    if value is None:
        return None
    s = str(value).strip().strip('"').strip("'")
    if s.startswith("[") and s.endswith("]"):
        s = s[1:-1]
    if "%" in s:
        s = s.split("%", 1)[0]
    if not s or " " in s:
        return None
    try:
        return str(ipaddress.ip_address(s))
    except ValueError:
        return None


# ---------------------------------------------------------------------------
# Time
# ---------------------------------------------------------------------------
_MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}
_TIME_FORMATS = (
    "%Y-%m-%d %H:%M:%S.%f",
    "%Y-%m-%d %H:%M:%S",
    "%Y/%m/%d %H:%M:%S",
    "%Y/%m/%d %H:%M:%S.%f",
    "%b %d %Y %H:%M:%S",
    "%b %d %Y %H:%M:%S.%f",
    "%b %d %Y %H:%M:%S %z",
    "%b %d %Y %H:%M:%S.%f %z",
    "%b %d %Y %H:%M:%S.%f %Z",
    "%d/%b/%Y:%H:%M:%S %z",
    "%d/%b/%Y:%H:%M:%S",
    "%Y-%m-%d",
    "%Y%m%d%H%M%S",
)
_NO_YEAR_FORMATS = ("%b %d %H:%M:%S", "%b %d %H:%M:%S.%f")


def _from_epoch(value: float) -> datetime | None:
    if not math.isfinite(value):
        return None
    v = float(value)
    if v > 1e17:
        v /= 1e9
    elif v > 1e14:
        v /= 1e6
    elif v > 1e11:
        v /= 1e3
    if v < 1e8 or v > 4_102_444_800:  # 1973 .. 2100
        return None
    try:
        return datetime.fromtimestamp(v, tz=timezone.utc)
    except (OverflowError, OSError, ValueError):
        return None


def coerce_time(value: Any, now: datetime | None = None) -> datetime | None:
    """Best-effort conversion of log timestamps to an aware UTC datetime.

    Naive timestamps are interpreted as UTC. Returns None if unparseable.
    """
    if value is None:
        return None
    if isinstance(value, datetime):
        return ensure_utc(value)
    if isinstance(value, bool):
        return None
    now_dt = ensure_utc(now) or utcnow()
    if isinstance(value, (int, float)):
        return _from_epoch(float(value))
    s = str(value).strip()
    if not s or len(s) > 128:
        return None
    if re.fullmatch(r"\d{9,19}(\.\d+)?", s):
        try:
            return _from_epoch(float(s))
        except ValueError:
            return None
    # strip a trailing " UTC"/" GMT" only (Z suffix handled as +00:00 below)
    s2 = re.sub(r"\s+(UTC|GMT)$", "", s, flags=re.I)
    iso = s2[:-1] + "+00:00" if s2.endswith(("Z", "z")) else s2
    dt: datetime | None = None
    try:
        dt = datetime.fromisoformat(iso)
    except ValueError:
        dt = None
    if dt is None:
        try:
            dt = datetime.fromisoformat(iso.replace(",", "."))
        except ValueError:
            dt = None
    if dt is None:
        for fmt in _TIME_FORMATS:
            try:
                dt = datetime.strptime(s2, fmt)
                break
            except ValueError:
                continue
    if dt is None:
        for fmt in _NO_YEAR_FORMATS:
            try:
                candidate = datetime.strptime(s2, fmt)
            except ValueError:
                continue
            dt = candidate.replace(year=now_dt.year, tzinfo=timezone.utc)
            if dt > now_dt + timedelta(days=2):
                dt = dt.replace(year=now_dt.year - 1)
            return dt
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    if dt.year < 1990 or dt.year > now_dt.year + 5:
        return None
    return dt.astimezone(timezone.utc)


def _month_time(mon: str, day: str, hh: str, mm: str, ss: str, now: datetime) -> datetime:
    month = _MONTHS.get(mon)
    if month is None:
        raise ValueError(f"未知月份: {mon}")
    now_dt = ensure_utc(now) or utcnow()
    try:
        dt = datetime(int(now_dt.year), month, int(day), int(hh), int(mm), int(ss), tzinfo=timezone.utc)
    except ValueError as exc:
        raise ValueError(f"时间戳非法: {exc}") from None
    if dt > now_dt + timedelta(days=2):
        try:
            dt = dt.replace(year=dt.year - 1)
        except ValueError:
            dt = dt - timedelta(days=365)
    return dt


# ---------------------------------------------------------------------------
# Severity / facility
# ---------------------------------------------------------------------------
_SYSLOG_SEVERITY_NAMES = ("emerg", "alert", "crit", "err", "warning", "notice", "info", "debug")
_SYSLOG_WORD_MAP = {
    "emerg": "critical", "emergency": "critical", "crit": "critical", "critical": "critical",
    "alert": "critical", "fatal": "critical", "panic": "critical",
    "err": "high", "error": "high", "high": "high", "major": "high", "severe": "high",
    "warn": "medium", "warning": "medium", "medium": "medium", "moderate": "medium",
    "notice": "info", "info": "info", "informational": "info", "debug": "info",
    "trace": "info", "low": "low", "minor": "low",
    "very-high": "critical", "veryhigh": "critical", "very_high": "critical",
    "very high": "critical", "very-low": "low", "unknown": "unknown", "none": "unknown",
}
_FACILITY_NAMES = {
    0: "kern", 1: "user", 2: "mail", 3: "daemon", 4: "auth", 5: "syslog", 6: "lpr",
    7: "news", 8: "uucp", 9: "cron", 10: "authpriv", 11: "ftp", 12: "ntp", 13: "security",
    14: "console", 15: "solaris-cron", 16: "local0", 17: "local1", 18: "local2", 19: "local3",
    20: "local4", 21: "local5", 22: "local6", 23: "local7",
}


def normalize_severity(raw: Any, kind: str = "generic") -> str:
    """Map a raw severity/level to critical|high|medium|low|info|unknown.

    - kind="syslog": numeric 0-7 uses RFC5424 mapping (0-2 critical, 3 high, 4 medium, 5-7 info).
    - kind="cef"/"leef"/"generic": numeric 0-10 uses CEF mapping (0-3 low, 4-6 medium,
      7-8 high, 9-10 critical).
    - Words are mapped uniformly; unknown strings become "unknown".
    """
    if raw is None:
        return "info"
    if isinstance(raw, bool):
        raw = str(raw)
    s = str(raw).strip().lower()
    if not s:
        return "info"
    if kind == "syslog":
        num = _to_int(s)
        if num is not None:
            if 0 <= num <= 2:
                return "critical"
            if num == 3:
                return "high"
            if num == 4:
                return "medium"
            if 5 <= num <= 7:
                return "info"
    word = s.replace("_", "-")
    if word in _SYSLOG_WORD_MAP:
        return _SYSLOG_WORD_MAP[word]
    num_f = _to_float(s)
    if num_f is not None:
        if num_f < 0:
            num_f = 0.0
        if num_f <= 3:
            return "low"
        if num_f <= 6:
            return "medium"
        if num_f <= 8:
            return "high"
        return "critical"
    # last resort: substring heuristics
    for needle, sev in (
        ("crit", "critical"), ("emerg", "critical"), ("fatal", "critical"), ("alert", "critical"),
        ("err", "high"), ("high", "high"), ("warn", "medium"), ("medium", "medium"),
        ("info", "info"), ("notice", "info"), ("debug", "info"), ("low", "low"),
    ):
        if needle in word:
            return sev
    return "unknown"


def facility_name(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return None
    if isinstance(value, int) or (isinstance(value, str) and value.strip().isdigit()):
        code = _to_int(value)
        if code is None:
            return None
        return _FACILITY_NAMES.get(code, f"facility{code}")
    return _text(value, 32)


# ---------------------------------------------------------------------------
# Escaping / splitting utilities
# ---------------------------------------------------------------------------
def _unescape_cef(value: str) -> str:
    out: list[str] = []
    i = 0
    n = len(value)
    while i < n:
        ch = value[i]
        if ch == "\\" and i + 1 < n:
            nxt = value[i + 1]
            if nxt == "n":
                out.append("\n")
            elif nxt == "r":
                out.append("\r")
            elif nxt == "t":
                out.append("\t")
            else:
                out.append(nxt)
            i += 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _split_pipes(body: str, count: int) -> tuple[list[str], str]:
    """Split a header using '|' where '\\|' and '\\\\' are escaped."""
    parts: list[str] = []
    buf: list[str] = []
    i = 0
    n = len(body)
    while i < n and len(parts) < count:
        ch = body[i]
        if ch == "\\" and i + 1 < n:
            nxt = body[i + 1]
            if nxt in ("|", "\\"):
                buf.append(nxt)
            else:
                buf.append(ch)
                buf.append(nxt)
            i += 2
        elif ch == "|":
            parts.append("".join(buf))
            buf = []
            i += 1
        else:
            buf.append(ch)
            i += 1
    if len(parts) < count:
        raise ValueError("头部字段不足")
    return parts, body[i:]


_KV_START_RE = re.compile(r"(?:^|\s)([A-Za-z0-9_.\-@/]+)=")
_KV_PAIR_RE = re.compile(
    r'([A-Za-z0-9_.\-@/]+)=("(?:[^"\\]|\\.)*"|\'(?:[^\'\\]|\\.)*\'|[^\s,;]+)'
)


def _parse_kv(text: str) -> dict[str, str]:
    pairs: dict[str, str] = {}
    for m in _KV_PAIR_RE.finditer(text):
        key = m.group(1)
        val = m.group(2)
        if val[:1] in ('"', "'") and val[-1:] == val[:1] and len(val) >= 2:
            val = val[1:-1]
            val = _unescape_cef(val)
        pairs[key] = val
    return pairs


def _parse_cef_extension(ext: str) -> dict[str, str]:
    result: dict[str, str] = {}
    matches = list(_KV_START_RE.finditer(ext))
    for idx, m in enumerate(matches):
        key = m.group(1)
        start = m.end()
        end = matches[idx + 1].start() if idx + 1 < len(matches) else len(ext)
        raw_val = ext[start:end].strip()
        result[key] = _unescape_cef(raw_val)
    return result


# ---------------------------------------------------------------------------
# Structured-data / prefix helpers
# ---------------------------------------------------------------------------
_PRI_RE = re.compile(r"^<(\d{1,3})>")
_RFC3164_HEAD_RE = re.compile(
    r"^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})\s+(\S+)\s*$"
)
_RFC5424_HEAD_RE = re.compile(
    r"^(\d{1,2}) (\S+) (\S+) (\S+) (\S+) (\S+)\s*$"
)


def _apply_pri(out: dict[str, Any], pri: int) -> None:
    if not 0 <= pri <= 191:
        raise ValueError(f"PRI 超出范围: {pri}")
    facility = pri // 8
    severity = pri % 8
    out["facility"] = facility
    out["severity_raw"] = str(severity)
    out["severity_kind"] = "syslog"
    fields = out.setdefault("fields", {})
    fields.setdefault("syslog_severity", _SYSLOG_SEVERITY_NAMES[severity])
    fields.setdefault("syslog_facility_code", facility)


def _parse_syslog_prefix(prefix: str, now: datetime) -> dict[str, Any]:
    """Parse the syslog header that precedes an embedded CEF/LEEF payload."""
    info: dict[str, Any] = {"fields": {}, "event_time": None}
    p = prefix.strip()
    if not p:
        return info
    m = _PRI_RE.match(p)
    if m:
        pri = int(m.group(1))
        if pri <= 191:
            _apply_pri(info, pri)
        p = p[m.end():].strip()
    if not p:
        return info
    m = _RFC5424_HEAD_RE.match(p)
    if m:
        version = int(m.group(1))
        # A version of 1 and an RFC3339-ish timestamp or '-' at the second token
        ts_raw = m.group(2)
        if 1 <= version <= 9 and ("-" == ts_raw or coerce_time(ts_raw, now) is not None):
            ts = None if ts_raw == "-" else coerce_time(ts_raw, now)
            info["event_time"] = ts
            host = m.group(3)
            info["host"] = None if host == "-" else host
            app = m.group(4)
            if app != "-":
                info["device"] = app
            return info
    m = _RFC3164_HEAD_RE.match(p)
    if m:
        info["event_time"] = _month_time(m.group(1), m.group(2), m.group(3), m.group(4), m.group(5), now)
        info["host"] = m.group(6)
        return info
    tokens = p.split()
    if len(tokens) == 1:
        info["host"] = tokens[0]
    return info


def _looks_like_syslog_prefix(prefix: str) -> bool:
    p = prefix.strip()
    if not p:
        return True
    m = _PRI_RE.match(p)
    if m:
        if int(m.group(1)) > 191:
            return False
        p = p[m.end():].strip()
    if not p:
        return True
    if _RFC3164_HEAD_RE.match(p):
        return True
    if _RFC5424_HEAD_RE.match(p):
        return True
    return False


def _parse_structured_data(sd: str, fields: dict[str, Any]) -> dict[str, str]:
    params: dict[str, str] = {}
    i = 0
    n = len(sd)
    while i < n:
        while i < n and sd[i] == " ":
            i += 1
        if i >= n:
            break
        if sd[i] != "[":
            raise ValueError("RFC5424 结构化数据格式错误")
        j = i + 1
        in_quotes = False
        while j < n:
            c = sd[j]
            if c == "\\" and j + 1 < n:
                j += 2
                continue
            if c == '"':
                in_quotes = not in_quotes
            elif c == "]" and not in_quotes:
                break
            j += 1
        if j >= n:
            raise ValueError("RFC5424 结构化数据缺少 ']'")
        block = sd[i + 1:j]
        if not block.strip():
            raise ValueError("RFC5424 SD-ID 为空")
        sd_id, _, rest = block.strip().partition(" ")
        if not re.fullmatch(r"[A-Za-z0-9_.\-@]+", sd_id):
            raise ValueError(f"RFC5424 SD-ID 非法: {sd_id[:32]}")
        block_params: dict[str, str] = {}
        for m in re.finditer(r'([A-Za-z0-9_.\-@]+)="((?:[^"\\]|\\.)*)"', rest):
            value = _unescape_cef(m.group(2))
            block_params[m.group(1)] = value
            params[m.group(1)] = value
        existing = fields.get(sd_id)
        if isinstance(existing, dict):
            existing.update(block_params)
        else:
            fields[sd_id] = block_params
        i = j + 1
    return params


# ---------------------------------------------------------------------------
# Alias extraction
# ---------------------------------------------------------------------------
def _extract_from_fields(
    out: dict[str, Any],
    fields: dict[str, Any],
    *,
    severity_kind: str = "generic",
    now: datetime | None = None,
) -> None:
    """Fill normalized top-level fields from arbitrary flat key/value pairs.

    First non-empty value wins; existing values set by the format header are kept.
    """
    for key, value in fields.items():
        if value is None:
            continue
        target = _ALIAS_TARGETS.get(str(key).strip().lower())
        if target is None:
            continue
        if target == "event_time":
            if out.get("event_time") is None:
                t = coerce_time(value, now)
                if t is not None:
                    out["event_time"] = t
            continue
        if target == "severity_raw":
            if out.get("severity_raw") in (None, "") and not isinstance(value, bool):
                if isinstance(value, (dict, list, tuple)):
                    continue
                sval = str(value).strip()
                if sval:
                    out["severity_raw"] = value
                    out["severity_kind"] = severity_kind
            continue
        if target in ("src_ip", "dst_ip"):
            if not out.get(target) and not isinstance(value, (dict, list, tuple, bool)):
                sval = str(value).strip()
                if sval:
                    out[target] = sval
            continue
        if target in ("src_port", "dst_port"):
            if not out.get(target):
                p = _to_port(value)
                if p is not None:
                    out[target] = p
            continue
        if not out.get(target):
            if isinstance(value, (dict, list, tuple, set)):
                continue
            txt = _text(value, 4096)
            if txt:
                out[target] = txt


def _flatten(obj: dict[str, Any], prefix: str = "", depth: int = 0, out: dict[str, Any] | None = None) -> dict[str, Any]:
    if out is None:
        out = {}
    for k, v in obj.items():
        if len(out) >= MAX_FIELDS:
            break
        key = f"{prefix}.{k}" if prefix else str(k)
        if isinstance(v, dict) and depth < 3 and v:
            _flatten(v, key, depth + 1, out)
        else:
            out[key] = v
    return out


# ---------------------------------------------------------------------------
# Format parsers (fill a raw "out" dict)
# ---------------------------------------------------------------------------
def _parse_json_obj(out: dict[str, Any], data: Any, now: datetime) -> None:
    if not isinstance(data, dict):
        raise ValueError("JSON 日志必须为对象")
    flat = _flatten(data)
    fields = out.setdefault("fields", {})
    fields.update(flat)
    _extract_from_fields(out, flat, severity_kind="generic", now=now)


def _parse_json_text(text: str, out: dict[str, Any], now: datetime) -> None:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"JSON 解析失败: {exc.msg} (line {exc.lineno} col {exc.colno})") from None
    _parse_json_obj(out, data, now)


def _parse_cef_text(text: str, out: dict[str, Any], now: datetime) -> None:
    idx = text.find("CEF:")
    if idx < 0:
        raise ValueError("缺少 CEF 头（CEF:）")
    prefix = text[:idx]
    if prefix.strip():
        pinfo = _parse_syslog_prefix(prefix, now)
        for k, v in pinfo.items():
            if k == "fields":
                out.setdefault("fields", {}).update(v)
            elif v is not None and out.get(k) is None:
                out[k] = v
    body = text[idx + 4:]
    if not body:
        raise ValueError("CEF 消息体为空")
    parts, ext_text = _split_pipes(body, 7)
    if len(parts) < 7:
        raise ValueError("CEF 头部字段不足（需要 7 个 | 分隔字段）")
    version, vendor, product, device_version, class_id, name, sev = [p.strip() for p in parts]
    if not vendor and not product and not class_id:
        raise ValueError("CEF 头部字段全部为空")
    out["vendor"] = out.get("vendor") or vendor or None
    out["product"] = out.get("product") or product or None
    if not out.get("device"):
        out["device"] = product or vendor or None
    fields = out.setdefault("fields", {})
    fields["cef_version"] = version
    fields["device_version"] = device_version
    fields["device_event_class_id"] = class_id
    ext = _parse_cef_extension(ext_text) if ext_text.strip() else {}
    fields.update(ext)
    if sev:
        out["severity_raw"] = sev
        out["severity_kind"] = "cef"
    _extract_from_fields(out, ext, severity_kind="cef", now=now)
    if not out.get("action") and name:
        out["action"] = name
    if not out.get("message"):
        out["message"] = name or ext_text.strip() or None


def _parse_leef_text(text: str, out: dict[str, Any], now: datetime) -> None:
    idx = text.find("LEEF:")
    if idx < 0:
        raise ValueError("缺少 LEEF 头（LEEF:）")
    prefix = text[:idx]
    if prefix.strip():
        pinfo = _parse_syslog_prefix(prefix, now)
        for k, v in pinfo.items():
            if k == "fields":
                out.setdefault("fields", {}).update(v)
            elif v is not None and out.get(k) is None:
                out[k] = v
    body = text[idx + 5:]
    if not body.strip():
        raise ValueError("LEEF 消息体为空")
    parts, rest = _split_pipes(body, 5)
    version, vendor, product, product_version, event_id = [p.strip() for p in parts]
    if not vendor and not product and not event_id:
        raise ValueError("LEEF 头部字段全部为空")
    out["vendor"] = out.get("vendor") or vendor or None
    out["product"] = out.get("product") or product or None
    if not out.get("device"):
        out["device"] = product or vendor or None
    fields = out.setdefault("fields", {})
    fields["leef_version"] = version
    fields["product_version"] = product_version
    fields["event_id"] = event_id
    attrs: dict[str, str] = {}
    if rest.strip():
        if version.startswith("2"):
            delim = "|"
            body_attrs = rest
            if body_attrs and body_attrs[0] in ("^", "\t", ",", "|"):
                delim = body_attrs[0]
                body_attrs = body_attrs[1:]
                if body_attrs.startswith("|"):
                    body_attrs = body_attrs[1:]
            elif body_attrs.lower().startswith("0x09"):
                delim = "\t"
                body_attrs = body_attrs[4:]
                if body_attrs.startswith("|"):
                    body_attrs = body_attrs[1:]
            if delim == " ":
                attrs = _parse_kv(body_attrs)
            else:
                for chunk in body_attrs.replace("\r\n", "\n").split(delim):
                    chunk = chunk.strip()
                    if not chunk or "=" not in chunk:
                        continue
                    k, _, v = chunk.partition("=")
                    attrs[k.strip()] = _unescape_cef(v.strip())
        elif "\t" in rest:
            for chunk in rest.split("\t"):
                chunk = chunk.strip()
                if not chunk or "=" not in chunk:
                    continue
                k, _, v = chunk.partition("=")
                attrs[k.strip()] = _unescape_cef(v.strip())
        else:
            attrs = _parse_kv(rest)
    if not attrs and rest.strip():
        attrs = _parse_kv(rest)
    fields.update(attrs)
    _extract_from_fields(out, attrs, severity_kind="leef", now=now)
    if not out.get("action") and event_id:
        out["action"] = event_id
    if not out.get("message"):
        out["message"] = event_id or None


def _parse_kv_text(text: str, out: dict[str, Any], now: datetime) -> None:
    pairs = _parse_kv(text)
    if not pairs:
        raise ValueError("未识别到 key=value 字段")
    fields = out.setdefault("fields", {})
    fields.update(pairs)
    _extract_from_fields(out, pairs, severity_kind="generic", now=now)
    if not out.get("message"):
        out["message"] = text.strip()


def _parse_rfc3164(text: str, out: dict[str, Any], now: datetime) -> None:
    m = re.match(
        r"^(?:<(\d{1,3})>)?([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})\s+(\S+)\s+(.*)$",
        text,
        re.S,
    )
    if not m:
        raise ValueError("不符合 RFC3164 格式")
    pri, mon, day, hh, mm, ss, host, rest = m.groups()
    if pri is not None:
        _apply_pri(out, int(pri))
    out["host"] = host
    out["event_time"] = _month_time(mon, day, hh, mm, ss, now)
    fields = out.setdefault("fields", {})
    fields.setdefault("syslog_format", "rfc3164")
    m2 = re.match(r"^([^\s:\[\]]+)(?:\[(\d+)\])?:\s?(.*)$", rest, re.S)
    if m2:
        tag, pid, msg = m2.groups()
        out["device"] = tag
        fields.setdefault("program", tag)
        if pid:
            fields.setdefault("pid", pid)
        out["message"] = msg
        content = msg
    else:
        out["message"] = rest
        content = rest
    _apply_embedded(out, content, now)


def _split_rfc5424_sd(tail: str | None) -> tuple[str, str | None]:
    """Split the part after MSGID into (STRUCTURED-DATA, MSG).

    STRUCTURED-DATA may hold one or more "[id param=\"value\" ...]" elements
    and therefore contain spaces; it cannot be captured as a single \S+ token.
    """
    if tail is None:
        return "-", None
    if tail.startswith("-"):
        if len(tail) == 1:
            return "-", None
        if tail[1] == " ":
            msg = tail[2:]
            return "-", (msg if msg != "" else None)
        return "-", tail
    if tail.startswith("["):
        i = 0
        n = len(tail)
        while i < n and tail[i] == "[":
            j = i + 1
            in_quotes = False
            while j < n:
                c = tail[j]
                if c == "\\" and j + 1 < n:
                    j += 2
                    continue
                if c == '"':
                    in_quotes = not in_quotes
                elif c == "]" and not in_quotes:
                    break
                j += 1
            if j >= n:
                raise ValueError("RFC5424 结构化数据缺少 ']'")
            i = j + 1
        sd = tail[:i]
        if i >= n:
            return sd, None
        if tail[i] != " ":
            raise ValueError("RFC5424 结构化数据格式错误")
        msg = tail[i + 1:]
        return sd, (msg if msg != "" else None)
    parts = tail.split(" ", 1)
    return parts[0], (parts[1] if len(parts) > 1 else None)


def _parse_rfc5424(text: str, out: dict[str, Any], now: datetime) -> None:
    m = re.match(
        r"^<(\d{1,3})>(\d{1,2}) (\S+) (\S+) (\S+) (\S+) (\S+)(?: (.*))?$",
        text,
        re.S,
    )
    if not m:
        raise ValueError("不符合 RFC5424 格式")
    pri_s, ver_s, ts_s, host_s, app_s, procid_s, msgid_s, tail = m.groups()
    sd_s, msg = _split_rfc5424_sd(tail)
    pri = int(pri_s)
    version = int(ver_s)
    if not 1 <= version <= 99:
        raise ValueError(f"RFC5424 版本非法: {version}")
    _apply_pri(out, pri)
    if ts_s != "-":
        ts = coerce_time(ts_s, now)
        if ts is None:
            raise ValueError(f"RFC5424 时间戳非法: {ts_s[:64]}")
        out["event_time"] = ts
    if host_s != "-":
        out["host"] = host_s
    fields = out.setdefault("fields", {})
    fields["syslog_version"] = version
    if app_s != "-":
        out["device"] = app_s
        fields.setdefault("app_name", app_s)
    if procid_s != "-":
        fields.setdefault("procid", procid_s)
    if msgid_s != "-":
        fields.setdefault("msgid", msgid_s)
    fields.setdefault("syslog_format", "rfc5424")
    if sd_s and sd_s != "-":
        params = _parse_structured_data(sd_s, fields)
        _extract_from_fields(out, params, severity_kind="generic", now=now)
    if msg is not None:
        msg = msg.lstrip("\ufeff")
        out["message"] = msg
        _apply_embedded(out, msg, now)


def _parse_embedded(text: str, sub: dict[str, Any], now: datetime) -> bool:
    """Parse an embedded CEF/LEEF/JSON/kv payload; returns True when recognised."""
    c = text.strip()
    if not c:
        return False
    if c.startswith("{"):
        try:
            data = json.loads(c)
        except (json.JSONDecodeError, ValueError):
            data = None
        if isinstance(data, dict):
            _parse_json_obj(sub, data, now)
            return True
    idx = c.find("CEF:")
    if 0 <= idx <= 200 and _looks_like_syslog_prefix(c[:idx]):
        _parse_cef_text(c[idx:], sub, now)
        return True
    idx = c.find("LEEF:")
    if 0 <= idx <= 200 and _looks_like_syslog_prefix(c[:idx]):
        _parse_leef_text(c[idx:], sub, now)
        return True
    pairs = _parse_kv(c)
    if pairs:
        fields = sub.setdefault("fields", {})
        fields.update(pairs)
        _extract_from_fields(sub, pairs, severity_kind="generic", now=now)
        if not sub.get("message"):
            sub["message"] = c
        return True
    return False


def _apply_embedded(out: dict[str, Any], content: str, now: datetime) -> None:
    c = (content or "").strip()
    if not c:
        return
    sub: dict[str, Any] = {"fields": {}, "event_time": None}
    try:
        recognised = _parse_embedded(c, sub, now)
    except ValueError:
        # A malformed embedded payload must not fail the outer syslog record;
        # keep the structured part untouched and record the reason in fields.
        out.setdefault("fields", {})["embedded_parse_error"] = "embedded payload could not be parsed"
        return
    if not recognised:
        return
    if not out.get("event_time") and sub.get("event_time") is not None:
        out["event_time"] = sub["event_time"]
    for key in ("src_ip", "dst_ip", "src_port", "dst_port", "user_name", "action", "log_type",
                "severity_raw", "severity_kind", "message", "vendor", "product"):
        val = sub.get(key)
        if val not in (None, ""):
            if key in ("severity_raw", "severity_kind"):
                # Embedded CEF/LEEF severity is more specific than the transport PRI.
                if sub.get("severity_raw") not in (None, ""):
                    out["severity_raw"] = sub["severity_raw"]
                    out["severity_kind"] = sub.get("severity_kind", "generic")
            elif key in ("vendor", "product"):
                if not out.get(key):
                    out[key] = val
            else:
                out[key] = val
    if not out.get("device") and sub.get("device"):
        out["device"] = sub["device"]
    out.setdefault("fields", {}).update(sub.get("fields") or {})


# ---------------------------------------------------------------------------
# Log type inference
# ---------------------------------------------------------------------------
_LOG_TYPE_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("firewall", re.compile(
        r"\b(fortigate|fortios|fortiweb|paloalto|pan-os|asa|checkpoint|srx|iptables|ufw|firewall|"
        r"security gateway|securitygateway|waf|pfSense|netscreen|hillstone|topsec|sangfor|qfabric)\b|"
        r"security gateway|下一代防火墙|防火墙", re.I)),
    ("ids", re.compile(r"\b(suricata|snort|intrusion|ids|ips|zeek|bro)\b|入侵检测|入侵防御", re.I)),
    ("web", re.compile(r"\b(nginx|apache|httpd|iis|haproxy|squid|tomcat|web server|access log|mod_security)\b", re.I)),
    ("database", re.compile(r"\b(mysql|postgres|postgresql|oracle|mssql|sqlserver|redis|mongodb|database|mariadb)\b", re.I)),
    ("auth", re.compile(
        r"\b(sshd?|sudo|su|pam|login|logon|authentication|authorized|winlogon|kerberos|authpriv|"
        r"failed password|accepted password|invalid user|session opened|session closed)\b|登录|认证", re.I)),
    ("system", re.compile(
        r"\b(kernel|systemd|cron|crond|ntpd|chronyd|auditd|system|syslog|rsyslog|dhcpd?|dnsmasq|"
        r"NetworkManager|avahi)\b|系统", re.I)),
)


def infer_log_type(parts: list[str]) -> str | None:
    haystack = " ".join(p for p in parts if p)
    if not haystack:
        return None
    for log_type, pattern in _LOG_TYPE_RULES:
        if pattern.search(haystack):
            return log_type
    return None


# ---------------------------------------------------------------------------
# Format detection and public API
# ---------------------------------------------------------------------------
def detect_format(text: str) -> str:
    s = text.strip()
    if not s:
        raise ValueError("空日志")
    if s.startswith("{"):
        try:
            json.loads(s)
            return "json"
        except (json.JSONDecodeError, ValueError):
            pass
    idx = s.find("CEF:")
    if 0 <= idx <= 200 and _looks_like_syslog_prefix(s[:idx]):
        return "cef"
    idx = s.find("LEEF:")
    if 0 <= idx <= 200 and _looks_like_syslog_prefix(s[:idx]):
        return "leef"
    if _PRI_RE.match(s):
        if re.match(r"^<\d{1,3}>\d{1,2} \S+ \S+ \S+ \S+ \S+ \S+", s):
            return "rfc5424"
        if re.match(r"^<\d{1,3}>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\S+", s):
            return "rfc3164"
    if re.match(r"^[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\S+", s):
        return "rfc3164"
    if s.startswith("{") or s.startswith("["):
        return "json"
    if _parse_kv(s):
        return "kv"
    raise ValueError("无法识别的日志格式")


def _finalize(text: str, fmt: str, out: dict[str, Any], received_at: datetime, now: datetime) -> ParseResult:
    res = ParseResult(format=fmt)
    fields = out.get("fields") or {}
    res.fields = {str(k)[:128]: _json_safe(v) for k, v in list(fields.items())[:MAX_FIELDS]}

    et = out.get("event_time")
    if isinstance(et, datetime):
        res.event_time = ensure_utc(et)
    elif et is not None:
        res.event_time = coerce_time(et, now)
    if res.event_time is None:
        res.event_time = received_at

    res.host = _text(out.get("host"), 255)
    res.device = _text(out.get("device"), 128)
    res.vendor = _text(out.get("vendor"), 128)
    res.product = _text(out.get("product"), 128)
    res.facility = facility_name(out.get("facility"))

    sev_raw = out.get("severity_raw")
    if sev_raw is not None and str(sev_raw).strip() != "":
        res.severity = normalize_severity(sev_raw, out.get("severity_kind", "generic"))
        res.level_raw = _text(sev_raw, 32)
    else:
        res.severity = "info"
        res.level_raw = None

    raw_src = out.get("src_ip")
    if raw_src:
        cleaned = clean_ip(raw_src)
        if cleaned:
            res.src_ip = cleaned
        else:
            res.fields.setdefault("src_ip_raw", str(raw_src)[:128])
    raw_dst = out.get("dst_ip")
    if raw_dst:
        cleaned = clean_ip(raw_dst)
        if cleaned:
            res.dst_ip = cleaned
        else:
            res.fields.setdefault("dst_ip_raw", str(raw_dst)[:128])
    res.src_port = _to_port(out.get("src_port"))
    res.dst_port = _to_port(out.get("dst_port"))
    res.user_name = _text(out.get("user_name"), 128)
    res.action = _text(out.get("action"), 128)
    res.log_type = _text(out.get("log_type"), 32)
    res.message = out.get("message") if out.get("message") is not None else text
    if res.message == "":
        res.message = text

    if not res.log_type:
        res.log_type = infer_log_type([
            res.device or "", res.vendor or "", res.product or "", res.action or "",
            res.user_name or "", res.message or "", text,
        ])
    return res


def _failed(text: str, fmt: str | None, error: str, received_at: datetime) -> ParseResult:
    return ParseResult(
        parse_status="failed",
        parse_error=(error or "解析失败")[:MAX_PARSE_ERROR],
        format=fmt,
        event_time=received_at,
        severity="unknown",
        level_raw=None,
        message=text,
        fields={},
    )


def parse_log(
    raw: Any,
    fmt: str = "auto",
    received_at: datetime | None = None,
    now: datetime | None = None,
) -> ParseResult:
    """Parse one raw log record. Never raises: failures become parse_status="failed"."""
    now_dt = ensure_utc(now) or utcnow()
    recv = ensure_utc(received_at) or now_dt
    text = "" if raw is None else str(raw)
    text = text.lstrip("\ufeff").strip()
    actual: str | None = None
    try:
        if not text:
            raise ValueError("空日志")
        if fmt not in VALID_FORMATS:
            raise ValueError(f"不支持的日志格式: {fmt}")
        actual = fmt if fmt != "auto" else detect_format(text)
        out: dict[str, Any] = {"fields": {}, "event_time": None}
        if actual == "json":
            _parse_json_text(text, out, now_dt)
        elif actual == "cef":
            _parse_cef_text(text, out, now_dt)
        elif actual == "leef":
            _parse_leef_text(text, out, now_dt)
        elif actual == "rfc5424":
            _parse_rfc5424(text, out, now_dt)
        elif actual == "rfc3164":
            _parse_rfc3164(text, out, now_dt)
        elif actual == "kv":
            _parse_kv_text(text, out, now_dt)
        else:  # pragma: no cover - guarded above
            raise ValueError(f"不支持的日志格式: {actual}")
        res = _finalize(text, actual, out, recv, now_dt)
        res.parse_status = "parsed"
        res.parse_error = None
        return res
    except Exception as exc:  # noqa: BLE001 - malformed input must never crash ingestion
        err = str(exc) or exc.__class__.__name__
        return _failed(text, actual or (fmt if fmt != "auto" else None), err, recv)


# ---------------------------------------------------------------------------
# Demo log generation (used by demo sources; purely static sample text)
# ---------------------------------------------------------------------------
def _demo_templates() -> list[str]:
    return [
        '<34>1 2026-01-15T08:00:01.123Z fw-edge-01 sshd 2311 ID47 - Failed password for invalid user admin from 203.0.113.45 port 51234 ssh2 src=203.0.113.45 dst=10.0.10.5 spt=51234 dpt=22 proto=tcp',
        "<134>1 2026-01-15T08:00:02Z web-nginx-01 nginx 9001 - - - 203.0.113.77 - - [15/Jan/2026:08:00:02 +0000] \"GET /admin/login HTTP/1.1\" 404 153 \"-\" \"curl/8.5\" src=203.0.113.77 dst=10.0.20.8 dpt=443",
        "<38>Jan 15 08:00:03 core-sw-01 kernel: [UFW BLOCK] IN=eth0 OUT= SRC=198.51.100.23 DST=10.0.30.10 PROTO=TCP SPT=44444 DPT=3389",
        "CEF:0|Security|IDS|1.2.0|1001|ET SCAN Potential SSH Scan|8|src=203.0.113.45 dst=10.0.10.5 spt=51235 dpt=22 proto=TCP act=blocked suser=root msg=Potential SSH brute force from 203.0.113.45 rt=1768464004000 deviceEventClassId=1001",
        "LEEF:2.0|Palo Alto Networks|PAN-OS|10.2|TRAFFIC|^|src=198.51.100.66^dst=10.0.40.12^srcPort=40001^dstPort=443^usrName=alice^cat=traffic^sev=High^action=blocked^msg=Threat prevented",
        '{"@timestamp":"2026-01-15T08:00:05.500Z","event":{"action":"login_failed","category":"authentication","type":"failure"},"user":{"name":"bob"},"source":{"ip":"203.0.113.90","port":52000},"destination":{"ip":"10.0.20.8","port":22},"host":{"name":"dc-01"},"severity":"high","message":"Failed login for bob from 203.0.113.90"}',
        'time=2026-01-15T08:00:06Z level=warning host=app-01 src_ip=10.0.50.21 dst_ip=203.0.113.5 dst_port=443 action=deny user=charlie msg="TLS handshake rejected by policy" vendor=Acme product=WAF',
        '{"timestamp":"2026-01-15T08:00:07Z","host":"db-01","user_name":"svc_backup","src_ip":"10.0.60.9","dst_ip":"10.0.60.5","action":"login","log_type":"database","severity":"info","message":"mysql: backup user logged in"}',
    ]


def generate_demo_logs(n: int = 8, fmt: str = "auto", now: datetime | None = None) -> list[str]:
    """Return n static demo log records (rotating formats when fmt="auto")."""
    templates = _demo_templates()
    n = max(1, min(int(n), 200))
    base = ensure_utc(now) or utcnow()
    by_fmt: list[str] = []
    if fmt and fmt != "auto":
        wanted = {"rfc5424": 0, "rfc3164": 2, "cef": 3, "leef": 4, "json": 5, "kv": 6}.get(fmt)
        if wanted is None:
            wanted = 0
        by_fmt = [templates[wanted]]
    out: list[str] = []
    for i in range(n):
        if by_fmt:
            out.append(by_fmt[0])
        else:
            out.append(templates[i % len(templates)])
    return out
