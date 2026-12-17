"""IDS signature matching engine.

Builds a normalized multi-field scan context from flow / DNS / TLS records and
runs enabled IDS rules against it.  Pattern matching is purely static: no
payload is ever executed.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Iterable, Optional
from urllib.parse import urlsplit

from app.domains.incidents.mitre import complete_mitre

MAX_EVIDENCE_VALUE = 500
GENERIC_TEXT_LIMIT = 4096

_PROTO_PREFIXES = {
    "http": ("http.",),
    "dns": ("dns.",),
    "tls": ("tls.",),
    "generic": ("generic.",),
    "any": ("generic.", "dns.", "tls."),
}


def _s(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, (bytes, bytearray)):
        try:
            return bytes(value).decode("utf-8", "replace")
        except Exception:  # noqa: BLE001
            return ""
    if isinstance(value, (dict, list)):
        try:
            return json.dumps(value, ensure_ascii=False, default=str)
        except Exception:  # noqa: BLE001
            return str(value)
    return str(value)


def _as_int(value: Any) -> Optional[int]:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    try:
        return int(str(value).strip())
    except Exception:  # noqa: BLE001
        return None


def _get(obj: Any, key: str, default: Any = None) -> Any:
    if obj is None:
        return default
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


@dataclass
class Part:
    field: str
    side: str  # request | response | both
    text: str


@dataclass
class ScanContext:
    parts: list[Part] = field(default_factory=list)
    scope: dict = field(default_factory=dict)
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    protocol: Optional[str] = None
    app_protocol: Optional[str] = None
    flow_id: Optional[int] = None
    dns_record_id: Optional[int] = None
    tls_session_id: Optional[int] = None
    pcap_file_id: Optional[int] = None
    probe_id: Optional[str] = None
    asset_id: Optional[int] = None
    flow_direction: Optional[str] = None
    flow: Any = None


@dataclass
class RuleMatch:
    rule: Any
    field: str
    side: str
    matched_value: str


def _new_scope() -> dict:
    return {
        "app_protocol": set(),
        "methods": set(),
        "path": "",
        "host": "",
        "status_codes": set(),
        "content_types": set(),
        "user_agents": [],
        "headers": {},
        "dst_ports": set(),
        "src_ports": set(),
        "dns_qtypes": set(),
        "file_types": set(),
        "flow_direction": None,
    }


def _headers_pairs(raw: Any) -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    if isinstance(raw, dict):
        for k, v in raw.items():
            if isinstance(v, (list, tuple)):
                for vv in v:
                    pairs.append((str(k), _s(vv)))
            else:
                pairs.append((str(k), _s(v)))
    elif isinstance(raw, (list, tuple)):
        for item in raw:
            if isinstance(item, (list, tuple)) and len(item) >= 2:
                pairs.append((str(item[0]), _s(item[1])))
            elif isinstance(item, dict):
                name = item.get("name") or item.get("key") or item.get("header")
                val = item.get("value") if "value" in item else item.get("val", "")
                if name:
                    pairs.append((str(name), _s(val)))
            elif isinstance(item, str) and ":" in item:
                n, v = item.split(":", 1)
                pairs.append((n.strip(), v.strip()))
    return [(n.strip(), v) for n, v in pairs if n.strip()]


def _http_sides(http: Any) -> dict:
    if isinstance(http, str):
        try:
            http = json.loads(http)
        except Exception:  # noqa: BLE001
            http = {}
    if not isinstance(http, dict):
        http = {}
    req = http.get("request") if isinstance(http.get("request"), dict) else {}
    resp = http.get("response") if isinstance(http.get("response"), dict) else {}

    def pick(d: dict, *names: str) -> Any:
        for n in names:
            if n in d and d[n] not in (None, ""):
                return d[n]
        return None

    method = pick(req, "method", "verb") or pick(http, "method", "request_method", "verb")
    uri = pick(req, "uri", "url", "full_url") or pick(http, "uri", "url", "request_uri")
    path = pick(req, "path") or pick(http, "path")
    query = pick(req, "query", "query_string", "args") or pick(http, "query", "query_string")
    if isinstance(query, dict):
        try:
            from urllib.parse import urlencode
            query = urlencode(query, doseq=True)
        except Exception:  # noqa: BLE001
            query = _s(query)
    if not path and uri:
        u = _s(uri)
        if "://" in u:
            try:
                sp = urlsplit(u)
                path = sp.path
                if not query:
                    query = sp.query
            except Exception:  # noqa: BLE001
                path = u
        else:
            path = u.split("?", 1)[0]
            if "?" in u and not query:
                query = u.split("?", 1)[1]
    host = pick(req, "host") or pick(http, "host", "hostname", "authority")
    req_headers = req.get("headers") if "headers" in req else (http.get("request_headers") or http.get("headers"))
    req_body = pick(req, "body", "payload", "content") or pick(http, "request_body", "body", "payload")
    req_ua = pick(req, "user_agent", "user-agent") or pick(http, "user_agent", "user-agent")
    resp_status = pick(resp, "status_code", "status", "code", "response_code") or pick(http, "status_code", "status", "response_code")
    resp_headers = resp.get("headers") if "headers" in resp else (http.get("response_headers") or http.get("headers_response"))
    resp_body = pick(resp, "body", "payload", "content") or pick(http, "response_body")
    resp_ct = pick(resp, "content_type") or pick(http, "content_type", "response_content_type")
    return {
        "method": _s(method).upper() if method else "",
        "uri": _s(uri),
        "path": _s(path),
        "query": _s(query),
        "host": _s(host),
        "req_headers": _headers_pairs(req_headers),
        "req_body": _s(req_body),
        "req_ua": _s(req_ua),
        "resp_status": resp_status,
        "resp_headers": _headers_pairs(resp_headers),
        "resp_body": _s(resp_body),
        "resp_ct": _s(resp_ct),
    }


def _add_http_parts(ctx: ScanContext, http: Any) -> None:
    sides = _http_sides(http)
    scope = ctx.scope
    has_any = False
    side_headers: dict[str, list[tuple[str, str]]] = {"request": list(sides["req_headers"]), "response": list(sides["resp_headers"])}
    if sides["method"]:
        has_any = True
        ctx.parts.append(Part("http.method", "request", sides["method"]))
        scope["methods"].add(sides["method"].upper())
    if sides["uri"]:
        has_any = True
        ctx.parts.append(Part("http.uri", "request", sides["uri"]))
    if sides["path"]:
        has_any = True
        ctx.parts.append(Part("http.path", "request", sides["path"]))
        if not scope["path"]:
            scope["path"] = sides["path"]
    if sides["query"]:
        has_any = True
        ctx.parts.append(Part("http.query", "request", sides["query"]))
        full = (sides["path"] or "/") + "?" + sides["query"]
        ctx.parts.append(Part("http.uri", "request", full))
    if sides["host"]:
        has_any = True
        ctx.parts.append(Part("http.host", "request", sides["host"]))
        if not scope["host"]:
            scope["host"] = sides["host"]
    ua = sides["req_ua"]
    for name, val in side_headers["request"]:
        if name.lower() == "user-agent" and not ua:
            ua = val
        if name.lower() == "host" and not sides["host"]:
            ctx.parts.append(Part("http.host", "request", val))
            if not scope["host"]:
                scope["host"] = val
    for side, pairs in side_headers.items():
        if not pairs:
            continue
        has_any = True
        combined = "\n".join(n + ": " + v for n, v in pairs)
        ctx.parts.append(Part("http.headers" if side == "request" else "http.response.headers", side, combined))
        for n, v in pairs:
            low = n.lower()
            ctx.parts.append(Part("http.header." + low if side == "request" else "http.response.header." + low, side, v))
            if v:
                prev = scope["headers"].get(low)
                scope["headers"][low] = (prev + "; " + v) if prev else v
    if ua:
        has_any = True
        ctx.parts.append(Part("http.user_agent", "request", ua))
        scope["user_agents"].append(ua)
    if sides["req_body"]:
        has_any = True
        ctx.parts.append(Part("http.body", "request", sides["req_body"]))
    if sides["resp_status"] is not None and sides["resp_status"] != "":
        has_any = True
        status_txt = _s(sides["resp_status"])
        ctx.parts.append(Part("http.status_code", "response", status_txt))
        code = _as_int(status_txt.split(" ", 1)[0]) if status_txt else None
        if code is not None:
            scope["status_codes"].add(code)
    if sides["resp_ct"]:
        has_any = True
        ctx.parts.append(Part("http.content_type", "response", sides["resp_ct"]))
        for c in sides["resp_ct"].split(";"):
            if c.strip():
                scope["content_types"].add(c.strip().lower())
    if sides["resp_body"]:
        has_any = True
        ctx.parts.append(Part("http.body", "response", sides["resp_body"]))
    for n, v in side_headers["response"] + side_headers["request"]:
        if n.lower() == "content-type" and v:
            for c in v.split(";"):
                if c.strip():
                    scope["content_types"].add(c.strip().lower())
    if has_any:
        scope["app_protocol"].add("http")


def _flatten_answers(ans: Any) -> list[str]:
    out: list[str] = []
    if ans is None:
        return out
    if isinstance(ans, str):
        for part in ans.replace(",", " ").split():
            if part.strip():
                out.append(part.strip())
        return out
    if isinstance(ans, dict):
        for k, v in ans.items():
            if isinstance(v, (list, tuple)):
                for vv in v:
                    out.append(_s(vv))
            else:
                s = _s(v)
                if s:
                    out.append(s)
        return out
    if isinstance(ans, (list, tuple)):
        for item in ans:
            if isinstance(item, dict):
                val = item.get("data") or item.get("value") or item.get("ip") or item.get("address") or item.get("cname") or item.get("name")
                if val is not None:
                    out.append(_s(val))
            elif item is not None:
                out.append(_s(item))
    return [x for x in out if x]


def _add_dns_parts(ctx: ScanContext, records: Iterable[Any]) -> None:
    scope = ctx.scope
    names: list[str] = []
    for r in records:
        if r is None:
            continue
        qn = _s(_get(r, "query_name")).strip().lower().rstrip(".")
        if qn:
            names.append(qn)
            ctx.parts.append(Part("dns.query_name", "both", qn))
        qt = _s(_get(r, "query_type")).strip().upper()
        if qt:
            scope["dns_qtypes"].add(qt)
            ctx.parts.append(Part("dns.query_type", "both", qt))
        ans = _flatten_answers(_get(r, "answers"))
        if ans:
            ctx.parts.append(Part("dns.answers", "both", " ".join(ans)))
        qc = _s(_get(r, "query_class")).strip().upper()
        if qc:
            ctx.parts.append(Part("dns.query_class", "both", qc))
        if ctx.dns_record_id is None:
            rid = _as_int(_get(r, "id"))
            if rid is not None:
                ctx.dns_record_id = rid
        if ctx.flow_id is None:
            fid = _as_int(_get(r, "flow_id"))
            if fid is not None:
                ctx.flow_id = fid
        if not ctx.src_ip:
            ctx.src_ip = _s(_get(r, "src_ip")) or None
        if not ctx.dst_ip:
            ctx.dst_ip = _s(_get(r, "dst_ip")) or None
        if ctx.src_port is None:
            ctx.src_port = _as_int(_get(r, "src_port"))
        if ctx.dst_port is None:
            ctx.dst_port = _as_int(_get(r, "dst_port"))
        if ctx.probe_id is None and _get(r, "probe_id") is not None:
            ctx.probe_id = _s(_get(r, "probe_id"))
        for k in ("dst_port", "src_port"):
            v = _as_int(_get(r, k))
            if v is not None:
                scope[k + "s"].add(v)
    if names:
        ctx.parts.append(Part("dns.query_names", "both", "\n".join(names)))
        if not scope["host"]:
            scope["host"] = names[0]
    scope["app_protocol"].add("dns")


def _add_tls_parts(ctx: ScanContext, sessions: Iterable[Any]) -> None:
    scope = ctx.scope
    for t in sessions:
        if t is None:
            continue
        sni = _s(_get(t, "sni")).strip().lower().rstrip(".")
        if sni:
            ctx.parts.append(Part("tls.sni", "both", sni))
            ctx.parts.append(Part("tls.host", "both", sni))
        for fld in ("cert_subject", "cert_issuer", "ja3", "ja3s", "ja4", "ja4s", "cipher_suite", "tls_version"):
            val = _s(_get(t, fld))
            if val:
                ctx.parts.append(Part("tls." + fld, "both", val))
        alpn = _get(t, "alpn")
        if alpn:
            txt = " ".join(_s(a) for a in alpn) if isinstance(alpn, (list, tuple)) else _s(alpn)
            if txt.strip():
                ctx.parts.append(Part("tls.alpn", "both", txt))
        if ctx.tls_session_id is None:
            tid = _as_int(_get(t, "id"))
            if tid is not None:
                ctx.tls_session_id = tid
        if ctx.flow_id is None:
            fid = _as_int(_get(t, "flow_id"))
            if fid is not None:
                ctx.flow_id = fid
        if not ctx.src_ip:
            ctx.src_ip = _s(_get(t, "src_ip")) or None
        if not ctx.dst_ip:
            ctx.dst_ip = _s(_get(t, "dst_ip")) or None
        if ctx.src_port is None:
            ctx.src_port = _as_int(_get(t, "src_port"))
        if ctx.dst_port is None:
            ctx.dst_port = _as_int(_get(t, "dst_port"))
        if ctx.probe_id is None and _get(t, "probe_id") is not None:
            ctx.probe_id = _s(_get(t, "probe_id"))
        for k in ("dst_port", "src_port"):
            v = _as_int(_get(t, k))
            if v is not None:
                scope[k + "s"].add(v)
    scope["app_protocol"].add("tls")


def _collect_strings(value: Any, out: list[str], depth: int = 0) -> None:
    if value is None or depth > 4:
        return
    if isinstance(value, str):
        if value.strip() and len(value) <= 65536:
            out.append(value)
    elif isinstance(value, bool):
        return
    elif isinstance(value, (int, float)):
        out.append(str(value))
    elif isinstance(value, dict):
        for k, v in value.items():
            if isinstance(k, str) and k.lower() in ("password", "passwd", "authorization", "cookie", "set-cookie", "token", "secret"):
                continue
            _collect_strings(v, out, depth + 1)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _collect_strings(item, out, depth + 1)


def _add_generic_parts(ctx: ScanContext, flow: Any) -> None:
    scope = ctx.scope
    meta = _get(flow, "meta")
    if meta is None:
        meta = _get(flow, "metadata")
    if isinstance(meta, str):
        try:
            meta = json.loads(meta)
        except Exception:  # noqa: BLE001
            meta = {"meta": meta}
    payload_bits: list[str] = []
    meta_bits: list[str] = []
    if isinstance(meta, dict):
        payload_keys = ("payload", "payload_preview", "request_payload", "response_payload", "visible_strings", "raw_payload", "snippet")
        for k in payload_keys:
            if k in meta:
                _collect_strings(meta[k], payload_bits)
        for k, v in meta.items():
            if k in payload_keys:
                continue
            if k == "file_types":
                if isinstance(v, (list, tuple)):
                    for ft in v:
                        if ft is not None:
                            scope["file_types"].add(_s(ft).lower())
                continue
            if k in ("file_type", "file_name", "filename"):
                if v:
                    scope["file_types"].add(_s(v).lower())
            _collect_strings(v, meta_bits)
    for attr in ("payload", "payload_preview", "request_payload", "response_payload", "visible_strings", "snippet", "raw_payload"):
        val = _get(flow, attr)
        if val is not None:
            _collect_strings(val, payload_bits)
    for attr in ("file_type", "file_name", "filename"):
        val = _get(flow, attr)
        if val:
            scope["file_types"].add(_s(val).lower())
    flow_bits = []
    for attr in ("flow_key", "app_protocol", "protocol", "http_method", "method", "uri", "url", "path", "host", "sni", "user_agent"):
        val = _get(flow, attr)
        if val:
            flow_bits.append(_s(val))
    if ctx.src_ip:
        flow_bits.append(str(ctx.src_ip) + ":" + str(ctx.src_port or ""))
    if ctx.dst_ip:
        flow_bits.append(str(ctx.dst_ip) + ":" + str(ctx.dst_port or ""))
    if flow_bits:
        ctx.parts.append(Part("generic.flow", "both", " ".join(flow_bits)))
    if meta_bits:
        ctx.parts.append(Part("generic.meta", "both", "\n".join(meta_bits)[:GENERIC_TEXT_LIMIT]))
    if payload_bits:
        ctx.parts.append(Part("generic.payload", "both", "\n".join(payload_bits)[:GENERIC_TEXT_LIMIT]))


def build_context(
    *,
    flow: Any = None,
    dns_records: Optional[Iterable[Any]] = None,
    tls_sessions: Optional[Iterable[Any]] = None,
) -> ScanContext:
    ctx = ScanContext(scope=_new_scope())
    if flow is not None:
        ctx.flow = flow
        fid = _as_int(_get(flow, "id"))
        if fid is None:
            fid = _as_int(_get(flow, "flow_id"))
        ctx.flow_id = fid
        ctx.src_ip = _s(_get(flow, "src_ip")) or None
        ctx.dst_ip = _s(_get(flow, "dst_ip")) or None
        ctx.src_port = _as_int(_get(flow, "src_port"))
        ctx.dst_port = _as_int(_get(flow, "dst_port"))
        ctx.protocol = _s(_get(flow, "protocol")).upper() or None
        ap_raw = _s(_get(flow, "app_protocol"))
        ctx.app_protocol = ap_raw or None
        ap = ap_raw.lower()
        if ap:
            ctx.scope["app_protocol"].add(ap)
        if ap in ("https", "tls", "ssl"):
            ctx.scope["app_protocol"].add("tls")
        if ap in ("http", "https", "web", "http/1.1", "http2"):
            ctx.scope["app_protocol"].add("http")
        if ap in ("dns",):
            ctx.scope["app_protocol"].add("dns")
        ctx.pcap_file_id = _as_int(_get(flow, "pcap_file_id"))
        probe = _get(flow, "probe_id")
        ctx.probe_id = _s(probe) if probe is not None else None
        asset = _get(flow, "dst_asset_id")
        if asset is None:
            asset = _get(flow, "src_asset_id")
        if asset is None:
            asset = _get(flow, "asset_id")
        ctx.asset_id = _as_int(asset)
        direction = _s(_get(flow, "direction")).lower() or None
        ctx.flow_direction = direction
        ctx.scope["flow_direction"] = direction
        http = _get(flow, "http")
        if isinstance(http, str):
            try:
                http = json.loads(http)
            except Exception:  # noqa: BLE001
                http = {}
        if isinstance(http, dict) and http:
            _add_http_parts(ctx, http)
        else:
            fallback: dict = {}
            for k in ("method", "uri", "url", "path", "query", "host", "headers", "request_headers", "body", "request_body", "user_agent", "status_code", "response_headers", "response_body", "content_type"):
                val = _get(flow, k)
                if val is not None:
                    fallback[k] = val
            if fallback:
                _add_http_parts(ctx, fallback)
        _add_generic_parts(ctx, flow)
        if ctx.src_port is not None:
            ctx.scope["src_ports"].add(int(ctx.src_port))
        if ctx.dst_port is not None:
            ctx.scope["dst_ports"].add(int(ctx.dst_port))
    if dns_records:
        _add_dns_parts(ctx, [r for r in dns_records if r is not None])
    if tls_sessions:
        _add_tls_parts(ctx, [t for t in tls_sessions if t is not None])
    return ctx


# ---------------------------------------------------------------------------
# scope evaluation
# ---------------------------------------------------------------------------
def _intersects(want: set, have: set) -> bool:
    return bool(want & have)


def _scope_ok(m: dict, scope: dict) -> bool:
    if not m:
        return True
    aps = m.get("app_protocol")
    if aps:
        want = {str(x).lower() for x in aps}
        have = scope.get("app_protocol") or set()
        if not any((w == h or w in h or h in w) for w in want for h in have):
            return False
    methods = m.get("methods")
    if methods:
        want = {str(x).upper() for x in methods}
        if not _intersects(want, scope.get("methods") or set()):
            return False
    path = m.get("path")
    if path:
        if str(path).lower() not in (scope.get("path") or "").lower():
            return False
    host = m.get("host")
    if host:
        if str(host).lower() not in (scope.get("host") or "").lower():
            return False
    codes = m.get("status_codes")
    if codes:
        want = {c for c in (_as_int(x) for x in codes) if c is not None}
        if want and not _intersects(want, scope.get("status_codes") or set()):
            return False
    cts = m.get("content_types")
    if cts:
        have = scope.get("content_types") or set()
        if not any(str(c).lower() in h for c in cts for h in have):
            return False
    uas = m.get("user_agents")
    if uas:
        have = scope.get("user_agents") or []
        if not any(str(u).lower() in h for u in uas for h in have):
            return False
    headers = m.get("headers")
    if headers:
        hh = scope.get("headers") or {}
        if not isinstance(headers, dict):
            return False
        for name, val in headers.items():
            key = str(name).lower()
            if key not in hh:
                return False
            v = _s(val)
            if v in ("", "*"):
                continue
            if v.lower() not in hh[key].lower():
                return False
    for k in ("dst_ports", "src_ports"):
        val = m.get(k)
        if val:
            want = {p for p in (_as_int(x) for x in val) if p is not None}
            if want and not _intersects(want, scope.get(k) or set()):
                return False
    dq = m.get("dns_qtypes")
    if dq:
        want = {str(x).upper() for x in dq}
        if not _intersects(want, scope.get("dns_qtypes") or set()):
            return False
    ft = m.get("file_types")
    if ft:
        want = {str(x).lower() for x in ft}
        have = scope.get("file_types") or set()
        if not _intersects(want, have) and not any(w in h or h in w for w in want for h in have):
            return False
    fd = m.get("flow_direction")
    if fd:
        have = (scope.get("flow_direction") or "").lower()
        if str(fd).lower() != have:
            return False
    return True


# ---------------------------------------------------------------------------
# pattern matching
# ---------------------------------------------------------------------------
_REGEX_CACHE: dict[tuple[str, bool], re.Pattern] = {}


def _compile(pattern: str, case_sensitive: bool) -> Optional[re.Pattern]:
    key = (pattern, bool(case_sensitive))
    rx = _REGEX_CACHE.get(key)
    if rx is not None:
        return rx
    try:
        rx = re.compile(pattern, 0 if case_sensitive else re.IGNORECASE)
    except re.error:
        return None
    if len(_REGEX_CACHE) > 2048:
        _REGEX_CACHE.clear()
    _REGEX_CACHE[key] = rx
    return rx


def _snippet(text: str, start: int, end: int, limit: int = MAX_EVIDENCE_VALUE) -> str:
    if len(text) <= limit:
        return text
    pad = max(0, (limit - (end - start)) // 2)
    lo = max(0, start - pad)
    hi = min(len(text), end + pad)
    out = text[lo:hi]
    if lo > 0:
        out = "..." + out
    if hi < len(text):
        out = out + "..."
    return out[:limit]


def match_part(rule: Any, part: Part) -> Optional[str]:
    pattern = _s(getattr(rule, "pattern", ""))
    if not pattern:
        return None
    ptype = _s(getattr(rule, "pattern_type", "contains")).lower() or "contains"
    m = getattr(rule, "match", None) or {}
    if not isinstance(m, dict):
        m = {}
    cs = bool(m.get("case_sensitive", False))
    text = part.text or ""
    if not text:
        return None
    if ptype == "regex":
        if not bool(getattr(rule, "is_builtin", False)):
            # T30 F-10 / T31 Q-06: never execute a custom regex that bypassed
            # validation (legacy rows, direct DB writes) and looks ReDoS-prone.
            from app.core.regex_safety import regex_safety_error

            if regex_safety_error(pattern) is not None:
                return None
        rx = _compile(pattern, cs)
        if rx is None:
            return None
        hit = rx.search(text)
        if not hit:
            return None
        return _snippet(text, hit.start(), hit.end())
    pat = pattern if cs else pattern.lower()
    hay = text if cs else text.lower()
    if ptype == "exact":
        if hay.strip() == pat.strip():
            return text[:MAX_EVIDENCE_VALUE]
        return None
    if ptype == "prefix":
        if hay.startswith(pat):
            return text[:MAX_EVIDENCE_VALUE]
        return None
    if ptype == "suffix":
        if hay.endswith(pat):
            return text[-MAX_EVIDENCE_VALUE:]
        return None
    idx = hay.find(pat)
    if idx < 0:
        return None
    return _snippet(text, idx, idx + len(pat))


def scan_rules(rules: Iterable[Any], ctx: ScanContext) -> list[RuleMatch]:
    results: list[RuleMatch] = []
    parts = ctx.parts
    scope = ctx.scope or {}
    for rule in rules:
        if rule is None:
            continue
        if getattr(rule, "enabled", True) is False:
            continue
        protocol = _s(getattr(rule, "protocol", "http")).lower() or "http"
        prefixes = _PROTO_PREFIXES.get(protocol)
        if prefixes is None:
            continue
        m = getattr(rule, "match", None) or {}
        if not isinstance(m, dict):
            m = {}
        if not _scope_ok(m, scope):
            continue
        direction = _s(m.get("direction") or "both").lower()
        candidates = [p for p in parts if p.field.startswith(prefixes)]
        if direction in ("request", "response"):
            candidates = [p for p in candidates if p.side in ("both", direction)]
        for part in candidates:
            snip = match_part(rule, part)
            if snip is not None:
                results.append(RuleMatch(rule=rule, field=part.field, side=part.side, matched_value=snip))
                break
    return results


def alert_kwargs(rule: Any, match: RuleMatch, ctx: ScanContext, *, now: Optional[datetime] = None, window_seconds: int = 300) -> dict:
    now = now or datetime.now(timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    sid = _s(getattr(rule, "sid", ""))
    if ctx.flow_id is not None:
        scope_key = "f" + str(ctx.flow_id)
    else:
        window = max(1, int(window_seconds or 300))
        scope_key = "w" + str(int(now.timestamp() // window))
    dedup_key = ("ids:%s:%s->%s:%s" % (sid, ctx.src_ip or "-", ctx.dst_ip or "-", scope_key))[:128]
    category = _s(getattr(rule, "category", "")) or "generic"
    alert_type = (_s(getattr(rule, "alert_type", "")) or category or "ids_match")[:64]
    name = _s(getattr(rule, "name", "")) or sid
    desc = _s(getattr(rule, "description", "")) or ("IDS 规则 " + sid + " 命中")
    confidence = getattr(rule, "confidence", None)
    try:
        confidence = float(confidence) if confidence is not None else 60.0
    except Exception:  # noqa: BLE001
        confidence = 60.0
    evidence = {
        "rule_sid": sid,
        "sid": sid,
        "rule_name": name,
        "category": category,
        "protocol": _s(getattr(rule, "protocol", "")),
        "pattern_type": _s(getattr(rule, "pattern_type", "")),
        "matched_field": match.field,
        "matched_side": match.side,
        "matched_value": (match.matched_value or "")[:MAX_EVIDENCE_VALUE],
        "app_protocol": ctx.app_protocol,
    }
    for key in ("cve", "mitre_tactic", "mitre_technique"):
        val = getattr(rule, key, None)
        if val:
            evidence[key] = val
    tags: list[str] = []
    for t in list(getattr(rule, "tags", None) or []):
        if isinstance(t, str) and t and t not in tags:
            tags.append(t)
    for t in ("ids", category):
        if t and t not in tags:
            tags.append(t)
    mitre_tactic, mitre_technique = complete_mitre(
        getattr(rule, "mitre_tactic", None),
        getattr(rule, "mitre_technique", None),
        alert_type=alert_type,
        kill_chain_phase=getattr(rule, "kill_chain_phase", None),
        title=name,
        description=desc,
        tags=tags,
        evidence=evidence,
        rule_name=name,
        category=category,
    )
    return {
        "title": ("[IDS] " + name)[:255],
        "description": (desc + "（命中字段 " + match.field + "）")[:4000],
        "source": "ids",
        "engine": "ids",
        "alert_type": alert_type,
        "severity": _s(getattr(rule, "severity", "")) or "medium",
        "confidence": confidence,
        "rule_id": _as_int(getattr(rule, "id", None)),
        "rule_sid": sid[:64],
        "mitre_tactic": mitre_tactic,
        "mitre_technique": mitre_technique,
        "kill_chain_phase": getattr(rule, "kill_chain_phase", None),
        "src_ip": ctx.src_ip,
        "src_port": _as_int(ctx.src_port),
        "dst_ip": ctx.dst_ip,
        "dst_port": _as_int(ctx.dst_port),
        "protocol": ctx.protocol,
        "app_protocol": ctx.app_protocol,
        "asset_id": ctx.asset_id,
        "flow_id": ctx.flow_id,
        "dns_record_id": ctx.dns_record_id,
        "tls_session_id": ctx.tls_session_id,
        "pcap_file_id": ctx.pcap_file_id,
        "probe_id": ctx.probe_id,
        "dedup_key": dedup_key,
        "evidence": evidence,
        "tags": tags,
    }
