"""IDS signature matching engine.

Builds a normalized multi-field scan context from flow / DNS / TLS records and
runs enabled IDS rules against it.  Pattern matching is purely static: no
payload is ever executed.
"""
from __future__ import annotations

import json
import re
import threading
from bisect import bisect_right
from collections import OrderedDict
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


# Scope fields are immutable projections of a rule match dict.  Bit masks let
# the hot scan reject a flow with absent/empty scope fields before evaluating
# any rule predicate.  The legacy _scope_ok stays in place as the oracle.
_SCOPE_PRESENCE_FIELDS = (
    "app_protocol", "methods", "path", "host", "status_codes",
    "content_types", "user_agents", "headers", "dst_ports", "src_ports",
    "dns_qtypes", "file_types", "flow_direction",
)


@dataclass(frozen=True, slots=True)
class _NormalizedScope:
    app_protocol: tuple[str, ...] = ()
    methods: frozenset[str] = frozenset()
    path: Optional[str] = None
    host: Optional[str] = None
    status_codes: frozenset[int] = frozenset()
    content_types: tuple[str, ...] = ()
    user_agents: tuple[str, ...] = ()
    # None is an explicit wildcard whose header name must still be present.
    headers: tuple[tuple[str, Optional[str]], ...] = ()
    dst_ports: frozenset[int] = frozenset()
    src_ports: frozenset[int] = frozenset()
    dns_qtypes: frozenset[str] = frozenset()
    file_types: frozenset[str] = frozenset()
    flow_direction: Optional[str] = None
    required_mask: int = 0
    always_false: bool = False


def _normalize_scope_filter(m: dict) -> Optional[_NormalizedScope]:
    """Lower/upper and convert each enabled scope constraint exactly once."""
    if not m:
        return None
    values: dict[str, Any] = {}
    mask = 0
    aps = m.get("app_protocol")
    if aps:
        values["app_protocol"] = tuple(sorted({str(x).lower() for x in aps}))
        mask |= 1 << 0
    methods = m.get("methods")
    if methods:
        values["methods"] = frozenset(str(x).upper() for x in methods)
        mask |= 1 << 1
    path = m.get("path")
    if path:
        values["path"] = str(path).lower()
        mask |= 1 << 2
    host = m.get("host")
    if host:
        values["host"] = str(host).lower()
        mask |= 1 << 3
    codes = m.get("status_codes")
    if codes:
        want = frozenset(c for c in (_as_int(x) for x in codes) if c is not None)
        if want:
            values["status_codes"] = want
            mask |= 1 << 4
    cts = m.get("content_types")
    if cts:
        values["content_types"] = tuple(sorted({str(c).lower() for c in cts}))
        mask |= 1 << 5
    uas = m.get("user_agents")
    if uas:
        values["user_agents"] = tuple(sorted({str(u).lower() for u in uas}))
        mask |= 1 << 6
    headers = m.get("headers")
    if headers:
        if not isinstance(headers, dict):
            return _NormalizedScope(always_false=True)
        entries: list[tuple[str, Optional[str]]] = []
        for name, val in headers.items():
            v = _s(val)
            entries.append((str(name).lower(), None if v in ("", "*") else v.lower()))
        values["headers"] = tuple(sorted(entries, key=lambda item: (item[0], item[1] or "")))
        mask |= 1 << 7
    for bit, key in ((8, "dst_ports"), (9, "src_ports")):
        val = m.get(key)
        if val:
            want = frozenset(p for p in (_as_int(x) for x in val) if p is not None)
            if want:
                values[key] = want
                mask |= 1 << bit
    dq = m.get("dns_qtypes")
    if dq:
        values["dns_qtypes"] = frozenset(str(x).upper() for x in dq)
        mask |= 1 << 10
    ft = m.get("file_types")
    if ft:
        values["file_types"] = frozenset(str(x).lower() for x in ft)
        mask |= 1 << 11
    fd = m.get("flow_direction")
    if fd:
        values["flow_direction"] = str(fd).lower()
        mask |= 1 << 12
    # Unknown match keys are deliberately ignored, as in _scope_ok.
    return _NormalizedScope(required_mask=mask, **values)


def _part_in_buffers(part: Any, buffers: Optional[frozenset]) -> bool:
    """Whether a scan context part is within the rule's sticky-buffer set."""
    if not buffers:
        return True
    field = _s(getattr(part, "field", "")).lower()
    for buf in buffers:
        b = buf.lower()
        if b == "generic":
            if field.startswith("generic."):
                return True
        elif b == "http.headers":
            if field == "http.headers" or field == "http.response.headers" or field.startswith("http.header."):
                return True
        elif b == "http.uri":
            if field == "http.uri":
                return True
        elif b == "dns.query":
            if field == "dns.query_name" or field == "dns.query":
                return True
        elif b == "tls.sni":
            if field == "tls.sni" or field == "tls.host":
                return True
        elif field == b or field.startswith(b + "."):
            return True
    return False


def _scope_presence_mask(scope: dict) -> int:
    mask = 0
    for bit, key in enumerate(_SCOPE_PRESENCE_FIELDS):
        if scope.get(key):
            mask |= 1 << bit
    return mask


def _normalized_scope_ok(n: _NormalizedScope, scope: dict, presence: int) -> bool:
    """Evaluate one normalized filter; truth table matches _scope_ok."""
    if n.always_false or (n.required_mask & ~presence):
        return False
    if n.app_protocol:
        have = scope.get("app_protocol") or set()
        if not any((w == h or w in h or h in w) for w in n.app_protocol for h in have):
            return False
    if n.methods and n.methods.isdisjoint(scope.get("methods") or set()):
        return False
    if n.path is not None and n.path not in (scope.get("path") or "").lower():
        return False
    if n.host is not None and n.host not in (scope.get("host") or "").lower():
        return False
    if n.status_codes and n.status_codes.isdisjoint(scope.get("status_codes") or set()):
        return False
    if n.content_types:
        have = scope.get("content_types") or set()
        if not any(c in h for c in n.content_types for h in have):
            return False
    if n.user_agents:
        have = scope.get("user_agents") or []
        if not any(u in h.lower() for u in n.user_agents for h in have):
            return False
    if n.headers:
        hh = scope.get("headers") or {}
        for key, want in n.headers:
            if key not in hh:
                return False
            if want is not None and want not in hh[key].lower():
                return False
    if n.dst_ports and n.dst_ports.isdisjoint(scope.get("dst_ports") or set()):
        return False
    if n.src_ports and n.src_ports.isdisjoint(scope.get("src_ports") or set()):
        return False
    if n.dns_qtypes and n.dns_qtypes.isdisjoint(scope.get("dns_qtypes") or set()):
        return False
    if n.file_types:
        have = scope.get("file_types") or set()
        if n.file_types.isdisjoint(have) and not any(w in h or h in w for w in n.file_types for h in have):
            return False
    if n.flow_direction is not None and n.flow_direction != (scope.get("flow_direction") or "").lower():
        return False
    return True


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
# Compiled patterns are immutable and depend only on (pattern, case_sensitive).
# Keep them in a bounded LRU: clearing the whole cache at a cardinality limit
# made every batch with >2048 distinct regexes recompile almost all of them.
_REGEX_CACHE_MAX = 4096
_REGEX_CACHE: OrderedDict[tuple[str, bool], re.Pattern] = OrderedDict()


def _compile(pattern: str, case_sensitive: bool) -> Optional[re.Pattern]:
    key = (pattern, bool(case_sensitive))
    rx = _REGEX_CACHE.get(key)
    if rx is not None:
        _REGEX_CACHE.move_to_end(key)
        return rx
    try:
        rx = re.compile(pattern, 0 if case_sensitive else re.IGNORECASE)
    except re.error:
        return None
    if len(_REGEX_CACHE) >= _REGEX_CACHE_MAX:
        _REGEX_CACHE.popitem(last=False)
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


@dataclass(frozen=True, slots=True)
class _PreparedRule:
    """Immutable projection shared by validated batches for repeated scans."""

    rule: Any
    protocol: str
    direction_key: Optional[str]
    match_filter: dict
    kind: int  # 0 contains, 1 exact, 2 prefix, 3 suffix, -1 regex
    pattern: str
    pat: str  # case-normalized pattern used by contains/prefix/suffix
    pat_stripped: str
    pat_len: int
    cs: bool
    regex: Any = None
    # True when one search over newline-joined parts is equivalent to the
    # legacy per-part search.  Anchors and lookarounds are boundary-sensitive.
    joined_regex: bool = False
    regex_literals: tuple[str, ...] = ()
    # Shared, interned per batch: id() is then a stable cheap memo key for
    # this flow only.  None means no filter (or a manually built projection).
    scope_filter: Optional[_NormalizedScope] = None
    # Optional Suricata-style sticky buffer whitelist (e.g. http.user_agent):
    # when set, only those context parts are searched, never the combined
    # http.headers block that also contains header names like "user-agent:".
    buffers: Optional[frozenset] = None


def _joined_regex_safe(pattern: str) -> bool:
    """Conservatively decide whether newline-joining parts is transparent.

    A joined hit is accepted only when it is wholly inside one original part
    (see scan_prepared_rules); a crossing hit falls back to the per-part loop.
    Anchors and lookarounds can observe the inserted separator without
    consuming it, so they must stay on the per-part path.

    This is deliberately a small lexical allow-list, not a regex parser.
    Python syntax that changes tokenisation or boundary meaning (verbose or
    multiline flags, scoped/unknown extensions, lookarounds, named groups and
    backreferences) is routed to the original per-part search.  The common
    global (?i) prefix is allowed; inline comments and bracket classes must be
    skipped using Python's own escaping rules so text inside them can never
    hide a real anchor from this check.
    """
    i = 0
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == '\\':
            # Outside a class these are the only string/boundary anchors.
            # \b and \B remain transparent: start/end and the inserted
            # newline are all non-word characters for boundary purposes.
            # Numeric escapes are conservatively rejected too: depending on
            # the capture count Python may parse them as backreferences.
            if i + 1 >= n or pattern[i + 1] in ('A', 'Z', 'z') or pattern[i + 1].isdigit():
                return False
            i += 2
            continue
        if ch == '[':
            # The optional ^ is a class negation, not a multiline anchor.
            # A ] immediately after [ or [^ is a literal member, not the end.
            i += 1
            if i < n and pattern[i] == '^':
                i += 1
            if i < n and pattern[i] == ']':
                i += 1
            closed = False
            while i < n:
                if pattern[i] == '\\':
                    i += 2
                    continue
                if pattern[i] == ']':
                    i += 1
                    closed = True
                    break
                i += 1
            if not closed:
                return False
            continue
        if ch in ('^', '$'):
            return False
        if ch == '(' and i + 1 < n and pattern[i + 1] == '?':
            if pattern.startswith('(?:', i):
                # Ordinary non-capturing group: its contents are still scanned.
                i += 3
                continue
            if pattern.startswith('(?#', i):
                # Comment bodies end at an unescaped ')' and are ignored by
                # Python.  Brackets, anchors or extensions in them are text.
                i += 3
                while i < n:
                    if pattern[i] == '\\':
                        i += 2
                        continue
                    if pattern[i] == ')':
                        i += 1
                        break
                    i += 1
                else:
                    return False
                continue
            # Only global flags with no boundary/tokenisation effect are
            # accepted: ASCII/IGNORECASE/DOTALL/UNICODE.  (?x), (?m), scoped
            # (?i:...), lookarounds, named groups, backrefs, conditionals,
            # atomic groups and future extensions all fail closed.
            j = i + 2
            while j < n and pattern[j].isascii() and pattern[j].isalpha():
                j += 1
            flags = pattern[i + 2:j]
            if flags and j < n and pattern[j] == ')' and all(f in 'aisu' for f in flags):
                i = j + 1
                continue
            return False
        i += 1
    return True


# Per-character aliases used by Python's Unicode IGNORECASE.  Normalize these
# BEFORE lower/casefold: casefold("İ") yields two code points (i + combining
# dot), which would hide an adjacent required literal such as "ik".
_REGEX_GATE_TRANSLATION = str.maketrans({
    "\u0130": "I",  # dotted capital I
    "\u0131": "I",  # dotless small I
    "\u017f": "S",  # long s
    "\u212a": "K",  # Kelvin sign
})
_REGEX_LITERAL_CACHE: OrderedDict[str, tuple[str, ...]] = OrderedDict()


def _regex_literals(pattern: str) -> tuple[str, ...]:
    """Return conservative literal alternatives required by a regex.

    Every returned string must occur for the regex to match.  The caller may
    skip regex.search only when none occur.  Unsupported/private parser
    details fail open (empty tuple = no prefilter).  Matching is case-folded
    so the prefilter remains a superset for both case modes.
    """
    cached = _REGEX_LITERAL_CACHE.get(pattern)
    if cached is not None:
        _REGEX_LITERAL_CACHE.move_to_end(pattern)
        return cached
    value: tuple[str, ...] = ()
    try:
        from re import _parser as parser
        literal = parser.LITERAL
        subpattern = parser.SUBPATTERN
        atomic = parser.ATOMIC_GROUP
        branch = parser.BRANCH
        repeats = tuple(getattr(parser, n) for n in ("MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT") if hasattr(parser, n))

        def sequence(items: list) -> list[str]:
            out: list[str] = []
            run: list[str] = []

            def flush() -> None:
                if run:
                    out.append("".join(run))
                    run.clear()

            for op, av in items:
                if op == literal:
                    ch = chr(av) if isinstance(av, int) else str(av)
                    if len(ch) == 1 and " " <= ch <= "~":
                        run.append(ch.lower())
                    else:
                        flush()
                    continue
                flush()
                child = node(op, av)
                if child:
                    out.extend(child)
            flush()
            return out

        def node(op, av) -> Optional[list[str]]:
            if op == subpattern:
                return sequence(av[-1])
            if op == atomic:
                return sequence(av)
            if op == branch:
                branches = [sequence(items) for items in av[1]]
                # An alternation with an empty/unprovable branch has no
                # mandatory literal; None differs from a proved empty list.
                if not branches or any(not b for b in branches):
                    return None
                return [lit for b in branches for lit in b]
            if op in repeats:
                lo, _hi, items = av
                if int(lo) < 1:
                    return []
                return sequence(items)
            return []

        found = sequence(list(parser.parse(pattern, 0)))
        value = tuple(sorted(set(found), key=lambda s: (-len(s), s)))
    except Exception:  # noqa: BLE001 - optional optimization only
        value = ()
    if len(_REGEX_LITERAL_CACHE) >= _REGEX_CACHE_MAX:
        _REGEX_LITERAL_CACHE.popitem(last=False)
    _REGEX_LITERAL_CACHE[pattern] = value
    return value


def prepare_scan_rules(rules: Iterable[Any]) -> list[_PreparedRule]:
    """Compile attributes once for a batch; never retained across batches."""
    prepared: list[_PreparedRule] = []
    # Equivalent filters share one immutable object, so repeated rules hit one
    # per-flow memo entry.  Nothing here is retained after this batch.
    scope_intern: dict[_NormalizedScope, _NormalizedScope] = {}

    def normalize(m: dict) -> Optional[_NormalizedScope]:
        n = _normalize_scope_filter(m) if m else None
        return scope_intern.setdefault(n, n) if n is not None else None

    for rule in rules:
        if rule is None or getattr(rule, "enabled", True) is False:
            continue
        protocol = _s(getattr(rule, "protocol", "http")).lower() or "http"
        if _PROTO_PREFIXES.get(protocol) is None:
            continue
        m = getattr(rule, "match", None) or {}
        if not isinstance(m, dict):
            m = {}
        pattern = _s(getattr(rule, "pattern", ""))
        if not pattern:
            continue
        ptype = _s(getattr(rule, "pattern_type", "contains")).lower() or "contains"
        cs = bool(m.get("case_sensitive", False))
        direction = _s(m.get("direction") or "both").lower()
        direction_key = direction if direction in ("request", "response") else None
        raw_buffers = m.get("buffers")
        buffers = frozenset(str(b).lower() for b in raw_buffers) if isinstance(raw_buffers, (list, tuple, set)) and raw_buffers else None
        if ptype == "regex":
            if not bool(getattr(rule, "is_builtin", False)):
                from app.core.regex_safety import regex_safety_error
                if regex_safety_error(pattern) is not None:
                    continue
            rx = _compile(pattern, cs)
            if rx is None:
                continue
            prepared.append(_PreparedRule(rule, protocol, direction_key, m, -1, pattern, pattern, pattern, 0, cs, rx, _joined_regex_safe(pattern), _regex_literals(pattern), scope_filter=normalize(m), buffers=buffers))
            continue
        kind = {"exact": 1, "prefix": 2, "suffix": 3}.get(ptype, 0)
        pat = pattern if cs else pattern.lower()
        prepared.append(_PreparedRule(rule, protocol, direction_key, m, kind, pattern, pat, pat.strip(), len(pat), cs, scope_filter=normalize(m), buffers=buffers))
    return prepared


_SCAN_GROUP_CACHE_LOCK = threading.Lock()
_SCAN_GROUP_CACHE: "OrderedDict[int, tuple[Any, list, dict]]" = OrderedDict()
_SCAN_GROUP_CACHE_MAX = 8


def _prepared_rule_groups(rules: list[_PreparedRule]) -> tuple[list[list[Any]], dict[Any, dict]]:
    """Group scan-equivalent prepared rules once per batch (cached by identity).

    Large rule sets often repeat the same literal across many rules (ET rule
    families).  Scanning every rule's ``hay.find`` / loop metadata per flow is
    pure per-rule Python overhead.  Each group stores the representative rule,
    its first original position, and every (position, rule) member so results
    can still be emitted in the exact original rule order.

    Literal contains groups sharing ``(protocol, direction, case_sensitive)``
    form one fast bucket: a single alternation regex over the joined candidate
    parts rejects every pattern on a clean flow, so neither regex searches nor
    group scope checks run per pattern.  Only a flow whose joined text matches
    the alternation resolves exact per-pattern matches/evidence on its parts.
    """
    cache_id = id(rules)
    with _SCAN_GROUP_CACHE_LOCK:
        entry = _SCAN_GROUP_CACHE.get(cache_id)
        if entry is not None and entry[0] is rules:
            _SCAN_GROUP_CACHE.move_to_end(cache_id)
            return entry[1], entry[2]
    slow_groups: list[list[Any]] = []
    slow_index: dict[Any, int] = {}
    fast_plan: dict[tuple[str, Optional[str], bool], dict[str, Any]] = {}
    for pos, rule in enumerate(rules):
        cacheable = rule.kind >= 0 and rule.buffers is None and (rule.scope_filter is not None or not rule.match_filter)
        if cacheable and rule.kind == 0 and rule.pat:
            bucket = (rule.protocol, rule.direction_key, rule.cs)
            plan = fast_plan.get(bucket)
            if plan is None:
                plan = fast_plan[bucket] = {
                    "patterns": [],
                    "by_pat": {},
                    "index": {},
                    "regex": None,
                }
            gkey = (rule.kind, rule.pat, rule.pat_stripped, rule.scope_filter)
            try:
                pat_groups = plan["by_pat"].get(rule.pat)
                gid = plan["index"].get((rule.pat, gkey))
            except TypeError:
                cacheable = False
                gid = None
            if gid is not None:
                pat_groups[gid][2].append((pos, rule))
                continue
            if pat_groups is None:
                pat_groups = plan["by_pat"][rule.pat] = []
                plan["patterns"].append(rule.pat)
            plan["index"][(rule.pat, gkey)] = len(pat_groups)
            pat_groups.append([rule, pos, [(pos, rule)], True])
            continue
        if cacheable:
            gkey = (
                rule.protocol, rule.direction_key, rule.cs, rule.kind,
                rule.pat, rule.pat_stripped, rule.scope_filter,
            )
            try:
                gid = slow_index.get(gkey)
            except TypeError:
                cacheable = False
                gid = None
            if gid is not None:
                slow_groups[gid][2].append((pos, rule))
                continue
            gid = len(slow_groups)
            slow_index[gkey] = gid
            slow_groups.append([rule, pos, [(pos, rule)], True])
            continue
        slow_groups.append([rule, pos, [(pos, rule)], False])
    for plan in fast_plan.values():
        try:
            plan["regex"] = re.compile("|".join(re.escape(pat) for pat in plan["patterns"]))
            plan["patterns"] = tuple(plan["patterns"])
        except re.error:  # pragma: no cover - escape() output is always valid
            plan["regex"] = None
            plan["patterns"] = ()
    with _SCAN_GROUP_CACHE_LOCK:
        _SCAN_GROUP_CACHE[cache_id] = (rules, slow_groups, fast_plan)
        _SCAN_GROUP_CACHE.move_to_end(cache_id)
        while len(_SCAN_GROUP_CACHE) > _SCAN_GROUP_CACHE_MAX:
            _SCAN_GROUP_CACHE.popitem(last=False)
    return slow_groups, fast_plan


def scan_prepared_rules(rules: list[_PreparedRule], ctx: ScanContext) -> list[RuleMatch]:
    """Scan with batch-prepared rule projections (same semantics/order as scan_rules)."""
    if not rules:
        return []
    ordered: list[tuple[int, RuleMatch]] = []
    scope = ctx.scope or {}
    presence = _scope_presence_mask(scope)
    scope_cache: dict[int, bool] = {}
    # Lowercase normalization is shared by case-insensitive rules only.  Keep
    # the original text and part order so case-sensitive comparisons and
    # evidence snippets never use transformed coordinates.
    text_parts = [(p, p.text or "", (p.text or "").lower()) for p in ctx.parts]
    buckets: dict[tuple[str, Optional[str], bool], list] = {}
    joined_buckets: dict[tuple[str, Optional[str], bool], tuple] = {}
    slow_groups, fast_plan = _prepared_rule_groups(rules)

    def _scope_ok_for(rule: _PreparedRule) -> bool:
        normalized = rule.scope_filter
        if normalized is not None:
            cache_id = id(normalized)
            allowed = scope_cache.get(cache_id)
            if allowed is None:
                allowed = _normalized_scope_ok(normalized, scope, presence)
                scope_cache[cache_id] = allowed
            return allowed
        if rule.match_filter:
            return _scope_ok(rule.match_filter, scope)
        return True

    # Literal contains fast buckets: one alternation regex over the joined
    # candidate parts rejects every pattern on a clean flow, so neither regex
    # searches nor group scope checks run per pattern.  A hit resolves exact
    # per-pattern matches/evidence on the original part order.
    for key, plan in fast_plan.items():
        protocol, direction_key, cs = key
        candidates = buckets.get(key)
        if candidates is None:
            prefixes = _PROTO_PREFIXES[protocol]
            if direction_key is None:
                selected = [t for t in text_parts if t[0].field.startswith(prefixes)]
            else:
                allowed = ("both", direction_key)
                selected = [t for t in text_parts if t[0].field.startswith(prefixes) and t[0].side in allowed]
            hay_index = 1 if cs else 2
            candidates = [(t[0], t[1], t[hay_index]) for t in selected]
            buckets[key] = candidates
        if not candidates:
            continue
        rx = plan["regex"]
        if rx is None:
            continue
        joined = "\n".join(hay for _part, _text, hay in candidates if hay)
        if not joined or rx.search(joined) is None:
            continue
        matches: dict[str, tuple[str, str, str]] = {}
        unresolved = list(plan["patterns"])
        for part, text, hay in candidates:
            if not text:
                continue
            if rx.search(hay) is None:
                continue
            remaining: list[str] = []
            for pat in unresolved:
                idx = hay.find(pat)
                if idx >= 0:
                    matches[pat] = (
                        part.field, part.side, _snippet(text, idx, idx + len(pat)),
                    )
                else:
                    remaining.append(pat)
            unresolved = remaining
            if not unresolved:
                break
        if not matches:
            continue
        for pat, (field, side, matched) in matches.items():
            for entry in plan["by_pat"].get(pat, ()):
                rule = entry[0]
                if not _scope_ok_for(rule):
                    continue
                for mpos, member in entry[2]:
                    ordered.append((mpos, RuleMatch(
                        rule=member.rule, field=field, side=side, matched_value=matched,
                    )))

    # Slow groups: exact/prefix/suffix literals, regex rules, unprepared
    # projections and manual rules keep the original per-group path.
    for rep_rule, first_pos, members, cacheable in slow_groups:
        rule = rep_rule
        key = (rule.protocol, rule.direction_key, rule.cs)
        candidates = buckets.get(key)
        if candidates is None:
            prefixes = _PROTO_PREFIXES[rule.protocol]
            if rule.direction_key is None:
                selected = [t for t in text_parts if t[0].field.startswith(prefixes)]
            else:
                allowed = ("both", rule.direction_key)
                selected = [t for t in text_parts if t[0].field.startswith(prefixes) and t[0].side in allowed]
            hay_index = 1 if rule.cs else 2
            candidates = [(t[0], t[1], t[hay_index]) for t in selected]
            buckets[key] = candidates
        if not candidates:
            continue
        normalized = rule.scope_filter
        if normalized is not None:
            cache_id = id(normalized)
            allowed = scope_cache.get(cache_id)
            if allowed is None:
                allowed = _normalized_scope_ok(normalized, scope, presence)
                scope_cache[cache_id] = allowed
            if not allowed:
                continue
        elif rule.match_filter and not _scope_ok(rule.match_filter, scope):
            continue
        if not cacheable:
            # Regex rules and unprepared/manual projections keep the exact
            # legacy per-rule path (including the joined-regex fast path).
            if rule.kind == -1:
                info = joined_buckets.get(key)
                if info is None:
                    selected = [(part, text) for part, text, _hay in candidates if text]
                    starts: list[int] = []
                    pos = 0
                    for _part, text in selected:
                        starts.append(pos)
                        pos += len(text) + 1
                    joined = "\n".join(text for _part, text in selected)
                    folded = joined.translate(_REGEX_GATE_TRANSLATION).lower()
                    info = (joined, folded, selected, starts, {})
                    joined_buckets[key] = info
                joined, folded, selected, starts, gate_cache = info
                literals = rule.regex_literals
                if literals:
                    gate_ok = gate_cache.get(literals)
                    if gate_ok is None:
                        if len(literals) == 1:
                            gate_ok = literals[0] in folded
                        else:
                            gate_ok = any(lit in folded for lit in literals)
                        gate_cache[literals] = gate_ok
                    if not gate_ok:
                        continue
                if rule.joined_regex:
                    hit = rule.regex.search(joined) if joined else None
                    if hit is None:
                        continue
                    start, end = hit.span()
                    idx = bisect_right(starts, start) - 1
                    part, text = selected[idx]
                    part_start = starts[idx]
                    part_end = part_start + len(text)
                    if start < part_end and end <= part_end:
                        matched = _snippet(text, start - part_start, end - part_start)
                        ordered.append((first_pos, RuleMatch(rule=rule.rule, field=part.field, side=part.side, matched_value=matched)))
                        continue
            for part, text, hay in candidates:
                if not text or not _part_in_buffers(part, rule.buffers):
                    continue
                if rule.kind == -1:
                    hit = rule.regex.search(text)
                    if not hit:
                        continue
                    matched = _snippet(text, hit.start(), hit.end())
                elif rule.kind == 0:
                    idx = hay.find(rule.pat)
                    if idx < 0:
                        continue
                    matched = _snippet(text, idx, idx + rule.pat_len)
                elif rule.kind == 1:
                    if hay.strip() != rule.pat_stripped:
                        continue
                    matched = text[:MAX_EVIDENCE_VALUE]
                elif rule.kind == 2:
                    if not hay.startswith(rule.pat):
                        continue
                    matched = text[:MAX_EVIDENCE_VALUE]
                else:
                    if not hay.endswith(rule.pat):
                        continue
                    matched = text[-MAX_EVIDENCE_VALUE:]
                ordered.append((first_pos, RuleMatch(rule=rule.rule, field=part.field, side=part.side, matched_value=matched)))
                break
            continue
        # Cacheable literal family: evaluate the representative pattern once
        # and fan the same evidence out to every member in original order.
        match_info = None
        for part, text, hay in candidates:
            if not text:
                continue
            if rule.kind == 0:
                idx = hay.find(rule.pat)
                if idx < 0:
                    continue
                matched = _snippet(text, idx, idx + rule.pat_len)
            elif rule.kind == 1:
                if hay.strip() != rule.pat_stripped:
                    continue
                matched = text[:MAX_EVIDENCE_VALUE]
            elif rule.kind == 2:
                if not hay.startswith(rule.pat):
                    continue
                matched = text[:MAX_EVIDENCE_VALUE]
            else:
                if not hay.endswith(rule.pat):
                    continue
                matched = text[-MAX_EVIDENCE_VALUE:]
            match_info = (part.field, part.side, matched)
            break
        if match_info is not None:
            field, side, matched = match_info
            for mpos, member in members:
                ordered.append((mpos, RuleMatch(rule=member.rule, field=field, side=side, matched_value=matched)))
    ordered.sort(key=lambda item: item[0])
    return [match for _, match in ordered]


def scan_rules(rules: Iterable[Any], ctx: ScanContext) -> list[RuleMatch]:
    return scan_prepared_rules(prepare_scan_rules(rules), ctx)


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
        "rule_id": (str(getattr(rule, "id")) if getattr(rule, "id", None) is not None else None),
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
