"""Application identification engine: metadata-only application fingerprint matching.

This module never inspects packet payloads.  It builds a small, normalized
context from flow metadata already produced by the capture analyzer
(flow.http host/User-Agent/Server, flow.meta.tls SNI/JA3, flow.meta.dns
qnames, flow.app_protocol and related DnsRecord/TlsSession rows) and evaluates
enabled AppSignature conditions against it.

Matching semantics:
* all conditions inside one rule are AND-ed; values inside a list are OR-ed;
* host/SNI/DNS comparisons are case-insensitive and port-stripped;
* suffix conditions match the domain itself or a subdomain on a label boundary;
* dst_ports is only an auxiliary narrowing condition, never an identifier alone.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any, Iterable, Optional

logger = logging.getLogger("ndr.detection.app")

_EXACT_WEIGHT = {
    "http_hosts": 2,
    "tls_sni": 2,
    "tls_ja3": 3,
    "dns_domains": 2,
}
_SUFFIX_WEIGHT = {
    "http_host_suffixes": 1,
    "tls_sni_suffixes": 1,
    "dns_suffixes": 1,
}
_CONTAINS_WEIGHT = {
    "http_user_agent_contains": 1,
    "http_server_contains": 1,
}


def _get(obj: Any, key: str, default: Any = None) -> Any:
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


def _as_port(value: Any) -> Optional[int]:
    if isinstance(value, bool) or value is None:
        return None
    try:
        port = int(value)
    except (TypeError, ValueError):
        return None
    if 0 < port <= 65535:
        return port
    return None


def _norm_host(value: Any) -> str:
    """Lower-case a host/SNI/DNS name; drop a numeric port and a trailing dot."""
    if not isinstance(value, str):
        return ""
    host = value.strip().lower()
    if not host:
        return ""
    if host.startswith("["):
        end = host.find("]")
        if end > 0:
            host = host[1:end]
        return host.rstrip(".")
    if host.count(":") == 1:
        name, _, port = host.partition(":")
        if port.isdigit():
            host = name
    return host.rstrip(".")


def _norm_text(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    return value.strip().lower()


def _add_host(target: set[str], value: Any) -> None:
    norm = _norm_host(value)
    if norm:
        target.add(norm)


def _add_text(target: set[str], value: Any) -> None:
    norm = _norm_text(value)
    if norm:
        target.add(norm)


@dataclass
class AppContext:
    """Normalized, read-only view of observable flow metadata."""

    protocols: set[str] = field(default_factory=set)
    http_hosts: set[str] = field(default_factory=set)
    user_agents: set[str] = field(default_factory=set)
    servers: set[str] = field(default_factory=set)
    tls_snis: set[str] = field(default_factory=set)
    ja3_fingerprints: set[str] = field(default_factory=set)
    dns_names: set[str] = field(default_factory=set)
    dst_ports: set[int] = field(default_factory=set)


@dataclass
class AppMatch:
    app_id: str
    name: str
    category: str
    protocol: str
    severity: str
    confidence: float
    tags: list[str] = field(default_factory=list)
    evidence: dict[str, list] = field(default_factory=dict)
    score: int = 0

    def to_dict(self) -> dict:
        return {
            "app_id": self.app_id,
            "name": self.name,
            "category": self.category,
            "protocol": self.protocol,
            "severity": self.severity,
            "confidence": self.confidence,
            "tags": list(self.tags),
            "evidence": self.evidence,
            "score": self.score,
        }


def build_context(flow: Any = None, dns_records: Optional[Iterable[Any]] = None, tls_sessions: Optional[Iterable[Any]] = None) -> AppContext:
    """Collect only metadata fields that the capture analyzer has already parsed."""
    ctx = AppContext()
    if flow is not None:
        app_protocol = _get(flow, "app_protocol")
        if isinstance(app_protocol, str):
            proto = app_protocol.strip().lower()
            if proto and proto not in ("unknown", "unknown-protocol"):
                ctx.protocols.add(proto)
        port = _as_port(_get(flow, "dst_port"))
        if port is not None:
            ctx.dst_ports.add(port)

        http = _get(flow, "http")
        if isinstance(http, dict):
            host = http.get("host")
            if host:
                _add_host(ctx.http_hosts, host)
            _add_text(ctx.user_agents, http.get("user_agent"))
            _add_text(ctx.servers, http.get("server"))
            exchanges = http.get("exchanges")
            if isinstance(exchanges, list):
                for exchange in exchanges:
                    if isinstance(exchange, dict) and exchange.get("host"):
                        _add_host(ctx.http_hosts, exchange.get("host"))
            if host or http.get("user_agent") or http.get("server") or exchanges:
                ctx.protocols.add("http")

        meta = _get(flow, "meta")
        if isinstance(meta, dict):
            tls_meta = meta.get("tls")
            if isinstance(tls_meta, dict):
                if tls_meta:
                    ctx.protocols.add("tls")
                _add_host(ctx.tls_snis, tls_meta.get("sni"))
                _add_text(ctx.ja3_fingerprints, tls_meta.get("ja3"))
                _add_text(ctx.ja3_fingerprints, tls_meta.get("ja3s"))
            dns_meta = meta.get("dns")
            if isinstance(dns_meta, dict):
                if dns_meta:
                    ctx.protocols.add("dns")
                qnames = dns_meta.get("qnames")
                if isinstance(qnames, list):
                    for name in qnames:
                        _add_host(ctx.dns_names, name)
                domains = dns_meta.get("domains")
                if isinstance(domains, list):
                    for name in domains:
                        _add_host(ctx.dns_names, name)
            if isinstance(meta.get("http"), dict):
                if meta.get("http"):
                    ctx.protocols.add("http")
            for proto in ("smtp", "ftp", "smb", "modbus", "mqtt", "ssh", "icmp"):
                if meta.get(proto):
                    ctx.protocols.add(proto)

    for record in dns_records or []:
        if record is None:
            continue
        name = _get(record, "query_name") or _get(record, "qname") or _get(record, "domain")
        _add_host(ctx.dns_names, name)
        ctx.protocols.add("dns")
    for session in tls_sessions or []:
        if session is None:
            continue
        ctx.protocols.add("tls")
        _add_host(ctx.tls_snis, _get(session, "sni"))
        _add_text(ctx.ja3_fingerprints, _get(session, "ja3"))
        _add_text(ctx.ja3_fingerprints, _get(session, "ja3s"))
    return ctx


def _as_list(value: Any) -> list:
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        return [v for v in value if v is not None]
    return [value]


def _suffix_hit(host: str, suffix: str) -> bool:
    return host == suffix or host.endswith("." + suffix)


def _match_rule(rule: Any, ctx: AppContext) -> Optional[dict[str, list]]:
    match = _get(rule, "match")
    if not isinstance(match, dict) or not match:
        return None
    if set(match.keys()) <= {"dst_ports"}:
        return None
    evidence: dict[str, list] = {}
    protocols = set(_norm_text(p) for p in _as_list(match.get("protocols")) if _norm_text(p))
    if protocols:
        hit = sorted(protocols & ctx.protocols)
        if not hit:
            return None
        evidence["protocols"] = hit
    for key, raw_values in match.items():
        if key == "protocols":
            continue
        values = _as_list(raw_values)
        if not values:
            continue
        hit: list = []
        if key in ("http_hosts", "tls_sni", "dns_domains"):
            observed = {
                "http_hosts": ctx.http_hosts,
                "tls_sni": ctx.tls_snis,
                "dns_domains": ctx.dns_names,
            }[key]
            wanted = set(_norm_host(v) for v in values if _norm_host(v))
            hit = sorted(observed & wanted)
        elif key in ("http_host_suffixes", "tls_sni_suffixes", "dns_suffixes"):
            observed = {
                "http_host_suffixes": ctx.http_hosts,
                "tls_sni_suffixes": ctx.tls_snis,
                "dns_suffixes": ctx.dns_names,
            }[key]
            suffixes = sorted(set(_norm_host(v) for v in values if _norm_host(v)))
            hit = [s for s in suffixes if any(_suffix_hit(h, s) for h in observed)]
        elif key in ("http_user_agent_contains", "http_server_contains"):
            observed = ctx.user_agents if key == "http_user_agent_contains" else ctx.servers
            tokens = sorted(set(_norm_text(v) for v in values if _norm_text(v)))
            hit = [t for t in tokens if any(t in o for o in observed)]
        elif key == "tls_ja3":
            wanted = set(_norm_text(v) for v in values if _norm_text(v))
            hit = sorted(ctx.ja3_fingerprints & wanted)
        elif key == "dst_ports":
            ports: set[int] = set()
            for v in values:
                p = _as_port(v)
                if p is not None:
                    ports.add(p)
            hit = sorted(ctx.dst_ports & ports)
        else:
            return None
        if not hit:
            return None
        evidence[key] = hit
    if not evidence:
        return None
    return evidence


def _specificity(match: dict) -> int:
    score = 0
    for key, value in match.items():
        if key == "protocols" or not value:
            continue
        if key in _EXACT_WEIGHT:
            score += _EXACT_WEIGHT[key]
        elif key in _SUFFIX_WEIGHT:
            score += _SUFFIX_WEIGHT[key]
        elif key in _CONTAINS_WEIGHT:
            score += _CONTAINS_WEIGHT[key]
        elif key == "dst_ports":
            score += 0
        else:
            score += 1
    return score


def scan_rules(rules: Iterable[Any], ctx: AppContext) -> list[AppMatch]:
    """Match enabled application signatures; returns most specific matches first."""
    matches: list[AppMatch] = []
    for rule in rules or []:
        if not _get(rule, "enabled", True):
            continue
        match = _get(rule, "match")
        if not isinstance(match, dict):
            continue
        try:
            evidence = _match_rule(rule, ctx)
            if evidence is None:
                continue
            raw_conf = _get(rule, "confidence", 80.0)
            try:
                confidence = float(raw_conf) if raw_conf is not None else 0.0
            except (TypeError, ValueError):
                confidence = 0.0
            tags = [t for t in (_get(rule, "tags") or []) if isinstance(t, str)]
            matches.append(
                AppMatch(
                    app_id=str(_get(rule, "app_id", "")),
                    name=str(_get(rule, "name", "") or ""),
                    category=str(_get(rule, "category", "generic") or "generic"),
                    protocol=str(_get(rule, "protocol", "any") or "any"),
                    severity=str(_get(rule, "severity", "medium") or "medium"),
                    confidence=confidence,
                    tags=tags,
                    evidence=evidence,
                    score=_specificity(match),
                )
            )
        except Exception:  # noqa: BLE001 - one bad rule must not break flow analysis
            logger.debug("application signature %s matching failed", _get(rule, "app_id"), exc_info=True)
    matches.sort(key=lambda m: (-m.score, -m.confidence, m.app_id))
    return matches


__all__ = ["AppContext", "AppMatch", "build_context", "scan_rules"]
