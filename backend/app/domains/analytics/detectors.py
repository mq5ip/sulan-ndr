"""Builtin behavioural / anomaly detectors.

Every detector receives (db, spec, config, start, end, limit, deadline) and
returns a DetectorResult with AlertSpec objects.  Detectors never commit; the
service layer turns AlertSpec into the unified Alert table via upsert_alert()
(which publishes alert.created / alert.updated on the event bus after commit).

Evidence convention (docs/API.md §6):
    {"detector", "params", "observed", "threshold", "window": {"start","end"},
     "sample": [...<=10], "contributions"?: [...], "observed_detail"?: {...}}
Dedup key convention: "<detector>:<entity_type>:<entity>:<bucket>".
"""
from __future__ import annotations

import hashlib
import re
import time
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.core import utcnow
from app.core.time import ensure_utc, to_iso
from app.models import DnsRecord, Flow, TlsSession

from . import heuristics as H
from .baselines import _metric_value, flow_select, hour_profile, scan_flows
from .registry import DetectorSpec, get_spec

RUN_TIMEOUT_SECONDS = 20.0

# ---------------------------------------------------------------------------
# result / alert specs
# ---------------------------------------------------------------------------

@dataclass
class AlertSpec:
    detector: str
    title: str
    description: str
    severity: str
    confidence: float
    dedup_key: str
    evidence: dict[str, Any]
    tags: list[str] = field(default_factory=list)
    fields: dict[str, Any] = field(default_factory=dict)


@dataclass
class DetectorResult:
    scanned: int = 0
    alerts: list[AlertSpec] = field(default_factory=list)
    truncated: bool = False


# ---------------------------------------------------------------------------
# shared helpers
# ---------------------------------------------------------------------------

def bucket_of(ts: datetime, window_seconds: int | float) -> int:
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    return int(ts.timestamp() // max(1, int(window_seconds)))


def bucket_start(ts: datetime, window_seconds: int | float) -> datetime:
    epoch = bucket_of(ts, window_seconds) * max(1, int(window_seconds))
    return datetime.fromtimestamp(epoch, tz=timezone.utc)


def make_dedup_key(detector: str, entity_type: str, entity: Any, bucket: Any) -> str:
    ent = str(entity)
    key = f"{detector}:{entity_type}:{ent}:{bucket}"
    if len(key) > 128:
        ent = ent[:60] + "~" + hashlib.sha1(ent.encode("utf-8", "ignore")).hexdigest()[:10]
        key = f"{detector}:{entity_type}:{ent}:{bucket}"
    return key[:128]


def _conf(observed: float, threshold: float) -> float:
    """Confidence 0-100 that grows with observed/threshold (70..95)."""
    if threshold <= 0:
        return 80.0
    ratio = max(0.0, (observed - threshold) / max(threshold, 1e-9))
    return round(min(95.0, 70.0 + 25.0 * min(1.0, ratio)), 1)


def make_evidence(
    detector: str,
    params: dict[str, Any],
    observed: Any,
    threshold: Any,
    ws: datetime | None,
    we: datetime | None,
    sample: list[dict[str, Any]] | None = None,
    *,
    contributions: list[dict[str, Any]] | None = None,
    observed_detail: dict[str, Any] | None = None,
) -> dict[str, Any]:
    ev: dict[str, Any] = {
        "detector": detector,
        "params": params,
        "observed": observed,
        "threshold": threshold,
        "window": {"start": to_iso(ws) if ws else None, "end": to_iso(we) if we else None},
        "sample": (sample or [])[:10],
    }
    if contributions:
        ev["contributions"] = contributions
    if observed_detail is not None:
        ev["observed_detail"] = observed_detail
    return ev


def flow_sample(row) -> dict[str, Any]:
    ts = getattr(row, "start_time", None)
    return {
        "flow_id": getattr(row, "id", None),
        "time": to_iso(ts) if ts else None,
        "src_ip": getattr(row, "src_ip", None),
        "dst_ip": getattr(row, "dst_ip", None),
        "dst_port": getattr(row, "dst_port", None),
        "protocol": getattr(row, "protocol", None),
    }


def _deadline_hit(deadline: float | None) -> bool:
    return deadline is not None and time.monotonic() > deadline


# ---------------------------------------------------------------------------
# 1. port_scan (anomaly, T1046)
# ---------------------------------------------------------------------------

def detect_port_scan(db: Session, spec: DetectorSpec, config: dict, start: datetime, end: datetime,
                     limit: int, deadline: float | None) -> DetectorResult:
    name = spec.name
    res = DetectorResult()
    ws = int(config["window_seconds"])
    threshold = int(config["threshold"])
    rows = db.execute(
        select(Flow.id, Flow.start_time, Flow.src_ip, Flow.dst_ip, Flow.dst_port, Flow.protocol)
        .where(Flow.start_time >= start, Flow.start_time <= end)
        .order_by(Flow.start_time.asc(), Flow.id.asc())
        .limit(limit)
    ).all()
    res.scanned = len(rows)
    res.truncated = len(rows) >= limit
    groups: dict[str, list] = defaultdict(list)
    for r in rows:
        if r.start_time is None or r.dst_port is None or r.src_ip is None:
            continue
        groups[r.src_ip].append((r.start_time, int(r.dst_port), r))
    for src, events in groups.items():
        if _deadline_hit(deadline):
            res.truncated = True
            break
        if len(events) < threshold:
            continue
        events.sort(key=lambda e: e[0])
        best = H.best_distinct_window(events, ws)
        cnt = best["count"]
        if cnt < threshold:
            continue
        sev = "critical" if cnt >= threshold * 4 else "high" if cnt >= threshold * 2 else "medium"
        ev = make_evidence(
            name, {"window_seconds": ws, "threshold": threshold}, cnt, threshold,
            best["start"], best["end"],
            [flow_sample(e[2]) for e in sorted(best["events"], key=lambda e: e[0])],
            contributions=[{"feature": "distinct_ports", "value": cnt,
                            "weight": round(min(1.0, cnt / max(threshold * 4, 1)), 3),
                            "reason": f"窗口内不同目的端口数 {cnt}（阈值 {threshold}）"}],
            observed_detail={"distinct_ports": cnt, "ports": sorted(set(best["values"]))[:64]},
        )
        res.alerts.append(AlertSpec(
            detector=name,
            title=f"端口扫描行为: {src} 在 {ws}s 内访问 {cnt} 个端口",
            description=f"源 IP {src} 在 {ws} 秒滑动窗口内访问了 {cnt} 个不同目的端口（阈值 {threshold}），疑似端口扫描/服务探测。",
            severity=sev,
            confidence=_conf(cnt, threshold),
            dedup_key=make_dedup_key(name, "src_ip", src, bucket_of(best["end"], ws)),
            evidence=ev,
            tags=["scan", "port_scan"],
            fields={"src_ip": src},
        ))
    return res


# ---------------------------------------------------------------------------
# 2. host_sweep (anomaly, T1018)
# ---------------------------------------------------------------------------

def detect_host_sweep(db: Session, spec: DetectorSpec, config: dict, start: datetime, end: datetime,
                      limit: int, deadline: float | None) -> DetectorResult:
    name = spec.name
    res = DetectorResult()
    ws = int(config["window_seconds"])
    threshold = int(config["threshold"])
    rows = db.execute(
        select(Flow.id, Flow.start_time, Flow.src_ip, Flow.dst_ip, Flow.dst_port, Flow.protocol)
        .where(Flow.start_time >= start, Flow.start_time <= end)
        .order_by(Flow.start_time.asc(), Flow.id.asc())
        .limit(limit)
    ).all()
    res.scanned = len(rows)
    res.truncated = len(rows) >= limit
    groups: dict[str, list] = defaultdict(list)
    for r in rows:
        if r.start_time is None or not r.dst_ip or not r.src_ip:
            continue
        groups[r.src_ip].append((r.start_time, r.dst_ip, r))
    for src, events in groups.items():
        if _deadline_hit(deadline):
            res.truncated = True
            break
        if len(events) < threshold:
            continue
        events.sort(key=lambda e: e[0])
        best = H.best_distinct_window(events, ws)
        cnt = best["count"]
        if cnt < threshold:
            continue
        sev = "critical" if cnt >= threshold * 4 else "high" if cnt >= threshold * 2 else "medium"
        ev = make_evidence(
            name, {"window_seconds": ws, "threshold": threshold}, cnt, threshold,
            best["start"], best["end"],
            [flow_sample(e[2]) for e in sorted(best["events"], key=lambda e: e[0])],
            contributions=[{"feature": "distinct_hosts", "value": cnt,
                            "weight": round(min(1.0, cnt / max(threshold * 4, 1)), 3),
                            "reason": f"窗口内不同目的主机数 {cnt}（阈值 {threshold}）"}],
            observed_detail={"distinct_hosts": cnt, "hosts": sorted(set(best["values"]))[:64]},
        )
        res.alerts.append(AlertSpec(
            detector=name,
            title=f"主机扫描行为: {src} 在 {ws}s 内探测 {cnt} 个主机",
            description=f"源 IP {src} 在 {ws} 秒滑动窗口内访问了 {cnt} 个不同目的主机（阈值 {threshold}），疑似主机发现/嗅探。",
            severity=sev,
            confidence=_conf(cnt, threshold),
            dedup_key=make_dedup_key(name, "src_ip", src, bucket_of(best["end"], ws)),
            evidence=ev,
            tags=["scan", "host_sweep"],
            fields={"src_ip": src},
        ))
    return res


# ---------------------------------------------------------------------------
# 3. brute_force (behavior, T1110)
# ---------------------------------------------------------------------------

_FAILED_TCP_STATES = {"S0", "REJ", "RST", "RSTO", "RSTR"}
_FAILED_META_STATUS = {"failed", "failure", "rejected", "denied", "error", "unauthorized", "locked"}


def _is_failed_or_short(row, short_conn_ms: int) -> bool:
    if row.duration_ms is not None and row.duration_ms <= short_conn_ms:
        return True
    state = str(getattr(row, "tcp_state", "") or "").upper()
    if state in _FAILED_TCP_STATES:
        return True
    meta = getattr(row, "meta", None)
    if isinstance(meta, dict):
        for key in ("failed", "auth_failed", "login_failed"):
            if meta.get(key) is True:
                return True
        for key in ("success",):
            if meta.get(key) is False:
                return True
        status = meta.get("status") or meta.get("result")
        if isinstance(status, str) and status.strip().lower() in _FAILED_META_STATUS:
            return True
    packets_rev = getattr(row, "packets_rev", None)
    if packets_rev is not None and int(packets_rev) == 0:
        return True
    return False


def detect_brute_force(db: Session, spec: DetectorSpec, config: dict, start: datetime, end: datetime,
                        limit: int, deadline: float | None) -> DetectorResult:
    name = spec.name
    res = DetectorResult()
    ws = int(config["window_seconds"])
    threshold = int(config["threshold"])
    short_ms = int(config["short_conn_ms"])
    ports = [int(p) for p in config["ports"]]
    if not ports:
        return res
    rows = db.execute(
        select(
            Flow.id, Flow.start_time, Flow.src_ip, Flow.dst_ip, Flow.dst_port, Flow.protocol,
            Flow.app_protocol, Flow.duration_ms, Flow.tcp_state, Flow.meta, Flow.packets_rev,
        )
        .where(Flow.start_time >= start, Flow.start_time <= end, Flow.dst_port.in_(ports))
        .order_by(Flow.start_time.asc(), Flow.id.asc())
        .limit(limit)
    ).all()
    res.scanned = len(rows)
    res.truncated = len(rows) >= limit
    groups: dict[tuple, list] = defaultdict(list)
    for r in rows:
        if r.start_time is None or not r.src_ip or not r.dst_ip or r.dst_port is None:
            continue
        if not _is_failed_or_short(r, short_ms):
            continue
        groups[(r.src_ip, r.dst_ip, int(r.dst_port))].append((r.start_time, r))
    for (src, dst, port), events in groups.items():
        if _deadline_hit(deadline):
            res.truncated = True
            break
        if len(events) < threshold:
            continue
        events.sort(key=lambda e: e[0])
        best = H.best_count_window(events, ws)
        cnt = best["count"]
        if cnt < threshold:
            continue
        sev = "critical" if cnt >= threshold * 4 else "high" if cnt >= threshold * 2 else "medium"
        service = f"{src}>{dst}:{port}"
        ev = make_evidence(
            name,
            {"window_seconds": ws, "threshold": threshold, "short_conn_ms": short_ms, "ports": ports},
            cnt, threshold, best["start"], best["end"],
            [flow_sample(e[1]) for e in best["events"]],
            contributions=[{"feature": "failed_connections", "value": cnt,
                            "weight": round(min(1.0, cnt / max(threshold * 4, 1)), 3),
                            "reason": f"窗口内失败/短连接 {cnt} 次（阈值 {threshold}）"}],
            observed_detail={"failed_connections": cnt, "dst_ip": dst, "dst_port": port},
        )
        res.alerts.append(AlertSpec(
            detector=name,
            title=f"暴力破解行为: {src} → {dst}:{port} 共 {cnt} 次失败/短连接",
            description=f"源 IP {src} 在 {ws} 秒窗口内对 {dst}:{port} 发起 {cnt} 次失败或短连接（阈值 {threshold}），疑似暴力破解/口令喷洒。",
            severity=sev,
            confidence=_conf(cnt, threshold),
            dedup_key=make_dedup_key(name, "service", service, bucket_of(best["end"], ws)),
            evidence=ev,
            tags=["brute_force", "credential"],
            fields={"src_ip": src, "dst_ip": dst, "dst_port": port,
                    "protocol": getattr(best["events"][-1][1], "protocol", None)},
        ))
    return res


# ---------------------------------------------------------------------------
# 4. dns_tunnel (behavior, T1071.004)
# ---------------------------------------------------------------------------

def detect_dns_tunnel(db: Session, spec: DetectorSpec, config: dict, start: datetime, end: datetime,
                      limit: int, deadline: float | None) -> DetectorResult:
    name = spec.name
    res = DetectorResult()
    ws = int(config["window_seconds"])
    min_queries = int(config["min_queries"])
    avg_label_thr = float(config["avg_label_length"])
    txt_thr = int(config["txt_threshold"])
    entropy_thr = float(config["entropy_threshold"])
    rows = db.execute(
        select(DnsRecord.id, DnsRecord.query_time, DnsRecord.src_ip, DnsRecord.query_name,
               DnsRecord.query_type, DnsRecord.response_size)
        .where(DnsRecord.query_time >= start, DnsRecord.query_time <= end)
        .order_by(DnsRecord.query_time.asc(), DnsRecord.id.asc())
        .limit(limit)
    ).all()
    res.scanned = len(rows)
    res.truncated = len(rows) >= limit
    # group by (src_ip, base_domain, bucket)
    groups: dict[tuple, list] = defaultdict(list)
    for r in rows:
        if r.query_time is None or not r.query_name or not r.src_ip:
            continue
        qname = H.normalize_domain(r.query_name)
        if not qname or "." not in qname:
            continue
        _labels, base, _main = H.split_domain(qname)
        groups[(r.src_ip, base, bucket_of(r.query_time, ws))].append(r)
    for (src, base, bkt), records in groups.items():
        if _deadline_hit(deadline):
            res.truncated = True
            break
        count = len(records)
        txt_count = sum(1 for r in records if str(r.query_type or "").upper() == "TXT")
        null_count = sum(1 for r in records if str(r.query_type or "").upper() == "NULL")
        label_lengths: list[int] = []
        subdomains: list[str] = []
        for r in records:
            qname = H.normalize_domain(r.query_name)
            labels = qname.split(".")
            label_lengths.append(max((len(l) for l in labels), default=0))
            base_labels = base.split(".")
            if len(labels) > len(base_labels):
                sub = ".".join(labels[:-len(base_labels)])
                if sub:
                    subdomains.append(sub)
        avg_label = sum(label_lengths) / count if count else 0.0
        max_label = max(label_lengths) if label_lengths else 0
        sub_entropies = [H.shannon_entropy(s.replace(".", "")) for s in subdomains]
        avg_entropy = sum(sub_entropies) / len(sub_entropies) if sub_entropies else 0.0
        reasons: list[str] = []
        high_volume = count >= min_queries
        long_labels = count >= 3 and avg_label >= avg_label_thr
        txt_abuse = (txt_count + null_count) >= txt_thr
        high_entropy = count >= 3 and avg_entropy >= entropy_thr
        if high_volume:
            reasons.append("high_query_volume")
        if long_labels:
            reasons.append("long_labels")
        if txt_abuse:
            reasons.append("txt_null_abuse")
        if high_entropy:
            reasons.append("high_entropy_subdomain")
        if not reasons:
            continue
        contributions = [
            {"feature": "query_volume", "value": count,
             "weight": round(min(1.0, count / max(min_queries * 2, 1)), 3),
             "reason": f"窗口内查询 {count} 次（阈值 {min_queries}）"},
            {"feature": "avg_max_label_length", "value": round(avg_label, 2),
             "weight": round(min(1.0, avg_label / max(avg_label_thr * 2, 1)), 3),
             "reason": f"平均最长标签长度 {avg_label:.1f}（阈值 {avg_label_thr}）"},
            {"feature": "txt_null_queries", "value": txt_count + null_count,
             "weight": round(min(1.0, (txt_count + null_count) / max(txt_thr * 2, 1)), 3),
             "reason": f"TXT/NULL 查询 {txt_count + null_count} 次（阈值 {txt_thr}）"},
            {"feature": "subdomain_entropy", "value": round(avg_entropy, 3),
             "weight": round(min(1.0, avg_entropy / max(entropy_thr * 2, 1)), 3),
             "reason": f"子域平均熵 {avg_entropy:.2f}（阈值 {entropy_thr}）"},
        ]
        raw_score = (
            0.30 * min(1.0, count / max(min_queries, 1))
            + 0.30 * min(1.0, avg_label / max(avg_label_thr, 1))
            + 0.25 * min(1.0, (txt_count + null_count) / max(txt_thr, 1))
            + 0.25 * min(1.0, avg_entropy / max(entropy_thr, 1))
        )
        confidence = round(min(95.0, 45.0 + 50.0 * min(1.0, raw_score)), 1)
        if long_labels and txt_abuse:
            sev = "critical"
        elif (long_labels or txt_abuse) and high_volume:
            sev = "high"
        else:
            sev = "medium"
        bkt_ts = datetime.fromtimestamp(bkt * ws, tz=timezone.utc)
        w_end = records[-1].query_time if records else bkt_ts
        sample = [
            {"dns_record_id": r.id, "time": to_iso(r.query_time), "src_ip": r.src_ip,
             "query_name": r.query_name, "query_type": r.query_type, "response_size": r.response_size}
            for r in records[:10]
        ]
        ev = make_evidence(
            name,
            {"window_seconds": ws, "min_queries": min_queries, "avg_label_length": avg_label_thr,
             "txt_threshold": txt_thr, "entropy_threshold": entropy_thr},
            count,
            {"min_queries": min_queries, "avg_label_length": avg_label_thr,
             "txt_threshold": txt_thr, "entropy_threshold": entropy_thr},
            bkt_ts, w_end, sample,
            contributions=contributions,
            observed_detail={
                "queries": count, "base_domain": base, "src_ip": src,
                "avg_label_length": round(avg_label, 2), "max_label_length": max_label,
                "txt_queries": txt_count, "null_queries": null_count,
                "avg_subdomain_entropy": round(avg_entropy, 3),
                "unique_subdomains": len(set(subdomains)),
                "reasons": reasons, "tunnel_score": round(raw_score, 3),
            },
        )
        res.alerts.append(AlertSpec(
            detector=name,
            title=f"DNS 隧道嫌疑: {src} → {base}（{count} 次查询，原因: {','.join(reasons)}）",
            description=f"源 IP {src} 在 {ws}s 窗口内对 {base} 发起 {count} 次查询，平均最长标签 {avg_label:.1f}，"
                        f"TXT/NULL {txt_count + null_count} 次，子域平均熵 {avg_entropy:.2f}，疑似 DNS 隧道数据外传/命令控制。",
            severity=sev,
            confidence=confidence,
            dedup_key=make_dedup_key(name, "domain", f"{src}_{base}", bkt),
            evidence=ev,
            tags=["dns", "tunnel"],
            fields={"src_ip": src, "app_protocol": "DNS", "protocol": "UDP",
                    "dns_record_id": records[0].id if records else None},
        ))
    return res


# ---------------------------------------------------------------------------
# 5. dga_domain (behavior, T1568.002)
# ---------------------------------------------------------------------------

def detect_dga_domain(db: Session, spec: DetectorSpec, config: dict, start: datetime, end: datetime,
                      limit: int, deadline: float | None) -> DetectorResult:
    name = spec.name
    res = DetectorResult()
    min_score = float(config["min_score"])
    min_label_len = int(config["min_label_length"])
    whitelist = list(config["whitelist"])
    max_alerts = int(config["max_alerts"])
    rows = db.execute(
        select(DnsRecord.id, DnsRecord.query_time, DnsRecord.src_ip, DnsRecord.query_name, DnsRecord.query_type)
        .where(DnsRecord.query_time >= start, DnsRecord.query_time <= end)
        .order_by(DnsRecord.query_time.asc(), DnsRecord.id.asc())
        .limit(limit)
    ).all()
    res.scanned = len(rows)
    res.truncated = len(rows) >= limit
    cache: dict[str, dict] = {}
    groups: dict[tuple, dict] = {}
    for r in rows:
        if _deadline_hit(deadline):
            res.truncated = True
            break
        if r.query_time is None or not r.query_name or not r.src_ip:
            continue
        qtype = str(r.query_type or "").upper()
        if qtype in {"PTR", "SOA", "NS", "SRV", "MX"}:
            continue
        domain = H.normalize_domain(r.query_name)
        if not domain or "." not in domain:
            continue
        if H.domain_in_list(domain, whitelist):
            continue
        if domain not in cache:
            labels, _base, main = H.split_domain(domain)
            if len(main) < min_label_len:
                cache[domain] = {"skip": True}
            else:
                cache[domain] = H.dga_score(domain)
        scored = cache[domain]
        if scored.get("skip") or scored.get("score", 0.0) < min_score:
            continue
        key = (r.src_ip, domain)
        g = groups.get(key)
        if g is None:
            g = {
                "domain": domain, "src_ip": r.src_ip, "count": 0,
                "first": r.query_time, "last": r.query_time, "score": scored["score"],
                "features": scored["features"], "contributions": scored["contributions"],
                "records": [], "first_record_id": r.id,
            }
            groups[key] = g
        g["count"] += 1
        g["last"] = max(g["last"], r.query_time)
        g["score"] = max(g["score"], scored["score"])
        if len(g["records"]) < 10:
            g["records"].append(r)
    if len(groups) > max_alerts:
        res.truncated = True
    ordered = sorted(groups.values(), key=lambda g: (-g["score"], g["domain"]))[:max_alerts]
    for g in ordered:
        if _deadline_hit(deadline):
            res.truncated = True
            break
        score = float(g["score"])
        if score >= 0.90:
            sev = "critical"
        elif score >= 0.80:
            sev = "high"
        else:
            sev = "medium"
        domain = g["domain"]
        ev = make_evidence(
            name,
            {"min_score": min_score, "min_label_length": min_label_len, "whitelist_size": len(whitelist)},
            score, min_score, g["first"], g["last"],
            [{"dns_record_id": r.id, "time": to_iso(r.query_time), "src_ip": r.src_ip,
              "query_name": r.query_name, "query_type": r.query_type} for r in g["records"]],
            contributions=g["contributions"],
            observed_detail={"domain": domain, "src_ip": g["src_ip"], "queries": g["count"],
                             "features": g["features"]},
        )
        res.alerts.append(AlertSpec(
            detector=name,
            title=f"DGA 域名: {domain}（评分 {score:.2f}，源 {g['src_ip']}）",
            description=f"域名 {domain} 的 DGA 评分为 {score:.2f}（阈值 {min_score}），"
                        f"主标签 {g['features'].get('main_label')} 长度 {g['features'].get('label_length')}、"
                        f"熵 {g['features'].get('entropy')}、数字占比 {g['features'].get('digit_ratio')}，疑似 DGA 算法生成域名。",
            severity=sev,
            confidence=round(score * 100, 1),
            dedup_key=make_dedup_key(name, "domain", f"{g['src_ip']}_{domain}",
                                     bucket_of(g["last"], 3600)),
            evidence=ev,
            tags=["dga", "dns"],
            fields={"src_ip": g["src_ip"], "app_protocol": "DNS", "protocol": "UDP",
                    "dns_record_id": g["first_record_id"]},
        ))
    return res


# ---------------------------------------------------------------------------
# 6. c2_beacon (behavior, T1071)
# ---------------------------------------------------------------------------

def detect_c2_beacon(db: Session, spec: DetectorSpec, config: dict, start: datetime, end: datetime,
                     limit: int, deadline: float | None) -> DetectorResult:
    name = spec.name
    res = DetectorResult()
    min_conn = int(config["min_connections"])
    max_cv = float(config["max_cv"])
    min_iv = float(config["min_interval_seconds"])
    max_iv = float(config["max_interval_seconds"])
    rows = db.execute(
        select(Flow.id, Flow.start_time, Flow.src_ip, Flow.dst_ip, Flow.dst_port, Flow.protocol,
               Flow.app_protocol)
        .where(Flow.start_time >= start, Flow.start_time <= end)
        .order_by(Flow.start_time.asc(), Flow.id.asc())
        .limit(limit)
    ).all()
    res.scanned = len(rows)
    res.truncated = len(rows) >= limit
    groups: dict[tuple, list] = defaultdict(list)
    for r in rows:
        if r.start_time is None or not r.src_ip or not r.dst_ip:
            continue
        proto = str(r.protocol or "").upper()
        groups[(r.src_ip, r.dst_ip, int(r.dst_port) if r.dst_port is not None else 0, proto)].append(r)
    for (src, dst, port, proto), records in groups.items():
        if _deadline_hit(deadline):
            res.truncated = True
            break
        if len(records) < min_conn:
            continue
        times = [r.start_time for r in records]
        stats = H.beacon_analysis(times, min_iv, max_iv)
        if not stats["is_periodic"] or stats["interval_count"] < min_conn - 1:
            continue
        cv = stats["cv"]
        if cv is None or cv > max_cv:
            continue
        count = stats["count"]
        periodic_score = min(1.0, count / max(min_conn * 2, 1)) * (1.0 - min(1.0, cv / max(max_cv, 1e-9) * 0.5))
        if count >= min_conn * 3 and cv <= max_cv / 2:
            sev = "critical"
        elif count >= min_conn * 2 and cv <= max_cv * 0.6:
            sev = "high"
        else:
            sev = "medium"
        confidence = round(min(95.0, 60.0 + 35.0 * max(0.0, periodic_score)), 1)
        entity = f"{src}>{dst}:{port}/{proto}"
        contributions = [
            {"feature": "connection_count", "value": count,
             "weight": round(min(1.0, count / max(min_conn * 3, 1)), 3),
             "reason": f"回连 {count} 次（阈值 {min_conn}）"},
            {"feature": "interval_cv", "value": cv,
             "weight": round(max(0.0, 1.0 - cv / max(max_cv, 1e-9)), 3),
             "reason": f"间隔变异系数 {cv}（上限 {max_cv}）"},
            {"feature": "mean_interval_seconds", "value": stats["mean_interval"],
             "weight": 0.0,
             "reason": f"平均间隔 {stats['mean_interval']}s（允许 {min_iv}-{max_iv}s）"},
        ]
        ev = make_evidence(
            name,
            {"min_connections": min_conn, "max_cv": max_cv,
             "min_interval_seconds": min_iv, "max_interval_seconds": max_iv},
            {"connections": count, "cv": cv, "mean_interval_seconds": stats["mean_interval"]},
            {"min_connections": min_conn, "max_cv": max_cv},
            records[0].start_time, records[-1].start_time,
            [flow_sample(r) for r in records[:10]],
            contributions=contributions,
            observed_detail={
                "connections": count, "interval_count": stats["interval_count"],
                "mean_interval_seconds": stats["mean_interval"],
                "stddev_interval_seconds": stats["stddev_interval"],
                "cv": cv, "min_interval": stats["min_interval"], "max_interval": stats["max_interval"],
                "src_ip": src, "dst_ip": dst, "dst_port": port, "protocol": proto,
                "periodic_score": round(periodic_score, 3),
            },
        )
        res.alerts.append(AlertSpec(
            detector=name,
            title=f"C2 信标心跳: {src} → {dst}:{port} 回连 {count} 次（间隔约 {stats['mean_interval']}s，CV={cv}）",
            description=f"源 IP {src} 对 {dst}:{port}/{proto} 在窗口内回连 {count} 次，平均间隔 {stats['mean_interval']}s，"
                        f"标准差 {stats['stddev_interval']}s，变异系数 {cv}（上限 {max_cv}），呈明显周期性，疑似 C2 信标。",
            severity=sev,
            confidence=confidence,
            dedup_key=make_dedup_key(name, "beacon", entity, bucket_of(records[-1].start_time, max(60, int(max_iv)))),
            evidence=ev,
            tags=["beacon", "c2"],
            fields={"src_ip": src, "dst_ip": dst, "dst_port": port, "protocol": proto,
                    "flow_id": records[0].id},
        ))
    return res


# ---------------------------------------------------------------------------
# 7. data_exfiltration (behavior, T1041)
# ---------------------------------------------------------------------------

def detect_data_exfiltration(db: Session, spec: DetectorSpec, config: dict, start: datetime, end: datetime,
                             limit: int, deadline: float | None) -> DetectorResult:
    name = spec.name
    res = DetectorResult()
    ws = int(config["window_seconds"])
    min_upload = float(config["min_upload_bytes"])
    z_thr = float(config["zscore_threshold"])
    baseline_days = int(config["baseline_days"])
    min_samples = int(config["min_baseline_samples"])
    rows = db.execute(
        select(
            Flow.id, Flow.start_time, Flow.src_ip, Flow.dst_ip, Flow.dst_port, Flow.protocol,
            Flow.app_protocol, Flow.bytes_total, Flow.bytes_fwd, Flow.bytes_rev,
            Flow.packets_total, Flow.src_asset_id,
        )
        .where(Flow.start_time >= start, Flow.start_time <= end)
        .order_by(Flow.start_time.asc(), Flow.id.asc())
        .limit(limit)
    ).all()
    res.scanned = len(rows)
    res.truncated = len(rows) >= limit
    # only internal -> external upload traffic
    events_by_src: dict[str, list] = defaultdict(list)
    for r in rows:
        if r.start_time is None or not r.src_ip or not r.dst_ip:
            continue
        if not H.is_internal_ip(r.src_ip) or H.is_internal_ip(r.dst_ip):
            continue
        up = float(r.bytes_fwd if r.bytes_fwd is not None else 0.0)
        if up <= 0:
            continue
        events_by_src[r.src_ip].append((r.start_time, up, r))
    if not events_by_src:
        return res
    # baseline: hour-of-day profile of upload bytes from previous days
    base_rows, base_truncated = scan_flows(db, start - timedelta(days=baseline_days), start, limit=100000)
    if base_truncated:
        res.truncated = True
    base_filtered = [
        r for r in base_rows
        if r.start_time is not None and r.src_ip and r.dst_ip
        and H.is_internal_ip(r.src_ip) and not H.is_internal_ip(r.dst_ip)
    ]
    base_profile = hour_profile(base_filtered, "bytes", end_before=start)
    for src, events in events_by_src.items():
        if _deadline_hit(deadline):
            res.truncated = True
            break
        events.sort(key=lambda e: e[0])
        best = H.best_sum_window(events, ws)
        best_sum = float(best["sum"])
        if not best["end"]:
            continue
        hour = best["end"].hour
        base_samples = base_profile.get((src, hour), [])
        # current hour-of-day upload total (partial hour when start is mid-hour)
        cur_hour_total = sum(
            float(e[1]) for e in events if e[0].hour == hour and e[0].date() == best["end"].date()
        )
        base_mean = H.mean(base_samples)
        base_std = H.stdev(base_samples)
        if base_std > 0:
            z = (cur_hour_total - base_mean) / base_std
        elif cur_hour_total > base_mean:
            z = 10.0
        else:
            z = 0.0
        primary = best_sum >= min_upload
        secondary = (len(base_samples) >= min_samples and z >= z_thr and cur_hour_total > 0
                     and best_sum >= 0.25 * min_upload)
        if not primary and not secondary:
            continue
        ratio = best_sum / max(min_upload, 1.0)
        if primary:
            sev = "critical" if ratio >= 5 else "high" if ratio >= 2 else "medium"
            confidence = round(min(95.0, 65.0 + 30.0 * min(1.0, ratio / 5.0)), 1)
        else:
            sev = "high" if z >= 5 else "medium"
            confidence = round(min(90.0, 60.0 + min(1.0, z / (z_thr * 3)) * 30.0), 1)
        contributions = [
            {"feature": "window_upload_bytes", "value": round(best_sum, 2),
             "weight": round(min(1.0, best_sum / max(min_upload, 1.0)), 3),
             "reason": f"滑动窗口上行 {best_sum:.0f} 字节（绝对阈值 {min_upload:.0f}）"},
            {"feature": "baseline_zscore", "value": round(z, 3),
             "weight": round(min(1.0, z / max(z_thr * 3, 1e-9)), 3),
             "reason": f"同小时基线 z-score {z:.2f}（阈值 {z_thr}，样本 {len(base_samples)}）"},
        ]
        dst_set = {(e[2].dst_ip, e[2].dst_port) for e in best["events"]}
        ev = make_evidence(
            name,
            {"window_seconds": ws, "min_upload_bytes": min_upload, "zscore_threshold": z_thr,
             "baseline_days": baseline_days, "min_baseline_samples": min_samples},
            best_sum,
            {"min_upload_bytes": min_upload, "zscore_threshold": z_thr},
            best["start"], best["end"],
            [flow_sample(e[2]) for e in best["events"][:10]],
            contributions=contributions,
            observed_detail={
                "upload_bytes": round(best_sum, 2), "flows": len(best["events"]),
                "destinations": [{"dst_ip": d, "dst_port": p} for d, p in list(dst_set)[:10]],
                "primary_triggered": primary, "baseline_triggered": secondary,
                "baseline": {"hour": hour, "mean": round(base_mean, 2), "stddev": round(base_std, 2),
                             "samples": len(base_samples), "zscore": round(z, 3),
                             "current_hour_upload_bytes": round(cur_hour_total, 2)},
            },
        )
        res.alerts.append(AlertSpec(
            detector=name,
            title=f"数据外传嫌疑: {src} 在 {ws}s 内上传 {best_sum / (1024 * 1024):.2f}MB 至外部",
            description=f"内部源 IP {src} 在 {ws} 秒窗口内向外部目的地上传 {best_sum:.0f} 字节（{len(best['events'])} 个会话）；"
                        f"绝对阈值 {min_upload:.0f} 字节，同小时基线均值 {base_mean:.0f}、z={z:.2f}，疑似数据外传。",
            severity=sev,
            confidence=confidence,
            dedup_key=make_dedup_key(name, "src_ip", src, bucket_of(best["end"], ws)),
            evidence=ev,
            tags=["exfiltration", "dlp"],
            fields={"src_ip": src},
        ))
    return res


# ---------------------------------------------------------------------------
# 8. traffic_anomaly (anomaly)
# ---------------------------------------------------------------------------

def detect_traffic_anomaly(db: Session, spec: DetectorSpec, config: dict, start: datetime, end: datetime,
                           limit: int, deadline: float | None) -> DetectorResult:
    name = spec.name
    res = DetectorResult()
    ws = int(config["window_seconds"])
    z_thr = float(config["zscore_threshold"])
    min_bytes = float(config["min_bytes"])
    baseline_days = int(config["baseline_days"])
    min_samples = int(config["min_baseline_samples"])
    metric = str(config["metric"])
    rows, cur_trunc = scan_flows(db, start, end, limit=limit)
    res.scanned = len(rows)
    res.truncated = bool(cur_trunc)
    if not rows:
        return res
    base_rows, base_trunc = scan_flows(db, start - timedelta(days=baseline_days), start, limit=100000)
    if base_trunc:
        res.truncated = True
    profile = hour_profile(base_rows, metric, end_before=start)
    # current: group by (src_ip, bucket)
    current: dict[tuple, dict] = {}
    for r in rows:
        if r.start_time is None or not r.src_ip:
            continue
        bkt = bucket_of(r.start_time, ws)
        key = (r.src_ip, bkt)
        cur = current.get(key)
        if cur is None:
            cur = {"value": 0.0, "flows": [], "src_ip": r.src_ip, "bucket": bkt,
                   "bucket_start": bucket_start(r.start_time, ws)}
            current[key] = cur
        cur["value"] += _metric_value(r, metric)
        if len(cur["flows"]) < 10:
            cur["flows"].append(r)
    for (src, bkt), cur in sorted(current.items(), key=lambda kv: (kv[0][0], kv[0][1])):
        if _deadline_hit(deadline):
            res.truncated = True
            break
        value = float(cur["value"])
        if metric == "bytes" and value < min_bytes:
            continue
        hour = cur["bucket_start"].hour
        samples = profile.get((src, hour), [])
        if len(samples) < min_samples:
            continue
        m = H.mean(samples)
        sd = H.stdev(samples)
        if sd > 0:
            z = (value - m) / sd
        elif value > m:
            z = 10.0
        else:
            z = 0.0
        if z < z_thr:
            continue
        rob_z = H.robust_z(value, samples)
        med, mad = H.median_mad(samples)
        if z >= 8:
            sev = "critical"
        elif z >= 5:
            sev = "high"
        else:
            sev = "medium"
        confidence = round(min(95.0, 60.0 + min(1.0, z / (z_thr * 3)) * 35.0), 1)
        ws_start = cur["bucket_start"]
        ws_end = ws_start + timedelta(seconds=ws)
        ev = make_evidence(
            name,
            {"window_seconds": ws, "zscore_threshold": z_thr, "min_bytes": min_bytes,
             "baseline_days": baseline_days, "min_baseline_samples": min_samples, "metric": metric},
            {"metric": metric, "value": round(value, 2), "zscore": round(z, 3)},
            {"zscore_threshold": z_thr, "min_bytes": min_bytes},
            ws_start, ws_end, [flow_sample(r) for r in cur["flows"]],
            contributions=[
                {"feature": "observed_value", "value": round(value, 2),
                 "weight": round(min(1.0, value / max(m + 3 * sd, 1.0)), 3),
                 "reason": f"当前窗口 {metric}={value:.0f}"},
                {"feature": "zscore", "value": round(z, 3),
                 "weight": round(min(1.0, z / max(z_thr * 3, 1e-9)), 3),
                 "reason": f"相对同小时基线 z-score {z:.2f}（阈值 {z_thr}）"},
            ],
            observed_detail={
                "src_ip": src, "hour_of_day": hour, "metric": metric,
                "value": round(value, 2),
                "baseline": {"mean": round(m, 2), "stddev": round(sd, 2), "median": round(med, 2),
                             "mad": round(mad, 2), "p95": round(H.percentile(samples, 95), 2),
                             "samples": len(samples)},
                "zscore": round(z, 3), "robust_zscore": round(rob_z, 3),
            },
        )
        res.alerts.append(AlertSpec(
            detector=name,
            title=f"流量异常峰值: {src} 在 {ws_start.strftime('%H:%M')} 时段 {metric} 达 {value:.0f}（z={z:.1f}）",
            description=f"源 IP {src} 在当前窗口的 {metric} 指标为 {value:.0f}，同小时基线均值 {m:.0f}、标准差 {sd:.0f}"
                        f"（{len(samples)} 个样本），z-score={z:.2f} 超过阈值 {z_thr}，疑似流量异常峰值。",
            severity=sev,
            confidence=confidence,
            dedup_key=make_dedup_key(name, "src_ip", src, bkt),
            evidence=ev,
            tags=["anomaly", "baseline", metric],
            fields={"src_ip": src},
        ))
    return res


# ---------------------------------------------------------------------------
# 9. lateral_movement (behavior, T1021)
# ---------------------------------------------------------------------------

def detect_lateral_movement(db: Session, spec: DetectorSpec, config: dict, start: datetime, end: datetime,
                            limit: int, deadline: float | None) -> DetectorResult:
    name = spec.name
    res = DetectorResult()
    ws = int(config["window_seconds"])
    min_hosts = int(config["min_hosts"])
    ports = [int(p) for p in config["ports"]]
    if not ports:
        return res
    rows = db.execute(
        select(Flow.id, Flow.start_time, Flow.src_ip, Flow.dst_ip, Flow.dst_port, Flow.protocol)
        .where(Flow.start_time >= start, Flow.start_time <= end, Flow.dst_port.in_(ports))
        .order_by(Flow.start_time.asc(), Flow.id.asc())
        .limit(limit)
    ).all()
    res.scanned = len(rows)
    res.truncated = len(rows) >= limit
    groups: dict[str, list] = defaultdict(list)
    for r in rows:
        if r.start_time is None or not r.src_ip or not r.dst_ip:
            continue
        if not H.is_internal_ip(r.src_ip) or not H.is_internal_ip(r.dst_ip):
            continue
        if r.src_ip == r.dst_ip:
            continue
        groups[r.src_ip].append((r.start_time, r.dst_ip, r))
    for src, events in groups.items():
        if _deadline_hit(deadline):
            res.truncated = True
            break
        if len(events) < min_hosts:
            continue
        events.sort(key=lambda e: e[0])
        best = H.best_distinct_window(events, ws)
        hosts = best["count"]
        if hosts < min_hosts:
            continue
        port_use = Counter(int(e[2].dst_port) for e in best["events"])
        if hosts >= min_hosts * 4:
            sev = "critical"
        elif hosts >= min_hosts * 2:
            sev = "high"
        else:
            sev = "medium"
        ev = make_evidence(
            name,
            {"window_seconds": ws, "min_hosts": min_hosts, "ports": ports},
            hosts, min_hosts, best["start"], best["end"],
            [flow_sample(e[2]) for e in sorted(best["events"], key=lambda e: e[0])],
            contributions=[
                {"feature": "internal_hosts", "value": hosts,
                 "weight": round(min(1.0, hosts / max(min_hosts * 4, 1)), 3),
                 "reason": f"窗口内访问不同内部主机 {hosts} 台（阈值 {min_hosts}）"},
                {"feature": "admin_ports", "value": sorted(port_use), "weight": 0.0,
                 "reason": "管理端口分布: " + ", ".join(f"{k}×{v}" for k, v in port_use.most_common(8))},
            ],
            observed_detail={
                "internal_hosts": hosts, "hosts": sorted(set(best["values"]))[:32],
                "ports": {str(k): v for k, v in port_use.most_common(16)},
                "flows": len(best["events"]),
            },
        )
        res.alerts.append(AlertSpec(
            detector=name,
            title=f"横向移动嫌疑: {src} 在 {ws}s 内访问 {hosts} 台内部主机（管理端口）",
            description=f"内部源 IP {src} 在 {ws} 秒窗口内通过管理端口访问了 {hosts} 台不同内部主机（阈值 {min_hosts}），"
                        f"端口分布 {dict(port_use.most_common(6))}，疑似横向移动。",
            severity=sev,
            confidence=_conf(hosts, min_hosts),
            dedup_key=make_dedup_key(name, "src_ip", src, bucket_of(best["end"], ws)),
            evidence=ev,
            tags=["lateral", "internal"],
            fields={"src_ip": src},
        ))
    return res


# ---------------------------------------------------------------------------
# 10. long_connection (anomaly)
# ---------------------------------------------------------------------------

def detect_long_connection(db: Session, spec: DetectorSpec, config: dict, start: datetime, end: datetime,
                           limit: int, deadline: float | None) -> DetectorResult:
    name = spec.name
    res = DetectorResult()
    min_dur = float(config["min_duration_seconds"])
    max_bytes = int(config["max_bytes"])
    stmt = (
        select(
            Flow.id, Flow.start_time, Flow.end_time, Flow.duration_ms, Flow.src_ip, Flow.dst_ip,
            Flow.dst_port, Flow.protocol, Flow.app_protocol, Flow.bytes_total, Flow.bytes_fwd,
            Flow.bytes_rev,
        )
        .where(Flow.start_time >= start, Flow.start_time <= end, Flow.duration_ms >= min_dur * 1000.0)
        .order_by(Flow.duration_ms.desc(), Flow.id.asc())
        .limit(limit)
    )
    rows = db.execute(stmt).all()
    res.scanned = len(rows)
    res.truncated = len(rows) >= limit
    groups: dict[tuple, dict] = {}
    for r in rows:
        if not r.src_ip or not r.dst_ip:
            continue
        dur = float(r.duration_ms or 0) / 1000.0
        if dur < min_dur:
            continue
        total_bytes = float(r.bytes_total if r.bytes_total is not None else (r.bytes_fwd or 0) + (r.bytes_rev or 0))
        if max_bytes > 0 and total_bytes > max_bytes:
            continue
        proto = str(r.protocol or "").upper()
        key = (r.src_ip, r.dst_ip, int(r.dst_port) if r.dst_port is not None else 0, proto)
        g = groups.setdefault(key, {"max_duration": 0.0, "flows": 0, "bytes": 0.0,
                                    "first": r.start_time, "last": r.start_time,
                                    "best": r, "sample": []})
        g["flows"] += 1
        g["bytes"] += total_bytes
        g["first"] = min(g["first"], r.start_time)
        g["last"] = max(g["last"], r.start_time)
        if dur > g["max_duration"]:
            g["max_duration"] = dur
            g["best"] = r
        if len(g["sample"]) < 10:
            g["sample"].append(r)
    for (src, dst, port, proto), g in groups.items():
        if _deadline_hit(deadline):
            res.truncated = True
            break
        r = g["max_duration"] / max(min_dur, 1.0)
        if r >= 8:
            sev = "critical"
        elif r >= 4:
            sev = "high"
        elif r >= 2:
            sev = "medium"
        else:
            sev = "low"
        confidence = round(min(95.0, 60.0 + min(1.0, r / 8.0) * 30.0), 1)
        best_row = g["best"]
        ev = make_evidence(
            name,
            {"min_duration_seconds": min_dur, "max_bytes": max_bytes},
            round(g["max_duration"], 1), min_dur, g["first"], g["last"],
            [flow_sample(x) for x in g["sample"]],
            contributions=[{"feature": "duration_ratio", "value": round(r, 3),
                            "weight": round(min(1.0, r / 8.0), 3),
                            "reason": f"最长会话 {g['max_duration']:.0f}s（阈值 {min_dur:.0f}s，{r:.1f}×）"}],
            observed_detail={"max_duration_seconds": round(g["max_duration"], 1),
                             "flows": g["flows"], "bytes_total": round(g["bytes"], 2),
                             "src_ip": src, "dst_ip": dst, "dst_port": port, "protocol": proto},
        )
        res.alerts.append(AlertSpec(
            detector=name,
            title=f"长连接: {src} → {dst}:{port} 持续 {g['max_duration'] / 3600:.1f} 小时",
            description=f"源 IP {src} 与 {dst}:{port}/{proto} 的会话持续时间达 {g['max_duration']:.0f} 秒"
                        f"（阈值 {min_dur:.0f} 秒，{g['flows']} 个同端点会话，总流量 {g['bytes']:.0f} 字节），疑似持久化隧道/长连接。",
            severity=sev,
            confidence=confidence,
            dedup_key=make_dedup_key(name, "session", f"{src}>{dst}:{port}/{proto}", bucket_of(end, 3600)),
            evidence=ev,
            tags=["long_connection"],
            fields={"src_ip": src, "dst_ip": dst, "dst_port": port, "protocol": proto or None,
                    "app_protocol": getattr(best_row, "app_protocol", None), "flow_id": best_row.id},
        ))
    return res


# ---------------------------------------------------------------------------
# 11. icmp_tunnel (behavior, T1572)
# ---------------------------------------------------------------------------

def _icmp_payload_bytes(row) -> float:
    meta = getattr(row, "meta", None)
    if isinstance(meta, dict):
        for key in ("icmp_payload_avg", "icmp_payload_length", "payload_avg_length", "payload_length"):
            v = meta.get(key)
            if isinstance(v, (int, float)) and not isinstance(v, bool):
                return float(v)
        lens = meta.get("icmp_payload_lengths")
        if isinstance(lens, list) and lens:
            nums = [float(x) for x in lens if isinstance(x, (int, float)) and not isinstance(x, bool)]
            if nums:
                return sum(nums) / len(nums)
    packets = getattr(row, "packets_total", None)
    total = getattr(row, "bytes_total", None)
    if packets and total and packets > 0:
        return max(0.0, float(total) / float(packets) - 28.0)
    return 0.0


def _icmp_entropy(row) -> float | None:
    meta = getattr(row, "meta", None)
    if isinstance(meta, dict):
        for key in ("icmp_payload_entropy", "payload_entropy", "entropy"):
            v = meta.get(key)
            if isinstance(v, (int, float)) and not isinstance(v, bool):
                return float(v)
    return None


def detect_icmp_tunnel(db: Session, spec: DetectorSpec, config: dict, start: datetime, end: datetime,
                       limit: int, deadline: float | None) -> DetectorResult:
    name = spec.name
    res = DetectorResult()
    ws = int(config["window_seconds"])
    min_flows = int(config["min_flows"])
    min_payload = float(config["min_avg_payload_bytes"])
    min_entropy = float(config["min_entropy"])
    high_volume = int(config["high_volume_flows"])
    rows = db.execute(
        select(
            Flow.id, Flow.start_time, Flow.src_ip, Flow.dst_ip, Flow.protocol, Flow.app_protocol,
            Flow.bytes_total, Flow.bytes_fwd, Flow.bytes_rev, Flow.packets_total, Flow.meta,
        )
        .where(Flow.start_time >= start, Flow.start_time <= end)
        .order_by(Flow.start_time.asc(), Flow.id.asc())
        .limit(limit)
    ).all()
    res.scanned = len(rows)
    res.truncated = len(rows) >= limit
    icmp_rows = []
    for r in rows:
        proto = str(getattr(r, "protocol", "") or "").upper()
        app = str(getattr(r, "app_protocol", "") or "").upper()
        if "ICMP" in proto or "ICMP" in app:
            icmp_rows.append(r)
    groups: dict[tuple, list] = defaultdict(list)
    for r in icmp_rows:
        if r.start_time is None or not r.src_ip or not r.dst_ip:
            continue
        groups[(r.src_ip, r.dst_ip, bucket_of(r.start_time, ws))].append(r)
    for (src, dst, bkt), records in groups.items():
        if _deadline_hit(deadline):
            res.truncated = True
            break
        count = len(records)
        payloads = [_icmp_payload_bytes(r) for r in records]
        entropies = [e for e in (_icmp_entropy(r) for r in records) if e is not None]
        avg_payload = H.mean(payloads) if payloads else 0.0
        max_entropy = max(entropies) if entropies else None
        total_packets = sum(int(r.packets_total or 0) for r in records)
        total_bytes = sum(float(r.bytes_total or 0) for r in records)
        reasons: list[str] = []
        if count >= min_flows and avg_payload >= min_payload:
            reasons.append("large_payload")
        if count >= min_flows and max_entropy is not None and max_entropy >= min_entropy:
            reasons.append("high_entropy_payload")
        if count >= high_volume:
            reasons.append("high_frequency")
        if not reasons:
            continue
        if (avg_payload >= 2 * min_payload and count >= 2 * min_flows) or (max_entropy is not None and max_entropy >= min_entropy and count >= 4 * min_flows):
            sev = "critical" if count >= 4 * min_flows else "high"
        elif count >= 2 * min_flows or (max_entropy is not None and max_entropy >= min_entropy):
            sev = "high"
        else:
            sev = "medium"
        confidence = round(min(95.0, 65.0 + 30.0 * min(1.0, count / max(min_flows * 2.0, 1.0))), 1)
        payload_score = min(1.0, avg_payload / max(min_payload * 2, 1.0))
        entropy_score = 0.0 if max_entropy is None else min(1.0, max(max_entropy - 4.0, 0.0) / 4.0)
        freq_score = min(1.0, count / max(high_volume, 1))
        contributions = [
            {"feature": "avg_payload_bytes", "value": round(avg_payload, 2),
             "weight": round(payload_score, 3),
             "reason": f"平均载荷 {avg_payload:.1f} 字节（阈值 {min_payload}）"},
            {"feature": "payload_entropy", "value": max_entropy,
             "weight": round(entropy_score, 3),
             "reason": f"最大载荷熵 {max_entropy}（阈值 {min_entropy}）"},
            {"feature": "flow_frequency", "value": count, "weight": round(freq_score, 3),
             "reason": f"窗口内 ICMP 会话 {count} 个（阈值 {min_flows} / 高频 {high_volume}）"},
        ]
        bkt_ts = datetime.fromtimestamp(bkt * ws, tz=timezone.utc)
        ev = make_evidence(
            name,
            {"window_seconds": ws, "min_flows": min_flows,
             "min_avg_payload_bytes": min_payload, "min_entropy": min_entropy,
             "high_volume_flows": high_volume},
            {"flows": count, "avg_payload_bytes": round(avg_payload, 2), "max_entropy": max_entropy},
            {"min_flows": min_flows, "min_avg_payload_bytes": min_payload,
             "min_entropy": min_entropy, "high_volume_flows": high_volume},
            bkt_ts, records[-1].start_time,
            [flow_sample(r) for r in records[:10]],
            contributions=contributions,
            observed_detail={
                "flows": count, "packets": total_packets, "bytes": round(total_bytes, 2),
                "avg_payload_bytes": round(avg_payload, 2), "max_payload_entropy": max_entropy,
                "reasons": reasons, "src_ip": src, "dst_ip": dst,
            },
        )
        res.alerts.append(AlertSpec(
            detector=name,
            title=f"ICMP 隧道嫌疑: {src} → {dst} 共 {count} 个 ICMP 会话（原因: {','.join(reasons)}）",
            description=f"源 IP {src} 到 {dst} 在 {ws}s 窗口内有 {count} 个 ICMP 会话，平均载荷 {avg_payload:.1f} 字节"
                        f"（阈值 {min_payload}），最大载荷熵 {max_entropy}（阈值 {min_entropy}），疑似 ICMP 隧道。",
            severity=sev,
            confidence=confidence,
            dedup_key=make_dedup_key(name, "pair", f"{src}>{dst}", bkt),
            evidence=ev,
            tags=["icmp", "tunnel"],
            fields={"src_ip": src, "dst_ip": dst, "protocol": "ICMP", "flow_id": records[0].id},
        ))
    return res


# ---------------------------------------------------------------------------
# 12. tor_anonymizer (behavior, T1090.003)
# ---------------------------------------------------------------------------

# Built-in sample of well-known public Tor exit-node addresses (demo list; the
# full list is distributed via Tor's exit list API, and operators can extend
# via config.additional_exits / an IOC of type ip with threat_type=tor_exit).
TOR_EXIT_SAMPLE: tuple[str, ...] = (
    "185.220.100.240", "185.220.100.241", "185.220.100.242", "185.220.100.243",
    "185.220.100.244", "185.220.100.245", "185.220.100.246", "185.220.100.247",
    "185.220.100.248", "185.220.100.249", "185.220.100.250", "185.220.100.251",
    "185.220.100.252", "185.220.100.253", "185.220.100.254",
    "185.220.101.1", "185.220.101.2", "185.220.101.3", "185.220.101.4",
    "185.220.101.5", "185.220.101.6", "185.220.101.7", "185.220.101.8",
    "171.25.193.20", "171.25.193.25", "171.25.193.77", "171.25.193.78", "171.25.193.79",
    "195.176.3.23", "195.176.3.24", "199.87.154.255", "62.210.105.116", "51.15.43.205",
    "176.10.99.200", "5.255.255.5",
    "23.129.64.190", "23.129.64.191", "23.129.64.192", "23.129.64.193", "23.129.64.194",
    "23.129.64.195", "23.129.64.196", "23.129.64.197", "23.129.64.198", "23.129.64.199",
    "23.129.64.200", "23.129.64.201", "23.129.64.202", "23.129.64.203", "23.129.64.204",
    "23.129.64.210", "23.129.64.220", "23.129.64.230",
)
TOR_DOMAIN_SUFFIXES: tuple[str, ...] = (
    "onion", "torproject.org", "tor2web.org", "onion.link", "onion.to", "onion.ws",
    "onion.pet", "tor.eff.org",
)
_TOR_CERT_RE = re.compile(r"(torproject|tor[ _-]?exit|tor[ _-]?relay|\bcn\s*=\s*tor\b)", re.I)


def detect_tor_anonymizer(db: Session, spec: DetectorSpec, config: dict, start: datetime, end: datetime,
                          limit: int, deadline: float | None) -> DetectorResult:
    name = spec.name
    res = DetectorResult()
    additional = [str(x).strip() for x in config["additional_exits"] if str(x).strip()]
    tor_ports = {int(p) for p in config["tor_ports"]}
    tor_ja3 = {str(j).strip().lower() for j in config["tor_ja3"] if str(j).strip()}
    exits = set(TOR_EXIT_SAMPLE) | {x for x in additional if H.parse_ip(x) is not None}
    exit_sql = list(exits)
    matches: dict[str, list[dict[str, Any]]] = defaultdict(list)

    # --- flows: exit node IPs or Tor relay/OR ports ------------------------
    conds = []
    if exit_sql:
        conds.append(Flow.dst_ip.in_(exit_sql))
    if tor_ports:
        conds.append(Flow.dst_port.in_(sorted(tor_ports)))
    if conds:
        rows = db.execute(
            select(Flow.id, Flow.start_time, Flow.src_ip, Flow.dst_ip, Flow.dst_port, Flow.protocol)
            .where(Flow.start_time >= start, Flow.start_time <= end, or_(*conds))
            .order_by(Flow.start_time.asc(), Flow.id.asc())
            .limit(limit)
        ).all()
        res.scanned += len(rows)
        if len(rows) >= limit:
            res.truncated = True
        for r in rows:
            if not r.src_ip or not r.dst_ip:
                continue
            if r.dst_ip in exits:
                matches[r.src_ip].append({
                    "kind": "tor_exit_node", "indicator": r.dst_ip,
                    "detail": f"连接 Tor 出口节点 {r.dst_ip}:{r.dst_port}",
                    "time": to_iso(r.start_time) if r.start_time else None,
                    "flow_id": r.id, "dst_port": r.dst_port, "protocol": r.protocol,
                })
            elif r.dst_port is not None and int(r.dst_port) in tor_ports:
                matches[r.src_ip].append({
                    "kind": "tor_relay_port", "indicator": f"{r.dst_ip}:{r.dst_port}",
                    "detail": f"连接 Tor 中继端口 {r.dst_ip}:{r.dst_port}",
                    "time": to_iso(r.start_time) if r.start_time else None,
                    "flow_id": r.id, "dst_ip": r.dst_ip, "dst_port": r.dst_port,
                    "protocol": r.protocol,
                })

    # --- DNS: .onion and known Tor domains ---------------------------------
    rows = db.execute(
        select(DnsRecord.id, DnsRecord.query_time, DnsRecord.src_ip, DnsRecord.query_name)
        .where(DnsRecord.query_time >= start, DnsRecord.query_time <= end)
        .order_by(DnsRecord.query_time.asc(), DnsRecord.id.asc())
        .limit(limit)
    ).all()
    res.scanned += len(rows)
    if len(rows) >= limit:
        res.truncated = True
    for r in rows:
        if not r.src_ip or not r.query_name:
            continue
        qname = H.normalize_domain(r.query_name)
        if H.domain_in_list(qname, TOR_DOMAIN_SUFFIXES):
            kind = "onion_domain" if qname == "onion" or qname.endswith(".onion") else "tor_domain"
            matches[r.src_ip].append({
                "kind": kind, "indicator": qname,
                "detail": f"DNS 查询匿名代理域名 {qname}",
                "time": to_iso(r.query_time) if r.query_time else None,
                "dns_record_id": r.id,
            })

    # --- TLS: .onion SNI / Tor-domain SNI / suspicious cert / JA3 ----------
    rows = db.execute(
        select(TlsSession.id, TlsSession.created_at, TlsSession.handshake_time, TlsSession.src_ip,
               TlsSession.dst_ip, TlsSession.dst_port, TlsSession.sni, TlsSession.ja3,
               TlsSession.cert_subject, TlsSession.cert_issuer)
        .where(or_(TlsSession.created_at >= start, TlsSession.handshake_time >= start),
               or_(TlsSession.created_at <= end, TlsSession.handshake_time <= end))
        .order_by(TlsSession.created_at.asc(), TlsSession.id.asc())
        .limit(limit)
    ).all()
    res.scanned += len(rows)
    if len(rows) >= limit:
        res.truncated = True
    for r in rows:
        if not r.src_ip:
            continue
        ts = r.handshake_time or r.created_at
        if ts is not None and not (start <= ensure_utc(ts) <= end):
            continue
        sni = H.normalize_domain(r.sni or "")
        ja3 = (r.ja3 or "").strip().lower()
        reasons = []
        if sni and H.domain_in_list(sni, TOR_DOMAIN_SUFFIXES):
            reasons.append(("onion_domain" if sni.endswith(".onion") else "tor_domain", sni,
                            f"TLS SNI 指向匿名代理域名 {sni}"))
        if ja3 and ja3 in tor_ja3:
            reasons.append(("tor_ja3", ja3, f"TLS JA3 指纹命中 Tor 特征 {ja3}"))
        cert_text = f"{r.cert_subject or ''} {r.cert_issuer or ''}"
        if cert_text.strip() and _TOR_CERT_RE.search(cert_text):
            reasons.append(("tor_cert", cert_text.strip()[:120],
                            f"TLS 证书主体/签发者含 Tor 特征: {cert_text.strip()[:120]}"))
        for kind, indic, detail in reasons:
            matches[r.src_ip].append({
                "kind": kind, "indicator": indic, "detail": detail,
                "time": to_iso(ts) if ts else None, "tls_session_id": r.id,
                "dst_ip": r.dst_ip, "dst_port": r.dst_port,
            })

    # --- build alerts -------------------------------------------------------
    for src, items in matches.items():
        if _deadline_hit(deadline):
            res.truncated = True
            break
        kinds = Counter(m["kind"] for m in items)
        severity = "critical" if len(kinds) >= 3 else "high"
        confidence = round(min(95.0, 80.0 + len(items)), 1)
        contributions = [
            {"feature": k, "value": v, "weight": round(min(1.0, v / max(len(items), 1)), 3),
             "reason": f"{k} 命中 {v} 次"}
            for k, v in kinds.most_common()
        ]
        ev = make_evidence(
            name,
            {"builtin_exit_sample": len(TOR_EXIT_SAMPLE), "additional_exits": additional,
             "tor_ports": sorted(tor_ports), "tor_ja3_count": len(tor_ja3)},
            len(items), 1, start, end, items[:10],
            contributions=contributions,
            observed_detail={"src_ip": src, "matches": len(items),
                             "by_kind": dict(kinds)},
        )
        res.alerts.append(AlertSpec(
            detector=name,
            title=f"Tor/匿名代理: {src} 命中 {len(items)} 条匿名通信线索（{', '.join(kinds)}）",
            description=f"源 IP {src} 在窗口内命中 {len(items)} 条 Tor/匿名代理线索："
                        + "；".join(f"{m['detail']}" for m in items[:5]) + "，疑似使用匿名代理规避溯源。",
            severity=severity,
            confidence=confidence,
            dedup_key=make_dedup_key(name, "src_ip", src, bucket_of(end, 300)),
            evidence=ev,
            tags=["tor", "proxy"],
            fields={"src_ip": src, "flow_id": next((m.get("flow_id") for m in items if m.get("flow_id")), None)},
        ))
    return res


# ---------------------------------------------------------------------------
# 13. tls_anomaly (anomaly, T1573)
# ---------------------------------------------------------------------------

def _cert_cn(subject: str | None) -> str | None:
    if not subject:
        return None
    m = re.search(r"CN\s*=\s*([^,/]+)", subject, re.I)
    if m:
        return m.group(1).strip().lower()
    return None


def _cn_matches(cn: str, host: str) -> bool:
    if not cn or not host:
        return True
    if cn.startswith("*."):
        suffix = cn[2:]
        return host.endswith("." + suffix) and host.count(".") == suffix.count(".") + 1
    return cn == host or host.endswith("." + cn)


def detect_tls_anomaly(db: Session, spec: DetectorSpec, config: dict, start: datetime, end: datetime,
                       limit: int, deadline: float | None) -> DetectorResult:
    name = spec.name
    res = DetectorResult()
    min_score = float(config["min_score"])
    suspicious_ja3 = {str(j).strip().lower() for j in config["suspicious_ja3"] if str(j).strip()}
    check_weak = bool(config["check_weak_crypto"])
    check_cert = bool(config["check_cert"])
    now = utcnow()
    rows = db.execute(
        select(
            TlsSession.id, TlsSession.created_at, TlsSession.handshake_time, TlsSession.src_ip,
            TlsSession.dst_ip, TlsSession.dst_port, TlsSession.sni, TlsSession.tls_version,
            TlsSession.cipher_suite, TlsSession.ja3, TlsSession.cert_subject, TlsSession.cert_issuer,
            TlsSession.cert_not_after, TlsSession.cert_is_self_signed, TlsSession.cert_is_expired,
        )
        .where(or_(TlsSession.created_at >= start, TlsSession.handshake_time >= start),
               or_(TlsSession.created_at <= end, TlsSession.handshake_time <= end))
        .order_by(TlsSession.created_at.asc(), TlsSession.id.asc())
        .limit(limit)
    ).all()
    res.scanned = len(rows)
    res.truncated = len(rows) >= limit
    groups: dict[tuple, dict] = {}
    for r in rows:
        if _deadline_hit(deadline):
            res.truncated = True
            break
        if not r.src_ip or not r.dst_ip:
            continue
        ts = r.handshake_time or r.created_at
        if ts is not None and not (start <= ensure_utc(ts) <= end):
            continue
        score = 0.0
        flags: list[str] = []
        contributions: list[dict[str, Any]] = []

        def add(flag: str, weight: float, reason: str) -> None:
            nonlocal score
            score += weight
            if flag and flag not in flags:
                flags.append(flag)
            contributions.append({"feature": flag, "weight": weight, "reason": reason})

        if check_cert:
            if r.cert_is_self_signed:
                add("self_signed", 25.0, "证书为自签名")
            expired = bool(r.cert_is_expired)
            if not expired and r.cert_not_after is not None:
                try:
                    expired = r.cert_not_after < now
                except TypeError:
                    expired = False
            if expired:
                add("cert_expired", 25.0, "证书已过期")
            cn = _cert_cn(r.cert_subject)
            sni = (r.sni or "").strip().lower()
            if cn and sni and not _cn_matches(cn, sni):
                add("cert_cn_mismatch", 10.0, f"证书 CN={cn} 与 SNI={sni} 不一致")
        if check_weak:
            if H.is_weak_tls_version(r.tls_version):
                add("weak_tls_version", 20.0, f"弱 TLS 版本 {r.tls_version}")
            if H.is_weak_cipher(r.cipher_suite):
                add("weak_cipher", 15.0, f"弱加密套件 {r.cipher_suite}")
        ja3 = (r.ja3 or "").strip().lower()
        if ja3 and ja3 in suspicious_ja3:
            add("suspicious_ja3", 40.0, f"命中可疑 JA3 指纹 {ja3}")
        if score <= 0:
            continue
        key = (r.src_ip, r.dst_ip, int(r.dst_port) if r.dst_port is not None else 0)
        g = groups.setdefault(key, {"max_score": 0.0, "flags": set(), "sessions": 0,
                                    "suspicious": 0, "best": None, "best_flags": [],
                                    "best_contrib": [], "sample": []})
        g["sessions"] += 1
        if len(g["sample"]) < 10:
            g["sample"].append({
                "tls_session_id": r.id, "time": to_iso(ts) if ts else None,
                "src_ip": r.src_ip, "dst_ip": r.dst_ip, "dst_port": r.dst_port,
                "sni": r.sni, "tls_version": r.tls_version, "cipher_suite": r.cipher_suite,
                "ja3": r.ja3, "cert_subject": r.cert_subject, "flags": flags, "score": score,
            })
        g["flags"].update(flags)
        if score >= min_score:
            g["suspicious"] += 1
        if score > g["max_score"]:
            g["max_score"] = score
            g["best"] = r
            g["best_flags"] = flags
            g["best_contrib"] = contributions
    for (src, dst, port), g in groups.items():
        if _deadline_hit(deadline):
            res.truncated = True
            break
        if g["max_score"] < min_score or g["suspicious"] == 0:
            continue
        score = float(g["max_score"])
        if score >= 80:
            sev = "critical"
        elif score >= 60:
            sev = "high"
        else:
            sev = "medium"
        confidence = round(min(95.0, 50.0 + score / 2.0), 1)
        best = g["best"]
        ev = make_evidence(
            name,
            {"min_score": min_score, "check_weak_crypto": check_weak, "check_cert": check_cert,
             "suspicious_ja3_count": len(suspicious_ja3)},
            {"score": score, "flags": sorted(g["flags"])},
            {"min_score": min_score},
            start, end, g["sample"],
            contributions=g["best_contrib"],
            observed_detail={
                "score": score, "flags": sorted(g["flags"]), "sessions": g["sessions"],
                "suspicious_sessions": g["suspicious"], "src_ip": src, "dst_ip": dst, "dst_port": port,
                "sni": best.sni if best else None,
                "tls_version": best.tls_version if best else None,
                "cipher_suite": best.cipher_suite if best else None,
                "ja3": best.ja3 if best else None,
            },
        )
        res.alerts.append(AlertSpec(
            detector=name,
            title=f"SSL/TLS 异常: {src} → {dst}:{port} 评分 {score:.0f}（{', '.join(sorted(g['flags']))}）",
            description=f"源 IP {src} 到 {dst}:{port} 的 TLS 会话存在异常（评分 {score:.0f}，阈值 {min_score}），"
                        f"命中特征：{', '.join(sorted(g['flags']))}，疑似弱加密/自签名证书/匿名代理或 C2 加密通信。",
            severity=sev,
            confidence=confidence,
            dedup_key=make_dedup_key(name, "session", f"{src}>{dst}:{port}", bucket_of(end, 300)),
            evidence=ev,
            tags=["tls", "certificate"] + sorted(g["flags"]),
            fields={"src_ip": src, "dst_ip": dst, "dst_port": port, "protocol": "TCP",
                    "app_protocol": "TLS", "tls_session_id": best.id if best else None},
        ))
    return res


# ---------------------------------------------------------------------------
# dispatch
# ---------------------------------------------------------------------------

DETECTORS: dict[str, Callable[..., DetectorResult]] = {
    "port_scan": detect_port_scan,
    "host_sweep": detect_host_sweep,
    "brute_force": detect_brute_force,
    "dns_tunnel": detect_dns_tunnel,
    "dga_domain": detect_dga_domain,
    "c2_beacon": detect_c2_beacon,
    "data_exfiltration": detect_data_exfiltration,
    "traffic_anomaly": detect_traffic_anomaly,
    "lateral_movement": detect_lateral_movement,
    "long_connection": detect_long_connection,
    "icmp_tunnel": detect_icmp_tunnel,
    "tor_anonymizer": detect_tor_anonymizer,
    "tls_anomaly": detect_tls_anomaly,
}


def run_detector(db: Session, name: str, config: dict[str, Any], start: datetime, end: datetime,
                 limit: int = 5000, deadline: float | None = None) -> DetectorResult:
    spec = get_spec(name)
    if spec is None:
        raise KeyError(name)
    fn = DETECTORS.get(name)
    if fn is None:
        raise KeyError(name)
    return fn(db, spec, config, start, end, limit, deadline)
