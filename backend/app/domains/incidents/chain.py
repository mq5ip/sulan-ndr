"""Attack chain reconstruction for an incident."""
from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.core.errors import ConflictError, NotFoundError
from app.core.time import ensure_utc, to_iso, utcnow
from app.models.alert import Alert
from app.models.asset import Asset
from app.models.incident import AttackChain, AttackChainEdge, AttackChainNode, Incident
from app.models.log import LogEntry
from app.models.traffic import DnsRecord, Flow, TlsSession

from .mitre import merge_mitre_tactics, resolve_alert_mitre

KILL_CHAIN_ORDER = (
    "recon",
    "initial_access",
    "execution",
    "persistence",
    "privilege_escalation",
    "lateral_movement",
    "command_and_control",
    "exfiltration",
    "impact",
)
_PHASE_RANK = {phase: idx for idx, phase in enumerate(KILL_CHAIN_ORDER)}

_PHASE_LABELS = {
    "recon": "侦察",
    "initial_access": "初始访问",
    "execution": "执行",
    "persistence": "持久化",
    "privilege_escalation": "权限提升",
    "lateral_movement": "横向移动",
    "command_and_control": "命令控制",
    "exfiltration": "数据外泄",
    "impact": "影响",
    "unknown": "未知",
}

_TACTIC_TO_PHASE = {
    "reconnaissance": "recon",
    "resource-development": "recon",
    "initial-access": "initial_access",
    "execution": "execution",
    "persistence": "persistence",
    "privilege-escalation": "privilege_escalation",
    "lateral-movement": "lateral_movement",
    "command-and-control": "command_and_control",
    "exfiltration": "exfiltration",
    "impact": "impact",
    "credential-access": "initial_access",
    "collection": "exfiltration",
    "discovery": "recon",
}

_KEYWORD_TO_PHASE = (
    (("ransom", "wiper", "destroy", "ddos", "deface", "impact", "破坏", "勒索"), "impact"),
    (("exfil", "data_leak", "data-theft", "upload_leak", "外泄", "泄露"), "exfiltration"),
    (("c2", "c&c", "beacon", "command_and_control", "command-and-control", "tunnel", "命令控制", "远控"), "command_and_control"),
    (("lateral", "psexec", "wmi", "smb_lateral", "横向", "内网扩散", "pass_the_hash"), "lateral_movement"),
    (("privilege", "escalat", "sudo", "rootkit", "提权"), "privilege_escalation"),
    (("persist", "backdoor", "cron", "startup", "persistence", "持久化", "后门"), "persistence"),
    (("exec", "webshell", "shellcode", "command_injection", "rce", "执行"), "execution"),
    (("recon", "scan", "port_scan", "probe", "discovery", "enum", "侦察", "扫描", "探测"), "recon"),
    (("brute", "login", "credential", "phish", "exploit", "initial", "暴破", "登录", "初始"), "initial_access"),
)


def phase_label(phase: str | None) -> str:
    return _PHASE_LABELS.get(phase or "unknown", "未知")


def infer_phase(alert: Any) -> tuple[str, bool, float]:
    """Return (phase, is_inferred, confidence). Never guesses an unknown phase blindly."""
    explicit = (getattr(alert, "kill_chain_phase", None) or "").strip().lower()
    if explicit in _PHASE_RANK:
        return explicit, False, 0.9
    tactic = (getattr(alert, "mitre_tactic", None) or "").strip().lower()
    if tactic:
        mapped = _TACTIC_TO_PHASE.get(tactic)
        if mapped is None:
            for key, phase in _TACTIC_TO_PHASE.items():
                if key in tactic or tactic in key:
                    mapped = phase
                    break
        if mapped:
            return mapped, True, 0.7
    hay = " ".join(
        str(v or "")
        for v in (
            getattr(alert, "alert_type", None),
            getattr(alert, "title", None),
            getattr(alert, "rule_id", None),
            getattr(alert, "mitre_technique", None),
        )
    ).lower()
    for keywords, phase in _KEYWORD_TO_PHASE:
        if any(k in hay for k in keywords):
            return phase, True, 0.55
    return "unknown", True, 0.3


def _confidence(value: Any, default: float = 0.5) -> float:
    try:
        v = float(value)
    except (TypeError, ValueError):
        return default
    if v > 1.0:
        v = v / 100.0
    return max(0.05, min(1.0, round(v, 2)))


def _dt(value: Any, fallback: Any) -> Any:
    return ensure_utc(value) or ensure_utc(fallback) or utcnow()


def _dt_or_none(value: Any) -> Any:
    return ensure_utc(value)


def _detail_or_none(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _sort_nodes(nodes: list[dict[str, Any]]) -> list[dict[str, Any]]:
    kind_order = {"alert": 0, "flow": 1, "dns": 2, "tls": 3, "log": 4, "ip": 5, "asset": 6}
    return sorted(
        nodes,
        key=lambda n: (
            _PHASE_RANK.get(n["phase"], len(KILL_CHAIN_ORDER)),
            n["timestamp"].timestamp() if n.get("timestamp") else 0.0,
            kind_order.get(n["kind"], 9),
            n["node_key"],
        ),
    )


def _add_node(nodes: dict[str, dict[str, Any]], spec: dict[str, Any]) -> None:
    key = spec["node_key"]
    if key in nodes:
        return
    nodes[key] = spec


def build_attack_chain(
    db: Session,
    incident: Incident,
    *,
    algorithm: str = "time_ip_mitre",
) -> tuple[AttackChain, list[AttackChainNode], list[AttackChainEdge]]:
    """(Re)build the attack chain of an incident, replacing any previous chain."""
    alerts = list(
        db.execute(
            select(Alert).where(Alert.incident_id == incident.id).order_by(Alert.first_seen.asc(), Alert.id.asc())
        ).scalars().all()
    )
    if not alerts:
        raise ConflictError(
            "事件尚未关联任何告警，无法生成攻击链",
            {"reason": "incident_has_no_alerts", "incident_id": incident.id},
        )

    now = utcnow()
    incident_anchor = ensure_utc(incident.first_seen) or now
    phase_by_alert: dict[int, tuple[str, bool, float]] = {}
    for alert in alerts:
        phase_by_alert[alert.id] = infer_phase(alert)
    mitre_by_alert = {a.id: resolve_alert_mitre(a) for a in alerts}

    nodes: dict[str, dict[str, Any]] = {}
    edges: dict[tuple[str, str], dict[str, Any]] = {}

    alert_times = {a.id: _dt(a.first_seen, a.last_seen or incident_anchor) for a in alerts}

    # 1. alert nodes
    for alert in alerts:
        phase, inferred, conf = phase_by_alert[alert.id]
        _add_node(
            nodes,
            {
                "node_key": f"alert:{alert.id}",
                "phase": phase,
                "label": (alert.title or alert.alert_uid or f"告警 {alert.id}")[:255],
                "kind": "alert",
                "ref_type": "alert",
                "ref_id": str(alert.id),
                "timestamp": alert_times[alert.id],
                "confidence": round(min(0.95, conf if inferred else max(conf, _confidence(alert.confidence))), 2),
                "is_inferred": inferred,
                "mitre_tactic": mitre_by_alert[alert.id][0],
                "mitre_technique": mitre_by_alert[alert.id][1],
                "evidence": {
                    "alert_uid": alert.alert_uid,
                    "severity": alert.severity,
                    "status": alert.status,
                    "alert_type": alert.alert_type,
                    "source": alert.source,
                    "rule_id": alert.rule_id,
                    "rule_sid": alert.rule_sid,
                    "src_ip": alert.src_ip,
                    "dst_ip": alert.dst_ip,
                    "flow_id": alert.flow_id,
                    "pcap_file_id": alert.pcap_file_id,
                },
            },
        )

    # 2. IP nodes (from alerts' src_ip / dst_ip)
    ip_roles: dict[str, set[str]] = {}
    ip_phase: dict[str, tuple[int, float, Any, str]] = {}
    for alert in alerts:
        phase, _, _ = phase_by_alert[alert.id]
        for role, value in (("source", alert.src_ip), ("target", alert.dst_ip)):
            ip = (value or "").strip()
            if not ip:
                continue
            ip_roles.setdefault(ip, set()).add(role)
            ts = alert_times[alert.id]
            prev = ip_phase.get(ip)
            if prev is None or ts < prev[2]:
                ip_phase[ip] = (_PHASE_RANK.get(phase, 99), 0.5, ts, phase)
    for ip, roles in ip_roles.items():
        _, _, ts, phase = ip_phase[ip]
        _add_node(
            nodes,
            {
                "node_key": f"ip:{ip}",
                "phase": phase,
                "label": ip,
                "kind": "ip",
                "ref_type": "ip",
                "ref_id": ip,
                "timestamp": ts,
                "confidence": 0.7,
                "is_inferred": True,
                "mitre_tactic": None,
                "mitre_technique": None,
                "evidence": {"ip": ip, "roles": sorted(roles), "alert_count": sum(1 for a in alerts if ip in ((a.src_ip or "").strip(), (a.dst_ip or "").strip()))},
            },
        )

    # 3. asset nodes
    asset_ids: set[int] = set(int(x) for x in (incident.affected_asset_ids or []) if isinstance(x, int) or str(x).isdigit())
    for alert in alerts:
        if alert.asset_id:
            asset_ids.add(int(alert.asset_id))
    if asset_ids:
        assets = list(db.execute(select(Asset).where(Asset.id.in_(asset_ids))).scalars().all())
        for asset in assets:
            linked = [a for a in alerts if a.asset_id == asset.id or asset.ip in ((a.src_ip or "").strip(), (a.dst_ip or "").strip())]
            if linked:
                linked.sort(key=lambda a: alert_times[a.id])
                first = linked[0]
                phase, inferred, _ = phase_by_alert[first.id]
                ts = alert_times[first.id]
            else:
                phase, inferred, ts = "unknown", True, incident_anchor
            _add_node(
                nodes,
                {
                    "node_key": f"asset:{asset.id}",
                    "phase": phase,
                    "label": (asset.hostname or asset.ip or f"资产 {asset.id}")[:255],
                    "kind": "asset",
                    "ref_type": "asset",
                    "ref_id": str(asset.id),
                    "timestamp": ts,
                    "confidence": 0.75,
                    "is_inferred": True,
                    "mitre_tactic": mitre_by_alert[first.id][0] if linked else None,
                    "mitre_technique": mitre_by_alert[first.id][1] if linked else None,
                    "evidence": {
                        "asset_id": asset.id,
                        "ip": asset.ip,
                        "hostname": asset.hostname,
                        "device_type": asset.device_type,
                        "importance": asset.importance,
                        "risk_score": asset.risk_score,
                        "alert_count": len(linked),
                    },
                },
            )

    # 4. evidence nodes: flows linked from alerts (+ flow lookups)
    flow_ids: list[int] = []
    for alert in alerts:
        if alert.flow_id and alert.flow_id not in flow_ids:
            flow_ids.append(alert.flow_id)
    flows = {f.id: f for f in db.execute(select(Flow).where(Flow.id.in_(flow_ids))).scalars().all()} if flow_ids else {}
    for alert in alerts:
        flow = flows.get(alert.flow_id) if alert.flow_id else None
        if not flow:
            continue
        key = f"flow:{flow.id}"
        if key in nodes:
            continue
        phase, _, _ = phase_by_alert[alert.id]
        _add_node(
            nodes,
            {
                "node_key": key,
                "phase": phase,
                "label": (
                    f"{flow.app_protocol or flow.protocol or 'TCP'} {flow.src_ip}:{flow.src_port or 0}"
                    f" -> {flow.dst_ip}:{flow.dst_port or 0}"
                )[:255],
                "kind": "flow",
                "ref_type": "flow",
                "ref_id": str(flow.id),
                "timestamp": _dt(flow.start_time, alert_times[alert.id]),
                "confidence": 0.8,
                "is_inferred": True,
                "mitre_tactic": mitre_by_alert[alert.id][0],
                "mitre_technique": mitre_by_alert[alert.id][1],
                "evidence": {
                    "flow_id": flow.id,
                    "flow_key": flow.flow_key,
                    "src_ip": flow.src_ip,
                    "dst_ip": flow.dst_ip,
                    "src_port": flow.src_port,
                    "dst_port": flow.dst_port,
                    "app_protocol": flow.app_protocol,
                    "protocol": flow.protocol,
                    "bytes_total": flow.bytes_total,
                    "packets_total": flow.packets_total,
                    "pcap_file_id": flow.pcap_file_id,
                    "alert_id": alert.id,
                },
            },
        )
        edges.setdefault(
            (f"alert:{alert.id}", key),
            {
                "src_node_key": f"alert:{alert.id}",
                "dst_node_key": key,
                "label": "observed_in",
                "relation": "uses_flow",
                "confidence": 0.85,
                "evidence": {"alert_id": alert.id, "flow_id": flow.id},
            },
        )

    # DNS / TLS linked from alerts
    dns_ids = sorted({a.dns_record_id for a in alerts if a.dns_record_id})
    if dns_ids:
        for record in db.execute(select(DnsRecord).where(DnsRecord.id.in_(dns_ids))).scalars().all():
            linked = [a for a in alerts if a.dns_record_id == record.id]
            linked.sort(key=lambda a: alert_times[a.id])
            alert = linked[0]
            phase, _, _ = phase_by_alert[alert.id]
            key = f"dns:{record.id}"
            _add_node(
                nodes,
                {
                    "node_key": key,
                    "phase": phase,
                    "label": f"DNS {record.query_type or 'A'} {record.query_name or ''}".strip()[:255],
                    "kind": "dns",
                    "ref_type": "dns_record",
                    "ref_id": str(record.id),
                    "timestamp": _dt(record.query_time, alert_times[alert.id]),
                    "confidence": 0.75,
                    "is_inferred": True,
                    "mitre_tactic": mitre_by_alert[alert.id][0],
                    "mitre_technique": mitre_by_alert[alert.id][1],
                    "evidence": {
                        "dns_record_id": record.id,
                        "query_name": record.query_name,
                        "query_type": record.query_type,
                        "response_code": record.response_code,
                        "answers": list(record.answers or []),
                        "src_ip": record.src_ip,
                        "alert_id": alert.id,
                    },
                },
            )
            for a in linked:
                edges.setdefault(
                    (f"alert:{a.id}", key),
                    {
                        "src_node_key": f"alert:{a.id}",
                        "dst_node_key": key,
                        "label": "evidence",
                        "relation": "supported_by",
                        "confidence": 0.8,
                        "evidence": {"alert_id": a.id, "dns_record_id": record.id},
                    },
                )
    tls_ids = sorted({a.tls_session_id for a in alerts if a.tls_session_id})
    if tls_ids:
        for session in db.execute(select(TlsSession).where(TlsSession.id.in_(tls_ids))).scalars().all():
            linked = [a for a in alerts if a.tls_session_id == session.id]
            linked.sort(key=lambda a: alert_times[a.id])
            alert = linked[0]
            phase, _, _ = phase_by_alert[alert.id]
            key = f"tls:{session.id}"
            _add_node(
                nodes,
                {
                    "node_key": key,
                    "phase": phase,
                    "label": f"TLS {session.sni or session.dst_ip or ''}".strip()[:255],
                    "kind": "tls",
                    "ref_type": "tls_session",
                    "ref_id": str(session.id),
                    "timestamp": _dt(session.handshake_time, alert_times[alert.id]),
                    "confidence": 0.75,
                    "is_inferred": True,
                    "mitre_tactic": mitre_by_alert[alert.id][0],
                    "mitre_technique": mitre_by_alert[alert.id][1],
                    "evidence": {
                        "tls_session_id": session.id,
                        "sni": session.sni,
                        "ja3": session.ja3,
                        "cert_sha256": session.cert_sha256,
                        "risk_flags": list(session.risk_flags or []),
                        "alert_id": alert.id,
                    },
                },
            )
            for a in linked:
                edges.setdefault(
                    (f"alert:{a.id}", key),
                    {
                        "src_node_key": f"alert:{a.id}",
                        "dst_node_key": key,
                        "label": "evidence",
                        "relation": "supported_by",
                        "confidence": 0.8,
                        "evidence": {"alert_id": a.id, "tls_session_id": session.id},
                    },
                )

    # 5. logs within window referencing alert IPs (cross-source correlation)
    window_start = min((alert_times[a.id] for a in alerts), default=incident_anchor)
    window_end = max((_dt(a.last_seen, a.first_seen) for a in alerts), default=now)
    if window_end < window_start:
        window_end = window_start
    alert_ips = sorted(ip_roles.keys())
    log_count = 0
    if alert_ips:
        log_rows = db.execute(
            select(LogEntry)
            .where(
                LogEntry.event_time.is_not(None),
                LogEntry.event_time >= window_start,
                LogEntry.event_time <= window_end,
                LogEntry.src_ip.in_(alert_ips) | LogEntry.dst_ip.in_(alert_ips),
            )
            .order_by(LogEntry.event_time.asc())
            .limit(20)
        ).scalars().all()
        for entry in log_rows:
            ts = _dt(entry.event_time, window_start)
            matched_alert = None
            best_rank = None
            for alert in alerts:
                alert_endpoints = {(alert.src_ip or "").strip(), (alert.dst_ip or "").strip()} - {""}
                overlap = len({(entry.src_ip or "").strip(), (entry.dst_ip or "").strip()} & alert_endpoints)
                if overlap <= 0:
                    continue
                rank = (-overlap, abs((alert_times[alert.id] - ts).total_seconds()))
                if best_rank is None or rank < best_rank:
                    best_rank = rank
                    matched_alert = alert
            phase, _, _ = phase_by_alert[matched_alert.id] if matched_alert else ("unknown", True, 0.3)
            log_tactic, log_technique = (
                mitre_by_alert[matched_alert.id] if matched_alert is not None else (None, None)
            )
            key = f"log:{entry.id}"
            _add_node(
                nodes,
                {
                    "node_key": key,
                    "phase": phase,
                    "label": f"日志 {entry.host or entry.source_name or ''} {entry.action or ''}".strip()[:255],
                    "kind": "log",
                    "ref_type": "log",
                    "ref_id": str(entry.id),
                    "timestamp": ts,
                    "confidence": 0.55,
                    "is_inferred": True,
                    "mitre_tactic": log_tactic,
                    "mitre_technique": log_technique,
                    "evidence": {
                        "log_id": entry.id,
                        "source_name": entry.source_name,
                        "host": entry.host,
                        "severity": entry.severity,
                        "action": entry.action,
                        "log_type": entry.log_type,
                        "src_ip": entry.src_ip,
                        "dst_ip": entry.dst_ip,
                        "alert_id": matched_alert.id if matched_alert else None,
                    },
                },
            )
            log_count += 1
            if matched_alert is not None:
                edges.setdefault(
                    (f"alert:{matched_alert.id}", key),
                    {
                        "src_node_key": f"alert:{matched_alert.id}",
                        "dst_node_key": key,
                        "label": "evidence",
                        "relation": "supported_by",
                        "confidence": 0.6,
                        "evidence": {"alert_id": matched_alert.id, "log_id": entry.id},
                    },
                )

    # 6. alert → ip / asset edges
    for alert in alerts:
        akey = f"alert:{alert.id}"
        for value in (alert.src_ip, alert.dst_ip):
            ip = (value or "").strip()
            if ip and f"ip:{ip}" in nodes:
                label = "src_ip" if ip == (alert.src_ip or "").strip() else "dst_ip"
                edges.setdefault(
                    (akey, f"ip:{ip}"),
                    {
                        "src_node_key": akey,
                        "dst_node_key": f"ip:{ip}",
                        "label": label,
                        "relation": "associated_with",
                        "confidence": 0.9,
                        "evidence": {"alert_id": alert.id, "ip": ip, "role": label},
                    },
                )
        if alert.asset_id and f"asset:{alert.asset_id}" in nodes:
            edges.setdefault(
                (akey, f"asset:{alert.asset_id}"),
                {
                    "src_node_key": akey,
                    "dst_node_key": f"asset:{alert.asset_id}",
                    "label": "affects_asset",
                    "relation": "associated_with",
                    "confidence": 0.85,
                    "evidence": {"alert_id": alert.id, "asset_id": alert.asset_id},
                },
            )

    # 7. alert → alert temporal leads_to edges when alerts share an IP or asset
    ordered = sorted(alerts, key=lambda a: (alert_times[a.id], a.id))
    for i, prev in enumerate(ordered):
        prev_ips = {(prev.src_ip or "").strip(), (prev.dst_ip or "").strip()} - {""}
        for nxt in ordered[i + 1:]:
            nxt_ips = {(nxt.src_ip or "").strip(), (nxt.dst_ip or "").strip()} - {""}
            shared = sorted(prev_ips & nxt_ips)
            same_asset = bool(prev.asset_id and prev.asset_id == nxt.asset_id)
            if not shared and not same_asset:
                continue
            src_key, dst_key = f"alert:{prev.id}", f"alert:{nxt.id}"
            edges.setdefault(
                (src_key, dst_key),
                {
                    "src_node_key": src_key,
                    "dst_node_key": dst_key,
                    "label": ("same_ip " + ",".join(shared)) if shared else "same_asset",
                    "relation": "leads_to",
                    "confidence": 0.65 if shared else 0.55,
                    "evidence": {
                        "shared_ips": shared,
                        "shared_asset_id": prev.asset_id if same_asset else None,
                        "from_alert_id": prev.id,
                        "to_alert_id": nxt.id,
                    },
                },
            )
            break

    # ---- sort & persist ----
    sorted_nodes = _sort_nodes(list(nodes.values()))
    known_phases = []
    for spec in sorted_nodes:
        phase = spec["phase"]
        if phase in _PHASE_RANK and phase not in known_phases:
            known_phases.append(phase)
    known_phases.sort(key=lambda p: _PHASE_RANK[p])

    explicit_alerts = sum(1 for a in alerts if phase_by_alert[a.id][1] is False)
    evidence_nodes = sum(1 for s in sorted_nodes if s["kind"] in ("flow", "dns", "tls", "log"))
    confidence = 0.4
    confidence += 0.06 * min(len(known_phases), 5)
    confidence += 0.25 * (explicit_alerts / max(1, len(alerts)))
    if evidence_nodes:
        confidence += 0.1
    confidence = round(min(0.95, confidence), 2)

    alert_phase_desc = "、".join(phase_label(p) for p in known_phases) if known_phases else "未知阶段"
    summary = (
        f"基于 {len(alerts)} 条告警、{evidence_nodes} 条证据节点还原攻击链，"
        f"覆盖阶段：{alert_phase_desc}；算法 {algorithm}。"
    )

    old_chains = list(
        db.execute(select(AttackChain).where(AttackChain.incident_id == incident.id)).scalars().all()
    )
    old_ids = [old.id for old in old_chains]
    if old_ids:
        db.execute(delete(AttackChainEdge).where(AttackChainEdge.chain_id.in_(old_ids)))
        db.execute(delete(AttackChainNode).where(AttackChainNode.chain_id.in_(old_ids)))
    for old in old_chains:
        db.delete(old)
    db.flush()

    chain = AttackChain(
        chain_uid="CHAIN-" + uuid.uuid4().hex[:20].upper(),
        incident_id=incident.id,
        title=(incident.title or "攻击链")[:255],
        summary=summary,
        algorithm=algorithm or "time_ip_mitre",
        confidence=confidence,
        phases=known_phases,
        generated_at=now,
        window_start=min((s["timestamp"] for s in sorted_nodes), default=window_start),
        window_end=max((s["timestamp"] for s in sorted_nodes), default=window_end),
        extra={
            "alert_count": len(alerts),
            "evidence_nodes": evidence_nodes,
            "inferred_phases": sorted({s["phase"] for s in sorted_nodes if s["is_inferred"] and s["phase"] != "unknown"}),
            "unknown_nodes": sum(1 for s in sorted_nodes if s["phase"] == "unknown"),
            "log_nodes": log_count,
        },
    )
    db.add(chain)
    db.flush()

    node_rows: list[AttackChainNode] = []
    for idx, spec in enumerate(sorted_nodes):
        row = AttackChainNode(
            chain_id=chain.id,
            node_key=spec["node_key"],
            phase=spec["phase"],
            label=spec["label"],
            kind=spec["kind"],
            ref_type=spec["ref_type"],
            ref_id=spec["ref_id"],
            timestamp=spec["timestamp"],
            confidence=spec["confidence"],
            is_inferred=spec["is_inferred"],
            mitre_tactic=spec["mitre_tactic"],
            mitre_technique=spec["mitre_technique"],
            evidence=spec["evidence"],
            order_index=idx,
        )
        db.add(row)
        node_rows.append(row)

    node_keys = set(nodes.keys())
    edge_rows: list[AttackChainEdge] = []
    for (src_key, dst_key), spec in edges.items():
        if src_key not in node_keys or dst_key not in node_keys:
            continue
        row = AttackChainEdge(
            chain_id=chain.id,
            src_node_key=src_key,
            dst_node_key=dst_key,
            label=spec["label"],
            relation=spec["relation"],
            confidence=spec["confidence"],
            evidence=spec["evidence"],
        )
        db.add(row)
        edge_rows.append(row)
    db.flush()

    # write back to incident when it has no phases / stage yet
    updated_incident = False
    if not (incident.kill_chain_phases or []) and known_phases:
        incident.kill_chain_phases = list(known_phases)
        updated_incident = True
    if (not incident.attack_stage or incident.attack_stage == "unknown") and known_phases:
        incident.attack_stage = known_phases[0]
        updated_incident = True
    known_tactics = merge_mitre_tactics(*(mitre_by_alert[a.id][0] for a in alerts))
    merged_tactics = merge_mitre_tactics(list(incident.mitre_tactics or []), known_tactics)
    if merged_tactics != list(incident.mitre_tactics or []):
        incident.mitre_tactics = merged_tactics
        updated_incident = True
    if updated_incident:
        db.flush()

    return chain, node_rows, edge_rows


def get_chain_for_incident(db: Session, incident_id: int) -> tuple[AttackChain | None, list[AttackChainNode], list[AttackChainEdge]]:
    chain = db.execute(
        select(AttackChain)
        .where(AttackChain.incident_id == incident_id)
        .order_by(AttackChain.generated_at.desc(), AttackChain.id.desc())
        .limit(1)
    ).scalar_one_or_none()
    if chain is None:
        return None, [], []
    nodes = list(
        db.execute(
            select(AttackChainNode).where(AttackChainNode.chain_id == chain.id).order_by(AttackChainNode.order_index.asc(), AttackChainNode.id.asc())
        ).scalars().all()
    )
    edges = list(
        db.execute(
            select(AttackChainEdge).where(AttackChainEdge.chain_id == chain.id).order_by(AttackChainEdge.id.asc())
        ).scalars().all()
    )
    return chain, nodes, edges
