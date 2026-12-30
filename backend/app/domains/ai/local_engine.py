"""Deterministic local rule engine used when no remote AI provider is available.

It only reasons from observed context fields and never performs any response
action. Every suggestion is advisory and requires manual confirmation.
"""
from __future__ import annotations

from typing import Any

_NL = chr(10)

SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
_SEV_CN = {"info": "信息", "low": "低", "medium": "中", "high": "高", "critical": "严重"}

_STAGE_BY_PHASE = {
    "recon": "侦察（信息收集）",
    "reconnaissance": "侦察（信息收集）",
    "initial_access": "初始访问",
    "delivery": "投递",
    "exploitation": "利用",
    "execution": "执行",
    "persistence": "持久化",
    "privilege_escalation": "权限提升",
    "defense_evasion": "防御绕过",
    "credential_access": "凭证访问",
    "discovery": "发现",
    "lateral_movement": "横向移动",
    "collection": "数据收集",
    "command_and_control": "命令与控制",
    "c2": "命令与控制",
    "exfiltration": "数据外传",
    "impact": "影响",
}

_TACTIC_BY_KEYWORD = (
    (("brute", "暴力", "login_fail", "failed_login", "auth_fail", "ssh_login"), ["Credential Access"]),
    (("scan", "扫描", "recon", "port_scan", "fingerprint"), ["Discovery", "Reconnaissance"]),
    (("sql", "xss", "rce", "cmdi", "exploit", "upload", "webshell", "injection", "漏洞"), ["Initial Access", "Execution"]),
    (("c2", "beacon", "botnet", "trojan", "malware", "ransom", "木马", "恶意"), ["Command and Control", "Execution"]),
    (("dga", "tunnel", "dns_tunnel", "exfil"), ["Command and Control", "Exfiltration"]),
    (("lateral", "smb", "psexec", "横向"), ["Lateral Movement"]),
    (("ddos", "dos", "flood"), ["Impact"]),
    (("phish", "钓鱼", "spam"), ["Initial Access"]),
)

_IMPACT_BY_KEYWORD = (
    (("brute", "暴力", "login_fail", "failed_login", "auth_fail", "credential"), "攻击者可能通过口令暴力破解或凭证填充获取主机/应用访问权限，导致账号被接管。"),
    (("scan", "扫描", "recon", "port_scan"), "可能为攻击前的侦察扫描，暴露服务指纹与攻击面；本身危害较低，但常是后续入侵的前兆。"),
    (("sql", "xss", "injection", "cmdi", "rce", "upload", "webshell", "exploit", "漏洞"), "Web/应用层漏洞利用可能导致任意代码执行、数据泄露或服务器被植入后门。"),
    (("c2", "beacon", "botnet", "trojan", "malware", "ransom", "木马", "恶意"), "受影响主机可能已被植入恶意程序并与控制端通信，存在数据外传、横向移动与勒索风险。"),
    (("dga", "tunnel", "exfil"), "可疑域名/隧道通信可能用于命令控制或数据外传，隐蔽性较强。"),
    (("ddos", "dos", "flood"), "可能导致目标服务资源耗尽、业务不可用。"),
    (("lateral", "smb", "psexec", "横向"), "攻击者可能已进入内网并在主机间横向移动，扩散范围存在扩大风险。"),
)

_FP_NOTICE = "若该告警由已知业务误报规则、测试流量或已授权的扫描产生，请结合资产归属与变更记录确认后标记为误报。"


def _sev(value: Any) -> str:
    s = str(value or "medium").strip().lower()
    return s if s in SEVERITY_RANK else "medium"


def _conf(value: Any, default: float = 0.5) -> float:
    try:
        c = float(value)
    except (TypeError, ValueError):
        return default
    if c > 1.0:
        c = c / 100.0
    return round(max(0.0, min(1.0, c)), 2)


def _text(value: Any, limit: int = 200) -> str:
    if value is None:
        return ""
    s = str(value).strip()
    if len(s) > limit:
        s = s[: limit - 1] + "…"
    return s


def _haystack(ctx: dict) -> str:
    parts = []
    for key in ("title", "description", "alert_type", "attack_type", "attack_stage", "rule", "engine", "source"):
        v = ctx.get(key)
        if v:
            parts.append(str(v))
    for key in ("mitre_tactic", "mitre_technique", "kill_chain_phase"):
        v = ctx.get(key)
        if v:
            parts.append(str(v))
    return " ".join(parts).lower()


def _tactics(ctx: dict) -> list[str]:
    out: list[str] = []
    for key in ("mitre_tactic", "mitre_tactics"):
        v = ctx.get(key)
        if isinstance(v, str) and v.strip():
            out.append(v.strip())
        elif isinstance(v, list):
            for item in v:
                if isinstance(item, str) and item.strip():
                    out.append(item.strip())
    hay = _haystack(ctx)
    for keywords, tactics in _TACTIC_BY_KEYWORD:
        if any(k in hay for k in keywords):
            for t in tactics:
                if t not in out:
                    out.append(t)
    return out[:8]


def _impact(ctx: dict) -> str:
    hay = _haystack(ctx)
    base = None
    for keywords, text in _IMPACT_BY_KEYWORD:
        if any(k in hay for k in keywords):
            base = text
            break
    if base is None:
        base = "可能影响受影响主机与业务系统的机密性、完整性或可用性，具体影响取决于资产重要性与攻击是否成功。"
    asset = ctx.get("asset") if isinstance(ctx.get("asset"), dict) else None
    if asset:
        extra = f"涉及资产 {asset.get('ip') or '-'}"
        if asset.get("hostname"):
            extra += f"（{asset.get('hostname')}）"
        if asset.get("importance"):
            extra += f"，重要性 {asset.get('importance')}"
        if asset.get("owner"):
            extra += f"，责任人 {asset.get('owner')}"
        base += _NL + extra + "。"
    return base


def _attack_chain_text(ctx: dict) -> str:
    pieces: list[str] = []
    phase = ctx.get("kill_chain_phase")
    if phase:
        cn = _STAGE_BY_PHASE.get(str(phase).lower(), str(phase))
        pieces.append(f"当前观测到攻击链阶段：{cn}。")
    chains = ctx.get("attack_chains")
    if isinstance(chains, list) and chains:
        c = chains[0] if isinstance(chains[0], dict) else {}
        phases = c.get("phases") if isinstance(c.get("phases"), list) else []
        names = " → ".join(_STAGE_BY_PHASE.get(str(p).lower(), str(p)) for p in phases) or "未识别"
        pieces.append(f"关联攻击链「{_text(c.get('title'), 80)}」阶段序列：{names}。")
    if ctx.get("attack_stage"):
        st = str(ctx.get("attack_stage"))
        pieces.append(f"事件攻击阶段：{_STAGE_BY_PHASE.get(st.lower(), st)}。")
    alerts = ctx.get("alerts")
    if isinstance(alerts, list) and alerts:
        pieces.append(f"事件关联 {len(alerts)} 条告警（最多展示 30 条），可结合攻击链视图回溯完整路径。")
    if not pieces:
        pieces.append("仅凭单条观测难以还原完整攻击链；建议结合同类告警、事件关联与全流量回溯确认攻击阶段与路径。")
    return "".join(pieces)


def _fp_analysis(ctx: dict, confidence: float, verdict: str) -> str:
    if ctx.get("false_positive") or ctx.get("status") == "false_positive":
        return "该对象已被标记为误报（false_positive），建议复核标记依据；如确认误报可忽略或关闭告警。"
    if verdict == "false_positive":
        return "检测结果倾向于误报（例如反病毒引擎判定为 clean 或情报已失效），建议结合人工复核确认。" + _FP_NOTICE
    if confidence < 0.5:
        return f"当前置信度较低（{confidence:.2f}），存在误报可能；建议核对原始证据、业务基线与资产归属后再下结论。" + _FP_NOTICE
    return f"当前对象置信度 {confidence:.2f}、级别 {_sev(ctx.get('severity'))}；未发现明显误报特征，但仍需人工核验证据链（规则命中、载荷内容与资产归属）。" + _FP_NOTICE


def _format_endpoint(ctx: dict) -> str:
    src = ctx.get("src_ip") or "-"
    dst = ctx.get("dst_ip") or "-"
    sport = ctx.get("src_port")
    dport = ctx.get("dst_port")
    left = f"{src}:{sport}" if sport else str(src)
    right = f"{dst}:{dport}" if dport else str(dst)
    return f"{left} → {right}"


def _extract_targets(ctx: dict) -> dict:
    src_ip = ctx.get("src_ip")
    dst_ip = ctx.get("dst_ip")
    asset = ctx.get("asset") if isinstance(ctx.get("asset"), dict) else {}
    evidence = ctx.get("evidence") if isinstance(ctx.get("evidence"), dict) else {}
    http_block = ctx.get("http") if isinstance(ctx.get("http"), dict) else {}
    merged: dict[str, Any] = {}
    if isinstance(evidence.get("http"), dict):
        merged.update(evidence["http"])
    merged.update(evidence)
    merged.update(http_block)
    domain = None
    for key in ("domain", "fqdn", "hostname", "dns_query", "query", "host", "http_host", "sni"):
        v = merged.get(key)
        if isinstance(v, str) and v.strip():
            domain = v.strip()
            break
    url = None
    for key in ("url", "uri", "request_url", "http_url"):
        v = merged.get(key)
        if isinstance(v, str) and v.strip():
            url = v.strip()
            break
    return {
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "asset_ip": asset.get("ip") or dst_ip,
        "asset_hostname": asset.get("hostname"),
        "domain": domain,
        "url": url,
    }


def _build_suggestions(ctx: dict, *, include_isolate: bool = True, limit: int = 4) -> list[dict]:
    if ctx.get("false_positive") or ctx.get("status") == "false_positive":
        return []
    t = _extract_targets(ctx)
    out: list[dict] = []
    src = t.get("src_ip")
    if isinstance(src, str) and src.strip():
        out.append({
            "action_type": "block_ip",
            "target": src.strip(),
            "rationale": f"封禁疑似攻击源 IP {src.strip()}（需人工确认目标与防火墙设备，默认模拟模式）",
            "requires_confirmation": True,
        })
    if t.get("domain"):
        out.append({
            "action_type": "block_domain",
            "target": t["domain"],
            "rationale": f"封禁证据中出现的可疑域名 {t['domain']}",
            "requires_confirmation": True,
        })
    if t.get("url"):
        out.append({
            "action_type": "block_url",
            "target": t["url"],
            "rationale": f"封禁证据中出现的可疑 URL {t['url']}",
            "requires_confirmation": True,
        })
    sev = _sev(ctx.get("severity")) if ctx.get("severity") else ""
    if include_isolate and sev in ("high", "critical") and (t.get("asset_ip") or t.get("dst_ip")):
        target = t.get("asset_ip") or t.get("dst_ip")
        out.append({
            "action_type": "isolate_host",
            "target": target,
            "rationale": f"隔离受影响主机 {target}，阻断横向移动与数据外传（高危操作，需审批与二次确认）",
            "requires_confirmation": True,
        })
    return out[:limit]


def _verdict_for(ctx: dict, confidence: float) -> str:
    sev = _sev(ctx.get("severity"))
    status = str(ctx.get("status") or "").lower()
    if ctx.get("false_positive") or status == "false_positive":
        return "false_positive"
    if status in ("resolved", "closed") and sev in ("info", "low"):
        return "true_positive" if confidence >= 0.8 else "suspicious"
    if sev == "info":
        return "inconclusive"
    if sev == "low":
        return "suspicious"
    if confidence >= 0.75 and sev in ("high", "critical"):
        return "true_positive"
    if confidence >= 0.6:
        return "likely_true_positive"
    return "suspicious"


def _analyze_alert(kind: str, ctx: dict) -> dict:
    sev = _sev(ctx.get("severity"))
    confidence = _conf(ctx.get("confidence"), 0.5)
    verdict = _verdict_for(ctx, confidence)
    title = _text(ctx.get("title"), 160) or "未命名告警"
    alert_type = _text(ctx.get("alert_type"), 60) or "未知类型"
    engine = _text(ctx.get("engine") or ctx.get("source"), 40) or "未知"
    evidence = ctx.get("evidence")
    ev_hint = ""
    if isinstance(evidence, dict) and evidence:
        ev_hint = "证据字段包括 " + "、".join(list(evidence.keys())[:8]) + "。"
    statement = (
        f"本地规则引擎研判：告警「{title}」类型为 {alert_type}，级别 {sev}（{_SEV_CN.get(sev, sev)}），"
        f"检出引擎 {engine}，源/目的 {_format_endpoint(ctx)}。"
        f"基于已观测字段的置信度 {confidence:.2f}，初步判定为 {verdict}。{ev_hint}"
    )
    if ctx.get("mitre_tactic") or ctx.get("mitre_technique"):
        statement += f" 关联 ATT&CK：{_text(ctx.get('mitre_tactic'), 80)} / {_text(ctx.get('mitre_technique'), 80)}。"
    if ctx.get("asset"):
        a = ctx["asset"]
        statement += f" 涉及内网资产 {a.get('ip') or '-'}（{a.get('hostname') or '未知主机名'}，重要性 {a.get('importance') or '-'}）。"
    statement += " 说明：仅基于已观测数据与规则推理，未获取原始载荷全文时结论可能不完整。"
    hay = _haystack(ctx)
    next_steps = ["核对告警原始证据（规则命中字段、载荷摘要、关联 PCAP），确认是否真实攻击或误报"]
    if any(k in hay for k in ("brute", "暴力", "login", "auth")):
        next_steps.append("检查目标主机近期认证日志，确认是否存在异常登录成功记录与来源账号")
    if any(k in hay for k in ("web", "sql", "xss", "upload", "rce", "exploit", "漏洞")):
        next_steps.append("排查目标 Web 服务访问日志与落地文件，确认是否存在 webshell 或异常进程")
    if any(k in hay for k in ("c2", "beacon", "malware", "trojan", "木马", "恶意")):
        next_steps.append("对受影响主机进行进程、启动项与外连排查，必要时通过响应处置流程隔离主机")
    if ctx.get("src_ip"):
        next_steps.append(f"检索源 IP {ctx.get('src_ip')} 的历史告警、会话与威胁情报命中记录，评估是否为持续攻击")
    next_steps.append("如确认为真实攻击，通过响应处置模块（需人工审批）封禁源 IP/恶意域名或隔离主机，并持续跟踪同类告警")
    return {
        "summary": statement,
        "verdict": verdict,
        "confidence": confidence,
        "severity_assessment": sev,
        "impact": _impact(ctx),
        "mitre_tactics": _tactics(ctx),
        "attack_chain_interpretation": _attack_chain_text(ctx),
        "next_steps": next_steps,
        "response_suggestions": _build_suggestions(ctx),
        "false_positive_analysis": _fp_analysis(ctx, confidence, verdict),
        "engine": "local_rules",
    }


def _analyze_incident(kind: str, ctx: dict) -> dict:
    sev = _sev(ctx.get("severity"))
    confidence = _conf(ctx.get("confidence"), 0.6)
    verdict = _verdict_for(ctx, confidence)
    if sev in ("high", "critical") and verdict in ("suspicious", "inconclusive"):
        verdict = "likely_true_positive"
    title = _text(ctx.get("title"), 160) or "未命名事件"
    risk = ctx.get("risk_score")
    alerts = ctx.get("alerts") if isinstance(ctx.get("alerts"), list) else []
    assets = ctx.get("assets") if isinstance(ctx.get("assets"), list) else []
    statement = (
        f"本地规则引擎研判：安全事件「{title}」级别 {sev}（{_SEV_CN.get(sev, sev)}），状态 {ctx.get('status') or '-'}，"
        f"攻击类型 {_text(ctx.get('attack_type'), 60) or '未分类'}，阶段 {ctx.get('attack_stage') or '未知'}，"
        f"风险分 {risk if risk is not None else '-'}，告警数 {ctx.get('alert_count') if ctx.get('alert_count') is not None else len(alerts)}，"
        f"源/目的 {_format_endpoint(ctx)}，关联资产 {len(assets)} 个。"
        f"基于已观测数据的置信度 {confidence:.2f}，初步判定为 {verdict}。"
    )
    if ctx.get("summary"):
        statement += f" 事件摘要：{_text(ctx.get('summary'), 300)}"
    hay = _haystack(ctx)
    next_steps = [
        "复核事件内告警证据与攻击链阶段序列，确认攻击入口与失陷范围",
        "对受影响资产进行主机排查（异常进程、账号、启动项、外连），评估数据泄露风险",
    ]
    if ctx.get("src_ip"):
        next_steps.append(f"核查攻击源 {ctx.get('src_ip')} 的历史活动与情报标签，必要时在防火墙侧封禁")
    if sev in ("high", "critical"):
        next_steps.append("若确认失陷，按应急预案隔离受影响主机、重置相关凭证并保留 PCAP/样本证据")
    next_steps.append("处置动作需通过响应处置流程提交并经人工审批，所有真实设备动作需开启实时响应开关")
    return {
        "summary": statement,
        "verdict": verdict,
        "confidence": confidence,
        "severity_assessment": sev,
        "impact": _impact(ctx),
        "mitre_tactics": _tactics(ctx),
        "attack_chain_interpretation": _attack_chain_text(ctx),
        "next_steps": next_steps,
        "response_suggestions": _build_suggestions(ctx),
        "false_positive_analysis": _fp_analysis(ctx, confidence, verdict),
        "engine": "local_rules",
    }


def _analyze_response_advice(kind: str, ctx: dict) -> dict:
    base = _analyze_incident(kind, ctx) if ctx.get("ref_type") == "incident" else _analyze_alert(kind, ctx)
    title = _text(ctx.get("title"), 160) or "未命名对象"
    sev = _sev(ctx.get("severity"))
    suggestions = base["response_suggestions"]
    lines = [f"本地规则引擎处置建议：针对 {ctx.get('ref_type') or '对象'}「{title}」（级别 {sev}）给出以下处置思路，所有动作均需人工确认后通过「响应处置」模块执行。"]
    if any(s.get("action_type") == "block_ip" for s in suggestions):
        lines.append("- 封禁源 IP：在响应处置中选择目标防火墙设备（默认模拟模式；真实设备需管理员审批且开启实时响应），提交封禁动作，必要时二次确认。")
    if any(s.get("action_type") in ("block_domain", "block_url") for s in suggestions):
        lines.append("- 封禁域名/URL：对证据中出现的恶意域名或下载 URL 提交封禁，阻断回连与二次投递。")
    if any(s.get("action_type") == "isolate_host" for s in suggestions):
        lines.append("- 隔离主机：高危操作，需开启主机操作开关并签发二次确认令牌，审批后由管理员执行；非 Linux 环境仅模拟执行。")
    if len(suggestions) == 0:
        lines.append("- 当前上下文未提取到可直接处置的目标（或对象已标记为误报），建议先补充证据与证据链再决定处置动作。")
    lines.append("- 处置后复核：确认动作状态（success/failed/rolled_back）、查看执行日志与审计记录，失败可按策略重试或在必要时回滚。")
    base["summary"] = _NL.join(lines) + _NL + "研判结论：" + base["summary"]
    base["next_steps"] = [
        "确认处置目标与影响范围，避免封禁业务关键 IP 或误隔离核心资产",
        "通过响应处置模块提交动作并完成审批（真实设备与主机隔离需要管理员审批/二次确认）",
        "处置后在告警/事件中持续观察攻击是否停止，必要时回滚或扩大处置范围",
        "保留 PCAP、样本与日志证据，必要时生成事件报告归档",
    ]
    return base


def _analyze_payload(kind: str, ref_type: str, ctx: dict) -> dict:
    if ref_type == "ioc":
        return _analyze_ioc(kind, ctx)
    if ref_type == "file":
        av = str(ctx.get("av_verdict") or "unknown").lower()
        confidence = {"malicious": 0.85, "suspicious": 0.6, "clean": 0.2, "unknown": 0.4}.get(av, 0.4)
        verdict = {"malicious": "true_positive", "suspicious": "suspicious", "clean": "false_positive"}.get(av, "inconclusive")
        sev = "high" if av == "malicious" else ("medium" if av == "suspicious" else "low")
        title = _text(ctx.get("filename"), 160) or f"文件 #{ctx.get('id')}"
        family = _text(ctx.get("malware_family"), 60)
        sig = _text(ctx.get("av_signature"), 100)
        statement = (
            f"本地规则引擎分析：文件「{title}」（类型 {ctx.get('mime_type') or ctx.get('file_type') or '未知'}，"
            f"大小 {ctx.get('size_bytes') if ctx.get('size_bytes') is not None else '-'} 字节，SHA256 {_text(ctx.get('sha256'), 72) or '-'}）"
            f"由 {ctx.get('source_protocol') or '未知协议'} 还原，来源 {_text(ctx.get('source_url'), 120) or '-'}，"
            f"反病毒判定 {av}" + (f"（特征 {sig}）" if sig else "") + (f"，家族 {family}" if family else "") + "。"
            f"样本未执行，本结论仅基于静态元数据与检测结果，置信度 {confidence:.2f}，判定 {verdict}。"
        )
        suggestions = []
        if verdict in ("true_positive", "suspicious"):
            src_url = ctx.get("source_url")
            if isinstance(src_url, str) and src_url.startswith(("http://", "https://")):
                try:
                    from urllib.parse import urlsplit
                    host = urlsplit(src_url).hostname
                except Exception:
                    host = None
                if host:
                    suggestions.append({"action_type": "block_url", "target": src_url, "rationale": f"封禁样本下载 URL {src_url}", "requires_confirmation": True})
                    suggestions.append({"action_type": "block_domain", "target": host, "rationale": f"封禁样本来源域名 {host}", "requires_confirmation": True})
            if ctx.get("dest_ip") and _sev(sev) >= 3:
                suggestions.append({"action_type": "isolate_host", "target": ctx.get("dest_ip"), "rationale": f"隔离接收可疑文件的主机 {ctx.get('dest_ip')}（高危操作，需确认）", "requires_confirmation": True})
        return {
            "summary": statement,
            "verdict": verdict,
            "confidence": confidence,
            "severity_assessment": sev,
            "impact": ("该文件具有恶意特征，若被执行可能导致主机失陷、凭证窃取或横向移动。" if av == "malicious" else ("该文件行为可疑，需进一步分析后确认是否恶意。" if av == "suspicious" else "未发现明显恶意特征，但仍需结合来源与行为判断。")),
            "mitre_tactics": [t for t in _tactics({"title": family or title, "description": sig}) if t],
            "attack_chain_interpretation": "文件通过网络流量还原，可能对应恶意载荷投递或工具下载阶段；结合来源 URL 与主机告警可进一步定位攻击链位置。",
            "next_steps": [
                "核对文件哈希（MD5/SHA1/SHA256）与威胁情报平台记录",
                "检查来源 URL/域名与下载主机的告警记录，确认文件是否被执行",
                "如判定为恶意，封禁来源 URL/域名并隔离受影响主机（需人工审批）",
                "保留样本与关联 PCAP 作为证据",
            ],
            "response_suggestions": suggestions[:4],
            "false_positive_analysis": _fp_analysis({"false_positive": False, "severity": sev}, confidence, verdict),
            "engine": "local_rules",
        }
    if ref_type == "flow":
        http = ctx.get("http") if isinstance(ctx.get("http"), dict) else {}
        confidence = 0.75 if (ctx.get("risk_score") or 0) >= 60 else 0.5
        verdict = "suspicious" if (ctx.get("alert_count") or 0) > 0 or (ctx.get("risk_score") or 0) >= 60 else "inconclusive"
        sev = "high" if (ctx.get("risk_score") or 0) >= 70 or (ctx.get("alert_count") or 0) >= 3 else ("medium" if verdict == "suspicious" else "low")
        method = _text(http.get("method") or http.get("request_method"), 12)
        host = _text(http.get("host") or http.get("http_host"), 80)
        uri = _text(http.get("uri") or http.get("url") or http.get("path"), 160)
        http_desc = ""
        if method or host or uri:
            http_desc = f" HTTP 请求：{method or '-'} {host or '-'}{uri or ''}。"
        statement = (
            f"本地规则引擎分析：会话 #{ctx.get('id')} {ctx.get('protocol') or '-'}/{ctx.get('app_protocol') or '-'} "
            f"{_format_endpoint(ctx)}，持续 {ctx.get('duration_ms') if ctx.get('duration_ms') is not None else '-'} ms，"
            f"数据包 {ctx.get('packets') if ctx.get('packets') is not None else '-'} 个，流量 {ctx.get('bytes') if ctx.get('bytes') is not None else '-'} 字节，"
            f"风险分 {ctx.get('risk_score') if ctx.get('risk_score') is not None else 0}，告警数 {ctx.get('alert_count') or 0}。{http_desc}"
            f"基于已观测元数据，置信度 {confidence:.2f}，判定 {verdict}。"
        )
        suggestions = []
        if verdict == "suspicious" and ctx.get("dst_ip"):
            suggestions.append({"action_type": "block_ip", "target": ctx.get("dst_ip"), "rationale": f"封禁可疑会话目的 IP {ctx.get('dst_ip')}", "requires_confirmation": True})
        if verdict == "suspicious" and host and not host.replace(".", "").isdigit():
            suggestions.append({"action_type": "block_domain", "target": host, "rationale": f"封禁会话 HTTP Host {host}", "requires_confirmation": True})
        return {
            "summary": statement,
            "verdict": verdict,
            "confidence": confidence,
            "severity_assessment": sev,
            "impact": "可疑会话可能对应恶意通信、数据外传或横向访问；需结合载荷内容与目标资产重要性评估影响。" if verdict == "suspicious" else "当前未观测到明显恶意特征；如需确认请结合载荷与应用层内容。",
            "mitre_tactics": _tactics({"title": " ".join([_text(host, 80), _text(uri, 120), _text(ctx.get("app_protocol"), 40)])}),
            "attack_chain_interpretation": "单条会话仅能反映通信行为，需与同源/同目的告警、事件关联后确定其在攻击链中的位置。",
            "next_steps": [
                "查看该会话的 PCAP 载荷与 HTTP/TLS 元数据，确认是否存在恶意内容或敏感数据外传",
                "检索该源/目的 IP 的其他会话与告警，评估是否为 C2 或横向移动",
                "如确认恶意，通过响应处置模块封禁目的 IP/域名或阻断会话（需人工审批）",
            ],
            "response_suggestions": suggestions[:4],
            "false_positive_analysis": _fp_analysis({"false_positive": False, "severity": sev}, confidence, verdict),
            "engine": "local_rules",
        }
    if ref_type == "pcap":
        statement = (
            f"本地规则引擎分析：PCAP 文件「{_text(ctx.get('filename'), 160) or '-'}」大小 {ctx.get('size_bytes') if ctx.get('size_bytes') is not None else '-'} 字节，"
            f"数据包 {ctx.get('packet_count') if ctx.get('packet_count') is not None else '-'} 个，"
            f"时间范围 {ctx.get('start_time') or '-'} ~ {ctx.get('end_time') or '-'}，来源 {ctx.get('source') or '-'}，"
            f"SHA256 {_text(ctx.get('sha256'), 72) or '-'}。基于已观测元数据，置信度 0.4，判定 inconclusive。"
        )
        return {
            "summary": statement,
            "verdict": "inconclusive",
            "confidence": 0.4,
            "severity_assessment": "info",
            "impact": "PCAP 为取证材料，具体影响取决于其中承载的流量与关联告警。",
            "mitre_tactics": [],
            "attack_chain_interpretation": "需结合 PCAP 内容解析结果与关联告警/事件才能还原攻击链。",
            "next_steps": [
                "使用 PCAP 分析/回溯功能查看协议分布、会话与可疑载荷",
                "核对关联的告警、事件与流会话记录",
                "保留原始文件哈希作为证据链",
            ],
            "response_suggestions": [],
            "false_positive_analysis": _FP_NOTICE,
            "engine": "local_rules",
        }
    # unknown ref type fallback
    return _analyze_alert(kind, ctx)


def _analyze_ioc(kind: str, ctx: dict) -> dict:
    itype = str(ctx.get("ioc_type") or "").lower()
    level = _sev(ctx.get("threat_level"))
    confidence = _conf(ctx.get("confidence"), 0.6)
    active = bool(ctx.get("is_active", True))
    if not active:
        verdict = "inconclusive"
    elif level == "critical" or (level == "high" and confidence >= 0.7):
        verdict = "true_positive"
    elif level == "high" or (level == "medium" and confidence >= 0.6):
        verdict = "likely_true_positive"
    else:
        verdict = "suspicious"
    sev = {"critical": "critical", "high": "high", "medium": "medium", "low": "low", "info": "info"}.get(level, "medium")
    value = _text(ctx.get("value"), 160)
    statement = (
        f"本地规则引擎分析：IOC（{ctx.get('ioc_type') or '未知类型'}）{value}，威胁类型 {_text(ctx.get('threat_type'), 60) or '未分类'}，"
        f"威胁级别 {level}（{_SEV_CN.get(level, level)}），置信度 {confidence:.2f}，状态 {'活跃' if active else '已失效'}，"
        f"来源 {_text(ctx.get('source'), 60) or '未知'}，命中次数 {ctx.get('hit_count') or 0}。"
        f"初步判定 {verdict}。"
    )
    impact_by_type = {
        "ip": "该 IP 可能为攻击源、C2 服务器或恶意扫描源；若资产与其通信，存在失陷或数据外传风险。",
        "domain": "该域名可能用于 C2、钓鱼或恶意载荷分发；内网主机解析或访问它可能意味着失陷。",
        "url": "该 URL 可能用于钓鱼或恶意软件下载，访问后可能导致主机失陷。",
        "md5": "该哈希对应已知恶意样本，主机若存在同名文件可能已失陷。",
        "sha1": "该哈希对应已知恶意样本，主机若存在同名文件可能已失陷。",
        "sha256": "该哈希对应已知恶意样本，主机若存在同名文件可能已失陷。",
        "email": "该邮箱地址可能用于钓鱼投递或欺诈通信。",
    }
    suggestions = []
    if active and verdict in ("true_positive", "likely_true_positive", "suspicious"):
        if itype == "ip" and value:
            suggestions.append({"action_type": "block_ip", "target": value, "rationale": f"封禁恶意情报 IP {value}", "requires_confirmation": True})
        elif itype == "domain" and value:
            suggestions.append({"action_type": "block_domain", "target": value, "rationale": f"封禁恶意情报域名 {value}", "requires_confirmation": True})
        elif itype == "url" and value:
            suggestions.append({"action_type": "block_url", "target": value, "rationale": f"封禁恶意情报 URL {value}", "requires_confirmation": True})
    return {
        "summary": statement,
        "verdict": verdict,
        "confidence": confidence,
        "severity_assessment": sev,
        "impact": impact_by_type.get(itype, "该情报可能指示恶意活动，需结合流量与日志确认是否已命中内部资产。"),
        "mitre_tactics": _tactics({"title": _text(ctx.get("threat_type"), 80) or ""}),
        "attack_chain_interpretation": "IOC 通常对应攻击链中的命令控制、载荷投递或侦察阶段；命中内网资产时应结合告警与攻击链进一步确认。",
        "next_steps": [
            f"检索系统内该 IOC 的历史命中记录（已记录命中 {ctx.get('hit_count') or 0} 次）",
            "核查是否存在内部资产与其通信，必要时回溯相关会话与 PCAP",
            "如确认为恶意且仍在活跃，通过响应处置模块封禁 IP/域名/URL（需人工审批）",
            "过期或误报情报可停用并记录依据",
        ],
        "response_suggestions": suggestions,
        "false_positive_analysis": _fp_analysis({"false_positive": not active, "severity": sev}, confidence, verdict) + ("" if active else " 该情报当前已失效/停用，建议先确认是否仍具威胁。"),
        "engine": "local_rules",
    }


def analyze_local(kind: str, ref_type: str, ctx: dict) -> dict:
    """Produce a complete insight dict using deterministic rules."""
    ctx = ctx or {}
    k = (kind or "").strip().lower()
    if k == "ioc_explain":
        return _analyze_ioc(k, ctx)
    if k == "payload_explain":
        return _analyze_payload(k, ref_type, ctx)
    if k == "incident_triage":
        return _analyze_incident(k, ctx)
    if k == "response_advice":
        return _analyze_response_advice(k, ctx)
    if k == "summary":
        if ref_type == "incident":
            return _analyze_incident(k, ctx)
        return _analyze_alert(k, ctx)
    return _analyze_alert(k, ctx)


# ---------------------------------------------------------------------------
# Local assistant reply
# ---------------------------------------------------------------------------
def _summarize_context_lines(ctx: dict) -> list[str]:
    lines: list[str] = []
    if not isinstance(ctx, dict):
        return lines
    rtype = ctx.get("ref_type") or "context"
    if rtype == "alert":
        lines.append(
            f"上下文告警：「{_text(ctx.get('title'), 120) or '-'}」级别 {ctx.get('severity') or '-'}，"
            f"类型 {ctx.get('alert_type') or '-'}，引擎 {ctx.get('engine') or ctx.get('source') or '-'}，"
            f"{_format_endpoint(ctx)}，状态 {ctx.get('status') or '-'}，置信度 {ctx.get('confidence') if ctx.get('confidence') is not None else '-'}。"
        )
        if ctx.get("description"):
            lines.append(f"告警描述：{_text(ctx.get('description'), 300)}")
        if ctx.get("asset"):
            a = ctx["asset"]
            lines.append(f"涉及资产：{a.get('ip') or '-'} {a.get('hostname') or ''}（责任人 {a.get('owner') or '-'}，重要性 {a.get('importance') or '-'}）。")
    elif rtype == "incident":
        lines.append(
            f"上下文事件：「{_text(ctx.get('title'), 120) or '-'}」级别 {ctx.get('severity') or '-'}，"
            f"状态 {ctx.get('status') or '-'}，攻击类型 {ctx.get('attack_type') or '-'}，风险分 {ctx.get('risk_score') if ctx.get('risk_score') is not None else '-'}，"
            f"告警数 {ctx.get('alert_count') or 0}。"
        )
        if ctx.get("summary"):
            lines.append(f"事件摘要：{_text(ctx.get('summary'), 300)}")
    elif rtype == "flow":
        lines.append(f"上下文会话：{ctx.get('protocol') or '-'}/{ctx.get('app_protocol') or '-'} {_format_endpoint(ctx)}，风险分 {ctx.get('risk_score') if ctx.get('risk_score') is not None else 0}，告警数 {ctx.get('alert_count') or 0}。")
    elif rtype == "file":
        lines.append(f"上下文文件：「{_text(ctx.get('filename'), 120) or '-'}」类型 {ctx.get('mime_type') or ctx.get('file_type') or '-'}，反病毒判定 {ctx.get('av_verdict') or 'unknown'}。")
    elif rtype == "ioc":
        lines.append(f"上下文情报：{ctx.get('ioc_type') or '-'} {_text(ctx.get('value'), 120) or '-'}，威胁类型 {ctx.get('threat_type') or '-'}，级别 {ctx.get('threat_level') or '-'}。")
    elif rtype == "pcap":
        lines.append(f"上下文 PCAP：「{_text(ctx.get('filename'), 120) or '-'}」数据包 {ctx.get('packet_count') if ctx.get('packet_count') is not None else '-'} 个。")
    else:
        lines.append("上下文：" + _text(str(ctx)[:600], 600))
    return lines


def local_chat_reply(user_content: str, ctx: dict | None = None, *, reason: str | None = None) -> str:
    """Deterministic assistant reply used for local provider and fallback."""
    lines: list[str] = []
    reason_cn = {
        "ai_disabled": "AI 功能已被管理员关闭",
        "no_provider": "尚未配置可用的 AI Provider",
        "provider_unavailable": "已配置的 Provider 当前不可用（缺少密钥/地址或已停用）",
        "network_error": "远程模型网络请求失败",
        "http_5xx": "远程模型服务返回错误",
        "http_error": "远程模型服务返回异常状态",
        "unauthorized": "远程模型鉴权失败",
        "http_client_error": "远程模型请求被拒绝",
        "parse_error": "远程模型返回内容无法解析",
        "empty_response": "远程模型返回内容为空",
        "stream_error": "远程模型流式响应中断",
        "rate_limited": "远程模型调用超过速率限制",
        "invalid_url": "Provider 服务地址不合法",
    }.get(reason or "", reason or "")
    if reason:
        lines.append(f"【本地规则引擎降级回复】远程模型暂不可用（{reason_cn or reason}），以下由本地规则引擎基于已观测数据生成，仅供参考。")
    else:
        lines.append("【本地规则引擎回复】当前使用本地规则引擎（未调用远程模型），以下内容基于已观测数据生成，仅供参考。")
    q = (user_content or "").strip()
    if len(q) > 500:
        q = q[:500] + "…"
    if isinstance(ctx, dict) and ctx:
        lines.append("关联上下文摘要：")
        lines.extend("- " + x for x in _summarize_context_lines(ctx))
    ql = q.lower()
    tips: list[str] = []
    if any(k in ql for k in ("封禁", "block", "拉黑", "阻断", "isolate", "隔离")):
        tips.append("处置建议：进入「响应处置」，选择动作（封禁 IP/域名/URL、阻断会话、隔离主机）与目标防火墙设备（默认模拟模式），提交后按审批策略流转；真实设备动作与主机隔离需管理员审批，高危动作需要二次确认令牌。")
        tips.append("所有 AI 建议都不会自动执行，必须由分析师人工确认提交。")
    if any(k in ql for k in ("误报", "false positive", "误判")):
        tips.append("误报判断：核对告警证据与规则命中字段、资产归属与变更记录；低置信度或测试流量可在告警详情标记为误报，并记录依据。")
    if any(k in ql for k in ("攻击链", "attack", "chain", "阶段")):
        tips.append("攻击链分析：在事件详情查看攻击链视图的 kill chain 阶段序列与 MITRE ATT&CK 技术映射，结合时间线回溯攻击入口与失陷范围。")
    if any(k in ql for k in ("流量", "会话", "flow", "pcap", "取证")):
        tips.append("流量分析：通过全流量回溯按五元组/时间范围检索会话，必要时查看 PCAP 载荷与还原文件；注意原始载荷可能包含不可信内容。")
    if any(k in ql for k in ("报告", "report", "日报", "周报")):
        tips.append("报告：可在 AI 报告功能生成日报/周报/事件报告（Markdown 或 JSON），远程模型不可用时使用本地规则引擎生成叙述。")
    if not tips:
        tips.append("通用分析步骤：1）核对告警/事件证据与上下文；2）评估资产重要性与影响范围；3）确认是否为真实攻击；4）如需处置，通过响应处置模块提交并审批；5）保留证据并持续观察。")
    if q and not (isinstance(ctx, dict) and ctx):
        lines.append("已确认事实：本次提问未附带关联告警/事件/会话对象。")
        lines.append("不确定项/缺失字段：缺少上下文对象 ID、时间范围与对象字段。")
        lines.append("建议下一步核查：可在告警中心、事件工作台或全流量回溯中选定对象，再发起带上下文的 AI 研判。")
    lines.append("分析要点：")
    lines.extend("- " + t for t in tips[:5])
    lines.append("说明：以上内容由本地规则引擎生成，未调用远程模型，不构成自动处置指令；任何封禁、隔离或阻断动作都需人工在「响应处置」中确认后执行。")
    return _NL.join(lines)
