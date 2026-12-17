"""Deterministic MITRE ATT&CK fallbacks for alerts and incidents.

Many legacy alert producers only persisted a kill-chain phase or an alert type.
This module is deliberately dependency-free and never raises for malformed
inputs: explicit values always win, inferred values only fill missing fields.

Output tactics use the canonical ``TAxxxx`` codes.  Existing explicit values
written by older producers (for example ``reconnaissance``) are preserved
verbatim; merging compares them through :func:`tactic_key`.
"""
from __future__ import annotations

import re
from typing import Any, Mapping

# Canonical ATT&CK Enterprise tactic codes and accepted names (English + Chinese).
TACTIC_NAMES: dict[str, tuple[str, ...]] = {
    "TA0043": ("Reconnaissance", "侦察"),
    "TA0042": ("Resource Development", "资源开发"),
    "TA0001": ("Initial Access", "初始访问"),
    "TA0002": ("Execution", "执行"),
    "TA0003": ("Persistence", "持久化"),
    "TA0004": ("Privilege Escalation", "权限提升"),
    "TA0005": ("Defense Evasion", "防御规避"),
    "TA0006": ("Credential Access", "凭据访问"),
    "TA0007": ("Discovery", "发现"),
    "TA0008": ("Lateral Movement", "横向移动"),
    "TA0009": ("Collection", "收集"),
    "TA0011": ("Command and Control", "命令与控制"),
    "TA0010": ("Exfiltration", "数据渗出"),
    "TA0040": ("Impact", "影响"),
}

# Additional short names used by seeds / kill-chain phases / UI labels.
_TACTIC_ALIASES: dict[str, str] = {
    "recon": "TA0043", "reconnaissance": "TA0043", "侦察": "TA0043",
    "resource development": "TA0042", "资源开发": "TA0042",
    "initial access": "TA0001", "initialaccess": "TA0001", "初始访问": "TA0001",
    "execution": "TA0002", "执行": "TA0002",
    "persistence": "TA0003", "持久化": "TA0003",
    "privilege escalation": "TA0004", "privilegeescalation": "TA0004", "权限提升": "TA0004",
    "defense evasion": "TA0005", "defenseevasion": "TA0005", "防御规避": "TA0005",
    "credential access": "TA0006", "credentialaccess": "TA0006", "凭据访问": "TA0006",
    "discovery": "TA0007", "发现": "TA0007",
    "lateral movement": "TA0008", "lateralmovement": "TA0008", "横向移动": "TA0008",
    "collection": "TA0009", "收集": "TA0009",
    "command and control": "TA0011", "commandandcontrol": "TA0011", "command & control": "TA0011", "命令与控制": "TA0011",
    "exfiltration": "TA0010", "数据渗出": "TA0010",
    "impact": "TA0040", "影响": "TA0040",
}

# Technique (including sub-technique prefixes) -> canonical tactic.
_TECHNIQUE_TACTIC: dict[str, str] = {
    "T1046": "TA0007", "T1018": "TA0007", "T1049": "TA0007", "T1082": "TA0007",
    "T1083": "TA0007", "T1087": "TA0007", "T1135": "TA0007", "T1124": "TA0007",
    "T1110": "TA0006", "T1003": "TA0006", "T1552": "TA0006", "T1555": "TA0006",
    "T1071": "TA0011", "T1568": "TA0011", "T1572": "TA0011", "T1090": "TA0011",
    "T1573": "TA0011", "T1105": "TA0011", "T1219": "TA0011", "T1008": "TA0011",
    "T1041": "TA0010", "T1048": "TA0010", "T1020": "TA0010",
    "T1021": "TA0008", "T1570": "TA0008", "T1550": "TA0008",
    "T1190": "TA0001", "T1566": "TA0001", "T1078": "TA0001", "T1133": "TA0001",
    "T1059": "TA0002", "T1204": "TA0002", "T1047": "TA0002", "T1053": "TA0003",
    "T1505": "TA0003", "T1547": "TA0003", "T1543": "TA0003", "T1136": "TA0003",
    "T1486": "TA0040", "T1496": "TA0040", "T1485": "TA0040", "T1498": "TA0040",
    "T1499": "TA0040", "T1489": "TA0040", "T1490": "TA0040",
    "T1595": "TA0043", "T1592": "TA0043", "T1598": "TA0043",
    "T1027": "TA0005", "T1070": "TA0005", "T1218": "TA0005", "T1112": "TA0005",
    "T1562": "TA0005", "T1140": "TA0005", "T1548": "TA0004", "T1068": "TA0004",
}

# Alert type / category / explicit phase -> (tactic, technique).
_TYPE_MAP: dict[str, tuple[str, str | None]] = {
    "sql_injection": ("TA0001", "T1190"), "sqli": ("TA0001", "T1190"),
    "xss": ("TA0002", "T1059.007"), "cross_site_scripting": ("TA0002", "T1059.007"),
    "command_execution": ("TA0002", "T1059"), "command_injection": ("TA0002", "T1059"),
    "rce": ("TA0002", "T1059"), "powershell": ("TA0002", "T1059.001"),
    "webshell": ("TA0003", "T1505.003"),
    "path_traversal": ("TA0001", "T1190"), "directory_traversal": ("TA0001", "T1190"),
    "exploit": ("TA0001", "T1190"), "exploit_kit": ("TA0001", "T1190"),
    "web_application_attack": ("TA0001", "T1190"), "web_attack": ("TA0001", "T1190"),
    "scan": ("TA0007", "T1046"), "port_scan": ("TA0007", "T1046"),
    "portscan": ("TA0007", "T1046"), "network_scan": ("TA0007", "T1046"),
    "host_sweep": ("TA0007", "T1018"), "host_discovery": ("TA0007", "T1018"),
    "recon": ("TA0043", "T1595"), "reconnaissance": ("TA0043", "T1595"),
    "attempted_recon": ("TA0043", "T1595"), "malicious_ua": ("TA0043", "T1595"),
    "brute_force": ("TA0006", "T1110"), "bruteforce": ("TA0006", "T1110"),
    "failed_login": ("TA0006", "T1110"), "password_spray": ("TA0006", "T1110"),
    "c2": ("TA0011", "T1071"), "c2_beacon": ("TA0011", "T1071"), "beacon": ("TA0011", "T1071"),
    "command_and_control": ("TA0011", "T1071"), "trojan_activity": ("TA0011", "T1071"),
    "domain_c2": ("TA0011", "T1071"), "dns_tunnel": ("TA0011", "T1071.004"),
    "dga": ("TA0011", "T1568.002"), "dga_domain": ("TA0011", "T1568.002"),
    "icmp_tunnel": ("TA0011", "T1572"), "tunnel": ("TA0011", "T1572"),
    "tor_anonymizer": ("TA0011", "T1090.003"), "tor": ("TA0011", "T1090.003"),
    "tls_anomaly": ("TA0011", "T1573"),
    "data_exfiltration": ("TA0010", "T1041"), "data_exfil": ("TA0010", "T1041"),
    "exfil": ("TA0010", "T1041"), "exfiltration": ("TA0010", "T1041"),
    "lateral_movement": ("TA0008", "T1021"),
    "ransomware": ("TA0040", "T1486"),
    "coin_mining": ("TA0040", "T1496"), "coinminer": ("TA0040", "T1496"),
    "crypto_mining": ("TA0040", "T1496"), "wiper": ("TA0040", "T1485"),
    "ddos": ("TA0040", "T1498"), "dos": ("TA0040", "T1499"), "attempted_dos": ("TA0040", "T1499"),
    "phishing": ("TA0001", "T1566"),
    "credential_dump": ("TA0006", "T1003"), "credential_theft": ("TA0006", "T1003"),
    "mimikatz": ("TA0006", "T1003"), "credential_access": ("TA0006", None),
    "persistence": ("TA0003", None), "backdoor": ("TA0003", None),
    "privilege_escalation": ("TA0004", None), "attempted_admin": ("TA0004", None),
    "successful_admin": ("TA0004", None),
    "defense_evasion": ("TA0005", None), "impact": ("TA0040", None),
    "execution": ("TA0002", None), "initial_access": ("TA0001", None),
    "discovery": ("TA0007", None), "collection": ("TA0009", None),
    "resource_development": ("TA0042", None), "shellcode_detect": ("TA0002", None),
    # Common IDS/Suricata categories.
    "denial_of_service": ("TA0040", "T1499"),
}

# Ordered (never first-match-arbitrary) keyword fallbacks.  Inputs are casefolded.
_KEYWORD_RULES: tuple[tuple[re.Pattern[str], str, str | None], ...] = tuple(
    (re.compile(pattern), tactic, technique)
    for pattern, tactic, technique in [
        (r"ransom", "TA0040", "T1486"),
        (r"coin[\s_-]*miner|coinminer|crypto[\s_-]*miner|cryptomining|cryptojacking|xmrig|stratum|mining[\s_-]*pool|挖矿", "TA0040", "T1496"),
        (r"web[\s_-]*shell|webshell|一句话|冰蝎|哥斯拉|蚁剑", "TA0003", "T1505.003"),
        (r"mimikatz|credential[\s_-]*dump|credentialdump|sekurlsa|lsass|凭据转储|凭证转储", "TA0006", "T1003"),
        (r"dns[\s_-]*tunnel|dns隧道", "TA0011", "T1071.004"),
        (r"\bdga\b|domain[\s_-]*generation|域名生成算法", "TA0011", "T1568.002"),
        (r"icmp[\s_-]*tunnel|protocol[\s_-]*tunnel|\btunnel(?:ing|ling)?\b|隧道", "TA0011", "T1572"),
        (r"(?<![a-z])tor(?![a-z])[\s_-]*(proxy|anonym|network|exit|节点|匿名)|tor匿名", "TA0011", "T1090.003"),
        (r"cobalt[\s_-]*strike|cobaltstrike|meterpreter|\bbeacon\b|command[\s_-]*and[\s_-]*control|\bc&c\b|(?<![a-z0-9])c2(?![a-z0-9])|远控", "TA0011", "T1071"),
        (r"asyncrat|njrat|darkcomet|remcos|agenttesla|emotet|qakbot|trickbot|\btrojan\b|木马", "TA0011", "T1071"),
        (r"reverse[\s_-]*shell|reverseshell|反弹\s*shell|反连\s*shell", "TA0011", None),
        (r"lolbin|living[\s_-]*off[\s_-]*the[\s_-]*land|ingress[\s_-]*tool[\s_-]*transfer", "TA0011", "T1105"),
        (r"exfiltrat|\bexfil\b|数据外泄|数据外传|数据渗出", "TA0010", "T1041"),
        (r"\blateral\b|psexec|pass[\s_-]*the[\s_-]*hash|横向", "TA0008", "T1021"),
        (r"sql[\s_-]*injection|\bsqli\b|sql注入", "TA0001", "T1190"),
        (r"\bxss\b|cross[\s_-]*site[\s_-]*script|跨站", "TA0002", "T1059.007"),
        (r"powershell|\bpwsh\b|encodedcommand|frombase64string", "TA0002", "T1059.001"),
        (r"command[\s_-]*injection|command[\s_-]*execution|remote[\s_-]*code[\s_-]*execution|\brce\b|代码执行|命令执行|命令注入|shellcode", "TA0002", "T1059"),
        (r"path[\s_-]*traversal|directory[\s_-]*traversal|\.\./|目录穿越|路径穿越|目录遍历", "TA0001", "T1190"),
        (r"phishing|spear[\s_-]*phish|钓鱼", "TA0001", "T1566"),
        (r"brute[\s_-]*forc|bruteforce|password[\s_-]*spray|credential[\s_-]*stuffing|failed[\s_-]*(?:password|login)|authentication[\s_-]*failure|登录失败|暴力破解|暴力猜解|口令爆破|口令猜解|撞库", "TA0006", "T1110"),
        (r"credential[\s_-]*(?:theft|access|steal)|steal[\s_-]*credentials|凭据窃取|凭证窃取|窃取凭据|账号窃取", "TA0006", None),
        (r"host[\s_-]*sweep|ping[\s_-]*sweep|host[\s_-]*discovery|存活探测|主机发现|网段扫描", "TA0007", "T1018"),
        (r"port[\s_-]*scan|portscan|network[\s_-]*scan|service[\s_-]*scan|service[\s_-]*discovery|\bscanner\b|\bscanning\b|\bscan\b|端口扫描|端口探测|主机扫描|服务扫描|漏洞扫描|扫描探测", "TA0007", "T1046"),
        (r"reconnaiss|attempted[\s_-]*recon|active[\s_-]*scanning|\brecon\b|侦察", "TA0043", "T1595"),
        (r"privilege[\s_-]*escalat|attempted[\s_-]*admin|successful[\s_-]*admin|become[\s_-]*root|提权|权限提升", "TA0004", None),
        (r"persistence|\bbackdoor\b|持久化|后门|自启动|启动项", "TA0003", None),
        (r"obfuscat|\bpacked\b|\bpacker\b|\bupx\b|embedded[\s_-]*pe|base64[\s_-]*pe|混淆|加壳|免杀", "TA0005", "T1027"),
        (r"defense[\s_-]*evasion|defenseevasion|防御规避|规避检测|关闭杀软|绕过.*检测", "TA0005", None),
        (r"macro[\s_-]*dropper|script[\s_-]*dropper|macro[\s_-]*document|\bmacro\b|\bdropper\b|宏文档|宏病毒", "TA0002", "T1059"),
    ]
)

_PHASE_TACTIC: dict[str, str] = {
    "recon": "TA0043", "reconnaissance": "TA0043",
    "initial_access": "TA0001", "execution": "TA0002", "persistence": "TA0003",
    "privilege_escalation": "TA0004", "defense_evasion": "TA0005",
    "credential_access": "TA0006", "discovery": "TA0007", "lateral_movement": "TA0008",
    "collection": "TA0009", "command_and_control": "TA0011", "c2": "TA0011",
    "exfiltration": "TA0010", "impact": "TA0040",
}


def _clean(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value.strip()
    if isinstance(value, (int, float)):
        return str(value)
    return ""


def _norm(value: Any) -> str:
    text = _clean(value).casefold()
    return re.sub(r"[^a-z0-9\u4e00-\u9fff]+", "_", text).strip("_")


def _key(value: Any) -> str:
    return _norm(value).replace("_", "")


def _lookup(table: Mapping[str, Any], value: Any) -> Any:
    raw = _clean(value)
    if not raw:
        return None
    for key in (raw.casefold(), _norm(raw), _key(raw)):
        if key in table:
            return table[key]
    compact = _key(raw)
    for key, item in table.items():
        if _key(key) == compact:
            return item
    return None


def canonical_tactic(value: Any) -> str | None:
    """Return the canonical TA code for a tactic name/code, or None."""
    raw = _clean(value)
    if not raw:
        return None
    compact = _key(raw)
    if not compact:
        return None
    if re.fullmatch(r"ta\d{4}", compact):
        code = compact.upper()
        return code if code in TACTIC_NAMES else None
    if compact in _TACTIC_ALIASES:
        return _TACTIC_ALIASES[compact]
    for code, names in TACTIC_NAMES.items():
        if compact in {_key(name) for name in names}:
            return code
    return None


def tactic_key(value: Any) -> str:
    """Stable comparison key that also handles legacy free-form values."""
    raw = _clean(value)
    if not raw:
        return ""
    return canonical_tactic(raw) or re.sub(r"\s+", " ", raw.casefold())


def merge_mitre_tactics(*groups: Any) -> list[str]:
    """Flatten, preserve first-seen order and de-duplicate MITRE tactics.

    Explicit/older values come first when callers pass them first.  Original
    strings are kept intact so legacy labels are never rewritten.
    """
    result: list[str] = []
    seen: set[str] = set()
    for group in groups:
        if group is None:
            continue
        if isinstance(group, str):
            items = [group]
        else:
            try:
                items = list(group)
            except TypeError:
                continue
        for item in items:
            text = _clean(item)
            if not text:
                continue
            key = tactic_key(text)
            if not key or key in seen:
                continue
            seen.add(key)
            result.append(text)
    return result


def tactic_for_technique(technique: Any) -> str | None:
    raw = _clean(technique).upper()
    if not raw:
        return None
    parts = raw.split(".")
    for end in range(len(parts), 0, -1):
        candidate = ".".join(parts[:end])
        tactic = _TECHNIQUE_TACTIC.get(candidate)
        if tactic:
            return tactic
    return None


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, (list, tuple, set, frozenset)):
        return list(value)
    if isinstance(value, str):
        return [value]
    return []


def _evidence_text(evidence: Any) -> str:
    if not isinstance(evidence, Mapping):
        return ""
    keys = (
        "rule_name", "rule", "signature_name", "malware_family", "category",
        "classification", "technique_name", "tactic_name", "mitre_tactic_id",
        "mitre_technique_id", "mitre_techniques", "mitre_tactics",
    )
    chunks: list[str] = []
    for key in keys:
        value = evidence.get(key)
        if isinstance(value, str) and value.strip():
            chunks.append(value)
        elif isinstance(value, (list, tuple)):
            chunks.extend(str(v) for v in value if isinstance(v, str) and v.strip())
    return " | ".join(chunks)


def _haystack(
    *, alert_type=None, kill_chain_phase=None, title=None, description=None,
    tags=None, evidence=None, rule_name=None, category=None,
) -> str:
    parts = [
        _clean(alert_type), _clean(kill_chain_phase), _clean(title),
        _clean(description), _clean(rule_name), _clean(category),
        " ".join(_clean(t) for t in _as_list(tags)),
        _evidence_text(evidence),
    ]
    # Underscore-separated tokens such as powershell_stager should match
    # natural-language rules.  Keep original separators readable for regexes.
    return " ".join(parts).replace("_", " ").casefold()


def infer_mitre(
    *, alert_type: Any = None, kill_chain_phase: Any = None, title: Any = None,
    description: Any = None, tags: Any = None, evidence: Any = None,
    rule_name: Any = None, category: Any = None,
) -> tuple[str | None, str | None]:
    """Infer ``(tactic, technique)`` from deterministic alert metadata.

    Precedence: explicit alert type/category lookup, ordered keyword rules
    (tags, title, evidence rule names), then kill-chain phase.  Unknown inputs
    return ``(None, None)`` - no guessed MITRE values.
    """
    for raw in (alert_type, category):
        mapped = _lookup(_TYPE_MAP, raw)
        if mapped:
            return mapped
    ev_category = evidence.get("category") if isinstance(evidence, Mapping) else None
    if ev_category:
        mapped = _lookup(_TYPE_MAP, ev_category)
        if mapped:
            return mapped
    hay = _haystack(
        alert_type=alert_type, kill_chain_phase=kill_chain_phase, title=title,
        description=description, tags=tags, evidence=evidence, rule_name=rule_name,
        category=category,
    )
    if hay:
        for pattern, tactic, technique in _KEYWORD_RULES:
            if pattern.search(hay):
                return tactic, technique
    phase = _lookup(_PHASE_TACTIC, kill_chain_phase)
    if phase:
        return phase, None
    return None, None


def complete_mitre(
    explicit_tactic: Any, explicit_technique: Any, *,
    alert_type: Any = None, kill_chain_phase: Any = None, title: Any = None,
    description: Any = None, tags: Any = None, evidence: Any = None,
    rule_name: Any = None, category: Any = None,
) -> tuple[str | None, str | None]:
    """Keep explicit MITRE fields and only fill the gaps deterministically."""
    tactic = _clean(explicit_tactic) or None
    technique = _clean(explicit_technique) or None
    inferred_tactic, inferred_technique = infer_mitre(
        alert_type=alert_type, kill_chain_phase=kill_chain_phase, title=title,
        description=description, tags=tags, evidence=evidence, rule_name=rule_name,
        category=category,
    )
    if not tactic:
        tactic = tactic_for_technique(technique) if technique else inferred_tactic
    if not technique:
        same_tactic = bool(
            tactic and inferred_tactic and tactic_key(tactic) == tactic_key(inferred_tactic)
        )
        if same_tactic:
            technique = inferred_technique
    return tactic or None, technique or None


def _read_field(obj: Any, name: str, default: Any = None) -> Any:
    if obj is None:
        return default
    if isinstance(obj, Mapping):
        return obj.get(name, default)
    return getattr(obj, name, default)


def resolve_alert_mitre(alert: Any) -> tuple[str | None, str | None]:
    """Effective read-time MITRE fields for an Alert ORM object or dict."""
    if alert is None:
        return None, None
    return complete_mitre(
        _read_field(alert, "mitre_tactic"),
        _read_field(alert, "mitre_technique"),
        alert_type=_read_field(alert, "alert_type"),
        kill_chain_phase=_read_field(alert, "kill_chain_phase"),
        title=_read_field(alert, "title"),
        description=_read_field(alert, "description"),
        tags=_read_field(alert, "tags"),
        evidence=_read_field(alert, "evidence"),
    )


def resolve_incident_tactics(explicit: Any, alerts: Any = None) -> list[str]:
    """Merge stored tactics with linked alert tactics (stored values first)."""
    from_alerts = [resolve_alert_mitre(a)[0] for a in _as_list(alerts)]
    return merge_mitre_tactics(explicit, from_alerts)


def infer_incident_tactics(incident: Any) -> list[str]:
    """Fallback for legacy incidents with no linked alerts or stored tactics."""
    if incident is None:
        return []
    phases = _read_field(incident, "kill_chain_phases")
    phase_list = _as_list(phases)
    phase = _read_field(incident, "attack_stage") or (phase_list[0] if phase_list else None)
    tactic, _ = infer_mitre(
        alert_type=_read_field(incident, "attack_type"),
        kill_chain_phase=phase,
        title=_read_field(incident, "title"),
        description=_read_field(incident, "summary"),
        tags=_read_field(incident, "tags"),
    )
    return [tactic] if tactic else []
