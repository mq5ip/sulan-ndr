"""Static demo data for the Sulan NDR seed (t18).

All data is synthetic and safe: internal assets use 10.10.0.0/16 (the demo PCAP
address plan), external "test" addresses use documentation ranges, and
notification endpoints use reserved .invalid hostnames. Nothing here reaches the
public internet and no real malicious payload is shipped.
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import Any

SEED_VERSION = "1.0.0"

# Used as the natural key prefix for seeded objects (names / descriptions / tags).
SEED_TAG = "demo-seed"


# ---------------------------------------------------------------------------
# Assets (14)
# ---------------------------------------------------------------------------
def _svc(port: int, protocol: str, name: str) -> dict[str, Any]:
    return {"port": port, "protocol": protocol, "name": name}


DEMO_ASSETS: list[dict[str, Any]] = [
    {
        "ip": "10.10.0.1", "mac": "00:1b:21:0a:00:01", "hostname": "CORE-SW-01",
        "os_guess": "Huawei VRP", "device_type": "network_device", "vendor": "Huawei",
        "model": "S5735-L48T4X", "importance": "critical", "owner": "网络运维组",
        "department": "信息技术部", "group_name": "核心网络", "tags": ["demo", "network", "core"],
        "services": [_svc(22, "tcp", "ssh"), _svc(161, "udp", "snmp")],
        "notes": "园区核心交换机（演示资产）",
    },
    {
        "ip": "10.10.0.2", "mac": "00:1b:21:0a:00:02", "hostname": "FW-EDGE-01",
        "os_guess": "Huawei USG6000E", "device_type": "security_device", "vendor": "Huawei",
        "model": "USG6000E", "importance": "critical", "owner": "安全运营组",
        "department": "信息技术部", "group_name": "边界安全", "tags": ["demo", "security", "firewall"],
        "services": [_svc(443, "tcp", "https")],
        "notes": "互联网出口边界防火墙（演示资产）",
    },
    {
        "ip": "10.10.1.60", "mac": "00:1b:21:0a:01:60", "hostname": "VPN-GW-01",
        "os_guess": "Huawei SecoClient Gateway", "device_type": "security_device", "vendor": "Huawei",
        "model": "USG6320", "importance": "high", "owner": "网络运维组",
        "department": "信息技术部", "group_name": "边界安全", "tags": ["demo", "security", "vpn"],
        "services": [_svc(4433, "tcp", "ssl-vpn")],
        "notes": "SSL VPN 接入网关（演示资产）",
    },
    {
        "ip": "10.10.1.10", "mac": "00:1b:21:0a:01:10", "hostname": "AD-DC-01",
        "os_guess": "Windows Server 2022", "device_type": "server", "vendor": "Microsoft",
        "model": "Domain Controller", "importance": "critical", "owner": "系统运维组",
        "department": "信息技术部", "group_name": "基础服务", "tags": ["demo", "server", "ad"],
        "services": [_svc(53, "udp", "dns"), _svc(88, "tcp", "kerberos"), _svc(389, "tcp", "ldap")],
        "notes": "域控制器与统一认证（演示资产）",
    },
    {
        "ip": "10.10.1.21", "mac": "00:1b:21:0a:01:21", "hostname": "FIN-PC-021",
        "os_guess": "Windows 11", "device_type": "workstation", "vendor": "Lenovo",
        "model": "ThinkCentre M90t", "importance": "high", "owner": "张伟",
        "department": "财务部", "group_name": "办公终端", "tags": ["demo", "workstation", "finance"],
        "services": [],
        "notes": "财务部办公终端，演示流量中的主要受害主机",
    },
    {
        "ip": "10.10.1.22", "mac": "00:1b:21:0a:01:22", "hostname": "HR-PC-022",
        "os_guess": "Windows 11", "device_type": "workstation", "vendor": "Dell",
        "model": "OptiPlex 7010", "importance": "medium", "owner": "李娜",
        "department": "人力资源部", "group_name": "办公终端", "tags": ["demo", "workstation", "hr"],
        "services": [], "notes": "人力资源部办公终端（演示资产）",
    },
    {
        "ip": "10.10.1.50", "mac": "00:1b:21:0a:01:50", "hostname": "HMI-01",
        "os_guess": "Windows 10 IoT", "device_type": "iot", "vendor": "Siemens",
        "model": "SIMATIC HMI Comfort", "importance": "high", "owner": "生产控制组",
        "department": "生产部", "group_name": "生产控制", "tags": ["demo", "iot", "ot"],
        "services": [_svc(102, "tcp", "s7comm")],
        "notes": "产线人机界面（演示资产）",
    },
    {
        "ip": "10.10.2.10", "mac": "00:1b:21:0a:02:10", "hostname": "WEB-APP-01",
        "os_guess": "Ubuntu 22.04", "device_type": "server", "vendor": "Huawei",
        "model": "TaiShan 200", "importance": "critical", "owner": "应用运维组",
        "department": "信息技术部", "group_name": "数据中心", "tags": ["demo", "server", "web"],
        "services": [_svc(80, "tcp", "http"), _svc(443, "tcp", "https")],
        "notes": "对外业务 Web 应用服务器（演示资产）",
    },
    {
        "ip": "10.10.2.20", "mac": "00:1b:21:0a:02:20", "hostname": "MAIL-01",
        "os_guess": "CentOS 7", "device_type": "server", "vendor": "H3C",
        "model": "R4900 G5", "importance": "high", "owner": "系统运维组",
        "department": "信息技术部", "group_name": "数据中心", "tags": ["demo", "server", "mail"],
        "services": [_svc(25, "tcp", "smtp"), _svc(110, "tcp", "pop3")],
        "notes": "企业邮件服务器（演示资产）",
    },
    {
        "ip": "10.10.2.30", "mac": "00:1b:21:0a:02:30", "hostname": "FILE-FTP-01",
        "os_guess": "CentOS 7", "device_type": "server", "vendor": "Inspur",
        "model": "NF5280M6", "importance": "medium", "owner": "系统运维组",
        "department": "信息技术部", "group_name": "数据中心", "tags": ["demo", "server", "ftp"],
        "services": [_svc(21, "tcp", "ftp")],
        "notes": "文件传输服务器（演示资产）",
    },
    {
        "ip": "10.10.2.40", "mac": "00:1b:21:0a:02:40", "hostname": "FILE-SRV-02",
        "os_guess": "Windows Server 2019", "device_type": "server", "vendor": "Dell",
        "model": "PowerEdge R750", "importance": "medium", "owner": "系统运维组",
        "department": "信息技术部", "group_name": "数据中心", "tags": ["demo", "server", "smb"],
        "services": [_svc(445, "tcp", "smb")],
        "notes": "内部文件共享服务器（演示资产）",
    },
    {
        "ip": "10.10.2.53", "mac": "00:1b:21:0a:02:53", "hostname": "DNS-01",
        "os_guess": "Ubuntu 22.04", "device_type": "server", "vendor": "Huawei",
        "model": "TaiShan 200", "importance": "high", "owner": "网络运维组",
        "department": "信息技术部", "group_name": "基础服务", "tags": ["demo", "server", "dns"],
        "services": [_svc(53, "udp", "dns")],
        "notes": "内部递归 DNS 服务器（演示资产）",
    },
    {
        "ip": "10.10.3.10", "mac": "00:1b:21:0a:03:10", "hostname": "PLC-01",
        "os_guess": "Siemens S7-1500 Firmware", "device_type": "iot", "vendor": "Siemens",
        "model": "S7-1500", "importance": "critical", "owner": "生产控制组",
        "department": "生产部", "group_name": "生产控制", "tags": ["demo", "iot", "plc"],
        "services": [_svc(102, "tcp", "s7comm")],
        "notes": "产线 PLC 控制器（演示资产，请勿主动探测）",
    },
    {
        "ip": "10.10.3.20", "mac": "00:1b:21:0a:03:20", "hostname": "MQTT-BROKER-01",
        "os_guess": "Debian 12", "device_type": "iot", "vendor": "Generic",
        "model": "Mosquitto Broker", "importance": "medium", "owner": "生产控制组",
        "department": "生产部", "group_name": "生产控制", "tags": ["demo", "iot", "mqtt"],
        "services": [_svc(1883, "tcp", "mqtt")],
        "notes": "产线 MQTT 消息代理（演示资产）",
    },
]


# ---------------------------------------------------------------------------
# Threat intelligence IOCs (source = demo)
# ---------------------------------------------------------------------------
DEMO_IOCS: list[dict[str, Any]] = [
    {
        "ioc_type": "ip", "value": "45.83.220.66", "threat_type": "c2",
        "threat_level": "malicious", "confidence": 92, "tlp": "amber",
        "tags": ["demo", "c2", "emotet"], "description": "演示用 C2 服务器（与演示流量中的外联目的地址一致）",
        "source": "demo", "source_ref": "seed:v1",
    },
    {
        "ioc_type": "ip", "value": "203.0.113.66", "threat_type": "scanner",
        "threat_level": "suspicious", "confidence": 60, "tlp": "green",
        "tags": ["demo", "scanner"], "description": "演示用外部扫描源（TEST-NET-3 文档地址段）",
        "source": "demo", "source_ref": "seed:v1",
    },
    {
        "ioc_type": "domain", "value": "data-exfil.top", "threat_type": "dns_tunnel",
        "threat_level": "malicious", "confidence": 88, "tlp": "amber",
        "tags": ["demo", "dns-tunnel", "exfiltration"], "description": "演示用 DNS 隧道外泄域名",
        "source": "demo", "source_ref": "seed:v1",
    },
    {
        "ioc_type": "domain", "value": "update-login.top", "threat_type": "phishing",
        "threat_level": "malicious", "confidence": 85, "tlp": "amber",
        "tags": ["demo", "phishing", "c2"], "description": "演示用钓鱼/恶意更新域名",
        "source": "demo", "source_ref": "seed:v1",
    },
    {
        "ioc_type": "url", "value": "http://update-login.top/payload/stage2.exe", "threat_type": "malware_download",
        "threat_level": "malicious", "confidence": 86, "tlp": "amber",
        "tags": ["demo", "malware", "download"], "description": "演示用恶意载荷下载地址（未实际托管）",
        "source": "demo", "source_ref": "seed:v1",
    },
    {
        "ioc_type": "sha256", "value": "639970411f82e3ff65dd47a6b336be8e17d754af49ad3c4eb3359fba30d1b77b",
        "threat_type": "malware", "threat_level": "malicious", "confidence": 95, "tlp": "amber",
        "tags": ["demo", "malware", "emotet"], "description": "演示样本 evil.exe 的 SHA-256（与演示流量还原文件一致）",
        "source": "demo", "source_ref": "seed:v1",
    },
    {
        "ioc_type": "ja3", "value": "a0e9f5d64349fb13191bc781f81f42e1", "threat_type": "c2_tls_fingerprint",
        "threat_level": "malicious", "confidence": 70, "tlp": "green",
        "tags": ["demo", "ja3", "c2"], "description": "演示用 JA3 指纹（Emotet 常见指纹）",
        "source": "demo", "source_ref": "seed:v1",
    },
]


# ---------------------------------------------------------------------------
# Response: simulated firewall device + two policies (enabled before replay)
# ---------------------------------------------------------------------------
DEMO_FIREWALL_DEVICE: dict[str, Any] = {
    "name": "演示边界防火墙 USG6000E",
    "vendor": "huawei_usg",
    "model": "USG6000E",
    "mode": "simulated",
    "host": "198.51.100.10",
    "port": 443,
    "device_group": "演示边界",
    "enabled": True,
}

# policy 1 (priority 10, approval): command_and_control alerts -> block_ip (simulated, pending approval)
# policy 2 (priority 20, dry_run):  other high/critical alerts    -> block_ip (simulated dry-run, executes immediately)
DEMO_POLICIES: list[dict[str, Any]] = [
    {
        "name": "演示策略：C2 外联封禁（需审批）",
        "description": "对 command_and_control 阶段的告警封禁源 IP；设备为模拟模式，动作进入待审批，由管理员批准后模拟执行。",
        "enabled": True,
        "mode": "approval",
        "dry_run": False,
        "priority": 10,
        "action_type": "block_ip",
        "conditions": {
            "operator": "and",
            "items": [{"field": "kill_chain_phase", "op": "in", "value": ["command_and_control"]}],
        },
    },
    {
        "name": "演示策略：高危告警封禁演练（Dry-Run）",
        "description": "对其余高危/严重告警执行 dry-run 封禁（仅记录模拟结果，不等待审批）。",
        "enabled": True,
        "mode": "dry_run",
        "dry_run": True,
        "priority": 20,
        "action_type": "block_ip",
        "conditions": {
            "operator": "and",
            "items": [{"field": "severity", "op": "in", "value": ["high", "critical"]}],
        },
    },
]


# ---------------------------------------------------------------------------
# Capture replay tasks
# ---------------------------------------------------------------------------
DEMO_PCAP_REL = "pcap/demo_seed.pcap"
DEMO_REPLAY_TASKS: list[str] = ["演示流量回放-基线采集", "演示流量回放-攻击复现"]


# ---------------------------------------------------------------------------
# Logs: HTTP-push style JSON source (no listener port is bound)
# ---------------------------------------------------------------------------
DEMO_LOG_SOURCE: dict[str, Any] = {
    "name": "演示安全设备日志源",
    "description": "演示用 JSON 行日志源（HTTP 推送型，不绑定端口；内容为种子生成的安全设备日志）",
    "source_type": "http",
    "enabled": True,
    "format": "json",
    "config": {"demo": True},
}


def build_demo_log_lines(now: datetime | None = None) -> list[str]:
    """Build 10 recent JSON log lines (timestamps relative to *now*, UTC)."""
    base = now or datetime.now(timezone.utc)
    if base.tzinfo is None:
        base = base.replace(tzinfo=timezone.utc)
    base = base.astimezone(timezone.utc)
    rows: list[tuple[int, dict[str, Any]]] = [
        (35, {
            "host": "WAF-01", "device": "WAF", "vendor": "Hillstone", "product": "WAF",
            "severity": "high", "log_type": "web_attack", "action": "block",
            "src_ip": "45.83.220.66", "src_port": 51422, "dst_ip": "10.10.2.10", "dst_port": 443,
            "message": "SQL injection attempt blocked on /api/login (rule: sqli-union-01)",
        }),
        (150, {
            "host": "WAF-01", "device": "WAF", "vendor": "Hillstone", "product": "WAF",
            "severity": "medium", "log_type": "web_attack", "action": "alert",
            "src_ip": "203.0.113.66", "src_port": 40112, "dst_ip": "10.10.2.10", "dst_port": 443,
            "user": "svc_app",
            "message": "Suspicious file upload attempt detected: /upload/avatar",
        }),
        (260, {
            "host": "FW-EDGE-01", "device": "USG6000E", "vendor": "Huawei", "product": "USG6000E",
            "severity": "medium", "log_type": "traffic", "action": "deny",
            "src_ip": "203.0.113.66", "src_port": 41022, "dst_ip": "10.10.2.20", "dst_port": 22,
            "message": "Policy default-deny dropped inbound SSH connection",
        }),
        (300, {
            "host": "FW-EDGE-01", "device": "USG6000E", "vendor": "Huawei", "product": "USG6000E",
            "severity": "low", "log_type": "traffic", "action": "deny",
            "src_ip": "203.0.113.66", "src_port": 41290, "dst_ip": "10.10.1.22", "dst_port": 3389,
            "message": "Policy default-deny dropped inbound RDP connection",
        }),
        (380, {
            "host": "AD-DC-01", "device": "AD-DC-01", "vendor": "Microsoft", "product": "Windows Server",
            "severity": "medium", "log_type": "auth", "action": "logon_failed",
            "src_ip": "10.10.1.21", "dst_ip": "10.10.1.10", "user": "svc_backup",
            "message": "An account failed to log on (EventID 4625)",
        }),
        (388, {
            "host": "AD-DC-01", "device": "AD-DC-01", "vendor": "Microsoft", "product": "Windows Server",
            "severity": "medium", "log_type": "auth", "action": "logon_failed",
            "src_ip": "10.10.1.21", "dst_ip": "10.10.1.10", "user": "administrator",
            "message": "An account failed to log on (EventID 4625)",
        }),
        (396, {
            "host": "AD-DC-01", "device": "AD-DC-01", "vendor": "Microsoft", "product": "Windows Server",
            "severity": "high", "log_type": "auth", "action": "logon_failed",
            "src_ip": "10.10.1.21", "dst_ip": "10.10.1.10", "user": "backup_ops",
            "message": "An account failed to log on (EventID 4625)",
        }),
        (420, {
            "host": "AD-DC-01", "device": "AD-DC-01", "vendor": "Microsoft", "product": "Windows Server",
            "severity": "info", "log_type": "auth", "action": "logon_success",
            "src_ip": "10.10.1.21", "dst_ip": "10.10.1.10", "user": "demo.user",
            "message": "An account was successfully logged on (EventID 4624)",
        }),
        (455, {
            "host": "VPN-GW-01", "device": "SecoClient", "vendor": "Huawei", "product": "SecoClient",
            "severity": "medium", "log_type": "vpn", "action": "login_failed",
            "src_ip": "203.0.113.66", "dst_ip": "10.10.1.60", "user": "demo.user",
            "message": "SSL VPN user authentication failed",
        }),
        (520, {
            "host": "FILE-SRV-02", "device": "FILE-SRV-02", "vendor": "Microsoft", "product": "Windows Server",
            "severity": "low", "log_type": "file_access", "action": "file_read",
            "src_ip": "10.10.1.21", "dst_ip": "10.10.2.40", "user": "li.na",
            "message": "Network share access: \\\\FILE-SRV-02\\finance\\quarterly-report.xlsx",
        }),
    ]
    lines: list[str] = []
    for offset_seconds, row in rows:
        item = dict(row)
        item["event_time"] = (base - timedelta(seconds=offset_seconds)).isoformat().replace("+00:00", "Z")
        lines.append(json.dumps(item, ensure_ascii=False))
    return lines


# ---------------------------------------------------------------------------
# Notifications: disabled channels (reserved .invalid endpoints) + route + broadcasts
# ---------------------------------------------------------------------------
DEMO_NOTIFY_CHANNELS: list[dict[str, Any]] = [
    {
        "name": "演示 Webhook 通知（未启用）",
        "type": "webhook",
        "enabled": False,
        "config": {"url": "https://notify.example.invalid/webhook", "method": "POST"},
        "events": ["alert.created", "incident.created"],
        "min_severity": "high",
    },
    {
        "name": "演示邮件通知（未启用）",
        "type": "email",
        "enabled": False,
        "config": {
            "smtp_host": "smtp.example.invalid",
            "smtp_port": 465,
            "use_ssl": True,
            "from_addr": "ndr-demo@example.invalid",
            "to_addrs": ["soc-demo@example.invalid"],
        },
        "events": ["alert.created", "incident.created"],
        "min_severity": "high",
    },
]

DEMO_NOTIFY_ROUTE: dict[str, Any] = {
    "name": "演示路由：高危事件→Webhook（未启用）",
    "enabled": False,
    "priority": 100,
    "match": {"events": ["alert.created", "incident.created"], "severities": ["high", "critical"]},
    "rate_limit_per_minute": 30,
    "dedup_window_seconds": 300,
}

DEMO_BROADCASTS: list[dict[str, Any]] = [
    {
        "broadcast_type": "incident",
        "priority": "high",
        "mode": "tts",
        "text": "溯澜 NDR 演示播报：检测到疑似横向移动与 C2 外联事件，请安全运营人员立即研判。",
        "tts_text": "溯澜 NDR 演示播报：检测到疑似横向移动与 C 二外联事件，请安全运营人员立即研判。",
        "source": "demo_seed",
    },
    {
        "broadcast_type": "system",
        "priority": "normal",
        "mode": "text",
        "text": "溯澜 NDR 演示环境已就绪：演示流量、告警、事件与模拟响应数据均为种子生成，不代表真实攻击。",
        "source": "demo_seed",
    },
]


# ---------------------------------------------------------------------------
# Probe node (demo, no real capture agent)
# ---------------------------------------------------------------------------
DEMO_PROBE_NAME = "演示分支探针 DEMO-PROBE-01"
DEMO_PROBE_ENROLL: dict[str, Any] = {
    "name": DEMO_PROBE_NAME,
    "hostname": "demo-probe-01",
    "ip_address": "10.10.99.11",
    "platform": "linux",
    "version": "1.0.0",
    "capture_interface": "eth1",
    "group_name": "演示分支",
}
DEMO_PROBE_DESCRIPTION = "演示探针节点（种子创建；无真实采集进程，心跳与批次由种子写入）"

# One small batch of two flows uploaded by the demo probe (normal business traffic).
def build_demo_probe_flows(now: datetime | None = None) -> list[dict[str, Any]]:
    base = now or datetime.now(timezone.utc)
    if base.tzinfo is None:
        base = base.replace(tzinfo=timezone.utc)
    base = base.astimezone(timezone.utc)
    def iso(delta_seconds: int) -> str:
        return (base - timedelta(seconds=delta_seconds)).isoformat().replace("+00:00", "Z")
    return [
        {
            "flow_key": "10.10.1.22:52111->10.10.2.10:443/TCP",
            "src_ip": "10.10.1.22", "src_port": 52111, "dst_ip": "10.10.2.10", "dst_port": 443,
            "protocol": "TCP", "app_protocol": "HTTPS", "direction": "outbound",
            "start_time": iso(240), "end_time": iso(236), "duration_ms": 4000.0,
            "packets_fwd": 14, "packets_rev": 12, "bytes_fwd": 3120, "bytes_rev": 8640,
            "tcp_state": "closed", "risk_score": 5.0,
            "metadata": {"source": "demo_seed", "probe_scenario": "normal_business"},
        },
        {
            "flow_key": "10.10.1.22:52402->10.10.2.53:53/UDP",
            "src_ip": "10.10.1.22", "src_port": 52402, "dst_ip": "10.10.2.53", "dst_port": 53,
            "protocol": "UDP", "app_protocol": "DNS", "direction": "outbound",
            "start_time": iso(220), "end_time": iso(220), "duration_ms": 12.0,
            "packets_fwd": 1, "packets_rev": 1, "bytes_fwd": 72, "bytes_rev": 110,
            "tcp_state": None, "risk_score": 0.0,
            "metadata": {"source": "demo_seed", "probe_scenario": "normal_business"},
        },
    ]


# ---------------------------------------------------------------------------
# AI: one insight request against the seeded incident (falls back to local engine
# when no remote provider is configured)
# ---------------------------------------------------------------------------
DEMO_AI_INSIGHT_KIND = "incident_triage"
