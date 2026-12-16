"""Detector registry: stable names, defaults, config JSON-Schema subsets.

The API contract (docs/API.md §6) fixes the 10 builtin detector names.  Three
extra specialised detectors (icmp_tunnel / tor_anonymizer / tls_anomaly) are
provided for the behavioural & special-detection requirements; they follow the
same naming and configuration conventions.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


# ---------------------------------------------------------------------------
# schema helpers (JSON Schema subset understood by service.validate_config)
# ---------------------------------------------------------------------------

def _int(default: int, minimum: int | None = None, maximum: int | None = None,
         description: str = "") -> dict[str, Any]:
    s: dict[str, Any] = {"type": "integer", "default": default}
    if minimum is not None:
        s["minimum"] = minimum
    if maximum is not None:
        s["maximum"] = maximum
    if description:
        s["description"] = description
    return s


def _num(default: float, minimum: float | None = None, maximum: float | None = None,
         description: str = "") -> dict[str, Any]:
    s: dict[str, Any] = {"type": "number", "default": default}
    if minimum is not None:
        s["minimum"] = minimum
    if maximum is not None:
        s["maximum"] = maximum
    if description:
        s["description"] = description
    return s


def _bool(default: bool, description: str = "") -> dict[str, Any]:
    s: dict[str, Any] = {"type": "boolean", "default": default}
    if description:
        s["description"] = description
    return s


def _str(default: str, description: str = "", enum: list[str] | None = None,
          max_length: int | None = None) -> dict[str, Any]:
    s: dict[str, Any] = {"type": "string", "default": default}
    if enum:
        s["enum"] = enum
    if max_length:
        s["max_length"] = max_length
    if description:
        s["description"] = description
    return s


def _str_list(default: list[str], description: str = "", max_items: int | None = None) -> dict[str, Any]:
    s: dict[str, Any] = {"type": "array", "items": {"type": "string"}, "default": list(default)}
    if max_items:
        s["max_items"] = max_items
    if description:
        s["description"] = description
    return s


def _int_list(default: list[int], description: str = "", max_items: int | None = None) -> dict[str, Any]:
    s: dict[str, Any] = {"type": "array", "items": {"type": "integer"}, "default": list(default)}
    if max_items:
        s["max_items"] = max_items
    if description:
        s["description"] = description
    return s


def _obj(properties: dict[str, Any]) -> dict[str, Any]:
    return {
        "type": "object",
        "properties": properties,
        "additionalProperties": False,
        "required": [],
    }


@dataclass(frozen=True)
class DetectorSpec:
    name: str
    display_name: str
    category: str  # "behavior" | "anomaly"
    description: str
    mitre_technique: str | None
    kill_chain_phase: str
    schema: dict[str, Any]
    base_severity: str = "medium"
    tags: tuple[str, ...] = field(default_factory=tuple)

    @property
    def defaults(self) -> dict[str, Any]:
        return {k: v.get("default") for k, v in self.schema["properties"].items()}

    def to_public(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "display_name": self.display_name,
            "category": self.category,
            "description": self.description,
            "mitre_technique": self.mitre_technique,
            "kill_chain_phase": self.kill_chain_phase,
            "defaults": self.defaults,
            "config_schema": self.schema,
        }


BUILTIN_DETECTOR_NAMES = [
    "port_scan",
    "host_sweep",
    "brute_force",
    "dns_tunnel",
    "dga_domain",
    "c2_beacon",
    "data_exfiltration",
    "traffic_anomaly",
    "lateral_movement",
    "long_connection",
    "icmp_tunnel",
    "tor_anonymizer",
    "tls_anomaly",
]

_SPECS: list[DetectorSpec] = [
    DetectorSpec(
        name="port_scan",
        display_name="端口扫描",
        category="anomaly",
        description="同一源 IP 在滑动窗口内访问大量不同目的端口（基于流量基线的异常检测）。",
        mitre_technique="T1046",
        kill_chain_phase="recon",
        base_severity="medium",
        tags=("scan", "recon"),
        schema=_obj({
            "window_seconds": _int(60, 10, 3600, "滑动窗口（秒）"),
            "threshold": _int(20, 2, 10000, "窗口内不同目的端口数阈值"),
        }),
    ),
    DetectorSpec(
        name="host_sweep",
        display_name="主机扫描",
        category="anomaly",
        description="同一源 IP 在滑动窗口内访问大量不同目的 IP（主机探测）。",
        mitre_technique="T1018",
        kill_chain_phase="recon",
        base_severity="medium",
        tags=("scan", "recon"),
        schema=_obj({
            "window_seconds": _int(60, 10, 3600, "滑动窗口（秒）"),
            "threshold": _int(30, 2, 100000, "窗口内不同目的 IP 数阈值"),
        }),
    ),
    DetectorSpec(
        name="brute_force",
        display_name="暴力破解",
        category="behavior",
        description="同一源 IP 在滑动窗口内对同一服务发起大量失败/短连接（暴力破解）。",
        mitre_technique="T1110",
        kill_chain_phase="initial_access",
        base_severity="medium",
        tags=("brute_force", "credential"),
        schema=_obj({
            "window_seconds": _int(60, 10, 3600, "滑动窗口（秒）"),
            "threshold": _int(15, 2, 10000, "窗口内失败/短连接次数阈值"),
            "short_conn_ms": _int(3000, 100, 60000, "短连接时长上限（毫秒）"),
            "ports": _int_list([22, 3389, 445, 1433, 3306, 6379, 80, 443], "纳入检测的服务端口", 32),
        }),
    ),
    DetectorSpec(
        name="dns_tunnel",
        display_name="DNS 隧道",
        category="behavior",
        description="检测长标签、高频 TXT/NULL 查询、高熵子域与异常请求量的 DNS 隧道行为。",
        mitre_technique="T1071.004",
        kill_chain_phase="command_and_control",
        base_severity="medium",
        tags=("dns", "tunnel"),
        schema=_obj({
            "window_seconds": _int(300, 30, 86400, "统计窗口（秒）"),
            "min_queries": _int(30, 3, 100000, "同一域名的查询次数阈值"),
            "avg_label_length": _int(40, 10, 63, "平均标签长度阈值"),
            "txt_threshold": _int(10, 1, 10000, "TXT/NULL 查询次数阈值"),
            "entropy_threshold": _num(3.8, 1.0, 8.0, "子域平均香农熵阈值"),
        }),
    ),
    DetectorSpec(
        name="dga_domain",
        display_name="DGA 域名",
        category="behavior",
        description="基于熵、n-gram、长度、数字占比与字典命中的 DGA 域名评分。",
        mitre_technique="T1568.002",
        kill_chain_phase="command_and_control",
        base_severity="medium",
        tags=("dga", "dns"),
        schema=_obj({
            "min_score": _num(0.65, 0.3, 1.0, "DGA 评分触发阈值（0-1）"),
            "min_label_length": _int(8, 4, 40, "参与评分的最短主域名标签长度"),
            "whitelist": _str_list(
                [
                    "in-addr.arpa", "ip6.arpa", "local", "localhost", "lan", "internal",
                    "microsoft.com", "windowsupdate.com", "googleapis.com", "google.com",
                    "gstatic.com", "cloudflare.com", "apple.com", "mozilla.org",
                    "amazonaws.com", "akamai.net", "github.com", "qq.com", "baidu.com",
                ],
                "白名单域名后缀",
                200,
            ),
            "max_alerts": _int(50, 1, 500, "单次运行最多产生的 DGA 告警数"),
        }),
    ),
    DetectorSpec(
        name="c2_beacon",
        display_name="C2 信标心跳",
        category="behavior",
        description="检测同一会话周期性等间隔回连（方差小、间隔在 30s-1h、次数达阈值）。",
        mitre_technique="T1071",
        kill_chain_phase="command_and_control",
        base_severity="medium",
        tags=("beacon", "c2"),
        schema=_obj({
            "min_connections": _int(8, 3, 1000, "最少回连次数"),
            "max_cv": _num(0.25, 0.01, 1.0, "心跳间隔变异系数上限"),
            "min_interval_seconds": _int(30, 1, 86400, "心跳间隔下限（秒）"),
            "max_interval_seconds": _int(3600, 2, 86400, "心跳间隔上限（秒）"),
        }),
    ),
    DetectorSpec(
        name="data_exfiltration",
        display_name="数据外传",
        category="behavior",
        description="内部资产向外部目的地上传数据：滑动窗口上行流量阈值或相对基线 3σ。",
        mitre_technique="T1041",
        kill_chain_phase="exfiltration",
        base_severity="medium",
        tags=("exfiltration", "dlp"),
        schema=_obj({
            "window_seconds": _int(300, 30, 86400, "滑动窗口（秒）"),
            "min_upload_bytes": _int(10485760, 1024, 1073741824, "窗口内上行字节绝对阈值"),
            "zscore_threshold": _num(3.0, 1.0, 20.0, "相对基线的 z-score 阈值"),
            "baseline_days": _int(7, 1, 30, "基线回看天数"),
            "min_baseline_samples": _int(5, 2, 200, "基线最少样本数"),
        }),
    ),
    DetectorSpec(
        name="traffic_anomaly",
        display_name="流量异常峰值",
        category="anomaly",
        description="按小时级季节基线对资产流量做鲁棒 z-score（或均值/标准差）异常峰值检测。",
        mitre_technique=None,
        kill_chain_phase="unknown",
        base_severity="medium",
        tags=("anomaly", "baseline"),
        schema=_obj({
            "window_seconds": _int(300, 30, 86400, "聚合窗口（秒）"),
            "zscore_threshold": _num(3.0, 1.0, 20.0, "z-score 阈值"),
            "min_bytes": _int(1048576, 0, 1073741824, "字节指标最小观测值（仅 metric=bytes 生效）"),
            "baseline_days": _int(7, 1, 30, "基线回看天数"),
            "min_baseline_samples": _int(5, 2, 200, "基线最少样本数"),
            "metric": _str("bytes", "基线指标", enum=["bytes", "packets", "flows"]),
        }),
    ),
    DetectorSpec(
        name="lateral_movement",
        display_name="横向移动",
        category="behavior",
        description="内部资产在窗口内通过管理端口（SMB/WinRM/RDP/SSH 等）访问大量内部主机。",
        mitre_technique="T1021",
        kill_chain_phase="lateral_movement",
        base_severity="medium",
        tags=("lateral", "internal"),
        schema=_obj({
            "window_seconds": _int(300, 10, 86400, "滑动窗口（秒）"),
            "min_hosts": _int(5, 2, 10000, "窗口内不同内部目的主机数阈值"),
            "ports": _int_list([22, 23, 135, 139, 445, 3389, 5985, 5986, 1433, 3306, 6379, 5432],
                               "管理端口列表", 64),
        }),
    ),
    DetectorSpec(
        name="long_connection",
        display_name="长连接",
        category="anomaly",
        description="检测持续时间超过阈值的会话（长连接/隧道持久化）。",
        mitre_technique=None,
        kill_chain_phase="unknown",
        base_severity="low",
        tags=("long_connection",),
        schema=_obj({
            "min_duration_seconds": _int(3600, 60, 2592000, "持续时间阈值（秒）"),
            "max_bytes": _int(0, 0, 1073741824, "仅告警流量不超过该字节数的会话，0 表示不限制"),
        }),
    ),
    DetectorSpec(
        name="icmp_tunnel",
        display_name="ICMP 隧道",
        category="behavior",
        description="检测 ICMP/ICMPv6 载荷长度异常、载荷高熵与高频 ICMP 会话。",
        mitre_technique="T1572",
        kill_chain_phase="command_and_control",
        base_severity="medium",
        tags=("icmp", "tunnel"),
        schema=_obj({
            "window_seconds": _int(300, 30, 86400, "统计窗口（秒）"),
            "min_flows": _int(10, 1, 100000, "窗口内 ICMP 会话数阈值"),
            "min_avg_payload_bytes": _int(256, 32, 65535, "平均载荷字节阈值"),
            "min_entropy": _num(6.5, 1.0, 8.0, "载荷香农熵阈值（bits/byte）"),
            "high_volume_flows": _int(500, 10, 1000000, "高频 ICMP 会话数阈值"),
        }),
    ),
    DetectorSpec(
        name="tor_anonymizer",
        display_name="Tor/匿名代理",
        category="behavior",
        description="检测 Tor 出口节点通信、Tor 中继端口、.onion 域名与匿名代理证书/JA3 线索。",
        mitre_technique="T1090.003",
        kill_chain_phase="command_and_control",
        base_severity="high",
        tags=("tor", "proxy"),
        schema=_obj({
            "additional_exits": _str_list([], "追加的 Tor 出口 IP（内置示例列表之外）", 200),
            "tor_ports": _int_list([9001, 9030, 9050, 9051, 9150], "Tor 常用端口", 32),
            "tor_ja3": _str_list([], "Tor Browser 可疑 JA3 指纹（小写）", 64),
        }),
    ),
    DetectorSpec(
        name="tls_anomaly",
        display_name="SSL/TLS 异常",
        category="anomaly",
        description="自签名/过期/异常证书、弱 TLS 版本/弱加密套件与可疑 JA3 指纹评分。",
        mitre_technique="T1573",
        kill_chain_phase="command_and_control",
        base_severity="medium",
        tags=("tls", "certificate"),
        schema=_obj({
            "min_score": _num(40.0, 10.0, 100.0, "TLS 异常评分触发阈值"),
            "suspicious_ja3": _str_list(
                [
                    "eb1d94daa7e0344597e756a1fb6e7054",  # Tor-like / known tooling samples
                    "6734f37431670b3ab4292b8f60f29984",
                    "3b5074b1b5d032e432b97619e2f77ab1",
                    "72a589da586844d7f0818ce684948eea",
                ],
                "可疑 JA3 指纹列表（小写）",
                200,
            ),
            "check_weak_crypto": _bool(True, "检测弱 TLS 版本与弱加密套件"),
            "check_cert": _bool(True, "检测自签名/过期/域名不匹配证书"),
        }),
    ),
]

SPECS: dict[str, DetectorSpec] = {s.name: s for s in _SPECS}


def get_spec(name: str) -> DetectorSpec | None:
    return SPECS.get(name)


def all_specs() -> list[DetectorSpec]:
    return list(_SPECS)
