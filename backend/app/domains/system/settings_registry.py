"""Single source of truth for registered system settings (docs/API.md 21.2).

Pure data module: it must not import app.core so it can be loaded from
anywhere. Other domains read settings via app.core.settings_service. Owned by
the system domain (t13); extend entries here and in docs/API.md 21.2 together.
"""
from __future__ import annotations

import copy
from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class SettingDef:
    key: str
    default: Any
    type: str  # string | int | float | bool | json | select
    category: str
    description: str
    options: tuple[str, ...] | None = None
    min: float | None = None
    max: float | None = None
    max_length: int | None = None
    is_secret: bool = False
    readonly: bool = False

    def default_value(self) -> Any:
        return copy.deepcopy(self.default)


CATEGORIES: tuple[str, ...] = (
    "site", "security", "retention", "network", "capture", "detection",
    "analytics", "ai", "upgrade", "response", "host", "notification",
    "broadcast", "probe", "geo", "demo", "signature",
)

SETTINGS_REGISTRY: tuple[SettingDef, ...] = (
    # --- site ---
    SettingDef("site.name", "溯澜 NDR", "string", "site", "站点显示名", max_length=100),
    SettingDef("site.timezone", "Asia/Shanghai", "string", "site", "展示/报告/静默时段默认时区（IANA）", max_length=64),
    # --- security ---
    SettingDef("security.session.access_minutes", 15, "int", "security", "access token 有效期（分钟）", min=5, max=120),
    SettingDef("security.session.refresh_days", 7, "int", "security", "refresh token 有效期（天）", min=1, max=30),
    SettingDef("security.password.min_length", 8, "int", "security", "密码最小长度", min=8, max=64),
    SettingDef("security.password.require_complexity", True, "bool", "security", "密码至少包含 3 类字符（大小写/数字/符号）"),
    SettingDef("security.login.max_failures", 5, "int", "security", "连续失败锁定阈值", min=3, max=20),
    SettingDef("security.login.lock_minutes", 15, "int", "security", "锁定时长（分钟）", min=1, max=120),
    SettingDef("security.login.captcha_enabled", True, "bool", "security", "登录失败达到阈值后是否要求图形验证码"),
    SettingDef("security.login.captcha_after_failures", 3, "int", "security", "同一 IP+用户名连续失败多少次后要求验证码", min=1, max=10),
    SettingDef("security.two_factor.enabled", True, "bool", "security", "TOTP 二次身份验证总开关"),
    SettingDef("security.two_factor.issuer", "溯澜 NDR", "string", "security", "TOTP 发行方显示名", max_length=100),
    SettingDef("security.two_factor.window", 1, "int", "security", "TOTP 校验允许的时间步偏移（±步，每步 30 秒）", min=0, max=2),
    SettingDef("security.confirm_token_ttl_seconds", 120, "int", "security", "确认令牌 TTL（秒）", min=30, max=600),
    # --- retention ---
    SettingDef("retention.flow_days", 30, "int", "retention", "流记录保留天数", min=1, max=365),
    SettingDef("retention.pcap_days", 7, "int", "retention", "PCAP 保留天数", min=1, max=365),
    SettingDef("retention.pcap_max_mb", 20480, "int", "retention", "PCAP 总容量上限（MB，0=不限；超限按最旧优先清理）", min=0, max=1048576),
    SettingDef("retention.pcap_disk_max_percent", 85, "int", "retention", "数据盘使用率阈值（%，达到后清理最旧 PCAP 至低于阈值 5 个百分点）", min=50, max=95),
    SettingDef("retention.log_days", 30, "int", "retention", "日志保留天数", min=1, max=365),
    SettingDef("retention.alert_days", 180, "int", "retention", "告警保留天数", min=7, max=3650),
    SettingDef("retention.file_days", 30, "int", "retention", "还原文件保留天数", min=1, max=365),
    SettingDef("retention.audit_days", 180, "int", "retention", "审计日志保留天数", min=7, max=3650),
    SettingDef("retention.dns_days", 30, "int", "retention", "DNS 记录保留天数", min=1, max=365),
    SettingDef("retention.tls_days", 30, "int", "retention", "TLS 会话保留天数", min=1, max=365),
    SettingDef("retention.disk_emergency_percent", 90, "int", "retention", "磁盘紧急水位（%）：达到后自动按最旧优先清理数据直到降至目标水位", min=50, max=98),
    SettingDef("retention.disk_target_percent", 80, "int", "retention", "磁盘清理目标水位（%）：自动清理后磁盘使用率目标（必须低于紧急水位）", min=30, max=97),
    SettingDef("retention.disk_guard_enabled", True, "bool", "retention", "磁盘水位自动清理总开关（关闭后仍可手动立即清理）"),
    # --- network ---
    SettingDef("network.dns", {"servers": [], "search_domains": []}, "json", "network", "DNS 服务器与搜索域"),
    # --- capture ---
    SettingDef("capture.default_interface", "", "string", "capture", "采集默认网卡（空=自动第二物理网口）", max_length=64),
    SettingDef("capture.bpf_filter", "", "string", "capture", "默认 BPF 过滤表达式", max_length=500),
    SettingDef("capture.snaplen", 0, "int", "capture", "抓包 snaplen（0=全包）", min=0, max=65535),
    SettingDef("capture.max_upload_mb", 200, "int", "capture", "PCAP 上传上限（MB）", min=1, max=2048),
    SettingDef("capture.demo_traffic_enabled", True, "bool", "capture", "演示模式允许生成合成流量（仅 demo）"),
    # --- detection ---
    SettingDef(
        "detection.engines",
        {"ids": True, "av": True, "behavior": True, "anomaly": True, "intel": True, "sandbox": True},
        "json",
        "detection",
        "检测引擎开关（ids/av/behavior/anomaly/intel/sandbox）",
    ),
    SettingDef("detection.dedup_window_seconds", 300, "int", "detection", "告警去重窗口（秒）", min=0, max=86400),
    # --- analytics ---
    SettingDef("analytics.detectors", {}, "json", "analytics", "行为/异常检测器配置 {name:{enabled,config}}"),
    # --- ai ---
    SettingDef("ai.enabled", True, "bool", "ai", "AI 能力总开关（关闭后强制本地降级）"),
    SettingDef("ai.privacy_mode", True, "bool", "ai", "发送远程模型前脱敏"),
    SettingDef("ai.context_max_tokens", 6000, "int", "ai", "AI 上下文预算（tokens）", min=500, max=32000),
    SettingDef("ai.insight_cache_ttl_seconds", 3600, "int", "ai", "AI 洞察缓存 TTL（秒，0=不缓存）", min=0, max=86400),
    SettingDef(
        "ai.report.schedule",
        {"daily": {"enabled": False, "time": "08:00"}, "weekly": {"enabled": False, "weekday": 1, "time": "08:00"}},
        "json",
        "ai",
        "定时 AI 报告配置",
    ),
    # --- upgrade ---
    SettingDef("upgrade.auto_enabled", True, "bool", "upgrade", "特征库自动升级总开关"),
    SettingDef("upgrade.interval_minutes", 360, "int", "upgrade", "默认升级间隔（分钟）", min=5, max=10080),
    SettingDef("upgrade.allow_http", False, "bool", "upgrade", "允许 http 升级源（仅演示）"),
    SettingDef("upgrade.max_package_mb", 50, "int", "upgrade", "升级包大小上限（MB）", min=1, max=200),
    # --- response ---
    SettingDef("response.live_enabled", False, "bool", "response", "真实响应总开关（还需环境变量 NDR_RESPONSE_LIVE_ENABLED）"),
    SettingDef("response.require_approval", True, "bool", "response", "非 dry_run 响应动作是否需管理员审批"),
    SettingDef("response.protected_targets", [], "json", "response", "禁止封禁/隔离的目标 IP/CIDR 数组（回环与管理口 IP 始终受保护）"),
    # --- host ---
    SettingDef("host.ops_enabled", False, "bool", "host", "主机/服务/网络真实操作开关（还需环境变量 NDR_HOST_OPS_ENABLED）"),
    # --- notification ---
    SettingDef("notification.enabled", True, "bool", "notification", "通知总开关"),
    SettingDef("notification.retry_max_attempts", 5, "int", "notification", "通知投递最大尝试次数", min=0, max=10),
    # --- broadcast ---
    SettingDef("broadcast.tts_enabled", True, "bool", "broadcast", "前端是否允许语音播报（TTS）"),
    SettingDef(
        "broadcast.quiet_hours",
        {"enabled": False, "start": "22:00", "end": "07:00", "timezone": "Asia/Shanghai", "allow_priority": "urgent"},
        "json",
        "broadcast",
        "播报静默时段",
    ),
    SettingDef(
        "broadcast.auto_max_per_minute", 20, "int", "broadcast",
        "自动播报每分钟上限（0=不限制；防止告警风暴刷屏与大屏持续播报）", min=0, max=600,
    ),
    # --- probe ---
    SettingDef("probe.heartbeat_interval_seconds", 30, "int", "probe", "探针心跳周期（秒，下发配置）", min=10, max=300),
    SettingDef("probe.offline_timeout_seconds", 90, "int", "probe", "心跳超时判定离线阈值（秒）", min=30, max=900),
    SettingDef("probe.batch_max_mb", 50, "int", "probe", "探针批数据上限（MB）", min=1, max=200),
    SettingDef("probe.pcap_max_mb", 200, "int", "probe", "探针 PCAP 上限（MB）", min=1, max=1024),
    # --- geo ---
    SettingDef("geo.demo_seed_enabled", True, "bool", "geo", "演示 GeoIP 种子"),
    # --- demo ---
    SettingDef("demo.traffic_enabled", True, "bool", "demo", "演示流量生成（仅 demo）"),
    # --- signature (readonly; updated by signature package activation) ---
    SettingDef("signature.ids_version", "0.0.0", "string", "signature", "当前 IDS 特征库版本", max_length=64, readonly=True),
    SettingDef("signature.av_version", "0.0.0", "string", "signature", "当前 AV 特征库版本", max_length=64, readonly=True),
)

SETTINGS_BY_KEY: dict[str, SettingDef] = {d.key: d for d in SETTINGS_REGISTRY}

# Release edition (NDR_EDITION=release): demo-only settings are hidden and
# rejected. Kept as data so settings_service can filter without touching entries.
RELEASE_HIDDEN_KEYS: frozenset[str] = frozenset(
    {
        "demo.traffic_enabled",
        "capture.demo_traffic_enabled",
        "geo.demo_seed_enabled",
    }
)
RELEASE_HIDDEN_CATEGORIES: frozenset[str] = frozenset({"demo"})

assert len(SETTINGS_BY_KEY) == len(SETTINGS_REGISTRY), "duplicate setting keys"
