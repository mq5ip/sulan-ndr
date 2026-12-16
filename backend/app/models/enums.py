"""Canonical string constants used by models and API contracts.

Columns store these as plain VARCHAR values (never native DB enums) so the
schema works identically on SQLite and PostgreSQL. Import from here instead of
hard-coding literals in domain code.
"""
from __future__ import annotations


class Role:
    ADMIN = "admin"
    ANALYST = "analyst"
    VIEWER = "viewer"
    ALL = (ADMIN, ANALYST, VIEWER)


class Severity:
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"
    ALL = (INFO, LOW, MEDIUM, HIGH, CRITICAL)


class AlertStatus:
    NEW = "new"
    ACKNOWLEDGED = "acknowledged"
    INVESTIGATING = "investigating"
    RESOLVED = "resolved"
    CLOSED = "closed"
    FALSE_POSITIVE = "false_positive"
    ALL = (NEW, ACKNOWLEDGED, INVESTIGATING, RESOLVED, CLOSED, FALSE_POSITIVE)


class AlertSource:
    IDS = "ids"
    AV = "av"
    BEHAVIOR = "behavior"
    INTEL = "intel"
    ANOMALY = "anomaly"
    SANDBOX = "sandbox"
    CORRELATION = "correlation"
    MANUAL = "manual"
    ALL = (IDS, AV, BEHAVIOR, INTEL, ANOMALY, SANDBOX, CORRELATION, MANUAL)


class IncidentStatus:
    OPEN = "open"
    INVESTIGATING = "investigating"
    CONTAINED = "contained"
    RESOLVED = "resolved"
    CLOSED = "closed"
    ALL = (OPEN, INVESTIGATING, CONTAINED, RESOLVED, CLOSED)


class KillChainPhase:
    RECON = "recon"
    INITIAL_ACCESS = "initial_access"
    EXECUTION = "execution"
    PERSISTENCE = "persistence"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    LATERAL_MOVEMENT = "lateral_movement"
    COMMAND_AND_CONTROL = "command_and_control"
    EXFILTRATION = "exfiltration"
    IMPACT = "impact"
    UNKNOWN = "unknown"
    ALL = (
        RECON, INITIAL_ACCESS, EXECUTION, PERSISTENCE, PRIVILEGE_ESCALATION,
        LATERAL_MOVEMENT, COMMAND_AND_CONTROL, EXFILTRATION, IMPACT, UNKNOWN,
    )


class IocType:
    IP = "ip"
    DOMAIN = "domain"
    URL = "url"
    MD5 = "md5"
    SHA1 = "sha1"
    SHA256 = "sha256"
    JA3 = "ja3"
    EMAIL = "email"
    ALL = (IP, DOMAIN, URL, MD5, SHA1, SHA256, JA3, EMAIL)


class ResponseActionType:
    BLOCK_IP = "block_ip"
    UNBLOCK_IP = "unblock_ip"
    BLOCK_DOMAIN = "block_domain"
    UNBLOCK_DOMAIN = "unblock_domain"
    BLOCK_URL = "block_url"
    UNBLOCK_URL = "unblock_url"
    BLOCK_SESSION = "block_session"
    ISOLATE_HOST = "isolate_host"
    RESTORE_HOST = "restore_host"
    ALL = (
        BLOCK_IP, UNBLOCK_IP, BLOCK_DOMAIN, UNBLOCK_DOMAIN, BLOCK_URL, UNBLOCK_URL,
        BLOCK_SESSION, ISOLATE_HOST, RESTORE_HOST,
    )


class ActionStatus:
    PENDING_APPROVAL = "pending_approval"
    PENDING = "pending"
    RUNNING = "running"
    SUCCESS = "success"
    FAILED = "failed"
    ROLLED_BACK = "rolled_back"
    CANCELLED = "cancelled"
    REJECTED = "rejected"
    ALL = (PENDING_APPROVAL, PENDING, RUNNING, SUCCESS, FAILED, ROLLED_BACK, CANCELLED, REJECTED)


class FirewallVendor:
    HUAWEI_USG = "huawei_usg"
    SANGFOR_AF = "sangfor_af"
    QIANXIN = "qianxin"
    HILLSTONE = "hillstone"
    TOPSEC = "topsec"
    VENUSTECH = "venustech"
    NSFOCUS = "nsfocus"
    H3C = "h3c"
    DPTECH = "dptech"
    DBAPPSECURITY = "dbappsecurity"
    GENERIC = "generic"
    ALL = (
        HUAWEI_USG, SANGFOR_AF, QIANXIN, HILLSTONE, TOPSEC, VENUSTECH,
        NSFOCUS, H3C, DPTECH, DBAPPSECURITY, GENERIC,
    )


class FirewallMode:
    SIMULATED = "simulated"
    LIVE = "live"
    ALL = (SIMULATED, LIVE)


class NotificationType:
    WECOM = "wecom"
    FEISHU = "feishu"
    DINGTALK = "dingtalk"
    WEBHOOK = "webhook"
    EMAIL = "email"
    ALL = (WECOM, FEISHU, DINGTALK, WEBHOOK, EMAIL)


class DeliveryStatus:
    PENDING = "pending"
    SENT = "sent"
    FAILED = "failed"
    SUPPRESSED = "suppressed"
    RETRYING = "retrying"
    ALL = (PENDING, SENT, FAILED, SUPPRESSED, RETRYING)


class ProbeStatus:
    ONLINE = "online"
    OFFLINE = "offline"
    DEGRADED = "degraded"
    DISABLED = "disabled"
    ALL = (ONLINE, OFFLINE, DEGRADED, DISABLED)


class IngestStatus:
    RECEIVED = "received"
    PROCESSING = "processing"
    APPLIED = "applied"
    DUPLICATE = "duplicate"
    PARTIAL = "partial"
    FAILED = "failed"
    ALL = (RECEIVED, PROCESSING, APPLIED, DUPLICATE, PARTIAL, FAILED)


class AiVerdict:
    TRUE_POSITIVE = "true_positive"
    LIKELY_TRUE_POSITIVE = "likely_true_positive"
    SUSPICIOUS = "suspicious"
    FALSE_POSITIVE = "false_positive"
    INCONCLUSIVE = "inconclusive"
    ALL = (TRUE_POSITIVE, LIKELY_TRUE_POSITIVE, SUSPICIOUS, FALSE_POSITIVE, INCONCLUSIVE)


class BroadcastStatus:
    PENDING = "pending"
    QUEUED = "queued"
    SPOKEN = "spoken"
    SUPPRESSED = "suppressed"
    EXPIRED = "expired"
    ALL = (PENDING, QUEUED, SPOKEN, SUPPRESSED, EXPIRED)


class BroadcastPriority:
    LOW = "low"
    NORMAL = "normal"
    HIGH = "high"
    URGENT = "urgent"
    ALL = (LOW, NORMAL, HIGH, URGENT)
