"""Sulan NDR shared SQLAlchemy 2 models.

Import every model here so that Base.metadata is complete for create_all()
and Alembic-style tooling. Domain code should import from app.models.
"""
from __future__ import annotations

from .base import Base, CreatedAtMixin, TimestampMixin, utcnow
from .enums import (
    ActionStatus, AlertSource, AlertStatus, AiVerdict, DeliveryStatus, FirewallMode,
    FirewallVendor, IncidentStatus, IngestStatus, IocType, KillChainPhase, NotificationType,
    ProbeStatus, ResponseActionType, Role, Severity, BroadcastStatus, BroadcastPriority,
)
from .auth import ApiToken, AuditLog, RefreshToken, User
from .asset import Asset, AssetDiscoveryCandidate
from .traffic import CaptureTask, DnsRecord, Flow, PcapFile, RecoveredFile, TlsSession, TlsSessionKey
from .alert import Alert
from .incident import (
    AttackChain, AttackChainEdge, AttackChainNode, CorrelationRule, Incident,
    IncidentComment, IncidentTimeline,
)
from .intel import IntelCache, IntelProvider, IntelQuery, Ioc, IocSource, SandboxSubmission
from .signature import AppSignature, AvSignature, IdsRule, SignaturePackage, UpgradeHistory, UpgradeSource
from .response import (
    FirewallDevice, ResponseAction, ResponseActionLog, ResponsePolicy,
)
from .notification import Broadcast, NotificationChannel, NotificationDelivery, NotificationRoute
from .log import LogEntry, LogSource
from .distributed import (
    IngestBatch, ProbeCommand, ProbeEnrollmentToken, ProbeNode, ProbeSyncState,
)
from .ai import AiConversation, AiInsight, AiMessage, AiProvider, AiReport, AiUsage
from .system import ConfirmationToken, GeoIpRecord, SavedSearch, SystemSetting
from .network import NetworkInterface, StaticRoute
from .tts import TtsConfig

__all__ = [
    "Base", "CreatedAtMixin", "TimestampMixin", "utcnow",
    # enums / constants
    "Role", "Severity", "AlertStatus", "AlertSource", "IncidentStatus", "KillChainPhase",
    "IocType", "ResponseActionType", "ActionStatus", "FirewallVendor", "FirewallMode",
    "NotificationType", "DeliveryStatus", "ProbeStatus", "IngestStatus", "AiVerdict",
    "BroadcastStatus", "BroadcastPriority",
    # auth
    "User", "RefreshToken", "ApiToken", "AuditLog",
    # asset
    "Asset", "AssetDiscoveryCandidate",
    # traffic
    "CaptureTask", "PcapFile", "Flow", "DnsRecord", "TlsSession", "TlsSessionKey", "RecoveredFile",
    # alert & incident
    "Alert", "Incident", "IncidentComment", "IncidentTimeline", "CorrelationRule",
    "AttackChain", "AttackChainNode", "AttackChainEdge",
    # intel
    "Ioc", "IocSource", "IntelProvider", "IntelCache", "IntelQuery", "SandboxSubmission",
    # signatures
    "IdsRule", "AvSignature", "AppSignature", "SignaturePackage", "UpgradeSource", "UpgradeHistory",
    # response
    "FirewallDevice", "ResponsePolicy", "ResponseAction", "ResponseActionLog",
    # notification
    "NotificationChannel", "NotificationRoute", "NotificationDelivery", "Broadcast",
    # logs
    "LogSource", "LogEntry",
    # distributed
    "ProbeNode", "ProbeEnrollmentToken", "ProbeCommand", "IngestBatch", "ProbeSyncState",
    # ai
    "AiProvider", "AiConversation", "AiMessage", "AiInsight", "AiReport", "AiUsage",
    # system & network
    "SystemSetting", "GeoIpRecord", "SavedSearch", "ConfirmationToken",
    "NetworkInterface", "StaticRoute",
    "TtsConfig",
]
