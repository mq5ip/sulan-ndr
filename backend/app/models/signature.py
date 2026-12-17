"""IDS rules, AV signatures, signature packages and upgrade lifecycle."""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import Boolean, DateTime, Float, Index, Integer, JSON, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from .base import Base, CreatedAtMixin, TimestampMixin, utcnow


class IdsRule(TimestampMixin, Base):
    __tablename__ = "ids_rules"
    __table_args__ = (
        Index("ix_ids_rules_enabled", "enabled"),
        Index("ix_ids_rules_severity", "severity"),
        Index("ix_ids_rules_category", "category"),
        Index("ix_ids_rules_protocol", "protocol"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    sid: Mapped[str] = mapped_column(String(32), unique=True, index=True, nullable=False)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    # sqli | xss | rce | path_traversal | webshell | exploit | c2 | trojan | scan | brute_force | malicious_ua | ...
    category: Mapped[str] = mapped_column(String(64), default="generic", nullable=False)
    severity: Mapped[str] = mapped_column(String(16), default="medium", nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    action: Mapped[str] = mapped_column(String(16), default="alert", nullable=False)
    # http | dns | tls | generic | any
    protocol: Mapped[str] = mapped_column(String(16), default="http", nullable=False)
    # contains | regex | pcre | exact | prefix | suffix
    pattern_type: Mapped[str] = mapped_column(String(16), default="contains", nullable=False)
    pattern: Mapped[str] = mapped_column(Text, nullable=False)
    # optional structured matchers: {fields: ["http.uri","http.body"], methods: ["GET"], ...}
    match: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    cve: Mapped[str | None] = mapped_column(String(64), nullable=True)
    mitre_tactic: Mapped[str | None] = mapped_column(String(64), nullable=True)
    mitre_technique: Mapped[str | None] = mapped_column(String(64), nullable=True)
    kill_chain_phase: Mapped[str | None] = mapped_column(String(32), nullable=True)
    alert_type: Mapped[str | None] = mapped_column(String(64), nullable=True)
    confidence: Mapped[float] = mapped_column(Float, default=0.75, nullable=False)
    tags: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    references: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    is_builtin: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    source: Mapped[str] = mapped_column(String(32), default="custom", nullable=False)
    version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    created_by: Mapped[int | None] = mapped_column(Integer, nullable=True)


class AvSignature(TimestampMixin, Base):
    __tablename__ = "av_signatures"
    __table_args__ = (
        Index("ix_av_signatures_enabled", "enabled"),
        Index("ix_av_signatures_match_type", "match_type"),
        Index("ix_av_signatures_malware_family", "malware_family"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    signature_id: Mapped[str] = mapped_column(String(32), unique=True, index=True, nullable=False)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    malware_family: Mapped[str | None] = mapped_column(String(128), nullable=True)
    severity: Mapped[str] = mapped_column(String(16), default="high", nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    # hash_md5 | hash_sha1 | hash_sha256 | byte_pattern | string | heuristic
    match_type: Mapped[str] = mapped_column(String(24), default="string", nullable=False)
    # hash hex, or pattern (hex if pattern_encoding=hex, otherwise literal/ascii)
    pattern: Mapped[str] = mapped_column(Text, nullable=False)
    # hex | ascii | base64 (how pattern bytes are encoded)
    pattern_encoding: Mapped[str] = mapped_column(String(16), default="ascii", nullable=False)
    offset: Mapped[int | None] = mapped_column(Integer, nullable=True)
    case_sensitive: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    min_file_size: Mapped[int | None] = mapped_column(Integer, nullable=True)
    max_file_size: Mapped[int | None] = mapped_column(Integer, nullable=True)
    file_types: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    alert_type: Mapped[str | None] = mapped_column(String(64), nullable=True)
    confidence: Mapped[float] = mapped_column(Float, default=0.9, nullable=False)
    tags: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    is_builtin: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    source: Mapped[str] = mapped_column(String(32), default="custom", nullable=False)
    version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    created_by: Mapped[int | None] = mapped_column(Integer, nullable=True)


class AppSignature(TimestampMixin, Base):
    """Application fingerprint: metadata-only match conditions (no payload)."""

    __tablename__ = "app_signatures"
    __table_args__ = (
        Index("ix_app_signatures_enabled", "enabled"),
        Index("ix_app_signatures_category", "category"),
        Index("ix_app_signatures_protocol", "protocol"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    app_id: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    category: Mapped[str] = mapped_column(String(64), default="generic", nullable=False)
    protocol: Mapped[str] = mapped_column(String(32), default="any", nullable=False)
    severity: Mapped[str] = mapped_column(String(16), default="medium", nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    confidence: Mapped[float] = mapped_column(Float, default=80.0, nullable=False)
    # normalized metadata conditions (see validation.validate_app_match)
    match: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    tags: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    is_builtin: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    source: Mapped[str] = mapped_column(String(32), default="custom", nullable=False)
    version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    created_by: Mapped[int | None] = mapped_column(Integer, nullable=True)


class SignaturePackage(CreatedAtMixin, Base):
    """An installed IPS/AV/App rule package snapshot; exactly one active per kind."""

    __tablename__ = "signature_packages"
    __table_args__ = (
        Index("ix_signature_packages_kind_status", "kind", "status"),
        Index("ix_signature_packages_sha256", "checksum_sha256"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    kind: Mapped[str] = mapped_column(String(8), nullable=False)
    version: Mapped[str] = mapped_column(String(32), nullable=False)
    checksum_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    # builtin | upgrade | offline_import
    source: Mapped[str] = mapped_column(String(16), default="builtin", nullable=False)
    file_path: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    rule_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    # active | inactive | rolled_back | corrupt
    status: Mapped[str] = mapped_column(String(16), default="inactive", nullable=False)
    manifest: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    imported_by: Mapped[int | None] = mapped_column(Integer, nullable=True)
    activated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class UpgradeSource(TimestampMixin, Base):
    __tablename__ = "upgrade_sources"
    __table_args__ = (Index("ix_upgrade_sources_enabled", "enabled"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    # ips | av | app | all
    kind: Mapped[str] = mapped_column(String(8), default="all", nullable=False)
    url: Mapped[str] = mapped_column(String(1024), nullable=False)
    mirror_url: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    auto_update: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    interval_minutes: Mapped[int] = mapped_column(Integer, default=360, nullable=False)
    auth_type: Mapped[str] = mapped_column(String(16), default="none", nullable=False)
    auth_token: Mapped[str | None] = mapped_column(String(512), nullable=True)
    proxy: Mapped[str | None] = mapped_column(String(512), nullable=True)
    verify_tls: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    last_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_status: Mapped[str | None] = mapped_column(String(16), nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)


class UpgradeHistory(CreatedAtMixin, Base):
    __tablename__ = "upgrade_history"
    __table_args__ = (
        Index("ix_upgrade_history_created_at", "created_at"),
        Index("ix_upgrade_history_kind", "kind"),
        Index("ix_upgrade_history_status", "status"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    source_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    kind: Mapped[str] = mapped_column(String(8), default="ips", nullable=False)
    # check | download | verify | activate | rollback | offline_import | offline_export
    action: Mapped[str] = mapped_column(String(24), nullable=False)
    # pending | running | success | failed | rolled_back
    status: Mapped[str] = mapped_column(String(16), default="pending", nullable=False)
    from_version: Mapped[str | None] = mapped_column(String(32), nullable=True)
    to_version: Mapped[str | None] = mapped_column(String(32), nullable=True)
    package_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    checksum: Mapped[str | None] = mapped_column(String(64), nullable=True)
    message: Mapped[str | None] = mapped_column(Text, nullable=True)
    detail: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    triggered_by: Mapped[str | None] = mapped_column(String(64), nullable=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
