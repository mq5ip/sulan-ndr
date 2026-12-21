"""Application configuration loaded from environment variables and .env files.

Environment variables are documented in docs/ARCHITECTURE.md. All names are
prefixed with NDR_ except DATABASE_URL (standard). TJ_DEMO_MODE is accepted as
an alias of NDR_DEMO_MODE for compatibility with the bundled demo launcher.
"""
from __future__ import annotations

import logging
import os
import secrets
import sys
from functools import lru_cache
from pathlib import Path
from typing import Any

from pydantic import AliasChoices, Field
from pydantic_settings import BaseSettings, SettingsConfigDict

logger = logging.getLogger("ndr.config")

REPO_ROOT = Path(__file__).resolve().parents[3]


class Settings(BaseSettings):
    """Runtime settings. Use the module-level `settings` singleton."""

    model_config = SettingsConfigDict(
        env_file=(str(REPO_ROOT / ".env"), str(REPO_ROOT / "backend" / ".env")),
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    ndr_env: str = Field("production", validation_alias="NDR_ENV")
    # Installation root (native installer writes NDR_INSTALL_HOME into ndr.env).
    # Used by the offline upgrade queue; defaults to the canonical install dir.
    install_home: Path = Field(Path("/opt/sulan-ndr"), validation_alias="NDR_INSTALL_HOME")
    # Distribution edition: "standard" keeps demo capabilities (development,
    # tests); "release" hides/stops every demo/fabricated data path.
    edition: str = Field("standard", validation_alias="NDR_EDITION")
    demo_mode: bool | None = Field(
        None, validation_alias=AliasChoices("NDR_DEMO_MODE", "TJ_DEMO_MODE")
    )
    data_dir: Path = Field(REPO_ROOT / "data", validation_alias="NDR_DATA_DIR")
    database_url: str | None = Field(
        None, validation_alias=AliasChoices("DATABASE_URL", "NDR_DATABASE_URL")
    )
    # PostgreSQL connection components (t31). Only used when no explicit
    # DATABASE_URL/NDR_DATABASE_URL is configured; the URL always wins.
    pg_host: str = Field("127.0.0.1", validation_alias="NDR_PG_HOST")
    pg_port: int = Field(5432, validation_alias="NDR_PG_PORT")
    pg_user: str = Field("postgres", validation_alias="NDR_PG_USER")
    pg_password: str = Field("", validation_alias="NDR_PG_PASSWORD")
    pg_db: str = Field("sulan_ndr", validation_alias="NDR_PG_DB")
    # TimescaleDB (t32). Enabled by default: startup creates the extension and
    # converts the four large telemetry tables to hypertables. Plain PostgreSQL
    # deployments (for example a test database without the extension) opt out
    # explicitly with NDR_TSDB_ENABLED=0.
    tsdb_enabled: bool = Field(True, validation_alias="NDR_TSDB_ENABLED")
    tsdb_chunk_days: int = Field(1, ge=1, le=3650, validation_alias="NDR_TSDB_CHUNK_DAYS")
    tsdb_compress_after_days: int = Field(
        7, ge=0, le=3650, validation_alias="NDR_TSDB_COMPRESS_AFTER_DAYS"
    )
    tsdb_retention_days: int = Field(
        0, ge=0, le=36500, validation_alias="NDR_TSDB_RETENTION_DAYS"
    )
    secret_key: str | None = Field(None, validation_alias="NDR_SECRET_KEY")
    http_host: str = Field("0.0.0.0", validation_alias="NDR_HTTP_HOST")
    http_port: int = Field(8000, validation_alias="NDR_HTTP_PORT")
    https_port: int = Field(9443, validation_alias="NDR_HTTPS_PORT")
    tls_cert: Path = Field(
        REPO_ROOT / "deploy" / "certs" / "server.crt", validation_alias="NDR_TLS_CERT"
    )
    tls_key: Path = Field(
        REPO_ROOT / "deploy" / "certs" / "server.key", validation_alias="NDR_TLS_KEY"
    )
    allowed_origins: str = Field("", validation_alias="NDR_ALLOWED_ORIGINS")
    seed_demo: bool | None = Field(None, validation_alias="NDR_SEED_DEMO")
    capture_interface: str = Field("", validation_alias="NDR_CAPTURE_INTERFACE")
    response_live_enabled: bool = Field(
        False, validation_alias="NDR_RESPONSE_LIVE_ENABLED"
    )
    host_ops_enabled: bool = Field(False, validation_alias="NDR_HOST_OPS_ENABLED")
    ai_context_max_tokens: int = Field(
        6000, validation_alias="NDR_AI_CONTEXT_MAX_TOKENS"
    )
    log_level: str = Field("INFO", validation_alias="NDR_LOG_LEVEL")
    initial_admin_password: str | None = Field(
        None,
        validation_alias=AliasChoices(
            "NDR_INITIAL_ADMIN_PASSWORD", "NDR_ADMIN_PASSWORD"
        ),
    )
    # Comma separated IPs/CIDRs whose X-Forwarded-For header is trusted.
    trusted_proxies: str = Field(
        "127.0.0.1,::1", validation_alias="NDR_TRUSTED_PROXIES"
    )
    # Interactive API docs/OpenAPI: explicit NDR_ENABLE_DOCS wins, otherwise
    # enabled only in test/development/demo environments.
    enable_docs: bool | None = Field(None, validation_alias="NDR_ENABLE_DOCS")
    # Optional build metadata (t14 injects these in packaged builds)
    build: str = Field("dev", validation_alias=AliasChoices("NDR_BUILD", "TJ_BUILD"))
    git_commit: str | None = Field(
        None, validation_alias=AliasChoices("NDR_GIT_COMMIT", "TJ_GIT_COMMIT")
    )

    def model_post_init(self, __context: Any) -> None:
        self.data_dir = Path(self.data_dir).expanduser()
        self.install_home = Path(self.install_home).expanduser()
        self.edition = str(self.edition or "standard").strip().lower() or "standard"
        if self.demo_mode is None:
            self.demo_mode = not self.is_linux
        if self.is_release:
            # Release forces demo off, even if NDR_DEMO_MODE/NDR_SEED_DEMO ask for it.
            self.demo_mode = False
        if not self.database_url:
            self.database_url = self._postgres_url_from_components()
        if str(self.database_url).startswith("sqlite"):
            raise ValueError(
                "SQLite is no longer supported (t31): set DATABASE_URL / "
                "NDR_DATABASE_URL to a postgresql+psycopg:// URL, or configure "
                "NDR_PG_HOST/NDR_PG_PORT/NDR_PG_USER/NDR_PG_PASSWORD/NDR_PG_DB."
            )
        if self.seed_demo is None:
            self.seed_demo = bool(self.demo_mode) or self.ndr_env.lower() in (
                "demo",
                "development",
            )
        if self.is_release:
            self.seed_demo = False
        if not self.secret_key:
            self.secret_key = self._load_or_create_secret()

    def _load_or_create_secret(self) -> str:
        secret_file = self.data_dir / ".secret"
        try:
            if secret_file.is_file():
                value = secret_file.read_text(encoding="utf-8").strip()
                if len(value) >= 16:
                    return value
            self.data_dir.mkdir(parents=True, exist_ok=True)
            value = secrets.token_urlsafe(48)
            secret_file.write_text(value, encoding="utf-8")
            try:
                os.chmod(secret_file, 0o600)
            except OSError:  # pragma: no cover - non-POSIX
                pass
            logger.info("generated new secret key at %s", secret_file)
            return value
        except OSError:
            logger.warning(
                "cannot persist secret key under %s; using an ephemeral key",
                self.data_dir,
            )
            return secrets.token_urlsafe(48)

    def _postgres_url_from_components(self) -> str:
        """Build the psycopg URL from NDR_PG_* components (URL wins when set)."""
        from urllib.parse import quote

        user = quote(str(self.pg_user), safe="")
        auth = user
        if self.pg_password:
            auth += ":" + quote(str(self.pg_password), safe="")
        host = str(self.pg_host).strip() or "127.0.0.1"
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        return (
            f"postgresql+psycopg://{auth}@{host}:{int(self.pg_port)}/"
            f"{quote(str(self.pg_db).strip() or 'sulan_ndr', safe='')}"
        )

    @property
    def is_linux(self) -> bool:
        return sys.platform.startswith("linux")

    @property
    def allowed_origin_list(self) -> list[str]:
        return [o.strip() for o in self.allowed_origins.split(",") if o.strip()]

    @property
    def demo(self) -> bool:
        return bool(self.demo_mode)

    @property
    def is_release(self) -> bool:
        """True for the formal release edition (all demo paths disabled)."""
        return self.edition == "release"

    @property
    def docs_enabled(self) -> bool:
        if self.enable_docs is not None:
            return bool(self.enable_docs)
        if self.is_release:
            return False
        return self.ndr_env.lower() in ("test", "development", "demo") or bool(self.demo_mode)

    @property
    def trusted_proxy_list(self) -> list[str]:
        return [p.strip() for p in self.trusted_proxies.split(",") if p.strip()]

    @property
    def initial_admin_password_file(self) -> Path:
        return self.data_dir / "initial_admin_password.txt"

    def ensure_data_dirs(self) -> None:
        """Create the runtime data directories (idempotent)."""
        for sub in (
            "",
            "pcap",
            "files",
            "logs",
            "reports",
            "exports",
            "uploads",
            "signatures",
            "upgrade",
            "geoip",
            "certs",
        ):
            (self.data_dir / sub).mkdir(parents=True, exist_ok=True)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()


settings: Settings = get_settings()


def reload_settings() -> Settings:
    """Re-read the environment (mainly for tests)."""
    global settings
    get_settings.cache_clear()
    old = settings
    settings = get_settings()
    _propagate_settings(old, settings)
    return settings


def _propagate_settings(old: Settings, new: Settings) -> None:
    """Update already-imported app modules that hold `from ... import settings`."""
    for name, module in list(sys.modules.items()):
        if module is None or not (name == "app" or name.startswith("app.")):
            continue
        if module is sys.modules.get(__name__):
            continue
        if getattr(module, "settings", None) is old:
            setattr(module, "settings", new)
