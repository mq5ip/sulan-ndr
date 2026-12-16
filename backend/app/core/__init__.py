"""Sulan NDR backend core.

Every shared name is re-exported here so domains can simply do
`from app.core import settings, get_db, get_current_user, require_role, AppError,
page_response, event_bus, write_audit, scheduler, utcnow, to_iso, ...`.
See docs/OWNERSHIP.md section 3 for the contract.
"""
from __future__ import annotations

from .alerts import (
    SEVERITY_RANK,
    alert_event_payload,
    generate_alert_uid,
    upsert_alert,
)
from .audit import client_ip, mask_sensitive, write_audit
from .bootstrap import DEFAULT_ADMIN_PASSWORD, DEFAULT_ADMIN_USERNAME, ensure_default_admin
from .config import Settings, get_settings as get_app_settings, reload_settings, settings
from .confirm import (
    CONFIRM_ACTIONS,
    CONFIRM_HEADER,
    issue_confirm_token,
    require_confirm_token,
)
from .db import (
    SessionLocal,
    dispose_engine,
    engine,
    get_db,
    init_db,
    reset_db,
    session_scope,
)
from .deps import (
    ROLE_RANK,
    authenticate_api_token,
    authenticate_jwt,
    get_client_ip,
    get_current_user,
    get_optional_user,
    require_admin,
    require_analyst,
    require_role,
    require_roles,
)
from .errors import (
    AppError,
    BadRequestError,
    ConflictError,
    ForbiddenError,
    NotFoundError,
    RateLimitedError,
    UnauthorizedError,
    ValidationAppError,
    error_payload,
    error_response,
    get_request_id,
    register_exception_handlers,
)
from .events import (
    ALL_WS_TOPICS,
    WS_TOPIC_BY_EVENT,
    EventBus,
    build_event,
    event_bus,
    publish_after_commit,
    topic_for_event,
)
from .logging_config import configure_logging, request_id_var
from .pagination import (
    DEFAULT_PAGE_SIZE,
    MAX_PAGE_SIZE,
    PageParams,
    page_response,
    paginate,
    paginate_rows,
)
from .scheduler import Scheduler, scheduler
from .schemas import APIModel, MessageOut, OptionalUTCDateTime, ORMModel, UTCDateTime
from .security import (
    create_access_token,
    create_refresh_token,
    create_two_factor_token,
    decode_token,
    generate_api_token,
    generate_confirm_token,
    generate_probe_token,
    hash_confirm_token,
    hash_password,
    hash_token,
    password_policy_error,
    validate_password_or_422,
    verify_password,
)
from .settings_service import (
    ensure_defaults,
    get_setting,
    get_settings,
    get_settings_items,
    get_setting_typed,
    update_settings,
    validate_setting_value,
)
from .routing import discover_domain_modules, load_domain_routers
from .stats import emit_stats_tick
from .time import (
    apply_time_filters,
    ensure_utc,
    parse_datetime,
    parse_time_range,
    to_iso,
    utcnow,
    window_to_range,
)
from .version import (
    API_VERSION,
    APP_NAME,
    APP_NAME_ZH,
    STARTED_AT,
    get_version,
    get_version_info,
    uptime_seconds,
)
from .ws import WSConnection, WSAuth, WSManager, get_ws_router, websocket_runtime_info, ws_manager

__all__ = [
    "settings", "reload_settings", "get_app_settings", "Settings",
    "SessionLocal", "engine", "get_db", "init_db", "reset_db", "session_scope", "dispose_engine",
    "get_current_user", "get_optional_user", "require_role", "require_roles", "require_admin",
    "require_analyst", "get_client_ip", "authenticate_api_token", "authenticate_jwt", "ROLE_RANK",
    "AppError", "BadRequestError", "NotFoundError", "ConflictError", "ValidationAppError",
    "UnauthorizedError", "ForbiddenError", "RateLimitedError", "register_exception_handlers",
    "error_payload", "error_response", "get_request_id",
    "PageParams", "page_response", "paginate", "paginate_rows", "MAX_PAGE_SIZE", "DEFAULT_PAGE_SIZE",
    "utcnow", "to_iso", "parse_datetime", "ensure_utc", "window_to_range", "parse_time_range",
    "apply_time_filters",
    "event_bus", "EventBus", "WS_TOPIC_BY_EVENT", "ALL_WS_TOPICS", "build_event", "topic_for_event",
    "publish_after_commit",
    "ws_manager", "WSManager", "WSConnection", "WSAuth", "get_ws_router", "websocket_runtime_info",
    "write_audit", "client_ip", "mask_sensitive",
    "scheduler", "Scheduler",
    "require_confirm_token", "issue_confirm_token", "CONFIRM_ACTIONS", "CONFIRM_HEADER",
    "get_setting", "get_settings", "get_settings_items", "update_settings", "ensure_defaults",
    "validate_setting_value", "get_setting_typed",
    "hash_password", "verify_password", "create_access_token", "create_refresh_token", "decode_token",
    "create_two_factor_token",
    "generate_api_token", "generate_probe_token", "hash_token", "generate_confirm_token",
    "hash_confirm_token", "password_policy_error", "validate_password_or_422",
    "upsert_alert", "alert_event_payload", "generate_alert_uid", "SEVERITY_RANK",
    "emit_stats_tick", "configure_logging", "request_id_var",
    "APP_NAME", "APP_NAME_ZH", "API_VERSION", "STARTED_AT", "get_version", "get_version_info",
    "uptime_seconds",
    "APIModel", "ORMModel", "UTCDateTime", "OptionalUTCDateTime", "MessageOut",
    "DEFAULT_ADMIN_USERNAME", "DEFAULT_ADMIN_PASSWORD", "ensure_default_admin",
]
