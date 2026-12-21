"""FastAPI application factory for Sulan NDR.

Run with:  uvicorn app.main:app --host 0.0.0.0 --port 8000
"""
from __future__ import annotations

import inspect
import logging
import re
import time
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, AsyncIterator

from fastapi import APIRouter, FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import text

from app.core import (
    AppError,
    NotFoundError,
    configure_logging,
    emit_stats_tick,
    error_response,
    event_bus,
    get_db,
    get_version,
    get_ws_router,
    init_db,
    register_exception_handlers,
    request_id_var,
    scheduler,
    settings,
    to_iso,
    uptime_seconds,
    utcnow,
    websocket_runtime_info,
    ws_manager,
)
from app.core.config import REPO_ROOT
from app.core.db import engine
from app.core.routing import load_domain_routers
from app.core.version import get_version_info

configure_logging(settings.log_level)
logger = logging.getLogger("ndr.main")
access_logger = logging.getLogger("ndr.access")

_RID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")

# T30 F-09/F-14: hardening headers applied to every response.
_CONTENT_SECURITY_POLICY = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data: blob:; "
    "font-src 'self' data:; "
    "connect-src 'self' ws: wss:; "
    "object-src 'none'; "
    "frame-ancestors 'none'; "
    "base-uri 'self'; "
    "form-action 'self'"
)


# ---------------------------------------------------------------------------
# Lifespan
# ---------------------------------------------------------------------------
def _run_seed_hook() -> None:
    """Call the demo seed hook installed by t18 (app.seeds.run_demo_seeds)."""
    if getattr(settings, "is_release", False):
        logger.info("demo seed disabled (release edition)")
        return
    if not settings.seed_demo:
        logger.info("demo seed disabled (NDR_SEED_DEMO=false)")
        return
    try:
        from app.seeds import run_demo_seeds  # type: ignore[import-not-found]
    except ImportError:
        logger.info("seed hook app.seeds not installed yet; skipping demo seeds")
        return
    try:
        result = run_demo_seeds()
        if inspect.isawaitable(result):  # pragma: no cover
            logger.warning("run_demo_seeds returned an awaitable; not awaited")
        logger.info("demo seed hook executed")
    except Exception:
        logger.exception("demo seed hook failed; startup continues")


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    configure_logging(settings.log_level)
    settings.ensure_data_dirs()
    init_db()
    try:
        from app.core.event_worker import attach_event_worker_bridge, worker_mode_enabled

        if worker_mode_enabled():
            attach_event_worker_bridge(event_bus)
            logger.info("event worker process mode enabled")
    except Exception as exc:
        logger.exception("failed to configure event worker process")
        raise RuntimeError(f"事件处理工作进程配置失败: {exc}") from exc
    event_bus.start()
    scheduler.register("core.stats_tick", emit_stats_tick, 5, initial_delay=1)
    scheduler.start()
    hooks = list(getattr(app.state, "startup_hooks", []) or [])
    for hook in hooks:
        try:
            result = hook(app)
            if inspect.isawaitable(result):
                await result
        except Exception as exc:
            logger.exception("startup hook failed")
            raise RuntimeError(f"启动钩子执行失败: {exc}") from exc
    _run_seed_hook()
    # t17: warm the 24h traffic/geo/topology snapshots in the background (no-op
    # for small databases; never blocks startup).
    try:
        from app.domains.dashboards.service import warm_long_window_snapshots

        warm_long_window_snapshots()
    except Exception:
        logger.debug("dashboard snapshot warmup not started", exc_info=True)
    ws_info = websocket_runtime_info()
    if ws_info["available"]:
        logger.info("WebSocket server implementation: %s %s", ws_info["implementation"], ws_info["version"])
    else:
        logger.warning(
            "No WebSocket server implementation available (install 'websockets' or 'wsproto'); "
            "/api/v1/ws upgrades will be rejected as HTTP 404"
        )
    logger.info(
        "Sulan NDR %s started (env=%s edition=%s demo_mode=%s data_dir=%s)",
        get_version(), settings.ndr_env, settings.edition, settings.demo_mode, settings.data_dir,
    )
    try:
        yield
    finally:
        scheduler.shutdown()
        event_bus.shutdown()
        logger.info("Sulan NDR stopped")


# ---------------------------------------------------------------------------
# Health / readiness
# ---------------------------------------------------------------------------
def _db_ping() -> tuple[bool, float, str | None]:
    started = time.perf_counter()
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        return True, round((time.perf_counter() - started) * 1000.0, 2), None
    except Exception as exc:  # pragma: no cover - depends on broken DB
        return False, round((time.perf_counter() - started) * 1000.0, 2), str(exc)


def _capture_component() -> dict[str, Any]:
    """Truthful capture health (E-02); never raises, degrades structurally."""
    try:
        from app.domains.capture.service import capture_health

        snapshot = capture_health()
        if isinstance(snapshot, dict):
            return snapshot
        raise RuntimeError("capture_health returned non-dict result")
    except Exception as exc:  # pragma: no cover - defensive
        logger.warning("capture health evaluation failed: %s", exc)
        raw = bool(settings.is_linux and not settings.demo_mode)
        note = f"采集健康检查异常: {exc}"
        return {
            "status": "degraded",
            "ready": False,
            "raw_capture": raw,
            "simulated": not raw,
            "mode": "idle",
            "reason": "health_error",
            "degraded_reasons": ["health_error"],
            "capability": {
                "available": raw,
                "reason": "probe_error",
                "platform": "linux" if settings.is_linux else "other",
                "demo_mode": bool(settings.demo_mode),
                "note": note,
            },
            "active_task": None,
            "live_tasks": [],
            "active_tasks": 0,
            "running_live_tasks": 0,
            "runner_alive": False,
            "interface": None,
            "last_packet_at": None,
            "recent_packets": 0,
            "recent_window_seconds": 60,
            "receiving": False,
            "evaluated_at": to_iso(utcnow()),
            "note": note,
        }


def _tsdb_component() -> dict[str, Any]:
    """TimescaleDB readiness (t32); additive and never breaks /health."""
    try:
        from app.core.tsdb import tsdb_status

        status = tsdb_status()
        if isinstance(status, dict):
            return status
        raise RuntimeError("tsdb_status returned non-dict result")
    except Exception as exc:  # pragma: no cover - defensive
        logger.warning("TimescaleDB status evaluation failed: %s", type(exc).__name__)
        return {
            "enabled": bool(getattr(settings, "tsdb_enabled", False)),
            "ready": False,
            "status": "error",
            "extension_available": False,
            "extension_installable": False,
            "version": None,
            "available_version": None,
            "chunk_days": getattr(settings, "tsdb_chunk_days", None),
            "compress_after_days": getattr(settings, "tsdb_compress_after_days", None),
            "retention_days": getattr(settings, "tsdb_retention_days", None),
            "hypertables": [],
            "policies": {"compression": [], "retention": []},
            "error": "status_probe_failed",
        }


def build_health_router() -> APIRouter:
    router = APIRouter(tags=["health"])

    @router.get("/health", summary="健康检查")
    def health() -> dict[str, Any]:
        ok, latency_ms, err = _db_ping()
        if not ok:
            raise AppError(
                503,
                "SERVICE_UNAVAILABLE",
                "database unavailable",
                details={"component": "database"},
            )
        bus_stats = event_bus.stats()
        cycle_diagnostics = bus_stats.pop("last_cycle_diagnostics", None)
        diagnostics: dict[str, Any] = {
            "event_bus_cycle": cycle_diagnostics,
            "detection_batch": None,
            "prepared_cache": {
                "supported": False,
                "note": "observability_unavailable",
            },
        }
        try:
            from app.domains.detection import orchestrator as detection_orchestrator
            from app.domains.detection import prepared_cache

            det = detection_orchestrator.get_batch_diagnostics()
            if det is None:
                det = event_bus.worker_detection_batch()
            diagnostics["detection_batch"] = det
            diagnostics["prepared_cache"] = {
                "supported": True,
                "schema": "r19-xmin-v3",
            }
        except Exception:  # pragma: no cover - health must stay 200 if optional diagnostics fail
            logger.warning("detection diagnostics unavailable", exc_info=True)
        return {
            "status": "ok",
            "version": get_version(),
            "edition": settings.edition,
            "uptime_seconds": uptime_seconds(),
            "components": {
                "database": {
                    "status": "ok",
                    "latency_ms": latency_ms,
                    "dialect": engine.dialect.name,
                    "driver": engine.dialect.driver,
                },
                "scheduler": {"status": "running" if scheduler.is_running else "stopped"},
                "event_bus": {
                    "status": "ok", **bus_stats,
                    "queue_depth": int(bus_stats.get("queued", 0) or 0),
                    "diagnostics": diagnostics,
                },
                "capture": _capture_component(),
                "websocket": {"connections": ws_manager.connection_count, "server": websocket_runtime_info()},
                "tsdb": _tsdb_component(),
            },
            "timestamp": to_iso(utcnow()),
        }

    @router.get("/version", summary="版本信息")
    def version() -> dict[str, Any]:
        return get_version_info()

    @router.get("/ready", summary="就绪检查")
    def ready() -> dict[str, Any]:
        ok, _latency_ms, _err = _db_ping()
        if not ok:
            raise AppError(
                503,
                "SERVICE_UNAVAILABLE",
                "database unavailable",
                details={"component": "database"},
            )
        return {
            "status": "ready",
            "version": get_version(),
            "timestamp": to_iso(utcnow()),
        }

    return router


# ---------------------------------------------------------------------------
# Middleware
# ---------------------------------------------------------------------------
def _install_request_middleware(app: FastAPI) -> None:
    @app.middleware("http")
    async def request_context_middleware(request: Request, call_next):
        incoming = request.headers.get("x-request-id", "")
        rid = incoming if incoming and _RID_RE.match(incoming) else "req_" + uuid.uuid4().hex[:24]
        request.state.request_id = rid
        token = request_id_var.set(rid)
        started = time.perf_counter()
        status_code = 500
        try:
            response = await call_next(request)
            status_code = response.status_code
        except Exception:
            # The unhandled-exception handler (outside this middleware) builds the
            # JSON 500 response; re-raise after logging.
            access_logger.exception(
                "request failed",
                extra={"extra_fields": {"method": request.method, "path": request.url.path, "duration_ms": round((time.perf_counter() - started) * 1000.0, 2)}},
            )
            raise
        finally:
            request_id_var.reset(token)
        duration_ms = round((time.perf_counter() - started) * 1000.0, 2)
        response.headers["X-Request-ID"] = rid
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        response.headers.setdefault("Content-Security-Policy", _CONTENT_SECURITY_POLICY)
        forwarded_proto = (request.headers.get("x-forwarded-proto") or "").split(",")[0].strip().lower()
        if request.url.scheme == "https" or forwarded_proto == "https":
            response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        if request.url.path.startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
            response.headers.setdefault("Pragma", "no-cache")
        client = request.client.host if request.client else None
        access_logger.info(
            "request",
            extra={
                "extra_fields": {
                    "request_id": rid,
                    "method": request.method,
                    "path": request.url.path,
                    "status": status_code,
                    "duration_ms": duration_ms,
                    "client": client,
                }
            },
        )
        return response


# ---------------------------------------------------------------------------
# Frontend hosting (single-port deployment)
# ---------------------------------------------------------------------------
class _ImmutableStaticFiles(StaticFiles):
    """StaticFiles mount that marks hashed build assets as immutable."""

    async def get_response(self, path: str, scope):  # type: ignore[override]
        response = await super().get_response(path, scope)
        status_code = getattr(response, "status_code", 200)
        if status_code in (200, 206, 304):
            response.headers["Cache-Control"] = "public, max-age=31536000, immutable"
        return response


_SPA_NO_CACHE_HEADERS = {
    "Cache-Control": "no-cache, must-revalidate",
    "Pragma": "no-cache",
    "Expires": "0",
}


def mount_frontend(app: FastAPI, dist_dir: Path | None = None) -> bool:
    dist = Path(dist_dir) if dist_dir else (REPO_ROOT / "frontend" / "dist")
    index = dist / "index.html"
    if not index.is_file():
        return False
    dist_resolved = dist.resolve()
    assets = dist / "assets"
    if assets.is_dir():
        app.mount("/assets", _ImmutableStaticFiles(directory=str(assets)), name="frontend-assets")

    @app.get("/{full_path:path}", include_in_schema=False)
    async def spa_fallback(full_path: str):
        if full_path:
            candidate = (dist / full_path).resolve()
            try:
                candidate.relative_to(dist_resolved)
            except ValueError:
                raise NotFoundError("资源不存在") from None
            if candidate.is_file():
                return FileResponse(candidate, headers=dict(_SPA_NO_CACHE_HEADERS))
        return FileResponse(index, headers=dict(_SPA_NO_CACHE_HEADERS))

    logger.info("serving frontend static files from %s", dist)
    return True


# ---------------------------------------------------------------------------
# Application factory
# ---------------------------------------------------------------------------
DESCRIPTION = (
    "溯澜 NDR（Sulan NDR）— 流量分析追踪与威胁检测系统 API。"
    "认证：Authorization: Bearer <access_token> 或 X-API-Key: tj_<prefix>_<secret>；"
    "实时事件：先 POST /api/v1/auth/ws-ticket 取得一次性票据，再连接 WS /api/v1/ws?ticket=<ticket>（或使用 Authorization / X-API-Key 请求头）。"
)


class ApiGZipMiddleware(GZipMiddleware):
    """Compress JSON/API responses only; skip bulk binary downloads."""

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        path = str(scope.get("path") or "")
        skip = (
            not path.startswith("/api/")
            or "/pcap" in path
            or "/reports/" in path and "/download" in path
            or "/backups/" in path and "/download" in path
        )
        if skip:
            await self.app(scope, receive, send)
            return
        await super().__call__(scope, receive, send)


def create_app() -> FastAPI:
    configure_logging(settings.log_level)
    app = FastAPI(
        title="溯澜 NDR API (Sulan NDR)",
        description=DESCRIPTION,
        version=get_version(),
        docs_url="/docs" if settings.docs_enabled else None,
        redoc_url="/redoc" if settings.docs_enabled else None,
        openapi_url="/api/v1/openapi.json" if settings.docs_enabled else None,
        lifespan=lifespan,
    )
    app.state.startup_hooks = []

    origins = settings.allowed_origin_list
    if origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=["*"] if "*" in origins else origins,
            allow_credentials="*" not in origins,
            allow_methods=["*"],
            allow_headers=["*"],
            expose_headers=["X-Request-ID"],
        )

    app.add_middleware(ApiGZipMiddleware, minimum_size=1024, compresslevel=4)
    _install_request_middleware(app)
    register_exception_handlers(app)

    # FastAPI 0.162+ builds per-route effective contexts lazily on the first
    # match and walks included routers in registration order.  Register the
    # WebSocket route before the large HTTP domain routers so the first raw
    # upgrade does not pay for compiling every REST route (observed 5-8s on
    # a cold server, exceeding client handshake timeouts).  The path is
    # distinct from all HTTP routes, so precedence is unchanged.
    app.include_router(get_ws_router(), prefix="/api/v1")

    # Health/readiness under /api/v1 plus root-level aliases for infra probes.
    health_router = build_health_router()
    app.include_router(health_router, prefix="/api/v1")
    app.include_router(health_router, include_in_schema=False)

    # Domain routers (auto-discovered, mounted at /api/v1).
    loaded = load_domain_routers(app)
    app.state.loaded_domains = loaded

    # Production (docs disabled): /docs, /redoc and their trailing-slash forms
    # return the standard JSON 404 envelope instead of the SPA entry or a
    # FastAPI plain-text 404.
    if not settings.docs_enabled:
        @app.api_route("/docs", methods=["GET", "HEAD"], include_in_schema=False)
        @app.api_route("/docs/", methods=["GET", "HEAD"], include_in_schema=False)
        @app.api_route("/redoc", methods=["GET", "HEAD"], include_in_schema=False)
        @app.api_route("/redoc/", methods=["GET", "HEAD"], include_in_schema=False)
        async def docs_not_found():
            raise NotFoundError("接口不存在")

    # Unknown /api/* paths -> JSON 404 (must be registered after API routes).
    @app.api_route(
        "/api/{rest:path}",
        methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"],
        include_in_schema=False,
    )
    async def api_not_found(rest: str):
        raise NotFoundError("接口不存在")

    # Frontend SPA (only when a built dist/ exists).
    app.state.frontend_mounted = mount_frontend(app)
    return app


app = create_app()


if __name__ == "__main__":  # pragma: no cover
    import uvicorn

    uvicorn.run(
        "app.main:app",
        host=settings.http_host,
        port=settings.http_port,
        reload=False,
    )
