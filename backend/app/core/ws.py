"""Authenticated WebSocket hub (/api/v1/ws) per docs/API.md section 19.

Security model (T30 F-03/F-08, T31 S-01/S-11):
- Authentication mirrors HTTP: JWT (Authorization: Bearer or X-API-Key header)
  or API token (X-API-Key / Authorization). Browsers cannot set headers on a
  WebSocket, so they first call POST /api/v1/auth/ws-ticket over authenticated
  HTTPS and connect with ?ticket=<one-time-ticket> (30s TTL, single use).
  Tickets are held in bounded process memory, not written to the database on
  the issue/consume hot path, so a writer cannot stall reconnects (t19).
- The legacy ?token=<access_token> query parameter is NO LONGER accepted.
- API tokens keep their effective (capped) role and scopes; topics are mapped
  to resource scopes and filtered both at connect time and on subscribe.
- Users with must_change_password cannot open a WebSocket.
- Every connection is re-validated periodically (token version, user active,
  API token revocation/expiry) and closed with 4401 when invalidated.
"""
from __future__ import annotations

import asyncio
import dataclasses
import json
import logging
import threading
import uuid
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from starlette.websockets import WebSocketState

from app.models.auth import ApiToken, User

from .db import session_scope
from .deps import (
    _extract_credentials,
    build_auth_context,
    can_access_topic,
    effective_role,
)
from .events import ALL_WS_TOPICS, event_bus
from .time import ensure_utc, to_iso, utcnow
from .ws_tickets import ticket_store_status

logger = logging.getLogger("ndr.ws")

CLOSE_UNAUTHORIZED = 4401
CLOSE_IDLE = 1001
CLOSE_LIMIT = 1013
IDLE_TIMEOUT_SECONDS = 75.0
AUTH_RECHECK_INTERVAL_SECONDS = 3.0
MAX_CONNECTIONS_PER_USER = 5
MAX_CONNECTIONS_TOTAL = 500
QUEUE_MAXSIZE = 500


def websocket_runtime_info() -> dict[str, Any]:
    """Report which WebSocket server implementation uvicorn can use.

    uvicorn only upgrades HTTP connections to WebSocket when a server-side
    protocol library (websockets or wsproto) is importable. Without one, an
    Upgrade request is handled as plain HTTP and FastAPI's WebSocket route
    never matches, which surfaces as an application-level HTTP 404.
    """
    protocols: list[str] = []
    versions: dict[str, str] = {}
    for module_name in ("websockets", "wsproto"):
        try:
            module = __import__(module_name)
            protocols.append(module_name)
            versions[module_name] = str(getattr(module, "__version__", "unknown"))
        except Exception:  # pragma: no cover - depends on installed packages
            continue
    implementation = protocols[0] if protocols else None
    return {
        "available": bool(protocols),
        "status": "ok" if protocols else "unavailable",
        "implementation": implementation or "none",
        "version": versions.get(implementation, None) if implementation else None,
        "supported": protocols,
        "versions": versions,
        "ticket_store": ticket_store_status(),
    }

class WSLimitExceeded(Exception):
    pass


@dataclasses.dataclass
class WSAuth:
    user_id: int
    username: str
    role: str
    access_exp: datetime | None = None
    auth_kind: str = "jwt"
    scopes: list[str] = dataclasses.field(default_factory=lambda: ["*"])
    api_token_id: int | None = None
    token_version: int = 0


@dataclasses.dataclass
class WSConnection:
    id: str
    ws: WebSocket
    user_id: int
    username: str
    role: str
    scopes: list[str]
    topics: set[str]
    queue: asyncio.Queue
    access_exp: datetime | None
    auth_kind: str
    api_token_id: int | None
    token_version: int
    connected_at: datetime
    loop: asyncio.AbstractEventLoop
    lock: asyncio.Lock = dataclasses.field(default_factory=asyncio.Lock)


def allowed_topics(role: str, scopes: list[str]) -> set[str]:
    return {t for t in ALL_WS_TOPICS if can_access_topic(role, scopes, t)}


class WSManager:
    def __init__(self) -> None:
        self._conns: dict[str, WSConnection] = {}
        self._lock = threading.Lock()

    # -- introspection ------------------------------------------------------
    @property
    def connection_count(self) -> int:
        with self._lock:
            return len(self._conns)

    def connections_count(self) -> int:
        return self.connection_count

    def user_connection_count(self, user_id: int) -> int:
        with self._lock:
            return sum(1 for c in self._conns.values() if c.user_id == user_id)

    def connections_snapshot(self) -> list[dict[str, Any]]:
        with self._lock:
            return [
                {
                    "id": c.id,
                    "user_id": c.user_id,
                    "username": c.username,
                    "role": c.role,
                    "topics": sorted(c.topics),
                    "connected_at": to_iso(c.connected_at),
                }
                for c in self._conns.values()
            ]

    # -- connection lifecycle ----------------------------------------------
    async def connect(
        self,
        ws: WebSocket,
        user: Any,
        access_exp: datetime | None = None,
        auth_kind: str = "jwt",
    ) -> WSConnection:
        if isinstance(user, WSAuth):
            user_id = user.user_id
            username = user.username
            role = user.role
            scopes = list(user.scopes or [])
            api_token_id = user.api_token_id
            token_version = int(user.token_version or 0)
            if access_exp is None:
                access_exp = user.access_exp
            if user.auth_kind:
                auth_kind = user.auth_kind
        else:
            user_id = int(getattr(user, "id"))
            username = str(getattr(user, "username", ""))
            role = str(getattr(user, "role", "viewer"))
            scopes = ["*"]
            api_token_id = None
            token_version = int(getattr(user, "token_version", 0) or 0)
        loop = asyncio.get_running_loop()
        with self._lock:
            if len(self._conns) >= MAX_CONNECTIONS_TOTAL:
                raise WSLimitExceeded("total connection limit reached")
            mine = sum(1 for c in self._conns.values() if c.user_id == user_id)
            if mine >= MAX_CONNECTIONS_PER_USER:
                raise WSLimitExceeded("per-user connection limit reached")
            conn = WSConnection(
                id="ws_" + uuid.uuid4().hex[:16],
                ws=ws,
                user_id=user_id,
                username=username,
                role=role,
                scopes=scopes,
                topics=allowed_topics(role, scopes),
                queue=asyncio.Queue(maxsize=QUEUE_MAXSIZE),
                access_exp=ensure_utc(access_exp),
                auth_kind=auth_kind,
                api_token_id=api_token_id,
                token_version=token_version,
                connected_at=utcnow(),
                loop=loop,
            )
            self._conns[conn.id] = conn
        logger.info(
            "websocket connected user=%s kind=%s topics=%s connections=%s",
            username, auth_kind, len(conn.topics), self.connection_count,
        )
        return conn

    def disconnect(self, conn: WSConnection | str) -> None:
        conn_id = conn.id if isinstance(conn, WSConnection) else str(conn)
        with self._lock:
            self._conns.pop(conn_id, None)

    # -- sending ------------------------------------------------------------
    async def send(self, conn: WSConnection, message: dict[str, Any]) -> None:
        async with conn.lock:
            await conn.ws.send_json(message)

    def _enqueue(self, conn: WSConnection, message: dict[str, Any]) -> None:
        if conn.id not in self._conns:
            return
        q = conn.queue
        if q.full():
            try:
                q.get_nowait()
            except asyncio.QueueEmpty:  # pragma: no cover
                pass
        try:
            q.put_nowait(message)
        except asyncio.QueueFull:  # pragma: no cover
            pass

    def _enqueue_threadsafe(self, conn: WSConnection, message: dict[str, Any]) -> None:
        try:
            conn.loop.call_soon_threadsafe(self._enqueue, conn, message)
        except RuntimeError:  # loop closed
            pass

    def broadcast(self, topic: str | None, message: dict[str, Any]) -> None:
        """Thread-safe fan-out of an event frame to authorized subscribers."""
        with self._lock:
            conns = list(self._conns.values())
        for conn in conns:
            if topic is not None:
                if topic not in conn.topics:
                    continue
                # Defence in depth: re-check permission at broadcast time.
                if not can_access_topic(conn.role, conn.scopes, topic):
                    continue
            self._enqueue_threadsafe(conn, message)

    def on_event(self, event: dict[str, Any]) -> None:
        """Event-bus subscriber: forwards events to subscribed connections."""
        self.broadcast(event.get("topic"), event)

    async def close_all(self, code: int = 1001, reason: str = "server_shutdown") -> None:
        with self._lock:
            conns = list(self._conns.values())
        for conn in conns:
            try:
                self._enqueue_threadsafe(conn, {"__close__": True, "code": code, "reason": reason})
            except Exception:  # pragma: no cover
                pass


ws_manager = WSManager()
# The hub subscribes to every event; per-connection topic filtering happens in broadcast().
# r15: WebSocket fan-out is a post-commit external observer, not a business
# subscriber: events handled inline inside an EventBus batch transaction are
# queued after the real COMMIT for this observer only.
event_bus.subscribe_observer(None, ws_manager.on_event)


# ---------------------------------------------------------------------------
# WebSocket endpoint
# ---------------------------------------------------------------------------
async def _safe_close(ws: WebSocket, code: int, reason: str) -> None:
    try:
        if ws.client_state == WebSocketState.CONNECTED:
            await ws.close(code=code, reason=reason)
    except Exception:  # pragma: no cover - already closed
        pass


def _ws_auth_from_context(ctx: dict[str, Any], access_exp: datetime | None) -> WSAuth | None:
    user = ctx["user"]
    if user is None or not user.is_active:
        return None
    if user.must_change_password:
        return None
    eff = ctx.get("role") or user.role
    return WSAuth(
        user_id=user.id,
        username=user.username,
        role=eff,
        access_exp=ensure_utc(access_exp),
        auth_kind=ctx["auth_kind"],
        scopes=list(ctx["scopes"]),
        api_token_id=ctx.get("api_token_id"),
        token_version=int(ctx.get("token_version", 0) or 0),
    )


def _resolve_ws_auth(ws: WebSocket) -> WSAuth | None:
    """Resolve credentials for a WebSocket handshake.

    Accepted: one-time ?ticket= (preferred for browsers), Authorization: Bearer,
    or X-API-Key. ?token= is intentionally ignored.
    """
    ticket = ws.query_params.get("ticket")
    auth_header = ws.headers.get("authorization") or ""
    bare_header = auth_header if not auth_header.lower().startswith("bearer ") else None
    kind, token = _extract_credentials(auth_header or None, ws.headers.get("x-api-key"))
    try:
        if ticket:
            from app.domains.auth.service import consume_ws_ticket

            with session_scope() as db:
                info = consume_ws_ticket(db, ticket)
                if info is None:
                    return None
                user = db.get(User, info["user_id"])
                if user is None or not user.is_active or user.must_change_password:
                    return None
                if int(getattr(user, "token_version", 0) or 0) != int(info["token_version"]):
                    return None
                api_token_id = info.get("api_token_id")
                role = info["role"]
                scopes = list(info.get("scopes") or [])
                access_exp = info.get("access_exp")
                auth_kind = info["auth_kind"]
                if auth_kind == "api_token":
                    row = db.get(ApiToken, api_token_id) if api_token_id else None
                    now = utcnow()
                    if row is None or not row.is_active or row.revoked_at is not None:
                        return None
                    if row.expires_at is not None and ensure_utc(row.expires_at) <= now:
                        return None
                    # Re-cap to the user role in case it changed (role changes also bump tv).
                    from .deps import ROLE_RANK

                    if ROLE_RANK.get(role, -1) > ROLE_RANK.get(user.role, -1):
                        role = user.role
                    scopes = list(row.scopes or [])
                    if access_exp is None and row.expires_at is not None:
                        access_exp = ensure_utc(row.expires_at)
                else:
                    role = user.role
                    scopes = ["*"]
                return WSAuth(
                    user_id=user.id,
                    username=user.username,
                    role=role,
                    access_exp=ensure_utc(access_exp),
                    auth_kind=auth_kind,
                    scopes=scopes,
                    api_token_id=api_token_id,
                    token_version=int(info["token_version"]),
                )
        del bare_header
        if not token or not kind:
            return None
        with session_scope() as db:
            ctx = build_auth_context(db, kind, token)
            access_exp = ctx.get("access_exp")
            if ctx["auth_kind"] == "api_token":
                row = db.get(ApiToken, ctx.get("api_token_id"))
                if row is not None and row.expires_at is not None:
                    access_exp = ensure_utc(row.expires_at)
            return _ws_auth_from_context(ctx, access_exp)
    except Exception:
        return None


def _connection_still_valid(conn: WSConnection) -> tuple[bool, str]:
    """Re-check auth state in the database for an established connection."""
    now = utcnow()
    if conn.access_exp is not None and ensure_utc(conn.access_exp) <= now:
        return False, "token_expired"
    try:
        with session_scope() as db:
            user = db.get(User, conn.user_id)
            if user is None or not user.is_active:
                return False, "user_inactive"
            if user.must_change_password:
                return False, "password_change_required"
            if int(getattr(user, "token_version", 0) or 0) != conn.token_version:
                return False, "token_revoked"
            if conn.auth_kind == "api_token":
                row = db.get(ApiToken, conn.api_token_id) if conn.api_token_id else None
                if row is None or not row.is_active or row.revoked_at is not None:
                    return False, "token_revoked"
                if row.expires_at is not None and ensure_utc(row.expires_at) <= now:
                    return False, "token_expired"
        return True, ""
    except Exception:  # pragma: no cover - transient DB error: keep connection
        logger.debug("ws auth recheck failed", exc_info=True)
        return True, ""


def _ordered_topics(topics: set[str]) -> list[str]:
    return [t for t in ALL_WS_TOPICS if t in topics]


async def _handle_client_frame(ws: WebSocket, conn: WSConnection, raw: str) -> None:
    try:
        msg = json.loads(raw)
    except (ValueError, TypeError):
        await ws_manager.send(conn, {"type": "error", "code": "BAD_REQUEST", "message": "非法 JSON 帧"})
        return
    if not isinstance(msg, dict):
        await ws_manager.send(conn, {"type": "error", "code": "BAD_REQUEST", "message": "帧必须为 JSON 对象"})
        return
    action = msg.get("action")
    if action == "ping":
        await ws_manager.send(conn, {"type": "pong", "timestamp": to_iso(utcnow())})
    elif action == "subscribe":
        topics = msg.get("topics")
        if not isinstance(topics, list):
            await ws_manager.send(
                conn, {"type": "error", "code": "BAD_REQUEST", "message": "topics 必须为数组"}
            )
            return
        requested = {str(t) for t in topics}
        known = {t for t in requested if t in ALL_WS_TOPICS}
        denied = sorted(t for t in known if not can_access_topic(conn.role, conn.scopes, t))
        wanted = known - set(denied)
        if denied:
            await ws_manager.send(conn, {
                "type": "error", "code": "FORBIDDEN",
                "message": "无权订阅部分主题，已忽略", "denied": denied,
            })
        conn.topics = wanted
        await ws_manager.send(conn, {"type": "subscribed", "topics": _ordered_topics(conn.topics)})
    elif action == "unsubscribe":
        topics = msg.get("topics")
        if not isinstance(topics, list):
            await ws_manager.send(
                conn, {"type": "error", "code": "BAD_REQUEST", "message": "topics 必须为数组"}
            )
            return
        for t in topics:
            conn.topics.discard(str(t))
        await ws_manager.send(conn, {"type": "subscribed", "topics": _ordered_topics(conn.topics)})
    else:
        await ws_manager.send(
            conn, {"type": "error", "code": "BAD_REQUEST", "message": f"未知 action: {action}"}
        )


async def _sender(conn: WSConnection) -> None:
    try:
        while True:
            msg = await conn.queue.get()
            if isinstance(msg, dict) and msg.get("__close__"):
                await _safe_close(conn.ws, int(msg.get("code", 1001)), str(msg.get("reason", "closed")))
                return
            await ws_manager.send(conn, msg)
    except (WebSocketDisconnect, RuntimeError, asyncio.CancelledError):
        return


async def _receiver(ws: WebSocket, conn: WSConnection) -> None:
    while True:
        try:
            raw = await asyncio.wait_for(ws.receive_text(), timeout=IDLE_TIMEOUT_SECONDS)
        except asyncio.TimeoutError:
            await _safe_close(ws, CLOSE_IDLE, "idle_timeout")
            return
        except (WebSocketDisconnect, RuntimeError, asyncio.CancelledError):
            return
        try:
            await _handle_client_frame(ws, conn, raw)
        except (WebSocketDisconnect, RuntimeError):
            return


async def _expiry(ws: WebSocket, conn: WSConnection) -> None:
    """Close the socket when the credential expires or is revoked/changed."""
    while True:
        now = utcnow()
        delay = AUTH_RECHECK_INTERVAL_SECONDS
        if conn.access_exp is not None:
            remaining = (ensure_utc(conn.access_exp) - now).total_seconds()
            if remaining <= 0:
                await _safe_close(ws, CLOSE_UNAUTHORIZED, "token_expired")
                await asyncio.sleep(0.05)
                return
            delay = min(delay, remaining)
        await asyncio.sleep(max(delay, 0.05))
        ok, reason = await asyncio.to_thread(_connection_still_valid, conn)
        if not ok:
            await _safe_close(ws, CLOSE_UNAUTHORIZED, reason)
            await asyncio.sleep(0.05)
            return


async def _serve(ws: WebSocket, conn: WSConnection) -> None:
    tasks = [
        asyncio.create_task(_sender(conn), name="ws-sender"),
        asyncio.create_task(_receiver(ws, conn), name="ws-receiver"),
        asyncio.create_task(_expiry(ws, conn), name="ws-expiry"),
    ]
    try:
        done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for t in pending:
            t.cancel()
        for t in pending:
            try:
                await t
            except (asyncio.CancelledError, Exception):
                pass
        for t in done:
            if t.cancelled():
                continue
            exc = t.exception()
            if exc and not isinstance(exc, (WebSocketDisconnect, RuntimeError)):
                logger.debug("websocket task ended: %r", exc)
    finally:
        for t in tasks:
            if not t.done():
                t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


async def websocket_endpoint(websocket: WebSocket) -> None:
    await websocket.accept()
    auth = await asyncio.to_thread(_resolve_ws_auth, websocket)
    if auth is None:
        await _safe_close(websocket, CLOSE_UNAUTHORIZED, "unauthorized")
        return
    try:
        conn = await ws_manager.connect(websocket, auth)
    except WSLimitExceeded:
        await _safe_close(websocket, CLOSE_LIMIT, "connection_limit")
        return
    try:
        await _serve(websocket, conn)
    except WebSocketDisconnect:  # pragma: no cover
        pass
    finally:
        ws_manager.disconnect(conn)
        await _safe_close(websocket, 1000, "closed")


def get_ws_router() -> APIRouter:
    router = APIRouter()
    router.add_api_websocket_route("/ws", websocket_endpoint, name="websocket-events")
    return router
