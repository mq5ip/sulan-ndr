"""Process-local one-time tickets for WebSocket authentication (t19).

Tickets used to be inserted into the ``ws_tickets`` table in the same request
that issued them.  Under a SQLite write lock that INSERT (and the following
audit write) waited for the full 30 second ``busy_timeout`` and the ticket
endpoint returned HTTP 500, leaving the browser UI in a reconnect loop.

Tickets now live only in bounded process memory for their short TTL: issuing
is just a random-token generation and an OrderedDict insert, and consuming is
an atomic pop under a lock.  The authenticating WebSocket handshake still
reads the User/ApiToken rows from the database to enforce active state,
token_version, role caps and expiry; only the ticket write left the hot path.

Deployment scope: the default backend is a single uvicorn worker (the same
assumption as the in-process EventBus, WebSocket manager and login limiter).
A ticket issued by one worker cannot be consumed by another worker; restart
invalidates outstanding tickets (they already expire after 30 seconds).
The legacy ``ws_tickets`` table is retained for schema compatibility only.
"""
from __future__ import annotations

import logging
import os
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from .security import generate_api_token, hash_token
from .time import ensure_utc, utcnow

logger = logging.getLogger("ndr.ws_tickets")

WS_TICKET_TTL_SECONDS = 30.0
MAX_TICKET_LENGTH = 256
DEFAULT_MAX_ENTRIES = 10000
MAX_ENTRIES_LIMIT = 200000
MAX_ENTRIES_ENV = "NDR_WS_TICKET_MAX_ENTRIES"


@dataclass(frozen=True)
class _Entry:
    expires_mono: float
    expires_at: datetime
    payload: dict[str, Any]


_lock = threading.Lock()
_entries: OrderedDict[str, _Entry] = OrderedDict()
_stats: dict[str, int] = {"issued": 0, "consumed": 0, "expired": 0, "evicted": 0}


def max_entries() -> int:
    """Bounded ticket table size; invalid values fall back to the default."""
    raw = (os.environ.get(MAX_ENTRIES_ENV) or "").strip()
    try:
        value = int(raw) if raw else DEFAULT_MAX_ENTRIES
    except ValueError:
        value = DEFAULT_MAX_ENTRIES
    return max(1, min(MAX_ENTRIES_LIMIT, value))


def _purge_expired_locked(now_mono: float) -> None:
    # All production tickets share one TTL, so insertion order is expiry order.
    while _entries:
        token_hash, entry = next(iter(_entries.items()))
        if entry.expires_mono > now_mono:
            break
        _entries.pop(token_hash, None)
        _stats["expired"] += 1


def issue_ticket(
    *,
    user_id: int,
    auth_kind: str,
    role: str,
    scopes: list[str],
    api_token_id: int | None,
    token_version: int,
    access_exp: datetime | None,
    ttl_seconds: float = WS_TICKET_TTL_SECONDS,
) -> tuple[str, datetime]:
    """Create an opaque single-use ticket without touching the database."""
    if ttl_seconds <= 0:
        raise ValueError("ticket ttl_seconds must be > 0")
    plain, _prefix, token_hash = generate_api_token(prefix="wst", secret_bytes=32)
    now = utcnow()
    now_mono = time.monotonic()
    expires_at = now + timedelta(seconds=ttl_seconds)
    payload = {
        "user_id": int(user_id),
        "auth_kind": str(auth_kind),
        "role": str(role),
        "scopes": [str(s) for s in (scopes or [])],
        "api_token_id": int(api_token_id) if api_token_id is not None else None,
        "token_version": int(token_version or 0),
        "access_exp": ensure_utc(access_exp),
    }
    entry = _Entry(expires_mono=now_mono + float(ttl_seconds), expires_at=expires_at, payload=payload)
    limit = max_entries()
    with _lock:
        _purge_expired_locked(now_mono)
        while len(_entries) >= limit:
            _entries.popitem(last=False)
            _stats["evicted"] += 1
        # The first eviction is worth a warning; per-request log spam is not.
        evicted_now = _stats["evicted"]
        if evicted_now == 1 or (evicted_now > 0 and evicted_now % 1000 == 0):
            logger.warning("ws ticket store at capacity (%s); evicted oldest ticket(s)", limit)
        _entries[token_hash] = entry
        _stats["issued"] += 1
    return plain, expires_at


def consume_ticket(ticket: Any) -> dict[str, Any] | None:
    """Atomically pop a live ticket; replay/expired/unknown inputs return None."""
    if not isinstance(ticket, str) or not ticket or len(ticket) > MAX_TICKET_LENGTH:
        return None
    token_hash = hash_token(ticket)
    now_mono = time.monotonic()
    with _lock:
        _purge_expired_locked(now_mono)
        entry = _entries.pop(token_hash, None)
        if entry is None:
            return None
        if entry.expires_mono <= now_mono:
            _stats["expired"] += 1
            return None
        _stats["consumed"] += 1
        payload = dict(entry.payload)
        payload["scopes"] = list(payload.get("scopes") or [])
        return payload


def reset_ticket_store() -> None:
    """Clear in-memory tickets and counters (tests only)."""
    with _lock:
        _entries.clear()
        for key in _stats:
            _stats[key] = 0


def ticket_store_status() -> dict[str, Any]:
    """Non-secret counters for /health and diagnostics."""
    with _lock:
        status: dict[str, Any] = {
            "backend": "memory",
            "ttl_seconds": WS_TICKET_TTL_SECONDS,
            "max_entries": max_entries(),
            "outstanding": len(_entries),
        }
        status.update(_stats)
        return status
