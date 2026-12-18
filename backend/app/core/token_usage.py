"""Best-effort, throttled persistence of API-token usage metadata (t21).

Authentication must stay read-only on the request path.  The old implementation
committed ``ApiToken.last_used_at`` for every successful API-token request; on
a busy SQLite host that turned every authenticated read (even a ready snapshot)
into a writer waiting behind the 30 s busy timeout.  Here the request only
records a pending (token, timestamp, IP) tuple in memory; one daemon thread
coalesces pending tokens into independent short sessions.  Failures are logged
and retried on a later request, never surfaced to the caller.
"""
from __future__ import annotations

import logging
import os
import threading
import time
from datetime import datetime
from typing import Any

logger = logging.getLogger("ndr.auth.token_usage")

_LOCK = threading.Lock()
_COND = threading.Condition(_LOCK)
_PENDING: dict[int, tuple[str, datetime, str | None]] = {}
_LAST_SCHEDULED: dict[int, float] = {}
_WRITING = False
_WORKER: threading.Thread | None = None


def usage_interval() -> float:
    """Minimum seconds between scheduled writes for one token (default 60)."""
    raw = os.environ.get("NDR_API_TOKEN_USAGE_INTERVAL", "60")
    try:
        value = float(raw)
    except (TypeError, ValueError):
        value = 60.0
    if value != value:  # NaN
        value = 60.0
    return max(1.0, min(value, 3600.0))


def _worker_loop() -> None:
    global _WRITING
    while True:
        with _COND:
            while not _PENDING:
                _COND.wait()
            token_id = next(iter(_PENDING))
            prefix, used_at, ip = _PENDING.pop(token_id)
            _WRITING = True
        try:
            _write_usage(token_id, prefix, used_at, ip)
        except Exception:  # noqa: BLE001 - best effort only; never affect auth
            logger.warning("failed to persist api token usage (token id=%s)", token_id)
        finally:
            with _COND:
                _WRITING = False
                _COND.notify_all()


def _write_usage(token_id: int, prefix: str, used_at: datetime, ip: str | None) -> None:
    """Write one token row using a fresh session owned by the worker thread."""
    from sqlalchemy import update

    from .db import SessionLocal
    from app.models.auth import ApiToken

    db = SessionLocal()
    try:
        stmt = (
            update(ApiToken)
            .where(ApiToken.id == int(token_id), ApiToken.token_prefix == prefix)
            .values(last_used_at=used_at, last_used_ip=(ip[:64] if ip else None))
            .execution_options(synchronize_session=False)
        )
        db.execute(stmt)
        db.commit()
    except Exception:
        try:
            db.rollback()
        except Exception:
            pass
        raise
    finally:
        db.close()


def schedule_api_token_usage(
    token_id: int, token_prefix: str, used_at: datetime, ip: str | None = None,
) -> bool:
    """Queue a throttled usage update without touching the database.

    Returns True when a write was scheduled, False when throttled or ignored.
    Never raises: usage metadata is auxiliary to authentication.
    """
    global _WORKER
    try:
        token_id = int(token_id)
        if not token_prefix or token_id <= 0:
            return False
        now_mono = time.monotonic()
        interval = usage_interval()
        with _COND:
            last = _LAST_SCHEDULED.get(token_id)
            if last is not None and (now_mono - last) < interval:
                return False
            _LAST_SCHEDULED[token_id] = now_mono
            if len(_LAST_SCHEDULED) > 4096:
                cutoff = now_mono - interval * 4
                for stale_id in [k for k, v in _LAST_SCHEDULED.items() if v < cutoff and k not in _PENDING]:
                    _LAST_SCHEDULED.pop(stale_id, None)
            _PENDING[token_id] = (str(token_prefix), used_at, ip)
            if _WORKER is None or not _WORKER.is_alive():
                worker = threading.Thread(target=_worker_loop, name="ndr-api-token-usage", daemon=True)
                worker.start()
                _WORKER = worker
            _COND.notify()
        return True
    except Exception:  # noqa: BLE001 - auxiliary metadata must never fail auth
        logger.warning("failed to schedule api token usage update", exc_info=True)
        return False


def pending_count() -> int:
    with _COND:
        return len(_PENDING)


def drain(timeout: float = 2.0) -> bool:
    """Wait until scheduled writes finish (tests / graceful diagnostics)."""
    deadline = time.monotonic() + max(0.0, float(timeout))
    with _COND:
        while _PENDING or _WRITING:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            _COND.wait(timeout=min(0.05, remaining))
    return True


def reset_for_tests() -> None:
    """Drain and forget throttle state; does not stop the daemon thread."""
    drain(2.0)
    with _COND:
        _PENDING.clear()
        _LAST_SCHEDULED.clear()
        _COND.notify_all()
