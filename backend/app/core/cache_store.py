"""Optional shared L2 snapshot cache (Redis) for dashboard results (t6).

Default deployment = in-process dict in domains.dashboards.service (unchanged).
Setting ``NDR_CACHE_BACKEND=redis`` enables an *optional* Redis layer that
shares TTL snapshots between workers. Design constraints (offline deployable,
low risk):

* ``redis`` is an optional dependency, imported lazily. If the package is not
  installed, the URL is unreachable or any command fails, every operation is a
  no-op (returns None/False) and the in-process cache keeps serving. The API
  never fails because of Redis.
* After a failure the backend is skipped for NDR_REDIS_RETRY_SECONDS (circuit
  breaker), so an outage does not add a connect timeout to every request.
* Only strictly JSON-serialisable snapshot values are stored (json.dumps with
  no default); anything else is skipped so a Redis hit can never return a
  different type than a local hit. Oversized payloads are skipped too.
* Keys are namespaced with NDR_REDIS_KEY_PREFIX (default ``ndr:dash:``);
  clear_prefix only touches keys under that prefix.
"""
from __future__ import annotations

import json
import logging
import os
import re
import threading
import time
from typing import Any

logger = logging.getLogger("ndr.cache_store")

DEFAULT_PREFIX = "ndr:dash:"
DEFAULT_URL = "redis://127.0.0.1:6379/0"
DEFAULT_TIMEOUT = 0.2
DEFAULT_RETRY_SECONDS = 30.0
DEFAULT_MAX_VALUE_BYTES = 2_000_000

_lock = threading.Lock()
_state: dict[str, Any] = {
    "client": None,
    "client_url": None,
    "disabled_until": 0.0,
    "last_error": None,
    "import_failed": False,
    "hits": 0,
    "misses": 0,
    "sets": 0,
    "errors": 0,
    "skipped": 0,
}


def _env_float(name: str, default: float, minimum: float, maximum: float) -> float:
    raw = os.environ.get(name)
    if raw is None:
        return default
    try:
        value = float(raw)
    except (TypeError, ValueError):
        return default
    if value != value:  # NaN
        return default
    return max(minimum, min(maximum, value))


def enabled() -> bool:
    """True when the optional Redis L2 is requested by configuration."""
    return (os.environ.get("NDR_CACHE_BACKEND") or "memory").strip().lower() == "redis"


def redis_url() -> str:
    return (os.environ.get("NDR_REDIS_URL") or DEFAULT_URL).strip() or DEFAULT_URL


def key_prefix() -> str:
    return os.environ.get("NDR_REDIS_KEY_PREFIX") or DEFAULT_PREFIX


def _safe_url() -> str | None:
    """Configured Redis URL with any userinfo (password) redacted for diagnostics."""
    if not enabled():
        return None
    url = redis_url()
    scheme, sep, rest = url.partition("://")
    if not sep:
        return "***"
    authority, slash, tail = rest.partition("/")
    if "@" in authority:
        authority = "***@" + authority.rsplit("@", 1)[1]
    return f"{scheme}://{authority}{slash}{tail}"


def _timeout() -> float:
    return _env_float("NDR_REDIS_TIMEOUT", DEFAULT_TIMEOUT, 0.01, 5.0)


def _retry_seconds() -> float:
    return _env_float("NDR_REDIS_RETRY_SECONDS", DEFAULT_RETRY_SECONDS, 0.0, 3600.0)


def _max_value_bytes() -> int:
    raw = os.environ.get("NDR_REDIS_MAX_VALUE_BYTES")
    if raw is None:
        return DEFAULT_MAX_VALUE_BYTES
    try:
        return max(1024, int(raw))
    except (TypeError, ValueError):
        return DEFAULT_MAX_VALUE_BYTES


def _record_failure(exc: BaseException) -> None:
    _state["errors"] += 1
    # Never persist credentials: client libraries sometimes echo the URL in
    # connection/bad-URL errors and stats() is exposed to diagnostics/UI.
    message = re.sub(r"://[^\s/@]+@", "://***@", str(exc))
    _state["last_error"] = f"{type(exc).__name__}: {message[:160]}"
    _state["disabled_until"] = time.monotonic() + _retry_seconds()
    # Drop the client so a changed URL/credentials or a broken pool is rebuilt
    # after the cooldown instead of being reused forever.
    _state["client"] = None
    _state["client_url"] = None
    logger.warning("dashboard redis cache unavailable, falling back to in-process cache: %s", _state["last_error"])


def _get_client_locked() -> Any:
    """Return a redis client or None; caller holds _lock."""
    now = time.monotonic()
    if _state["disabled_until"] > now:
        return None
    if _state["disabled_until"] and _state["disabled_until"] <= now:
        _state["disabled_until"] = 0.0
    url = redis_url()
    client = _state["client"]
    if client is not None and _state["client_url"] == url:
        return client
    try:
        import redis  # type: ignore[import-not-found]  # optional dependency
    except Exception as exc:  # ImportError or a broken install
        _state["import_failed"] = True
        _record_failure(exc)
        return None
    try:
        timeout = _timeout()
        client = redis.Redis.from_url(
            url,
            socket_timeout=timeout,
            socket_connect_timeout=timeout,
            decode_responses=True,
        )
    except Exception as exc:  # bad URL / unsupported options
        _record_failure(exc)
        return None
    _state["client"] = client
    _state["client_url"] = url
    _state["import_failed"] = False
    return client


def get(key: str) -> Any | None:
    """Return a cached snapshot or None (miss, disabled, or any backend error)."""
    if not enabled():
        return None
    with _lock:
        client = _get_client_locked()
        if client is None:
            return None
        try:
            raw = client.get(key_prefix() + key)
        except Exception as exc:  # noqa: BLE001 - cache must never break a request
            _record_failure(exc)
            return None
        if raw is None:
            _state["misses"] += 1
            return None
        try:
            value = json.loads(raw)
        except Exception:  # corrupt/foreign payload: treat as a miss
            _state["misses"] += 1
            return None
        _state["hits"] += 1
        return value


def set(key: str, value: Any, ttl_seconds: float) -> bool:  # noqa: A001 - cache verb
    """Store a JSON-safe snapshot with a TTL; never raises."""
    if not enabled() or ttl_seconds <= 0:
        return False
    try:
        payload = json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    except (TypeError, ValueError):
        with _lock:
            _state["skipped"] += 1
        return False
    if len(payload.encode("utf-8")) > _max_value_bytes():
        with _lock:
            _state["skipped"] += 1
        return False
    px = max(1, int(ttl_seconds * 1000))
    with _lock:
        client = _get_client_locked()
        if client is None:
            return False
        try:
            client.set(key_prefix() + key, payload, px=px)
        except Exception as exc:  # noqa: BLE001
            _record_failure(exc)
            return False
        _state["sets"] += 1
        return True


def clear_prefix(prefix: str | None = None) -> int:
    """Delete dashboard cache keys under our namespace (optionally a sub-prefix).

    Best effort: returns the number of deleted keys and never raises. Uses
    SCAN with MATCH so unrelated keys in a shared Redis are never touched.
    """
    if not enabled():
        return 0
    pattern = key_prefix() + (prefix or "") + "*"
    with _lock:
        client = _get_client_locked()
        if client is None:
            return 0
        deleted = 0
        try:
            batch: list[str] = []
            for name in client.scan_iter(match=pattern, count=200):
                batch.append(name)
                if len(batch) >= 200:
                    client.delete(*batch)
                    deleted += len(batch)
                    batch.clear()
            if batch:
                client.delete(*batch)
                deleted += len(batch)
        except Exception as exc:  # noqa: BLE001
            _record_failure(exc)
            return deleted
        return deleted


def stats() -> dict[str, Any]:
    with _lock:
        now = time.monotonic()
        return {
            "enabled": enabled(),
            "backend": "redis" if enabled() else "memory",
            "url": _safe_url(),
            "key_prefix": key_prefix(),
            "client_created": _state["client"] is not None,
            "import_failed": bool(_state["import_failed"]),
            "hits": _state["hits"],
            "misses": _state["misses"],
            "sets": _state["sets"],
            "errors": _state["errors"],
            "skipped": _state["skipped"],
            "cooldown_seconds_remaining": round(max(0.0, _state["disabled_until"] - now), 2),
            "last_error": _state["last_error"],
        }


def reset_state() -> None:
    """Reset connection/breaker/statistics (tests and diagnostics only)."""
    with _lock:
        _state.update({
            "client": None,
            "client_url": None,
            "disabled_until": 0.0,
            "last_error": None,
            "import_failed": False,
            "hits": 0,
            "misses": 0,
            "sets": 0,
            "errors": 0,
            "skipped": 0,
        })
