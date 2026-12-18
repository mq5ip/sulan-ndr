"""t6: optional Redis L2 snapshot cache — fail-open, circuit breaker, namespacing.

No real Redis is required: a fake `redis` module is injected into sys.modules.
The default deployment (NDR_CACHE_BACKEND unset -> memory) must never import it.
"""
from __future__ import annotations

import fnmatch
import json
import sys
import types

import pytest

from app.core import cache_store
from app.domains.dashboards import service as dashboards


class FakeConnectionError(Exception):
    pass


class FakeRedis:
    """Minimal in-memory stand-in for redis.Redis (only the calls we make)."""

    stores: dict[str, dict[str, str]] = {}
    ttls: dict[str, dict[str, int]] = {}
    calls: list[tuple[str, tuple, dict]] = []
    from_url_calls: list[tuple[tuple, dict]] = []
    fail_get: set[str] = set()
    fail_set: set[str] = set()

    def __init__(self, url: str):
        self.url = url

    @classmethod
    def reset(cls) -> None:
        cls.stores = {}
        cls.ttls = {}
        cls.calls = []
        cls.from_url_calls = []
        cls.fail_get = set()
        cls.fail_set = set()

    @classmethod
    def from_url(cls, url, **kwargs):  # noqa: ANN001
        cls.from_url_calls.append(((url,), kwargs))
        return cls(url)

    def _store(self) -> dict[str, str]:
        return FakeRedis.stores.setdefault(self.url, {})

    def get(self, key: str):
        FakeRedis.calls.append(("get", (key,), {}))
        if self.url in FakeRedis.fail_get:
            raise FakeConnectionError("redis down")
        return self._store().get(key)

    def set(self, key: str, value: str, px: int | None = None):  # noqa: A003
        FakeRedis.calls.append(("set", (key, value), {"px": px}))
        if self.url in FakeRedis.fail_set:
            raise FakeConnectionError("redis down")
        self._store()[key] = value
        FakeRedis.ttls.setdefault(self.url, {})[key] = px
        return True

    def scan_iter(self, match: str = "*", count: int | None = None):
        FakeRedis.calls.append(("scan_iter", (match,), {"count": count}))
        for key in list(self._store()):
            if fnmatch.fnmatch(key, match):
                yield key

    def delete(self, *keys: str):
        FakeRedis.calls.append(("delete", tuple(keys), {}))
        store = self._store()
        n = 0
        for key in keys:
            if store.pop(key, None) is not None:
                n += 1
        return n


def install_fake_redis(monkeypatch) -> types.ModuleType:
    module = types.ModuleType("redis")
    module.Redis = FakeRedis  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "redis", module)
    return module


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    FakeRedis.reset()
    cache_store.reset_state()
    for name in (
        "NDR_CACHE_BACKEND",
        "NDR_REDIS_URL",
        "NDR_REDIS_KEY_PREFIX",
        "NDR_REDIS_TIMEOUT",
        "NDR_REDIS_RETRY_SECONDS",
        "NDR_REDIS_MAX_VALUE_BYTES",
    ):
        monkeypatch.delenv(name, raising=False)
    yield
    cache_store.reset_state()
    FakeRedis.reset()
    with dashboards._CACHE_LOCK:
        dashboards._CACHE.clear()


def _enable(monkeypatch, **env):
    monkeypatch.setenv("NDR_CACHE_BACKEND", "redis")
    for key, value in env.items():
        monkeypatch.setenv(key, str(value))


# ---------------------------------------------------------------------------
# Default (memory) backend stays untouched
# ---------------------------------------------------------------------------


def test_default_memory_backend_never_imports_redis(monkeypatch) -> None:
    # Any attempt to import redis would raise ImportError with this sentinel.
    monkeypatch.setitem(sys.modules, "redis", None)
    assert cache_store.enabled() is False
    assert cache_store.get("k") is None
    assert cache_store.set("k", {"a": 1}, 10) is False
    assert cache_store.clear_prefix() == 0
    stats = cache_store.stats()
    assert stats["backend"] == "memory"
    assert stats["enabled"] is False
    assert stats["url"] is None
    assert stats["errors"] == 0 and stats["client_created"] is False


# ---------------------------------------------------------------------------
# Happy path
# ---------------------------------------------------------------------------


def test_roundtrip_uses_prefix_px_and_redacted_diagnostics(monkeypatch) -> None:
    install_fake_redis(monkeypatch)
    _enable(
        monkeypatch,
        NDR_REDIS_URL="redis://:topsecret@10.0.0.9:6380/2",
        NDR_REDIS_KEY_PREFIX="ndr:test:",
        NDR_REDIS_TIMEOUT="0.5",
    )
    assert cache_store.set("cache:abc", {"value": 1, "nested": [1, "x"]}, 12.5) is True

    store = FakeRedis.stores["redis://:topsecret@10.0.0.9:6380/2"]
    assert list(store) == ["ndr:test:cache:abc"]
    assert json.loads(store["ndr:test:cache:abc"]) == {"value": 1, "nested": [1, "x"]}
    assert FakeRedis.ttls["redis://:topsecret@10.0.0.9:6380/2"]["ndr:test:cache:abc"] == 12500

    (url_args, kwargs) = FakeRedis.from_url_calls[0]
    assert url_args == ("redis://:topsecret@10.0.0.9:6380/2",)
    assert kwargs == {"socket_timeout": 0.5, "socket_connect_timeout": 0.5, "decode_responses": True}
    assert len(FakeRedis.from_url_calls) == 1  # client reused

    assert cache_store.get("cache:abc") == {"value": 1, "nested": [1, "x"]}
    assert cache_store.get("cache:missing") is None
    stats = cache_store.stats()
    assert stats["hits"] == 1 and stats["misses"] == 1 and stats["sets"] == 1
    assert stats["errors"] == 0 and stats["backend"] == "redis"
    # Credentials never appear in diagnostics.
    assert "topsecret" not in json.dumps(stats)
    assert stats["url"] == "redis://***@10.0.0.9:6380/2"

    # Non-positive TTL never writes.
    assert cache_store.set("cache:zero", {"a": 1}, 0) is False
    assert "ndr:test:cache:zero" not in store


def test_corrupt_payload_is_a_miss_not_an_error(monkeypatch) -> None:
    install_fake_redis(monkeypatch)
    _enable(monkeypatch)
    url = cache_store.redis_url()
    FakeRedis.stores[url] = {"ndr:dash:cache:bad": "{not-json"}
    assert cache_store.get("cache:bad") is None
    stats = cache_store.stats()
    assert stats["misses"] == 1 and stats["errors"] == 0 and stats["hits"] == 0


def test_unserialisable_or_oversize_snapshots_are_skipped(monkeypatch) -> None:
    install_fake_redis(monkeypatch)
    _enable(monkeypatch, NDR_REDIS_MAX_VALUE_BYTES="1024")
    assert cache_store.set("nan", {"x": float("nan")}, 10) is False
    assert cache_store.set("obj", {"x": object()}, 10) is False
    assert cache_store.set("big", {"x": "a" * 5000}, 10) is False
    stats = cache_store.stats()
    assert stats["skipped"] == 3 and stats["sets"] == 0 and stats["errors"] == 0
    assert FakeRedis.calls == []
    # JSON-safe values still go through.
    assert cache_store.set("ok", {"x": "a" * 10}, 10) is True


# ---------------------------------------------------------------------------
# Failure isolation
# ---------------------------------------------------------------------------


def test_missing_redis_module_is_fail_open_and_trips_breaker(monkeypatch) -> None:
    monkeypatch.setitem(sys.modules, "redis", None)  # import redis -> ImportError
    _enable(monkeypatch, NDR_REDIS_RETRY_SECONDS="30")
    clock = {"now": 0.0}
    monkeypatch.setattr(cache_store.time, "monotonic", lambda: clock["now"])

    assert cache_store.get("k") is None
    stats = cache_store.stats()
    assert stats["errors"] == 1 and stats["import_failed"] is True
    assert stats["cooldown_seconds_remaining"] == 30.0
    err = stats["last_error"] or ""
    assert "ImportError" in err or "ModuleNotFoundError" in err

    # Redis becomes importable while the breaker is still open: no reconnect
    # attempt is made, so a dead dependency never adds latency per request.
    install_fake_redis(monkeypatch)
    assert cache_store.get("k") is None
    assert FakeRedis.from_url_calls == []
    assert cache_store.set("k", {"a": 1}, 10) is False
    assert cache_store.stats()["errors"] == 1

    # After the cooldown the client is rebuilt and caching works again.
    clock["now"] = 31.0
    assert cache_store.set("k", {"a": 1}, 10) is True
    assert cache_store.get("k") == {"a": 1}
    stats = cache_store.stats()
    assert stats["import_failed"] is False and stats["client_created"] is True
    assert len(FakeRedis.from_url_calls) == 1


def test_command_errors_fall_back_and_cooldown(monkeypatch) -> None:
    install_fake_redis(monkeypatch)
    _enable(monkeypatch, NDR_REDIS_RETRY_SECONDS="30")
    clock = {"now": 0.0}
    monkeypatch.setattr(cache_store.time, "monotonic", lambda: clock["now"])
    url = cache_store.redis_url()
    FakeRedis.fail_get.add(url)

    assert cache_store.get("k") is None
    assert FakeRedis.calls == [("get", ("ndr:dash:k",), {})]
    stats = cache_store.stats()
    assert stats["errors"] == 1 and stats["client_created"] is False
    assert "FakeConnectionError" in (stats["last_error"] or "")
    assert stats["cooldown_seconds_remaining"] == 30.0

    # Inside the cooldown neither get nor set touches the network.
    assert cache_store.get("k") is None
    assert cache_store.set("k", {"a": 1}, 10) is False
    assert len(FakeRedis.calls) == 1
    assert cache_store.stats()["errors"] == 1

    # Recovery: new client after cooldown; a failing set is swallowed too.
    clock["now"] = 31.0
    FakeRedis.fail_get.clear()
    FakeRedis.fail_set.add(url)
    assert cache_store.set("k", {"a": 1}, 10) is False
    assert cache_store.stats()["errors"] == 2
    clock["now"] = 62.0
    FakeRedis.fail_set.clear()
    assert cache_store.set("k", {"a": 1}, 10) is True
    assert cache_store.get("k") == {"a": 1}


def test_connection_errors_with_credentials_are_redacted(monkeypatch) -> None:
    install_fake_redis(monkeypatch)
    _enable(
        monkeypatch,
        NDR_REDIS_URL="redis://:topsecret@10.0.0.9:6380/2",
        NDR_REDIS_RETRY_SECONDS="30",
    )

    def boom(url, **kwargs):  # noqa: ANN001
        raise ValueError(f"bad redis url {url} rejected")

    monkeypatch.setattr(FakeRedis, "from_url", classmethod(lambda cls, url, **kw: boom(url, **kw)))
    assert cache_store.get("k") is None
    stats = cache_store.stats()
    assert stats["errors"] == 1
    assert "topsecret" not in json.dumps(stats)
    assert "bad redis url redis://***@10.0.0.9:6380/2 rejected" in (stats["last_error"] or "")


# ---------------------------------------------------------------------------
# clear_prefix: namespaced, batched SCAN+DEL
# ---------------------------------------------------------------------------


def test_clear_prefix_only_touches_own_namespace(monkeypatch) -> None:
    install_fake_redis(monkeypatch)
    _enable(monkeypatch, NDR_REDIS_KEY_PREFIX="ndr:test:")
    url = cache_store.redis_url()
    FakeRedis.stores[url] = {
        "ndr:test:perf:a": "1",
        "ndr:test:perf:b": "1",
        "ndr:test:other": "1",
        "ndr:other:perf:a": "1",
        "unrelated": "1",
    }
    assert cache_store.clear_prefix("perf:") == 2
    assert set(FakeRedis.stores[url]) == {"ndr:test:other", "ndr:other:perf:a", "unrelated"}
    scan = [c for c in FakeRedis.calls if c[0] == "scan_iter"]
    assert scan[-1] == ("scan_iter", ("ndr:test:perf:*",), {"count": 200})

    assert cache_store.clear_prefix() == 1
    assert set(FakeRedis.stores[url]) == {"ndr:other:perf:a", "unrelated"}
    assert [c for c in FakeRedis.calls if c[0] == "scan_iter"][-1][1] == ("ndr:test:*",)


def test_clear_prefix_deletes_in_batches_of_200(monkeypatch) -> None:
    install_fake_redis(monkeypatch)
    _enable(monkeypatch)
    url = cache_store.redis_url()
    FakeRedis.stores[url] = {f"ndr:dash:k{i}": "1" for i in range(450)}
    assert cache_store.clear_prefix() == 450
    sizes = [len(c[1]) for c in FakeRedis.calls if c[0] == "delete"]
    assert sizes == [200, 200, 50]
    assert FakeRedis.stores[url] == {}


# ---------------------------------------------------------------------------
# Dashboard cache integration: local L1 + Redis L2 + fallback
# ---------------------------------------------------------------------------


def test_cached_uses_redis_l2_after_local_eviction_and_falls_back(monkeypatch, db_session) -> None:
    install_fake_redis(monkeypatch)
    _enable(monkeypatch)
    monkeypatch.setattr(dashboards, "cache_ttl", lambda: 60.0)
    monkeypatch.setattr(dashboards, "_db_stamp", lambda db: "stamp-t6")
    dashboards.clear_cache("t6r:")
    calls = {"n": 0}

    def builder():
        calls["n"] += 1
        return {"value": calls["n"], "rows": [{"k": [1, 2]}]}

    params = {"window": "24h", "start": "old", "end": "older"}
    first = dashboards._cached(db_session, "t6r:geo", params, builder)
    assert first == {"value": 1, "rows": [{"k": [1, 2]}]}
    assert calls["n"] == 1
    url = cache_store.redis_url()
    assert len(FakeRedis.stores[url]) == 1  # snapshot written to Redis

    # Another worker: empty local cache, same Redis -> served from L2 without
    # running the SQL builder again.
    with dashboards._CACHE_LOCK:
        dashboards._CACHE.clear()
    second = dashboards._cached(db_session, "t6r:geo", params, builder)
    assert second == first
    assert calls["n"] == 1
    # And the local L1 is repopulated by the shared hit.
    assert len(dashboards._CACHE) == 1

    # Redis outage: local was evicted too -> the builder runs, result still
    # returned, failures are swallowed.
    FakeRedis.fail_get.add(url)
    FakeRedis.fail_set.add(url)
    with dashboards._CACHE_LOCK:
        dashboards._CACHE.clear()
    third = dashboards._cached(db_session, "t6r:geo", params, builder)
    assert third == {"value": 2, "rows": [{"k": [1, 2]}]}
    assert calls["n"] == 2
    assert cache_store.stats()["errors"] >= 1

    # During cooldown a subsequent cache miss still works from local memory.
    fourth = dashboards._cached(db_session, "t6r:geo", params, builder)
    assert fourth == third and calls["n"] == 2

    # clear_cache invalidates both tiers (no-op while the breaker is open).
    dashboards.clear_cache("t6r:")
    with dashboards._CACHE_LOCK:
        assert not [k for k in dashboards._CACHE if k.startswith("t6r:")]


def test_cached_realtime_and_ttl_zero_never_touch_redis(monkeypatch, db_session) -> None:
    install_fake_redis(monkeypatch)
    _enable(monkeypatch)
    monkeypatch.setattr(dashboards, "_db_stamp", lambda db: "stamp-t6")
    calls = {"n": 0}

    def builder():
        calls["n"] += 1
        return {"n": calls["n"]}

    dashboards._cached(db_session, "t6r:rt", {"window": "realtime"}, builder, realtime=True)
    dashboards._cached(db_session, "t6r:rt", {"window": "realtime"}, builder, realtime=True)
    assert calls["n"] == 2
    assert FakeRedis.calls == []

    monkeypatch.setattr(dashboards, "cache_ttl", lambda: 0)
    dashboards._cached(db_session, "t6r:nocache", {"window": "1h"}, builder)
    dashboards._cached(db_session, "t6r:nocache", {"window": "1h"}, builder)
    assert calls["n"] == 4
    assert FakeRedis.calls == []
