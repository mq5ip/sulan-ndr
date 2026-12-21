"""Process-local prepared detection contexts validated by database content (t56/t64).

The cache is deliberately small and boring: at most one payload per engine kind.
Payloads contain deeply immutable plain Python snapshots and derived matchers;
no ORM instance, Session, transaction, result, or per-batch mutable settings are
held. Hit and miss return that immutable payload directly: there is no per-call
deep copy (r9 host profiles spent 40% of dispatch wall in fingerprints and
copies). A batch gets fresh outer lists/context in service.py, while rule rows,
nested JSON, and derived matchers are shared and reject mutation.
A batch must prove that the relevant committed table rows and settings still
match the payload fingerprint before it can reuse an entry. PostgreSQL computes
the fingerprint from every column of every row, so even a raw-SQL body change
with an unchanged updated_at invalidates the entry. Non-PostgreSQL databases
keep the old uncached path.
"""
from __future__ import annotations

import contextvars
import hashlib
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any, Callable

from sqlalchemy import text


__all__ = [
    "acquire", "backend_fingerprint", "capture_telemetry", "clear", "supported",
]

_TABLES = {
    "ids": ("ids_rules",),
    "app": ("app_signatures",),
    "av": ("av_signatures",),
}
_SETTING_KEYS = {
    "ids": ("detection.engines",),
    "app": ("detection.engines", "signature.app_version"),
    "av": ("detection.engines",),
}


@dataclass(frozen=True)
class _Entry:
    fingerprint: str
    payload: Any


_LOCK = threading.RLock()
_ENTRIES: dict[str, _Entry] = {}
_TELEMETRY: contextvars.ContextVar[dict[str, float] | None] = contextvars.ContextVar(
    "ndr_prepared_cache_telemetry", default=None
)


def _new_telemetry() -> dict[str, float]:
    return {
        "fingerprints": 0,
        "fingerprint_ms": 0.0,
        "hits": 0,
        "misses": 0,
        "rebuilds": 0,
    }


def _note(name: str, amount: float = 1.0) -> None:
    telemetry = _TELEMETRY.get()
    if telemetry is not None:
        telemetry[name] = telemetry.get(name, 0.0) + amount


@contextmanager
def capture_telemetry():
    """Collect per-batch counters without any process-global configuration cache."""
    telemetry = _new_telemetry()
    token = _TELEMETRY.set(telemetry)
    try:
        yield telemetry
    finally:
        _TELEMETRY.reset(token)


def clear() -> None:
    """Drop every prepared payload (used when a process loses its DB scope)."""
    with _LOCK:
        _ENTRIES.clear()


def supported(db) -> bool:
    """Only the production PostgreSQL dialect has the content fingerprint."""
    try:
        return db.get_bind().dialect.name == "postgresql"
    except Exception:  # noqa: BLE001 - an odd bind simply opts out of caching
        return False


def _digest_select(component: str, source: str) -> str:
    # PostgreSQL hashes the full composite row text.  The SQL aggregates keep
    # whole-width XOR fingerprints for order independence; no per-row digest is
    # converted to text or accumulated in Python.  hashtextextended is built in
    # (no extension), and count/sum also make duplicate-row changes visible.
    return (
        "SELECT '" + component + "' AS component, count(*)::bigint AS n, "
        "COALESCE(bit_xor(hashtextextended(row_text, 0::bigint)), 0)::text AS x0, "
        "COALESCE(bit_xor(hashtextextended(row_text, 1::bigint)), 0)::text AS x1, "
        "COALESCE(sum(hashtextextended(row_text, 2::bigint)), 0)::text AS s2 "
        "FROM (" + source + ") AS rows(row_text)"
    )


def _xmin_digest_select(component: str, table: str) -> str:
    """Cheap PostgreSQL MVCC token for a whole table.

    Every live row contributes its xmin.  INSERT and UPDATE (including HOT and
    no-op updates) create a tuple with a new xmin; DELETE changes count; TRUNCATE
    and table rewrites (VACUUM FULL/CLUSTER) change relfilenode; DROP/recreate
    changes oid.  If this transaction itself wrote a live rule row, its xmin
    equals the current xid, so the caller falls back to the full row-content
    digest to stay exact across multiple writes in one transaction.
    """
    return (
        "SELECT '" + component + "' AS component, count(*)::bigint AS n, "
        "COALESCE(bit_xor(hashtextextended(xmin::text, 0::bigint)), 0)::text || ':' || "
        "COALESCE(sum(hashtextextended(xmin::text, 2::bigint)), 0)::text || ':' || "
        "COALESCE(md5(string_agg(xmin::text, ',' ORDER BY xmin::text)), '') || ':' || "
        "COALESCE(bool_or(xmin::text = pg_current_xact_id_if_assigned()::text), false)::text || ':' || "
        "COALESCE((SELECT c.relfilenode::text FROM pg_class c WHERE c.oid = '" + table + "'::regclass), '') || ':' || "
        "COALESCE((SELECT c.oid::text FROM pg_class c WHERE c.oid = '" + table + "'::regclass), '') AS x0, "
        "COALESCE(bit_xor(hashtextextended(xmin::text, 1::bigint)), 0)::text AS x1, "
        "COALESCE(sum(hashtextextended(xmin::text, 3::bigint)), 0)::text AS s2 "
        "FROM " + table
    )


def _legacy_components(kind: str) -> list[tuple[str, str]]:
    components: list[tuple[str, str]] = []
    for table in _TABLES[kind]:
        components.append((table, "SELECT t::text AS row_text FROM " + table + " AS t"))
    keys = _SETTING_KEYS[kind]
    quoted = ",".join("'" + key + "'" for key in keys)
    components.append((
        "settings",
        "SELECT s::text AS row_text FROM system_settings AS s WHERE s.key IN (" + quoted + ")",
    ))
    return components


def backend_fingerprint(db, kind: str) -> str | None:
    """Content token for one rule kind; None when this DB cannot use the cache."""
    if kind not in _TABLES:
        raise ValueError("unknown prepared-context kind: %r" % (kind,))
    if not supported(db):
        return None
    started = time.perf_counter()
    _note("fingerprints")
    try:
        legacy = _legacy_components(kind)
        table_components = [(table, _xmin_digest_select(table, table)) for table in _TABLES[kind]]
        # The settings rows stay content-hashed: they are tiny, and restoring a
        # previous value is intentionally a new token (t56 engine-switch test).
        fast_sources = table_components + [
            (legacy[-1][0], _digest_select(legacy[-1][0], legacy[-1][1]))
        ]
        rows = db.execute(
            text(" UNION ALL ".join(src for _name, src in fast_sources))
        ).all()
        if len(rows) != len(fast_sources):
            raise RuntimeError("incomplete prepared-context fingerprint")
        by_component = {row[0]: "|".join(str(v) for v in row[1:]) for row in rows}
        if len(by_component) != len(fast_sources):
            raise RuntimeError("duplicate prepared-context fingerprint component")
        local_write = any(
            by_component[table].split("|")[1].split(":")[3] == "true"
            for table in _TABLES[kind]
        )
        prefix = "prepared-context-v3"
        if local_write:
            # Current transaction changed a rule row more than once, or inserted
            # then updated it: xmin stays the same xid.  Use the exact v2 content
            # digest for this call so the snapshot can never be stale in-tx.
            prefix = "prepared-context-v3-local-content"
            rows = db.execute(
                text(" UNION ALL ".join(_digest_select(name, src) for name, src in legacy))
            ).all()
            if len(rows) != len(legacy):
                raise RuntimeError("incomplete local prepared-context fingerprint")
            by_component = {row[0]: "|".join(str(v) for v in row[1:]) for row in rows}
        parts = [prefix, kind]
        for name, _source in legacy:
            value = by_component.get(name)
            if value is None:
                raise RuntimeError("missing prepared-context fingerprint component: " + name)
            parts.append(name + ":" + value)
        if len(by_component) != len(legacy):
            raise RuntimeError("duplicate prepared-context fingerprint component")
        return hashlib.sha256("\n".join(parts).encode("utf-8")).hexdigest()
    finally:
        _note("fingerprint_ms", (time.perf_counter() - started) * 1000.0)


def acquire(db, kind: str, builder: Callable[[], Any]) -> Any:
    """Return the immutable payload matching this DB state, building on a miss.

    A candidate is published only after the same token is observed again after
    the read. A concurrent commit may make that entry look old to the next
    batch (which then misses and reloads); it can never make a mismatched
    payload look fresh. The builder runs outside the lock and may raise without
    changing the cache. Its result must be deeply immutable.
    """
    before = backend_fingerprint(db, kind)
    if before is None:
        return builder()
    with _LOCK:
        entry = _ENTRIES.get(kind)
        if entry is not None and entry.fingerprint == before:
            _note("hits")
            return entry.payload
    _note("misses")
    payload = builder()
    after = backend_fingerprint(db, kind)
    if after == before:
        with _LOCK:
            # Capacity is one deeply immutable payload for this kind.  The
            # builder must return immutable data (see _load_prepared_kind).
            _ENTRIES[kind] = _Entry(fingerprint=before, payload=payload)
            _note("rebuilds")
    return payload
