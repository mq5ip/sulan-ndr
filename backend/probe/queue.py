"""Persistent local queue for the sulan probe agent (SQLite, stdlib only).

The queue stores pre-serialised record batches (JSON bytes) and optional raw PCAP
payloads. It survives process restarts and is bounded by max_bytes; when the bound
is exceeded the oldest batches are dropped and counted in dropped_count.
"""
from __future__ import annotations

import json
import sqlite3
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Iterable

_SCHEMA = """
CREATE TABLE IF NOT EXISTS batches (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    batch_id TEXT NOT NULL UNIQUE,
    data_type TEXT NOT NULL,
    seq INTEGER NOT NULL,
    payload BLOB NOT NULL,
    record_count INTEGER NOT NULL DEFAULT 0,
    byte_size INTEGER NOT NULL DEFAULT 0,
    created_at REAL NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    next_attempt_at REAL NOT NULL DEFAULT 0,
    is_pcap INTEGER NOT NULL DEFAULT 0,
    meta TEXT NOT NULL DEFAULT '{}',
    UNIQUE(data_type, seq)
);
CREATE INDEX IF NOT EXISTS idx_batches_due ON batches(next_attempt_at, id);
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""

DATA_TYPES = ("flows", "dns", "tls", "files", "alerts", "logs")
PCAP_TYPE = "pcap"


class QueueFullError(RuntimeError):
    """Raised when a single batch is larger than the whole queue capacity."""


class LocalQueue:
    def __init__(self, path: str | Path, *, max_bytes: int = 512 * 1024 * 1024, id_prefix: str = "probe"):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.max_bytes = max(0, int(max_bytes))
        self.id_prefix = id_prefix or "probe"
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.path), timeout=30, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=NORMAL")
        self._conn.executescript(_SCHEMA)
        self._conn.commit()

    # ------------------------------------------------------------------ meta
    def _meta_get(self, key: str, default: Any = None) -> Any:
        row = self._conn.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        if row is None:
            return default
        try:
            return json.loads(row["value"])
        except (TypeError, ValueError):
            return default

    def _meta_set(self, key: str, value: Any) -> None:
        self._conn.execute(
            "INSERT INTO meta(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, json.dumps(value)),
        )

    def _meta_incr(self, key: str, delta: int) -> int:
        value = int(self._meta_get(key, 0) or 0) + int(delta)
        self._meta_set(key, value)
        return value

    # ---------------------------------------------------------------- enqueue
    def _new_batch_id(self, data_type: str, seq: int) -> str:
        prefix = self.id_prefix[:20]
        return f"{prefix}-{data_type}-{seq:06d}-{uuid.uuid4().hex[:8]}"[:64]

    def enqueue(
        self,
        data_type: str,
        payload: bytes,
        record_count: int = 0,
        *,
        is_pcap: bool = False,
        meta: dict[str, Any] | None = None,
        now: float | None = None,
    ) -> dict[str, Any] | None:
        """Append a batch. Returns the queued row or None when dropped."""
        if data_type not in DATA_TYPES and data_type != PCAP_TYPE:
            raise ValueError(f"unsupported data_type: {data_type}")
        if isinstance(payload, str):
            payload = payload.encode("utf-8")
        payload = bytes(payload)
        byte_size = len(payload)
        ts = time.time() if now is None else float(now)
        with self._lock:
            if self.max_bytes and byte_size > self.max_bytes:
                self._meta_incr("dropped_count", 1)
                self._meta_incr("dropped_bytes", byte_size)
                self._conn.commit()
                return None
            # Capacity check: drop oldest batches until the new one fits.
            total = self._conn.execute("SELECT COALESCE(SUM(byte_size), 0) AS s FROM batches").fetchone()["s"]
            if self.max_bytes and total + byte_size > self.max_bytes:
                overflow = total + byte_size - self.max_bytes
                freed = 0
                rows = self._conn.execute(
                    "SELECT id, byte_size FROM batches ORDER BY id ASC"
                ).fetchall()
                dropped = 0
                for row in rows:
                    if freed >= overflow:
                        break
                    self._conn.execute("DELETE FROM batches WHERE id=?", (row["id"],))
                    freed += int(row["byte_size"] or 0)
                    dropped += 1
                if dropped:
                    self._meta_incr("dropped_count", dropped)
                    self._meta_incr("dropped_bytes", freed)
            seq_key = f"seq:{data_type}"
            seq = int(self._meta_get(seq_key, 0) or 0) + 1
            self._meta_set(seq_key, seq)
            batch_id = self._new_batch_id(data_type, seq)
            cur = self._conn.execute(
                "INSERT INTO batches(batch_id, data_type, seq, payload, record_count, byte_size, created_at, meta, is_pcap)"
                " VALUES(?,?,?,?,?,?,?,?,?)",
                (
                    batch_id, data_type, seq, sqlite3.Binary(payload), int(record_count), byte_size,
                    ts, json.dumps(meta or {}, ensure_ascii=False), 1 if is_pcap else 0,
                ),
            )
            self._conn.commit()
            row = self._conn.execute("SELECT * FROM batches WHERE id=?", (cur.lastrowid,)).fetchone()
            return self._row(row) if row else None

    @staticmethod
    def _row(row: sqlite3.Row) -> dict[str, Any]:
        meta = {}
        try:
            meta = json.loads(row["meta"] or "{}")
        except (TypeError, ValueError):
            meta = {}
        return {
            "id": row["id"],
            "batch_id": row["batch_id"],
            "data_type": row["data_type"],
            "seq": row["seq"],
            "payload": bytes(row["payload"]),
            "record_count": row["record_count"],
            "byte_size": row["byte_size"],
            "created_at": row["created_at"],
            "attempts": row["attempts"],
            "next_attempt_at": row["next_attempt_at"],
            "is_pcap": bool(row["is_pcap"]),
            "meta": meta,
        }

    # ------------------------------------------------------------------ query
    def due(self, *, now: float | None = None, limit: int = 50, data_types: Iterable[str] | None = None) -> list[dict[str, Any]]:
        ts = time.time() if now is None else float(now)
        with self._lock:
            sql = "SELECT * FROM batches WHERE next_attempt_at <= ?"
            params: list[Any] = [ts]
            if data_types is not None:
                types = [t for t in data_types]
                if not types:
                    return []
                sql += " AND data_type IN (" + ",".join("?" for _ in types) + ")"
                params.extend(types)
            sql += " ORDER BY id ASC LIMIT ?"
            params.append(int(limit))
            rows = self._conn.execute(sql, params).fetchall()
            return [self._row(r) for r in rows]

    def next_ready_at(self) -> float | None:
        with self._lock:
            row = self._conn.execute("SELECT MIN(next_attempt_at) AS m FROM batches").fetchone()
            return row["m"] if row and row["m"] is not None else None

    def get(self, row_id: int) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM batches WHERE id=?", (int(row_id),)).fetchone()
            return self._row(row) if row else None

    def count(self) -> int:
        with self._lock:
            return int(self._conn.execute("SELECT COUNT(*) AS c FROM batches").fetchone()["c"])

    # ---------------------------------------------------------------- outcome
    def drop(self, row_id: int) -> bool:
        """Remove a batch without counting it as sent (records dropped metrics)."""
        with self._lock:
            row = self._conn.execute("SELECT byte_size FROM batches WHERE id=?", (int(row_id),)).fetchone()
            if row is None:
                return False
            self._conn.execute("DELETE FROM batches WHERE id=?", (int(row_id),))
            self._meta_incr("dropped_count", 1)
            self._meta_incr("dropped_bytes", int(row["byte_size"] or 0))
            self._conn.commit()
            return True

    def mark_sent(self, row_id: int) -> None:
        with self._lock:
            cur = self._conn.execute("DELETE FROM batches WHERE id=?", (int(row_id),))
            if cur.rowcount:
                self._meta_incr("sent_count", 1)
            self._conn.commit()

    def mark_failure(
        self,
        row_id: int,
        *,
        now: float | None = None,
        base_seconds: float = 1.0,
        max_seconds: float = 60.0,
        jitter: bool = True,
    ) -> float:
        """Schedule a retry with capped exponential backoff; returns next_attempt_at."""
        import random

        ts = time.time() if now is None else float(now)
        with self._lock:
            row = self._conn.execute("SELECT attempts FROM batches WHERE id=?", (int(row_id),)).fetchone()
            if row is None:
                return ts
            attempts = int(row["attempts"] or 0) + 1
            delay = min(float(max_seconds), float(base_seconds) * (2 ** min(attempts - 1, 16)))
            if jitter:
                delay *= random.uniform(0.75, 1.25)
            nxt = ts + max(0.0, delay)
            self._conn.execute(
                "UPDATE batches SET attempts=?, next_attempt_at=? WHERE id=?",
                (attempts, nxt, int(row_id)),
            )
            self._conn.commit()
            return nxt

    def mark_all_failed_retryable(self, *, now: float | None = None) -> None:
        with self._lock:
            self._conn.execute("UPDATE batches SET next_attempt_at=0 WHERE attempts=0 AND next_attempt_at>0", ())
            self._conn.commit()

    def purge(self) -> int:
        with self._lock:
            cur = self._conn.execute("DELETE FROM batches")
            self._conn.commit()
            return cur.rowcount

    # ------------------------------------------------------------------ stats
    def stats(self) -> dict[str, Any]:
        with self._lock:
            row = self._conn.execute(
                "SELECT COUNT(*) AS c, COALESCE(SUM(byte_size),0) AS b FROM batches"
            ).fetchone()
            by_type_rows = self._conn.execute(
                "SELECT data_type, COUNT(*) AS c, COALESCE(SUM(byte_size),0) AS b, COUNT(*) AS n FROM batches GROUP BY data_type"
            ).fetchall()
            oldest = self._conn.execute("SELECT MIN(created_at) AS m FROM batches").fetchone()["m"]
            return {
                "backlog_count": int(row["c"]),
                "backlog_bytes": int(row["b"]),
                "dropped_count": int(self._meta_get("dropped_count", 0) or 0),
                "dropped_bytes": int(self._meta_get("dropped_bytes", 0) or 0),
                "sent_count": int(self._meta_get("sent_count", 0) or 0),
                "oldest_created_at": oldest,
                "by_type": {
                    r["data_type"]: {"count": int(r["c"]), "bytes": int(r["b"])} for r in by_type_rows
                },
            }

    def set_max_bytes(self, max_bytes: int) -> None:
        with self._lock:
            self.max_bytes = max(0, int(max_bytes))

    def close(self) -> None:
        with self._lock:
            try:
                self._conn.commit()
            except sqlite3.Error:
                pass
            self._conn.close()
