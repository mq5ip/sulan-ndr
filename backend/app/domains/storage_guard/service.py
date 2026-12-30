"""Storage protection: disk watermark auto-cleanup, full retention and manual purge.

Design goals
------------
1. *Never silently run out of disk again.* ``enforce_disk_guard`` runs every
   30 seconds (``storage.disk_guard`` job).  When the data filesystem crosses
   ``retention.disk_emergency_percent`` (default 90%) it reclaims space until
   usage drops below ``retention.disk_target_percent`` (default 80%):
     a) unreferenced PCAP files older than the newest few minutes;
     b) age-based retention (scaled down when critically full > emergency);
     c) as a last resort, oldest unreferenced PCAP rows regardless of age.
   Referenced evidence (Alert.pcap_file_id / attack chain nodes /
   related_alert_id / related_incident_id, Alert.file_id) is always kept
   unless the owning *row* age rule explicitly expires it.
2. Works on **both** plain PostgreSQL and TimescaleDB.  Age-based flow/log
   retention first drops whole TimescaleDB chunks (no row-by-row delete on
   compressed chunks), then deletes the remaining boundary rows via bounded
   primary-key batches (``id IN (SELECT id ... LIMIT n)``) so each transaction
   stays short.
3. Provides an admin manual purge (preview + confirmed execute) and a storage
   overview for the system settings UI.
"""
from __future__ import annotations

import logging
import shutil
import time
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable

from sqlalchemy import delete, func, select, text, update
from sqlalchemy.orm import Session

from app.core import get_setting, scheduler, session_scope, settings, utcnow
from app.models.alert import Alert
from app.models.auth import AuditLog
from app.models.incident import AttackChainNode
from app.models.log import LogEntry
from app.models.traffic import DnsRecord, Flow, PcapFile, RecoveredFile, TlsSession

logger = logging.getLogger("ndr.storage_guard")

_PCAP_SAFETY_GRACE_SECONDS = 600  # never auto-delete files written in the last 10 min
_FLOW_BATCH = 50000
_LOG_BATCH = 50000
_ALERT_BATCH = 5000
_AUDIT_BATCH = 5000
_FILE_SCAN_BATCH = 5000
_PCAP_SCAN_BATCH = 5000
_PCAP_LAST_RESORT = 5000
_EMERGENCY_PCAP_BATCH = 2000
_CRITICAL_PERCENT = 95.0
_DISK_GUARD_JOB = "storage.disk_guard"
_DISK_GUARD_INTERVAL = 30.0
_MAX_ROUNDS = 8

_PURGE_TYPES = ("flows", "dns", "tls", "logs", "alerts", "audit", "pcap", "files")

# TimescaleDB hypertables and their partition column; used for whole-chunk drops.
_TSDB_TABLES = (
    ("flows", "start_time"),
    ("dns_records", "query_time"),
    ("tls_sessions", "created_at"),
    ("log_entries", "event_time"),
)


# ---------------------------------------------------------------------------
# Disk probing
# ---------------------------------------------------------------------------
def data_disk_usage() -> dict[str, Any] | None:
    """Return {total, used, free, percent, path} for the data filesystem."""
    candidates: list[Path] = []
    data = Path(settings.data_dir).expanduser()
    probe = data
    while probe != probe.parent and not probe.exists():
        probe = probe.parent
    if probe.exists():
        candidates.append(probe)
    try:
        install_home = Path(getattr(settings, "install_home", "/opt/sulan-ndr")).expanduser()
        if install_home.exists():
            candidates.append(install_home)
    except Exception:  # pragma: no cover - defensive
        pass
    candidates.append(Path("/"))
    seen: set[str] = set()
    for path in candidates:
        key = str(path)
        if key in seen:
            continue
        seen.add(key)
        try:
            usage = shutil.disk_usage(str(path))
        except OSError:
            continue
        total = int(usage.total)
        if total <= 0:
            continue
        used = int(usage.used)
        return {
            "total": total,
            "used": used,
            "free": int(usage.free),
            "percent": round(used / total * 100.0, 2),
            "path": key,
        }
    return None


def _setting_int(db: Session, key: str, default: int) -> int:
    try:
        value = get_setting(db, key, default)
        return int(value) if value is not None else int(default)
    except Exception:
        return int(default)


def _pcap_refs(db: Session) -> tuple[set[int], set[str]]:
    # Real hosts can accumulate close to a million alerts that still carry a
    # historical pcap_file_id after the PCAP rows were already reclaimed.  When
    # there are no PCAP rows left (or none older than the caller's cutoff
    # window matters) pulling every Alert.pcap_file_id would scan the whole
    # alerts table every 30s disk-guard tick for a result nothing can match.
    # Callers only need refs to filter PcapFile rows, so an empty PCAP table
    # short-circuits to empty sets.
    has_pcap_rows = db.scalar(select(PcapFile.id).limit(1))
    if has_pcap_rows is None:
        return set(), set()
    ref_alerts = set(db.scalars(select(Alert.pcap_file_id).where(Alert.pcap_file_id.is_not(None))).all())
    ref_nodes = set(
        db.scalars(
            select(AttackChainNode.ref_id).where(
                AttackChainNode.ref_type == "pcap", AttackChainNode.ref_id.is_not(None)
            )
        ).all()
    )
    return ref_alerts, ref_nodes


def _file_refs(db: Session) -> set[int]:
    return set(db.scalars(select(Alert.file_id).where(Alert.file_id.is_not(None))).all())


# ---------------------------------------------------------------------------
# Storage overview
# ---------------------------------------------------------------------------
_DIR_SIZE_CACHE: dict[str, tuple[float, int]] = {}
_DIR_SIZE_TTL_SECONDS = 120.0
_DIR_SIZE_LOCK = threading.Lock()


def _invalidate_dir_size_cache() -> None:
    with _DIR_SIZE_LOCK:
        _DIR_SIZE_CACHE.clear()


def _dir_size(path: Path, limit: int = 200000, *, ttl: float | None = None) -> int:
    """Walk a directory tree for byte size with a short-lived cache.

    The live host holds 100k+ PCAP files under a single data dir; walking it on
    every overview request (and every 30s UI poll) took ~12s and blocked the
    request thread.  A 120s cache keeps the overview snappy while still letting
    operators see recent growth after the next refresh.
    """
    key = str(path)
    now = time.monotonic()
    ttl = _DIR_SIZE_TTL_SECONDS if ttl is None else ttl
    with _DIR_SIZE_LOCK:
        cached = _DIR_SIZE_CACHE.get(key)
        if cached is not None and ttl > 0 and cached[0] > now:
            return cached[1]
    total = 0
    count = 0
    try:
        for entry in path.rglob("*"):
            if entry.is_file():
                try:
                    total += entry.stat().st_size
                except OSError:
                    pass
                count += 1
                if count >= limit:
                    break
    except OSError:
        pass
    with _DIR_SIZE_LOCK:
        _DIR_SIZE_CACHE[key] = (now + max(ttl, 0.0), total)
    return total


# Approximate row estimates for the overview only.  count(*) on 10M+ row
# hypertables / tables takes seconds; pg_class.reltuples (updated by
# autovacuum/ANALYZE) is instant.  Small tables and other dialects keep exact
# counts, and exact mode can be requested with exact=True.
_ESTIMATE_COUNT_MODELS = {
    "flows": Flow,
    "dns": DnsRecord,
    "tls": TlsSession,
    "logs": LogEntry,
    "alerts": Alert,
    "audit": AuditLog,
    "pcap": PcapFile,
    "files": RecoveredFile,
}


def _pg_estimated_counts(db: Session, names: list[str], min_estimate: int = 20000) -> dict[str, int] | None:
    try:
        bind = db.get_bind()
        if bind is None or bind.dialect.name != "postgresql":
            return None
        has_tsdb_approx = False
        try:
            has_tsdb_approx = bool(
                db.scalar(text("SELECT 1 FROM pg_proc WHERE proname = 'approximate_row_count' LIMIT 1"))
            )
        except Exception:
            has_tsdb_approx = False
        out: dict[str, int] = {}
        for name in names:
            model = _ESTIMATE_COUNT_MODELS[name]
            table = model.__tablename__
            est = db.scalar(
                text("SELECT reltuples::bigint FROM pg_class WHERE oid = CAST(:rel AS regclass)"),
                {"rel": table},
            )
            est_i = int(est) if est is not None else -1
            if est_i < 1 and has_tsdb_approx:
                # TimescaleDB hypertable parents (e.g. flows) never get
                # autovacuum stats, so reltuples stays -1 and the old code fell
                # back to an exact count(*) over tens of millions of rows
                # (blocking /storage/overview for minutes on the real host).
                # approximate_row_count() sums chunk stats in milliseconds.
                try:
                    approx = db.scalar(
                        text("SELECT approximate_row_count(CAST(:rel AS regclass))"), {"rel": table}
                    )
                    if approx is not None:
                        est_i = int(approx)
                except Exception:
                    pass
            if est_i < min_estimate:
                out[name] = int(db.scalar(select(func.count()).select_from(model)) or 0)
            else:
                out[name] = est_i
        return out
    except Exception:
        return None


def _row_counts(db: Session, *, exact: bool = False) -> dict[str, int]:
    counts: dict[str, int] = {}
    names = list(_ESTIMATE_COUNT_MODELS.keys())
    if not exact:
        estimated = _pg_estimated_counts(db, names)
        if estimated is not None:
            return estimated
    for name in names:
        model = _ESTIMATE_COUNT_MODELS[name]
        try:
            counts[name] = int(db.scalar(select(func.count()).select_from(model)) or 0)
        except Exception:
            counts[name] = 0
    return counts


def _db_size(db: Session) -> int | None:
    try:
        bind = db.get_bind()
        if bind is not None and bind.dialect.name == "postgresql":
            return int(db.scalar(select(func.pg_database_size(func.current_database()))) or 0) or None
    except Exception:
        pass
    return None


_PCAP_SIZE_WARM_LOCK = threading.Lock()
_PCAP_SIZE_WARM_INFLIGHT = {"running": False}


def _pcap_size_paths() -> list[Path]:
    from app.domains.capture import storage as capture_storage

    try:
        base = capture_storage.data_dir()
    except Exception:
        return []
    out: list[Path] = []
    for rel in ("pcap", "files"):
        path = base / rel
        if path.exists():
            out.append(path)
    return out


def _cached_dir_size(path: Path) -> int | None:
    with _DIR_SIZE_LOCK:
        cached = _DIR_SIZE_CACHE.get(str(path))
        if cached is not None and cached[0] > time.monotonic():
            return cached[1]
    return None


def _warm_pcap_dir_sizes(paths: list[Path]) -> None:
    try:
        for path in paths:
            _dir_size(path)
    finally:
        with _PCAP_SIZE_WARM_LOCK:
            _PCAP_SIZE_WARM_INFLIGHT["running"] = False


def _pcap_storage_bytes(fallback_bytes: int | None = None) -> int:
    """Return on-disk pcap/files bytes without blocking the overview request.

    A full rglob on 100k+ PCAP files took ~12s on the live host.  When cached
    sizes are warm we return them; otherwise we return the DB-recorded sum (or
    last cached values) immediately and warm the directory cache in a daemon
    thread for the next refresh.
    """
    paths = _pcap_size_paths()
    if not paths:
        return int(fallback_bytes or 0)
    total = 0
    missing = False
    for path in paths:
        cached = _cached_dir_size(path)
        if cached is None:
            missing = True
        else:
            total += cached
    if not missing:
        return total
    with _PCAP_SIZE_WARM_LOCK:
        if not _PCAP_SIZE_WARM_INFLIGHT["running"]:
            _PCAP_SIZE_WARM_INFLIGHT["running"] = True
            threading.Thread(
                target=_warm_pcap_dir_sizes, args=(paths,), name="ndr-storage-size-warm", daemon=True
            ).start()
    return total if total else int(fallback_bytes or 0)


def _job_state() -> dict[str, Any] | None:
    try:
        job = scheduler.get_job(_DISK_GUARD_JOB)
    except Exception:
        return None
    if job is None:
        return None
    return {
        "name": job.name,
        "interval_seconds": job.interval_seconds,
        "last_run_at": job.last_run_at.isoformat() if hasattr(job.last_run_at, "isoformat") else None,
        "last_status": job.last_status,
        "last_error": job.last_error,
        "run_count": job.run_count,
    }


def storage_overview(db: Session, *, exact: bool = False) -> dict[str, Any]:
    """Aggregate disk / row / retention view for the UI and tests.

    Uses cheap catalog estimates for 10M+ row tables and a short-lived
    directory-size cache so the endpoint stays responsive on production hosts.
    """
    try:
        total_pcap_bytes = int(db.scalar(select(func.coalesce(func.sum(PcapFile.size_bytes), 0))) or 0)
    except Exception:
        total_pcap_bytes = 0
    retention = {
        "flow_days": _setting_int(db, "retention.flow_days", 30),
        "pcap_days": _setting_int(db, "retention.pcap_days", 7),
        "pcap_max_mb": _setting_int(db, "retention.pcap_max_mb", 20480),
        "pcap_disk_max_percent": _setting_int(db, "retention.pcap_disk_max_percent", 85),
        "log_days": _setting_int(db, "retention.log_days", 30),
        "alert_days": _setting_int(db, "retention.alert_days", 180),
        "file_days": _setting_int(db, "retention.file_days", 30),
        "audit_days": _setting_int(db, "retention.audit_days", 180),
        "dns_days": _setting_int(db, "retention.dns_days", 30),
        "tls_days": _setting_int(db, "retention.tls_days", 30),
        "disk_emergency_percent": _setting_int(db, "retention.disk_emergency_percent", 90),
        "disk_target_percent": _setting_int(db, "retention.disk_target_percent", 80),
        "disk_guard_enabled": bool(get_setting(db, "retention.disk_guard_enabled", True)),
    }
    return {
        "generated_at": utcnow().isoformat().replace("+00:00", "Z"),
        "disk": data_disk_usage(),
        "db_size_bytes": _db_size(db),
        "pcap_storage_bytes": _pcap_storage_bytes(total_pcap_bytes),
        "pcap_recorded_bytes": total_pcap_bytes,
        "counts": _row_counts(db, exact=exact),
        "retention": retention,
        "job": _job_state(),
    }


# ---------------------------------------------------------------------------
# Core cleanup primitives
# ---------------------------------------------------------------------------
def _as_naive(dt: datetime) -> datetime:
    """LogEntry.event_time is TIMESTAMP WITHOUT TIME ZONE (naive UTC)."""
    if dt.tzinfo is not None:
        return dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt


def _drop_old_timescale_chunks(db: Session, table: str, cutoff: datetime) -> int:
    """Drop TimescaleDB chunks entirely older than cutoff (plain PG: no-op)."""
    try:
        bind = db.get_bind()
        if bind is None or bind.dialect.name != "postgresql":
            return 0
        installed = db.scalar(
            text("SELECT 1 FROM pg_extension WHERE extname = 'timescaledb'")
        )
        if not installed:
            return 0
        is_hyper = db.scalar(
            text(
                "SELECT 1 FROM timescaledb_information.hypertables "
                "WHERE hypertable_name = :t AND hypertable_schema = current_schema()"
            ),
            {"t": table},
        )
        if not is_hyper:
            return 0
        dropped = db.execute(
            text(
                "SELECT drop_chunks(CAST(:relation AS regclass), "
                "older_than => CAST(:cutoff AS timestamptz))"
            ),
            {"relation": table, "cutoff": cutoff},
        ).scalar()
        # drop_chunks returns setof text; scalar may be None when no chunk matched
        return 1 if dropped else 0
    except Exception:
        logger.debug("drop_chunks skipped for %s", table, exc_info=True)
        return 0


def _delete_flows_before(db: Session, cutoff: datetime) -> int:
    """Delete flows with start_time < cutoff; clears flow_id on child rows.

    On TimescaleDB whole chunks older than cutoff are dropped first so we never
    run row-level DELETE against large compressed chunks.
    """
    deleted = 0
    chunks = _drop_old_timescale_chunks(db, "flows", cutoff)
    db.commit()
    # drop_chunks reports the dropped chunk count (not row count).  Count the
    # chunks as at least that many reclaimed units so the caller continues
    # with the boundary chunk's row-level delete and the disk-guard loop
    # sees progress.
    deleted += chunks
    while True:
        ids = list(
            db.scalars(
                select(Flow.id).where(Flow.start_time < cutoff).order_by(Flow.start_time.asc()).limit(_FLOW_BATCH)
            ).all()
        )
        if not ids:
            break
        db.execute(update(DnsRecord).where(DnsRecord.flow_id.in_(ids)).values(flow_id=None))
        db.execute(update(TlsSession).where(TlsSession.flow_id.in_(ids)).values(flow_id=None))
        db.execute(update(RecoveredFile).where(RecoveredFile.flow_id.in_(ids)).values(flow_id=None))
        result = db.execute(delete(Flow).where(Flow.id.in_(ids)))
        n = int(result.rowcount or 0)
        deleted += n
        db.commit()
        if n < _FLOW_BATCH:
            break
    return deleted


def _delete_dns_before(db: Session, cutoff: datetime) -> int:
    deleted = 0
    _drop_old_timescale_chunks(db, "dns_records", cutoff)
    db.commit()
    while True:
        ids = list(
            db.scalars(
                select(DnsRecord.id).where(DnsRecord.query_time < cutoff)
                .order_by(DnsRecord.query_time.asc()).limit(_FLOW_BATCH)
            ).all()
        )
        if not ids:
            break
        n = int(db.execute(delete(DnsRecord).where(DnsRecord.id.in_(ids))).rowcount or 0)
        deleted += n
        db.commit()
        if n < _FLOW_BATCH:
            break
    return deleted


def _delete_tls_before(db: Session, cutoff: datetime) -> int:
    deleted = 0
    _drop_old_timescale_chunks(db, "tls_sessions", cutoff)
    db.commit()
    while True:
        ids = list(
            db.scalars(
                select(TlsSession.id).where(TlsSession.created_at < cutoff)
                .order_by(TlsSession.created_at.asc()).limit(_FLOW_BATCH)
            ).all()
        )
        if not ids:
            break
        n = int(db.execute(delete(TlsSession).where(TlsSession.id.in_(ids))).rowcount or 0)
        deleted += n
        db.commit()
        if n < _FLOW_BATCH:
            break
    return deleted


def _delete_logs_before(db: Session, cutoff: datetime) -> int:
    deleted = 0
    cutoff_naive = _as_naive(cutoff)
    _drop_old_timescale_chunks(db, "log_entries", cutoff_naive)
    db.commit()
    while True:
        ids = list(
            db.scalars(
                select(LogEntry.id).where(LogEntry.event_time < cutoff_naive)
                .order_by(LogEntry.event_time.asc()).limit(_LOG_BATCH)
            ).all()
        )
        if not ids:
            break
        n = int(db.execute(delete(LogEntry).where(LogEntry.id.in_(ids))).rowcount or 0)
        deleted += n
        db.commit()
        if n < _LOG_BATCH:
            break
    return deleted


def _delete_alerts_before(db: Session, cutoff: datetime) -> int:
    deleted = 0
    while True:
        ids = list(
            db.scalars(
                select(Alert.id).where(Alert.created_at < cutoff).order_by(Alert.created_at.asc()).limit(_ALERT_BATCH)
            ).all()
        )
        if not ids:
            break
        n = int(db.execute(delete(Alert).where(Alert.id.in_(ids))).rowcount or 0)
        deleted += n
        db.commit()
        if n < _ALERT_BATCH:
            break
    return deleted


def _delete_audit_before(db: Session, cutoff: datetime) -> int:
    deleted = 0
    while True:
        ids = list(
            db.scalars(
                select(AuditLog.id).where(AuditLog.created_at < cutoff)
                .order_by(AuditLog.created_at.asc()).limit(_AUDIT_BATCH)
            ).all()
        )
        if not ids:
            break
        n = int(db.execute(delete(AuditLog).where(AuditLog.id.in_(ids))).rowcount or 0)
        deleted += n
        db.commit()
        if n < _AUDIT_BATCH:
            break
    return deleted


def _delete_paths(paths: Iterable[str]) -> None:
    from app.domains.capture import storage as capture_storage

    for path in paths:
        try:
            capture_storage.delete_stored_file(path)
        except Exception:
            logger.warning("storage guard could not delete stored file %s", path, exc_info=True)


def _delete_old_files(db: Session, cutoff: datetime) -> int:
    """Delete expired recovered files that no alert references."""
    ref_files = _file_refs(db)
    deleted = 0
    stale_paths: list[str] = []
    last_id = 0
    while True:
        rows = db.execute(
            select(
                RecoveredFile.id, RecoveredFile.storage_path, RecoveredFile.size_bytes, RecoveredFile.created_at
            )
            .where(RecoveredFile.created_at < cutoff, RecoveredFile.id > last_id)
            .order_by(RecoveredFile.id.asc())
            .limit(_FILE_SCAN_BATCH)
        ).all()
        if not rows:
            break
        last_id = int(rows[-1][0])
        candidates = [int(r[0]) for r in rows if int(r[0]) not in ref_files]
        if candidates:
            paths = list({str(r[1]) for r in rows if r[1] and int(r[0]) in set(candidates)})
            db.execute(delete(RecoveredFile).where(RecoveredFile.id.in_(candidates)))
            db.commit()
            remaining = set()
            if paths:
                remaining = set(
                    db.scalars(select(RecoveredFile.storage_path).where(RecoveredFile.storage_path.in_(paths))).all()
                )
            stale_paths.extend(p for p in paths if p not in remaining)
            deleted += len(candidates)
        if len(rows) < _FILE_SCAN_BATCH:
            break
    _delete_paths(stale_paths)
    return deleted


def _delete_old_pcaps(db: Session, cutoff: datetime) -> int:
    """Delete unreferenced PCAP rows older than cutoff and their files."""
    ref_alerts, ref_nodes = _pcap_refs(db)
    deleted = 0
    stale_paths: list[str] = []
    last_id = 0
    while True:
        rows = db.execute(
            select(
                PcapFile.id, PcapFile.storage_path, PcapFile.size_bytes, PcapFile.created_at,
                PcapFile.related_alert_id, PcapFile.related_incident_id,
            )
            .where(
                PcapFile.created_at < cutoff,
                PcapFile.related_alert_id.is_(None),
                PcapFile.related_incident_id.is_(None),
                PcapFile.id > last_id,
            )
            .order_by(PcapFile.id.asc())
            .limit(_PCAP_SCAN_BATCH)
        ).all()
        if not rows:
            break
        last_id = int(rows[-1][0])
        candidates = [
            int(r[0]) for r in rows
            if int(r[0]) not in ref_alerts and str(r[0]) not in ref_nodes
        ]
        if candidates:
            cand_set = set(candidates)
            paths = list({str(r[1]) for r in rows if r[1] and int(r[0]) in cand_set})
            db.execute(delete(PcapFile).where(PcapFile.id.in_(candidates)))
            db.commit()
            remaining = set()
            if paths:
                remaining = set(
                    db.scalars(select(PcapFile.storage_path).where(PcapFile.storage_path.in_(paths))).all()
                )
            stale_paths.extend(p for p in paths if p not in remaining)
            deleted += len(candidates)
        if len(rows) < _PCAP_SCAN_BATCH:
            break
    _delete_paths(stale_paths)
    return deleted


def _delete_orphan_pcaps(db: Session, *, older_than_seconds: int) -> tuple[int, int]:
    """Delete PCAP files on disk with no DB row (stranded artifacts)."""
    from app.domains.capture import storage as capture_storage

    try:
        data_root = capture_storage.data_dir()
        base = data_root / "pcap"
    except Exception:
        return 0, 0
    if not base.exists():
        return 0, 0
    known = set(db.scalars(select(PcapFile.storage_path)).all())
    cutoff = time.time() - max(0, older_than_seconds)
    removed = 0
    freed = 0
    for entry in base.rglob("*"):
        if not entry.is_file():
            continue
        try:
            rel = entry.relative_to(data_root).as_posix()
        except Exception:
            continue
        if rel in known:
            continue
        try:
            st = entry.stat()
        except OSError:
            continue
        if st.st_mtime > cutoff or st.st_size == 0:
            continue
        try:
            entry.unlink()
            removed += 1
            freed += int(st.st_size)
        except OSError:
            continue
    if removed:
        logger.warning("storage guard removed %d orphan pcap files (~%d bytes)", removed, freed)
    return removed, freed


def _delete_expired_db_rows(
    db: Session,
    *,
    flow_days: int,
    log_days: int,
    alert_days: int,
    audit_days: int,
    pcap_days: int,
    file_days: int,
    dns_days: int = 0,
    tls_days: int = 0,
    now: datetime,
    removals: dict[str, int],
) -> int:
    """Delete rows exceeding age-based retention; returns rows removed."""
    removed = 0
    if flow_days > 0:
        n = _delete_flows_before(db, now - timedelta(days=flow_days))
        removals["flows"] = removals.get("flows", 0) + n
        removed += n
    if dns_days > 0:
        n = _delete_dns_before(db, now - timedelta(days=dns_days))
        removals["dns"] = removals.get("dns", 0) + n
        removed += n
    if tls_days > 0:
        n = _delete_tls_before(db, now - timedelta(days=tls_days))
        removals["tls"] = removals.get("tls", 0) + n
        removed += n
    if log_days > 0:
        n = _delete_logs_before(db, now - timedelta(days=log_days))
        removals["logs"] = removals.get("logs", 0) + n
        removed += n
    if alert_days > 0:
        n = _delete_alerts_before(db, now - timedelta(days=alert_days))
        removals["alerts"] = removals.get("alerts", 0) + n
        removed += n
    if audit_days > 0:
        n = _delete_audit_before(db, now - timedelta(days=audit_days))
        removals["audit"] = removals.get("audit", 0) + n
        removed += n
    if file_days > 0:
        n = _delete_old_files(db, now - timedelta(days=file_days))
        removals["files"] = removals.get("files", 0) + n
        removed += n
    if pcap_days > 0:
        n = _delete_old_pcaps(db, now - timedelta(days=pcap_days))
        removals["pcaps"] = removals.get("pcaps", 0) + n
        removed += n
    return removed


# ---------------------------------------------------------------------------
# Disk guard
# ---------------------------------------------------------------------------
def _effective_retention(db: Session, severity: float) -> dict[str, int]:
    """Scale age limits when the disk is critically full.

    severity 1.0 = at emergency threshold; >1.0 = above it.  Each step halves
    the effective retention days (minimum 1 day) down to at most 3 halvings so
    the guard always has something to reclaim yet keeps recent data.
    """
    base = {
        "flow_days": _setting_int(db, "retention.flow_days", 30),
        "log_days": _setting_int(db, "retention.log_days", 30),
        "alert_days": _setting_int(db, "retention.alert_days", 180),
        "audit_days": _setting_int(db, "retention.audit_days", 180),
        "pcap_days": _setting_int(db, "retention.pcap_days", 7),
        "file_days": _setting_int(db, "retention.file_days", 30),
        "dns_days": _setting_int(db, "retention.dns_days", 30),
        "tls_days": _setting_int(db, "retention.tls_days", 30),
    }
    if severity <= 1.0:
        return base
    steps = min(3, max(1, int(round((severity - 1.0) * 4.0))))
    scaled: dict[str, int] = {}
    for key, days in base.items():
        scaled[key] = 0 if days <= 0 else max(1, days >> steps)
    return scaled


def _emergency_release_pcaps(db: Session, target_percent: float) -> tuple[int, list[str]]:
    """Last-resort release of *referenced* raw PCAP binaries at critical disk usage.

    At ``retention.disk_emergency_percent`` (default 90%) unreferenced PCAP
    files and age-based expired rows are reclaimed first, so evidence stays
    intact.  When that watermark is still exceeded and retention has nothing
    left to free, keeping every historical raw PCAP would fill the filesystem
    (PostgreSQL then fails with ``No space left on device``).  In that state
    we delete the oldest *live-capture* raw PCAP binaries
    (``source == "live"``; uploaded / extracted evidence slices are kept)
    regardless of alert/flow references, clearing Alert.pcap_file_id on the
    small alerts table (dangling Flow.pcap_file_id is tolerated by readers and
    would require an unbounded UPDATE on the huge flows hypertable); alert /
    incident rows, evidence metadata and all other saved evidence are kept.

    Returns (deleted_row_count, paths_to_unlink).  Rows are removed in bounded
    batches so one huge cleanup never holds a long transaction.
    """
    current = data_disk_usage()
    if current is None:
        return 0, []
    target_used = int(current["total"] * target_percent / 100.0)
    need_bytes = max(0, int(current["used"] - target_used))
    if need_bytes <= 0:
        return 0, []
    deleted_total = 0
    paths: list[str] = []
    freed = 0
    while freed < need_bytes:
        rows = db.execute(
            select(PcapFile.id, PcapFile.storage_path, PcapFile.size_bytes)
            .where(PcapFile.source == "live")
            .order_by(PcapFile.created_at.asc(), PcapFile.id.asc())
            .limit(_EMERGENCY_PCAP_BATCH)
        ).all()
        if not rows:
            break
        ids = [int(r[0]) for r in rows]
        batch_paths = [str(r[1]) for r in rows if r[1]]
        # Only files that still exist actually free disk space.  Rows left by
        # earlier manual deletions (missing files) are removed for free and
        # must not count toward the target, or cleanup would stop early while
        # the disk is still full.
        try:
            from app.domains.capture import storage as capture_storage

            data_root = capture_storage.data_dir()
        except Exception:  # pragma: no cover - defensive
            data_root = None
        for r in rows:
            path = r[1]
            size = max(int(r[2] or 0), 0)
            if data_root is not None and path:
                try:
                    if (data_root / str(path)).is_file():
                        freed += size
                except OSError:
                    pass
            else:
                freed += size
        # Delete the PcapFile rows and their files first.  Do NOT UPDATE the
        # huge flows hypertable here: ``UPDATE flows ... WHERE pcap_file_id IN``
        # has no supporting index and scans/decompresses every flow chunk (on
        # the real host that took minutes and blocked emergency cleanup while
        # the disk was at 96%).  Readers already treat a dangling
        # pcap_file_id as "PCAP_UNAVAILABLE" (Flow rows and alerts degrade
        # gracefully), and alert.pcap_file_id is cleared cheaply via the
        # alerts table (small).
        db.execute(update(Alert).where(Alert.pcap_file_id.in_(ids)).values(pcap_file_id=None))
        db.execute(delete(PcapFile).where(PcapFile.id.in_(ids)))
        db.commit()
        deleted_total += len(ids)
        paths.extend(batch_paths)
        if deleted_total >= 500000:  # hard safety bound per call
            break
    return deleted_total, list(dict.fromkeys(paths))


def _pcap_last_resort(db: Session, target_percent: float, emergency_percent: int) -> tuple[int, list[str]]:
    """Delete oldest unreferenced PCAP rows until usage should reach target."""
    current = data_disk_usage()
    if current is None:
        return 0, []
    target_used = int(current["total"] * target_percent / 100.0)
    need_bytes = max(0, int(current["used"] - target_used))
    if need_bytes <= 0:
        return 0, []
    ref_alerts, ref_nodes = _pcap_refs(db)
    rows = db.execute(
        select(PcapFile.id, PcapFile.storage_path, PcapFile.size_bytes)
        .where(PcapFile.related_alert_id.is_(None), PcapFile.related_incident_id.is_(None))
        .order_by(PcapFile.created_at.asc(), PcapFile.id.asc())
        .limit(_PCAP_LAST_RESORT)
    ).all()
    freed = 0
    ids: list[int] = []
    paths: list[str] = []
    for pcap_id, path, size in rows:
        if freed >= need_bytes:
            break
        if int(pcap_id) in ref_alerts or str(pcap_id) in ref_nodes:
            continue
        ids.append(int(pcap_id))
        freed += max(int(size or 0), 0)
        if path:
            paths.append(str(path))
    if not ids:
        return 0, []
    deleted = int(db.execute(delete(PcapFile).where(PcapFile.id.in_(ids))).rowcount or 0)
    db.commit()
    remaining = set(
        db.scalars(select(PcapFile.storage_path).where(PcapFile.storage_path.in_(list(set(paths))))).all()
    )
    return deleted, [p for p in set(paths) if p not in remaining]


def enforce_disk_guard(*, force: bool = False, dry_run: bool = False) -> dict[str, Any]:
    """Reclaim disk space when usage crosses the configured watermarks."""
    removals: dict[str, int] = {
        "flows": 0, "dns": 0, "tls": 0, "logs": 0, "alerts": 0,
        "audit": 0, "files": 0, "pcaps": 0, "orphan_pcaps": 0, "emergency_pcaps": 0,
    }
    result: dict[str, Any] = {
        "triggered": False,
        "forced": bool(force),
        "dry_run": bool(dry_run),
        "usage_before": None,
        "usage_after": None,
        "removed": removals,
        "actions": [],
    }
    usage = data_disk_usage()
    if usage is None:
        result["reason"] = "disk_usage_unavailable"
        return result
    with session_scope() as db:
        enabled = bool(get_setting(db, "retention.disk_guard_enabled", True))
        emergency = _setting_int(db, "retention.disk_emergency_percent", 90)
        target = _setting_int(db, "retention.disk_target_percent", 80)
    if target >= emergency:
        target = max(1, emergency - 5)
    result["usage_before"] = usage
    result["thresholds"] = {"emergency_percent": emergency, "target_percent": target, "enabled": enabled}
    if not enabled and not force:
        result["reason"] = "disabled"
        return result
    if not force and usage["percent"] < float(emergency):
        result["reason"] = "below_threshold"
        return result
    result["triggered"] = True
    if dry_run:
        result["reason"] = "dry_run"
        return result

    for round_no in range(_MAX_ROUNDS):
        current = data_disk_usage()
        result["usage_after"] = current
        if current is None or current["percent"] <= float(target):
            break
        severity = 1.0 + max(0.0, (current["percent"] - float(emergency)) / max(1.0, 100.0 - float(emergency)))
        round_removed = 0
        with session_scope() as db:
            # 1. stranded pcap files (no DB row) — cheapest reclaim first
            n_orphan, _freed = _delete_orphan_pcaps(db, older_than_seconds=_PCAP_SAFETY_GRACE_SECONDS)
            if n_orphan:
                removals["orphan_pcaps"] += n_orphan
                result["actions"].append({"round": round_no + 1, "action": "orphan_pcaps", "count": n_orphan})
                round_removed += n_orphan
            current = data_disk_usage()
            result["usage_after"] = current
            if current is not None and current["percent"] <= float(target):
                break
            # 2. age-based retention, scaled by severity
            eff = _effective_retention(db, severity)
            round_removals: dict[str, int] = {}
            n = _delete_expired_db_rows(
                db,
                flow_days=eff["flow_days"],
                log_days=eff["log_days"],
                alert_days=eff["alert_days"],
                audit_days=eff["audit_days"],
                pcap_days=eff["pcap_days"],
                file_days=eff["file_days"],
                dns_days=eff["dns_days"],
                tls_days=eff["tls_days"],
                now=utcnow(),
                removals=round_removals,
            )
            for k, v in round_removals.items():
                removals[k] = removals.get(k, 0) + v
            round_removed += n
            if n:
                result["actions"].append(
                    {"round": round_no + 1, "action": "retention", "effective_days": eff, "count": n}
                )
        if round_removed:
            continue
        # 3. last resort: oldest unreferenced PCAPs regardless of age
        with session_scope() as db:
            deleted, to_delete = _pcap_last_resort(db, float(target), emergency)
        if deleted:
            removals["pcaps"] += deleted
            result["actions"].append({"round": round_no + 1, "action": "pcap_last_resort", "count": deleted})
            _delete_paths(to_delete)
            continue
        # 4. emergency watermark reached with no safe reclaimable data left:
        #    release oldest *live* raw PCAP binaries even when referenced,
        #    clearing their references, and stop once usage <= target.  Without
        #    this, referenced live PCAPs could fill the disk (PostgreSQL then
        #    fails with ENOSPC) or leave the host stuck above the emergency
        #    watermark with capture paused.
        cur_after = data_disk_usage()
        if cur_after is not None and cur_after.get("percent", 0) >= float(emergency):
            with session_scope() as db:
                released, released_paths = _emergency_release_pcaps(db, float(target))
            if released:
                removals["emergency_pcaps"] += released
                result["actions"].append(
                    {"round": round_no + 1, "action": "emergency_pcap_release", "count": released}
                )
                _delete_paths(released_paths)
                _invalidate_dir_size_cache()
                continue
        result["reason"] = "no_reclaimable_data"
        break
    result["usage_after"] = data_disk_usage()
    if any(removals.values()):
        logger.warning(
            "storage disk guard reclaimed data: %s (before=%s%% after=%s%%)",
            removals,
            (result["usage_before"] or {}).get("percent"),
            (result["usage_after"] or {}).get("percent"),
        )
    return result


# ---------------------------------------------------------------------------
# Full retention sweep (scheduler job)
# ---------------------------------------------------------------------------
def run_full_retention() -> dict[str, int]:
    """Apply every retention.* age rule plus the disk guard."""
    removals: dict[str, int] = {
        "flows": 0, "dns": 0, "tls": 0, "logs": 0, "alerts": 0, "audit": 0, "files": 0, "pcaps": 0,
    }
    with session_scope() as db:
        now = utcnow()
        _delete_expired_db_rows(
            db,
            flow_days=_setting_int(db, "retention.flow_days", 30),
            log_days=_setting_int(db, "retention.log_days", 30),
            alert_days=_setting_int(db, "retention.alert_days", 180),
            audit_days=_setting_int(db, "retention.audit_days", 180),
            pcap_days=_setting_int(db, "retention.pcap_days", 7),
            file_days=_setting_int(db, "retention.file_days", 30),
            dns_days=_setting_int(db, "retention.dns_days", 30),
            tls_days=_setting_int(db, "retention.tls_days", 30),
            now=now,
            removals=removals,
        )
    guard = enforce_disk_guard()
    out = {k: int(removals.get(k, 0)) for k in ("flows", "dns", "tls", "logs", "alerts", "audit", "files", "pcaps")}
    if guard.get("triggered"):
        out["disk_guard_triggered"] = 1
    return out


def retention_job() -> None:
    try:
        summary = run_full_retention()
        if any(summary.values()):
            logger.info("full retention sweep removed %s", summary)
    except Exception:
        logger.exception("full retention sweep failed")


def disk_guard_job() -> None:
    try:
        result = enforce_disk_guard()
        if result.get("triggered"):
            logger.warning(
                "disk guard triggered: removed=%s before=%s%% after=%s%%",
                result.get("removed"),
                (result.get("usage_before") or {}).get("percent"),
                (result.get("usage_after") or {}).get("percent"),
            )
    except Exception:
        logger.exception("disk guard job failed")


# ---------------------------------------------------------------------------
# Manual purge
# ---------------------------------------------------------------------------
def purge_preview(db: Session, *, targets: Iterable[str], older_than_days: int) -> dict[str, Any]:
    """Count what a manual purge would remove (no writes)."""
    targets = [t for t in targets if t in _PURGE_TYPES]
    days = max(1, int(older_than_days))
    cutoff = utcnow() - timedelta(days=days)
    counts: dict[str, int] = {}
    est_bytes = 0
    if "flows" in targets:
        counts["flows"] = int(db.scalar(select(func.count()).select_from(Flow).where(Flow.start_time < cutoff)) or 0)
    if "dns" in targets:
        counts["dns"] = int(db.scalar(select(func.count()).select_from(DnsRecord).where(DnsRecord.query_time < cutoff)) or 0)
    if "tls" in targets:
        counts["tls"] = int(db.scalar(select(func.count()).select_from(TlsSession).where(TlsSession.created_at < cutoff)) or 0)
    if "logs" in targets:
        counts["logs"] = int(
            db.scalar(select(func.count()).select_from(LogEntry).where(LogEntry.event_time < _as_naive(cutoff))) or 0
        )
    if "alerts" in targets:
        counts["alerts"] = int(db.scalar(select(func.count()).select_from(Alert).where(Alert.created_at < cutoff)) or 0)
    if "audit" in targets:
        counts["audit"] = int(db.scalar(select(func.count()).select_from(AuditLog).where(AuditLog.created_at < cutoff)) or 0)
    if "files" in targets:
        counts["files"] = int(
            db.scalar(select(func.count()).select_from(RecoveredFile).where(RecoveredFile.created_at < cutoff)) or 0
        )
        est_bytes += int(
            db.scalar(
                select(func.coalesce(func.sum(RecoveredFile.size_bytes), 0))
                .where(RecoveredFile.created_at < cutoff)
            ) or 0
        )
    if "pcap" in targets:
        ref_alerts, ref_nodes = _pcap_refs(db)
        size_rows = db.execute(
            select(PcapFile.id, PcapFile.size_bytes).where(
                PcapFile.created_at < cutoff,
                PcapFile.related_alert_id.is_(None),
                PcapFile.related_incident_id.is_(None),
            )
        ).all()
        kept = [r for r in size_rows if int(r[0]) not in ref_alerts and str(r[0]) not in ref_nodes]
        counts["pcap"] = len(kept)
        est_bytes += sum(int(r[1] or 0) for r in kept)
    return {
        "targets": targets,
        "older_than_days": days,
        "cutoff": cutoff.isoformat().replace("+00:00", "Z"),
        "counts": counts,
        "estimated_bytes": est_bytes,
    }


def execute_purge(db: Session, *, targets: Iterable[str], older_than_days: int) -> dict[str, Any]:
    """Delete rows/files in the requested categories older than N days."""
    targets = [t for t in targets if t in _PURGE_TYPES]
    days = max(1, int(older_than_days))
    cutoff = utcnow() - timedelta(days=days)
    removed = {t: 0 for t in targets}
    if "flows" in targets:
        removed["flows"] = _delete_flows_before(db, cutoff)
    if "dns" in targets:
        removed["dns"] = _delete_dns_before(db, cutoff)
    if "tls" in targets:
        removed["tls"] = _delete_tls_before(db, cutoff)
    if "logs" in targets:
        removed["logs"] = _delete_logs_before(db, cutoff)
    if "alerts" in targets:
        removed["alerts"] = _delete_alerts_before(db, cutoff)
    if "audit" in targets:
        removed["audit"] = _delete_audit_before(db, cutoff)
    if "files" in targets:
        removed["files"] = _delete_old_files(db, cutoff)
    if "pcap" in targets:
        removed["pcap"] = _delete_old_pcaps(db, cutoff)
    return {
        "targets": targets,
        "older_than_days": days,
        "removed": removed,
        "total_removed": int(sum(removed.values())),
        "usage_after": data_disk_usage(),
    }


# ---------------------------------------------------------------------------
# Scheduler registration
# ---------------------------------------------------------------------------
def ensure_scheduler_jobs() -> None:
    try:
        if not scheduler.has_job(_DISK_GUARD_JOB):
            scheduler.register(_DISK_GUARD_JOB, disk_guard_job, _DISK_GUARD_INTERVAL, initial_delay=15.0, jitter=3.0)
        if not scheduler.has_job("storage.retention"):
            scheduler.register("storage.retention", retention_job, 6 * 3600.0, initial_delay=120.0, jitter=30.0)
    except Exception:  # pragma: no cover
        logger.exception("failed to register storage guard jobs")
