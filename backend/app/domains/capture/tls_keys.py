"""Encrypted store for imported NSS key-log entries (TLS decryption keys).

Secrets are encrypted at rest with app.core.crypto.encrypt_secret, are never
returned through serializers/API responses and are never logged. Only the
active map passed to the analyzer is decrypted, in memory.
"""
from __future__ import annotations

import threading
import time
from typing import Any, Iterable

from sqlalchemy import func, select

from app.core.crypto import SecretDecryptError, decrypt_secret, encrypt_secret
from app.core.time import utcnow
from app.models.traffic import TlsSessionKey

from .tls_decrypt import KeylogParseResult

CACHE_TTL_SECONDS = 30.0
_cache_lock = threading.RLock()
_cache: dict[str, Any] = {"signature": None, "expires": 0.0, "map": None}


def invalidate_tls_key_cache() -> None:
    """Drop the cached decrypted key map (call after import/delete/clear)."""
    with _cache_lock:
        _cache["signature"] = None
        _cache["expires"] = 0.0
        _cache["map"] = None


def _map_signature(db) -> tuple[int, int, str]:
    row = db.execute(
        select(func.count(), func.max(TlsSessionKey.id), func.max(TlsSessionKey.updated_at))
    ).one()
    return (int(row[0] or 0), int(row[1] or 0), str(row[2] or ""))


def _load_key_map(db) -> dict[str, dict[str, str]]:
    mapping: dict[str, dict[str, str]] = {}
    rows = db.execute(
        select(TlsSessionKey.id, TlsSessionKey.label, TlsSessionKey.client_random, TlsSessionKey.secret_encrypted)
    ).all()
    for _id, label, client_random, secret_encrypted in rows:
        try:
            secret = decrypt_secret(secret_encrypted)
        except (SecretDecryptError, ValueError):
            # Undecryptable rows are skipped rather than breaking capture.
            continue
        if not client_random or not label or not secret:
            continue
        mapping.setdefault(str(client_random).lower(), {})[str(label)] = str(secret).lower()
    return mapping


def get_tls_key_map(db, *, use_cache: bool = True) -> dict[str, dict[str, str]]:
    """Return {client_random: {keylog_label: secret_hex}} for decryption.

    The cache is validated against a cheap (count, max id, max updated_at)
    signature so database resets or out-of-band edits never serve stale keys.
    """
    if db is None:
        return {}
    signature = _map_signature(db)
    now = time.monotonic()
    if use_cache:
        with _cache_lock:
            if (
                _cache["map"] is not None
                and _cache["signature"] == signature
                and _cache["expires"] > now
            ):
                return {cr: dict(labels) for cr, labels in _cache["map"].items()}
    mapping = _load_key_map(db)
    with _cache_lock:
        _cache["signature"] = signature
        _cache["expires"] = now + CACHE_TTL_SECONDS
        _cache["map"] = {cr: dict(labels) for cr, labels in mapping.items()}
    return mapping


def import_keylog_entries(
    db,
    parsed: KeylogParseResult,
    *,
    source: str | None = None,
    user_id: int | None = None,
) -> dict[str, Any]:
    """Upsert parsed key-log entries; identical secrets count as duplicates."""
    imported = 0
    updated = 0
    duplicates = 0
    source_value = (source or None)
    if source_value is not None:
        source_value = source_value[:255]
    for entry in parsed.entries:
        existing = db.execute(
            select(TlsSessionKey).where(
                TlsSessionKey.label == entry.label,
                TlsSessionKey.client_random == entry.client_random,
            )
        ).scalar_one_or_none()
        if existing is None:
            db.add(
                TlsSessionKey(
                    label=entry.label,
                    client_random=entry.client_random,
                    secret_encrypted=encrypt_secret(entry.secret_hex),
                    source=source_value,
                    created_by=user_id,
                )
            )
            db.flush()
            imported += 1
            continue
        try:
            current = decrypt_secret(existing.secret_encrypted)
        except (SecretDecryptError, ValueError):
            current = None
        if current == entry.secret_hex:
            duplicates += 1
            continue
        existing.secret_encrypted = encrypt_secret(entry.secret_hex)
        if source_value is not None:
            existing.source = source_value
        db.flush()
        updated += 1
    invalidate_tls_key_cache()
    return {
        "imported": imported,
        "updated": updated,
        "duplicates": duplicates,
        "rejected": len(parsed.rejected),
        "total_lines": parsed.total_lines,
        "valid": len(parsed.entries),
        "blank_lines": parsed.blank_lines,
        "comment_lines": parsed.comment_lines,
        "rejected_lines": list(parsed.rejected[:50]),
    }


def delete_key(db, key_id: int) -> bool:
    row = db.get(TlsSessionKey, int(key_id))
    if row is None:
        return False
    db.delete(row)
    db.flush()
    invalidate_tls_key_cache()
    return True


def clear_keys(db) -> int:
    rows = db.execute(select(TlsSessionKey)).scalars().all()
    count = len(rows)
    for row in rows:
        db.delete(row)
    if rows:
        db.flush()
    invalidate_tls_key_cache()
    return count


def mark_keys_used(db, client_randoms: Iterable[str], *, when=None) -> int:
    """Update last_used_at for keys that successfully decrypted a flow."""
    values = sorted({str(cr).lower() for cr in client_randoms if cr})
    if not values:
        return 0
    stamp = when or utcnow()
    rows = db.execute(
        select(TlsSessionKey).where(TlsSessionKey.client_random.in_(values))
    ).scalars().all()
    for row in rows:
        row.last_used_at = stamp
    if rows:
        db.flush()
    return len(rows)


__all__ = [
    "CACHE_TTL_SECONDS",
    "clear_keys",
    "delete_key",
    "get_tls_key_map",
    "import_keylog_entries",
    "invalidate_tls_key_cache",
    "mark_keys_used",
]
