"""Bulk persistence for one analyzed capture chunk (t27).

The legacy writer inserts one flow plus every DNS/TLS/file row with its own
flush and nested savepoint.  At live-capture rates that is hundreds of round
trips per chunk.  This fast path builds the same ORM rows, flushes all flows
once (to obtain ids), then all children once, and queues the original events
only after both flushes succeed.  Any non-lock failure rolls the savepoint back
and returns None so the caller can use the unchanged per-flow legacy path.
"""
from __future__ import annotations

import json
import logging
from contextlib import nullcontext
from types import SimpleNamespace
from typing import Any, Iterable

from sqlalchemy import insert, text
from sqlalchemy import inspect as sa_inspect
from sqlalchemy.orm import Session

from app.core import ensure_utc, publish_after_commit, settings
from app.core.db import is_locked_error
from app.domains.capture import file_carver
from app.models.traffic import CaptureTask, DnsRecord, Flow, RecoveredFile, TlsSession
from app.models.base import utcnow

logger = logging.getLogger("ndr.capture.batch_persist")

# Attribute vs column names differ for Flow.meta (column "metadata"), so keep
# both views: dict rows are keyed by attribute name for the ORM insert path and
# by column key for the Core executemany path.
_FLOW_ATTRS = [a for a in sa_inspect(Flow).column_attrs if a.columns[0].key != "id"]
_FLOW_COLUMN_KEYS = {a.key: a.columns[0].key for a in _FLOW_ATTRS}
_FLOW_INSERT_COLUMNS = [
    (a.key, a.columns[0].key, a.columns[0].default is not None) for a in _FLOW_ATTRS
]
_FLOW_ATTR_KEYS = {a.columns[0].key: a.key for a in _FLOW_ATTRS}


def _copy_flow_rows(db: Session, rows: list[dict[str, Any]]) -> None:
    """Stream already-keyed Flow rows through PostgreSQL text COPY.

    Normal SQLAlchemy inserts remain the portable path.  COPY is used only
    on PostgreSQL and inside the caller's transaction/savepoint.  Python-side
    timestamp defaults and the ORM JSON serializer are applied explicitly
    because COPY does not execute client-side SQLAlchemy defaults.
    """
    columns = [column.name for column in Flow.__table__.columns]
    json_columns = {"http", "metadata"}
    timestamp = utcnow()
    tuples = []
    for source in rows:
        row = dict(source)
        row.setdefault("created_at", timestamp)
        row.setdefault("updated_at", timestamp)
        for name in json_columns:
            value = row.get(name)
            if value is not None:
                row[name] = json.dumps(value)
        tuples.append(tuple(row.get(name) for name in columns))
    if not tuples:
        return
    raw_connection = db.connection().connection.driver_connection
    statement = (
        f"COPY {Flow.__table__.name} ({', '.join(columns)}) "
        "FROM STDIN WITH (FORMAT text)"
    )
    with raw_connection.cursor() as cursor:
        with cursor.copy(statement) as copy:
            for values in tuples:
                copy.write_row(values)


def _flow_values(
    task: CaptureTask, fr: Any, pcap_file_id: int | None, probe_id: str | None,
) -> dict[str, Any]:
    """Column values for one flow, keyed by mapped attribute name.

    Mirrors _new_flow without instantiating an ORM object; ``created_at`` /
    ``updated_at`` are omitted so the column defaults apply on insert.
    """
    return {
        "flow_key": fr.flow_key,
        "capture_task_id": task.id if task.id is not None else None,
        "probe_id": probe_id,
        "src_ip": fr.src_ip,
        "src_port": int(fr.src_port or 0),
        "dst_ip": fr.dst_ip,
        "dst_port": int(fr.dst_port or 0),
        "src_mac": getattr(fr, "src_mac", None),
        "dst_mac": getattr(fr, "dst_mac", None),
        "protocol": fr.protocol,
        "app_protocol": fr.app_protocol,
        "direction": fr.direction,
        "start_time": ensure_utc(fr.start_time),
        "end_time": ensure_utc(fr.end_time) if fr.end_time else None,
        "duration_ms": float(fr.duration_ms or 0),
        "packets_fwd": int(fr.packets_fwd or 0),
        "packets_rev": int(fr.packets_rev or 0),
        "bytes_fwd": int(fr.bytes_fwd or 0),
        "bytes_rev": int(fr.bytes_rev or 0),
        "packets_total": int(fr.packets_total or 0),
        "bytes_total": int(fr.bytes_total or 0),
        "tcp_state": fr.tcp_state,
        "pcap_file_id": pcap_file_id,
        "alert_count": 0,
        "risk_score": float(fr.risk_score or 0),
        "http": _json_ready(fr.http) if fr.http else None,
        "meta": _json_ready(fr.meta or {}),
    }


def _iso(value):
    if value is None:
        return None
    return ensure_utc(value).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _json_ready(value: Any) -> Any:
    if hasattr(value, "isoformat") and not isinstance(value, (str, bytes)):
        return _iso(value)
    if isinstance(value, dict):
        return {k: _json_ready(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_ready(v) for v in value]
    return value


def _new_flow(task: CaptureTask, fr: Any, pcap_file_id: int | None, probe_id: str | None) -> Flow:
    return Flow(
        flow_key=fr.flow_key,
        capture_task_id=task.id if task.id is not None else None,
        probe_id=probe_id,
        src_ip=fr.src_ip,
        src_port=int(fr.src_port or 0),
        dst_ip=fr.dst_ip,
        dst_port=int(fr.dst_port or 0),
        src_mac=getattr(fr, "src_mac", None),
        dst_mac=getattr(fr, "dst_mac", None),
        protocol=fr.protocol,
        app_protocol=fr.app_protocol,
        direction=fr.direction,
        start_time=ensure_utc(fr.start_time),
        end_time=ensure_utc(fr.end_time) if fr.end_time else None,
        duration_ms=float(fr.duration_ms or 0),
        packets_fwd=int(fr.packets_fwd or 0),
        packets_rev=int(fr.packets_rev or 0),
        bytes_fwd=int(fr.bytes_fwd or 0),
        bytes_rev=int(fr.bytes_rev or 0),
        packets_total=int(fr.packets_total or 0),
        bytes_total=int(fr.bytes_total or 0),
        tcp_state=fr.tcp_state,
        pcap_file_id=pcap_file_id,
        alert_count=0,
        risk_score=float(fr.risk_score or 0),
        http=_json_ready(fr.http) if fr.http else None,
        meta=_json_ready(fr.meta or {}),
    )


def _flow_payload(flow: Flow, fr: Any) -> dict[str, Any]:
    return {
        "flow_id": flow.id,
        "flow_key": flow.flow_key,
        "capture_task_id": flow.capture_task_id,
        "probe_id": flow.probe_id,
        "src_ip": flow.src_ip,
        "src_port": flow.src_port,
        "dst_ip": flow.dst_ip,
        "dst_port": flow.dst_port,
        "src_mac": getattr(flow, "src_mac", None),
        "dst_mac": getattr(flow, "dst_mac", None),
        "protocol": flow.protocol,
        "app_protocol": flow.app_protocol,
        "direction": flow.direction,
        "start_time": _iso(flow.start_time),
        "end_time": _iso(flow.end_time),
        "duration_ms": flow.duration_ms,
        "packets_fwd": flow.packets_fwd,
        "packets_rev": flow.packets_rev,
        "bytes_fwd": flow.bytes_fwd,
        "bytes_rev": flow.bytes_rev,
        "packets_total": flow.packets_total,
        "bytes_total": flow.bytes_total,
        "tcp_state": flow.tcp_state,
        "risk_score": flow.risk_score,
        "attack_flags": list((getattr(fr, "meta", None) or {}).get("attack_flags") or []),
    }


def _dns_payload(rec: DnsRecord, flow: Flow) -> dict[str, Any]:
    return {
        "dns_record_id": rec.id, "flow_id": flow.id, "capture_task_id": flow.capture_task_id,
        "query_time": _iso(rec.query_time), "src_ip": rec.src_ip, "src_port": rec.src_port,
        "dst_ip": rec.dst_ip, "dst_port": rec.dst_port, "transaction_id": rec.transaction_id,
        "query_name": rec.query_name, "query_type": rec.query_type, "query_class": rec.query_class,
        "response_code": rec.response_code, "answers": rec.answers, "ttl": rec.ttl,
        "response_size": rec.response_size, "latency_ms": rec.latency_ms, "threat_flags": rec.threat_flags,
    }


def _tls_payload(sess: TlsSession, flow: Flow) -> dict[str, Any]:
    return {
        "tls_session_id": sess.id, "flow_id": flow.id, "capture_task_id": flow.capture_task_id,
        "handshake_time": _iso(sess.handshake_time), "src_ip": sess.src_ip, "src_port": sess.src_port,
        "dst_ip": sess.dst_ip, "dst_port": sess.dst_port, "sni": sess.sni,
        "tls_version": sess.tls_version, "cipher_suite": sess.cipher_suite,
        "ja3": sess.ja3, "ja3s": sess.ja3s, "ja4": sess.ja4, "ja4s": sess.ja4s, "alpn": sess.alpn,
        "cert_subject": sess.cert_subject, "cert_issuer": sess.cert_issuer,
        "cert_sha256": sess.cert_sha256, "cert_is_self_signed": sess.cert_is_self_signed,
        "cert_is_expired": sess.cert_is_expired, "risk_flags": sess.risk_flags,
        "packet_length_stats": sess.packet_length_stats, "timing_stats": sess.timing_stats,
        "decrypt_status": sess.decrypt_status, "decrypted_protocol": sess.decrypted_protocol,
        "decrypt_error": sess.decrypt_error,
    }


def _file_payload(rf: RecoveredFile, flow: Flow) -> dict[str, Any]:
    return {
        "file_id": rf.id, "flow_id": flow.id, "capture_task_id": flow.capture_task_id,
        "filename": rf.filename, "size_bytes": rf.size_bytes, "md5": rf.md5, "sha1": rf.sha1,
        "sha256": rf.sha256, "mime_type": rf.mime_type, "file_type": rf.file_type,
        "extension": rf.extension, "source_protocol": rf.source_protocol, "direction": rf.direction,
        "source_url": rf.source_url, "source_ip": rf.source_ip, "dest_ip": rf.dest_ip,
        "quarantined": rf.quarantined, "av_verdict": rf.av_verdict, "av_signature": rf.av_signature,
        "first_seen": _iso(rf.first_seen),
    }


def _child_rows(flow: Flow, fr: Any, probe_id: str | None) -> list[Any]:
    rows: list[Any] = []
    for dr in fr.dns:
        rows.append(DnsRecord(
            flow_id=flow.id, probe_id=probe_id,
            query_time=ensure_utc(dr.query_time) if dr.query_time else flow.start_time,
            src_ip=dr.src_ip or fr.src_ip, src_port=int(dr.src_port or 0),
            dst_ip=dr.dst_ip or fr.dst_ip, dst_port=int(dr.dst_port or 53),
            transaction_id=dr.transaction_id, query_name=(dr.query_name or "")[:255],
            query_type=(dr.query_type or "A")[:16], query_class=(dr.query_class or "IN")[:16],
            response_code=str(dr.response_code)[:16] if dr.response_code is not None else None,
            answers=_json_ready(dr.answers or []), ttl=dr.ttl,
            response_size=int(dr.response_size or 0), latency_ms=dr.latency_ms, asset_id=None,
            threat_flags=list(dr.threat_flags or []),
        ))
    if fr.tls is not None:
        t = fr.tls
        rows.append(TlsSession(
            flow_id=flow.id, probe_id=probe_id, src_ip=fr.src_ip, src_port=int(fr.src_port or 0),
            dst_ip=fr.dst_ip, dst_port=int(fr.dst_port or 443),
            sni=(t.sni or "")[:255] or None, tls_version=(t.tls_version or "")[:32] or None,
            cipher_suite=(t.cipher_suite or "")[:128] or None, ja3=t.ja3, ja3s=t.ja3s, ja4=t.ja4, ja4s=t.ja4s,
            alpn=list(t.alpn or []), cert_subject=t.cert_subject, cert_issuer=t.cert_issuer,
            cert_sha256=t.cert_sha256, cert_serial=t.cert_serial,
            cert_not_before=ensure_utc(t.cert_not_before) if t.cert_not_before else None,
            cert_not_after=ensure_utc(t.cert_not_after) if t.cert_not_after else None,
            cert_is_self_signed=bool(t.cert_is_self_signed), cert_is_expired=bool(t.cert_is_expired),
            handshake_time=ensure_utc(t.handshake_time) if t.handshake_time else flow.start_time,
            client_bytes=int(t.client_bytes or 0), server_bytes=int(t.server_bytes or 0),
            packet_length_stats=_json_ready(t.packet_length_stats or {}),
            timing_stats=_json_ready(t.timing_stats or {}), asset_id=None, risk_flags=list(t.risk_flags or []),
            decrypt_status=(t.decrypt_status or "not_attempted")[:32],
            decrypted_protocol=(t.decrypted_protocol or None), decrypt_error=(t.decrypt_error or None),
        ))
    for fd in fr.files:
        if not fd.data:
            continue
        safe_name = file_carver.sanitize_filename(fd.filename or "unnamed.bin")[:255]
        try:
            rel_path, stored_sha = file_carver.store_recovered_file(settings.data_dir, fd.data, safe_name)
        except Exception:
            logger.exception("failed to store recovered file %r for flow %s", safe_name, flow.id)
            continue
        rows.append(RecoveredFile(
            flow_id=flow.id, probe_id=probe_id, filename=safe_name, storage_path=rel_path,
            size_bytes=len(fd.data), md5=fd.md5, sha1=fd.sha1, sha256=(fd.sha256 or stored_sha),
            mime_type=(fd.mime_type or "")[:128] or None, file_type=(fd.file_type or "")[:64] or None,
            extension=(fd.extension or "")[:32] or None, source_protocol=(fd.source_protocol or "HTTP")[:16],
            direction=(fd.direction or "download")[:16], source_url=(fd.source_url or "")[:1024] or None,
            source_ip=fd.source_ip or fr.src_ip, dest_ip=fd.dest_ip or fr.dst_ip, quarantined=True,
            av_verdict=(fd.av_verdict or "unknown")[:16], av_signature=(fd.av_signature or "")[:255] or None,
            malware_family=(fd.malware_family or "")[:128] or None,
            first_seen=ensure_utc(fd.first_seen) if fd.first_seen else flow.start_time,
        ))
    return rows



def _next_flow_ids(db: Session, count: int) -> list[int]:
    """Reserve *count* consecutive flow ids from the PostgreSQL sequence."""
    if count <= 0:
        return []
    rows = db.execute(
        text(
            "SELECT nextval(pg_get_serial_sequence('flows', 'id')) "
            "FROM generate_series(1, :n)"
        ),
        {"n": int(count)},
    ).scalars().all()
    ids = [int(value) for value in rows]
    if len(ids) != count:
        raise RuntimeError(f"flow id reservation returned {len(ids)} ids for {count} rows")
    return ids


_CHILD_TABLES = (DnsRecord.__table__, TlsSession.__table__, RecoveredFile.__table__)
_CHILD_ATTRS = {
    table: [a for a in sa_inspect(model).column_attrs if a.columns[0].key != "id"]
    for model, table in ((DnsRecord, DnsRecord.__table__), (TlsSession, TlsSession.__table__), (RecoveredFile, RecoveredFile.__table__))
}


def _insert_child_rows_core(db: Session, children: list[Any]) -> None:
    """Insert child rows without ORM flush/RETURNING hydration (PostgreSQL).

    Ids come from each table sequence (the same sequences the ORM uses), so
    post-commit event payloads keep stable int ids. created_at is omitted:
    the mapped Python default remains authoritative. Lock errors propagate so
    the group lock retry logic is unchanged.
    """
    by_table: dict[Any, list[Any]] = {}
    for row in children:
        by_table.setdefault(row.__table__, []).append(row)
    for table in _CHILD_TABLES:
        rows = by_table.get(table) or []
        if not rows:
            continue
        seq_rows = db.execute(
            text(
                "SELECT nextval(pg_get_serial_sequence(:table_name, 'id')) "
                "FROM generate_series(1, :n)"
            ),
            {"table_name": table.name, "n": len(rows)},
        ).scalars().all()
        if len(seq_rows) != len(rows):
            raise RuntimeError(f"child id reservation returned {len(seq_rows)} ids for {len(rows)} {table.name} rows")
        values = []
        for row, row_id in zip(rows, seq_rows):
            row.id = int(row_id)
            mapped = {}
            for attr in _CHILD_ATTRS[table]:
                if attr.key in row.__dict__:
                    mapped[attr.columns[0].key] = row.__dict__[attr.key]
            mapped["id"] = int(row_id)
            values.append(mapped)
        db.execute(insert(table), values)


def persist_analysis_bulk(
    db: Session, task: CaptureTask, analysis: Any, *, pcap_file_id: int | None, probe_id: str | None,
    first_flow_id: int | None = None, savepoint: bool = True,
) -> list[int] | None:
    """Persist all flows/children in two bulk statements inside one savepoint.

    Flows go through one Core executemany INSERT with explicit ids, so the ORM
    does not run per-row insert/identity bookkeeping for the dominant row type.
    Child rows stay ORM objects because they need their own ids for post-commit
    event payloads; they are still one flush.

    ``first_flow_id`` lets a grouped live writer reserve one contiguous id range
    for the whole group, removing the per-chunk id lookup; callers that pass
    None reserve a fresh range from the flows sequence.

    ``savepoint`` is False only when the caller already opened its own
    savepoint around this call (the grouped live writer), which avoids two
    SAVEPOINT/RELEASE round trips per chunk.
    """
    try:
        nested = db.begin_nested() if savepoint else nullcontext()
        with nested:
            # t27: build dict rows directly instead of transient ORM Flow objects.
            # Instrumented attribute access for 20 flows cost ~6 ms per chunk
            # (126k attribute sets over 240 chunks) and dominated the remaining
            # writer time after the single-statement insert.  Flow values are
            # plain scalars; the child rows / event payloads only need the
            # resulting ids plus the same attribute names, so a lightweight
            # namespace replaces the mapped instance on the fast path.
            built = [(fr, _flow_values(task, fr, pcap_file_id, probe_id)) for fr in analysis.flows]
            attr_values = [row for _, row in built]
            if attr_values:
                # t31: one Core executemany INSERT with explicit ids.  Ids come
                # either from the grouped writer's contiguous reservation or
                # from the flows sequence here (one round trip).  Core insert
                # needs column keys, not mapped attribute names, so the renamed
                # metadata column is addressed as "meta".
                values = [
                    {_FLOW_COLUMN_KEYS[key]: value for key, value in row.items()}
                    for row in attr_values
                ]
                if first_flow_id is None:
                    ids = _next_flow_ids(db, len(values))
                else:
                    ids = list(range(int(first_flow_id), int(first_flow_id) + len(values)))
                for row, flow_id in zip(values, ids):
                    row["id"] = int(flow_id)
                if db.get_bind().dialect.name == "postgresql":
                    _copy_flow_rows(db, values)
                else:
                    db.execute(insert(Flow.__table__), values)
                if len(ids) != len(attr_values):
                    raise RuntimeError(f"bulk flow insert returned {len(ids)} ids for {len(attr_values)} rows")
                built = [
                    (fr, SimpleNamespace(id=int(flow_id), **row))
                    for (fr, row), flow_id in zip(built, ids)
                ]
            groups = []
            all_children: list[Any] = []
            for fr, flow in built:
                children = _child_rows(flow, fr, probe_id)
                groups.append((flow, fr, children))
                all_children.extend(children)
            if all_children:
                # t59: on PostgreSQL reserve child ids up front and insert each
                # child type through Core executemany.  The old add_all/flush
                # path kept transient ORM instances and performed RETURNING
                # hydration just to obtain ids that only events need.  Keep
                # the ORM path for non-PostgreSQL callers (SQLite tests etc.).
                bind = db.get_bind()
                if bind.dialect.name == "postgresql":
                    _insert_child_rows_core(db, all_children)
                else:
                    db.add_all(all_children)
                    db.flush()  # assign DNS/TLS/file ids and validate in one flush
            # Pending events are queued only after both flushes succeed, in the
            # legacy order: flow.created, its dns.created, tls.created, then file.recovered.
            for flow, fr, children in groups:
                publish_after_commit(db, "flow.created", _flow_payload(flow, fr))
                for row in children:
                    if isinstance(row, DnsRecord):
                        publish_after_commit(db, "dns.created", _dns_payload(row, flow))
                    elif isinstance(row, TlsSession):
                        publish_after_commit(db, "tls.created", _tls_payload(row, flow))
                    elif isinstance(row, RecoveredFile):
                        publish_after_commit(db, "file.recovered", _file_payload(row, flow))
            return [flow.id for _, flow in built]
    except Exception as exc:
        if is_locked_error(exc):
            raise
        logger.warning("bulk flow persistence failed; falling back per-flow: %s", exc, exc_info=True)
        return None
