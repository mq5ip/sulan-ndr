"""Event-driven detection orchestration.

Subscribes to capture events (flow.created / dns.created / tls.created /
file.recovered) and runs the IDS / AV engines.  Handlers are defensive: a
malformed or unknown event must never crash the capture pipeline.
"""
from __future__ import annotations

import logging
import threading
import time
from types import SimpleNamespace
from typing import Any, Optional

from sqlalchemy import select
from sqlalchemy.orm.attributes import set_committed_value

from app.core import SessionLocal, event_bus
from app.core.db import is_locked_error
from app.models.traffic import DnsRecord, Flow, RecoveredFile, TlsSession

from . import service as detection_service

logger = logging.getLogger("ndr.detection.orchestrator")

_lock = threading.Lock()
_subscribed = False

_FLOW_FIELDS = (
    "id", "flow_key", "capture_task_id", "probe_id", "src_ip", "src_port", "dst_ip", "dst_port",
    "protocol", "app_protocol", "direction", "start_time", "end_time", "duration_ms", "packets_fwd",
    "packets_rev", "bytes_fwd", "bytes_rev", "packets_total", "bytes_total", "src_asset_id",
    "dst_asset_id", "tcp_state", "pcap_file_id", "alert_count", "risk_score", "http", "meta",
)


def _data_of(event: Any) -> dict:
    if isinstance(event, dict):
        data = event.get("data")
        if isinstance(data, dict):
            return data
        return {}
    return {}


def _as_int(value: Any) -> Optional[int]:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    try:
        return int(str(value).strip())
    except Exception:  # noqa: BLE001
        return None


def _nested(data: dict, *keys: str) -> Optional[dict]:
    for k in keys:
        v = data.get(k)
        if isinstance(v, dict):
            return v
    return None


def _flow_from_data(db, data: dict) -> Any:
    nested = _nested(data, "flow")
    source = nested if nested else data
    flow_id = _as_int(data.get("flow_id"))
    if flow_id is None and nested is not None:
        flow_id = _as_int(nested.get("id") if "id" in nested else nested.get("flow_id"))
    if flow_id is None and nested is None:
        flow_id = _as_int(data.get("id"))
    if flow_id is not None:
        flow = db.get(Flow, flow_id)
        if flow is not None:
            return flow
    if nested is None and "src_ip" not in data and "dst_ip" not in data and "flow_key" not in data:
        return None
    ns = SimpleNamespace(
        id=flow_id,
        flow_key=source.get("flow_key"),
        capture_task_id=source.get("capture_task_id"),
        probe_id=source.get("probe_id"),
        src_ip=source.get("src_ip"),
        src_port=_as_int(source.get("src_port")),
        dst_ip=source.get("dst_ip"),
        dst_port=_as_int(source.get("dst_port")),
        protocol=source.get("protocol"),
        app_protocol=source.get("app_protocol"),
        direction=source.get("direction"),
        pcap_file_id=_as_int(source.get("pcap_file_id")),
        dst_asset_id=_as_int(source.get("dst_asset_id")),
        src_asset_id=_as_int(source.get("src_asset_id")),
        asset_id=_as_int(source.get("asset_id")),
        alert_count=0,
        risk_score=0.0,
    )
    ns.http = source.get("http") if isinstance(source.get("http"), dict) else source.get("http")
    meta = source.get("meta")
    if meta is None:
        meta = source.get("metadata")
    ns.meta = meta
    # top-level convenience fields sometimes shipped flat in the event payload
    for k in ("method", "uri", "url", "path", "query", "host", "headers", "body", "user_agent", "status_code", "file_type", "file_name", "payload", "payload_preview", "visible_strings"):
        if k in data and k not in source:
            setattr(ns, k, data.get(k))
    return ns


def _load_related(db, flow: Any, data: dict) -> tuple[list, list]:
    dns_list: list = []
    tls_list: list = []
    fid = _as_int(getattr(flow, "id", None))
    if fid is not None and hasattr(flow, "_sa_instance_state"):
        try:
            dns_list = list(db.scalars(select(DnsRecord).where(DnsRecord.flow_id == fid).order_by(DnsRecord.id.asc())).all())
            tls_list = list(db.scalars(select(TlsSession).where(TlsSession.flow_id == fid).order_by(TlsSession.id.asc())).all())
        except Exception:  # noqa: BLE001
            logger.debug("failed loading related dns/tls", exc_info=True)
    for key, target_name in (("dns_record", "dns"), ("dns", "dns"), ("dns_records", "dns")):
        v = data.get(key)
        if isinstance(v, dict):
            dns_list.append(SimpleNamespace(**v))
        elif isinstance(v, list):
            for item in v:
                if isinstance(item, dict):
                    dns_list.append(SimpleNamespace(**item))
    for key in ("tls_session", "tls", "tls_sessions"):
        v = data.get(key)
        if isinstance(v, dict):
            tls_list.append(SimpleNamespace(**v))
        elif isinstance(v, list):
            for item in v:
                if isinstance(item, dict):
                    tls_list.append(SimpleNamespace(**item))
    return dns_list, tls_list


# t18: on SQLite, transient lock contention under concurrent 24h reads used to
# drop IDS alerts (run_ids) or app-identification metadata.  Each phase now
# retries a locked ERROR on a fresh session instead of losing the event.
_LOCK_RETRY_ATTEMPTS = 4
_LOCK_RETRY_BASE_DELAY = 0.25


def _retry_on_lock(label: str, fn):
    for attempt in range(_LOCK_RETRY_ATTEMPTS):
        try:
            return fn()
        except Exception as exc:  # noqa: BLE001 - re-raised when not a lock error
            if not is_locked_error(exc) or attempt >= _LOCK_RETRY_ATTEMPTS - 1:
                raise
            logger.warning(
                "detection %s hit database lock, retrying (%s/%s)",
                label, attempt + 1, _LOCK_RETRY_ATTEMPTS,
            )
            time.sleep(_LOCK_RETRY_BASE_DELAY * (attempt + 1))


def _flow_ids_once(data: dict) -> tuple[bool, int, int]:
    with SessionLocal() as db:
        flow = _flow_from_data(db, data)
        if flow is None:
            return False, 0, 0
        dns_list, tls_list = _load_related(db, flow, data)
        _, created, updated = detection_service.run_ids(db, flow=flow, dns_records=dns_list, tls_sessions=tls_list)
        db.commit()
        return True, created, updated


def _flow_apps_once(data: dict):
    with SessionLocal() as db:
        flow = _flow_from_data(db, data)
        if flow is None:
            return None
        dns_list, tls_list = _load_related(db, flow, data)
        result = detection_service.identify_apps(db, flow=flow, dns_records=dns_list, tls_sessions=tls_list)
        db.commit()
        return result


def _handle_flow_event(event: Any) -> None:
    data = _data_of(event)
    try:
        found, created, updated = _retry_on_lock("flow ids", lambda: _flow_ids_once(data))
    except Exception:  # noqa: BLE001
        logger.exception("flow event detection failed")
        return
    if not found:
        return
    if created or updated:
        logger.info("flow event ids detection: created=%s updated=%s", created, updated)
    # Application identification is a metadata annotation only.  It runs in its
    # own transaction so a failure can never roll back IDS alerts.
    try:
        app_result = _retry_on_lock("flow app identification", lambda: _flow_apps_once(data))
    except Exception:  # noqa: BLE001
        logger.exception("flow event app identification failed")
        return
    if app_result and app_result.get("matched_count"):
        logger.info(
            "flow event app identification: matched=%s primary=%s",
            app_result.get("matched_count"),
            (app_result.get("primary") or {}).get("app_id"),
        )


def _dns_ids_once(data: dict):
    with SessionLocal() as db:
        nested = _nested(data, "record", "dns_record")
        rid = _as_int(data.get("dns_record_id"))
        if rid is None and nested is not None:
            rid = _as_int(nested.get("id"))
        if rid is None:
            rid = _as_int(data.get("id"))
        record = db.get(DnsRecord, rid) if rid is not None else None
        if record is None:
            src = nested if nested else data
            if "query_name" not in src and "query_name" not in data:
                return None
            values = {}
            for fld in ("id", "flow_id", "probe_id", "query_time", "src_ip", "src_port", "dst_ip", "dst_port", "transaction_id", "query_name", "query_type", "query_class", "response_code", "answers", "ttl", "response_size", "latency_ms", "asset_id", "threat_flags"):
                if fld in src:
                    values[fld] = src.get(fld)
                elif fld in data:
                    values[fld] = data.get(fld)
            record = SimpleNamespace(**values)
            if getattr(record, "id", None) is None and rid is not None:
                record.id = rid
        fid = _as_int(getattr(record, "flow_id", None))
        flow = db.get(Flow, fid) if fid is not None else None
        dns_list = [record]
        tls_list: list = []
        if flow is not None:
            # keep flow context minimal: attach the DNS record explicitly
            tls_list = list(db.scalars(select(TlsSession).where(TlsSession.flow_id == fid).order_by(TlsSession.id.asc())).all())
        _, created, updated = detection_service.run_ids(db, flow=flow, dns_records=dns_list, tls_sessions=tls_list)
        db.commit()
        return created, updated


def _handle_dns_event(event: Any) -> None:
    data = _data_of(event)
    try:
        result = _retry_on_lock("dns ids", lambda: _dns_ids_once(data))
    except Exception:  # noqa: BLE001
        logger.exception("dns event detection failed")
        return
    if result and (result[0] or result[1]):
        logger.info("dns event ids detection: created=%s updated=%s", result[0], result[1])


def _tls_ids_once(data: dict):
    with SessionLocal() as db:
        nested = _nested(data, "session", "tls_session")
        tid = _as_int(data.get("tls_session_id"))
        if tid is None and nested is not None:
            tid = _as_int(nested.get("id"))
        if tid is None:
            tid = _as_int(data.get("id"))
        session = db.get(TlsSession, tid) if tid is not None else None
        if session is None:
            src = nested if nested else data
            if "sni" not in src and "cert_subject" not in src and "ja3" not in src and "sni" not in data:
                return None
            values = {}
            for fld in ("id", "flow_id", "probe_id", "src_ip", "src_port", "dst_ip", "dst_port", "sni", "tls_version", "cipher_suite", "ja3", "ja3s", "ja4", "ja4s", "alpn", "cert_subject", "cert_issuer", "cert_sha256", "cert_serial", "handshake_time"):
                if fld in src:
                    values[fld] = src.get(fld)
                elif fld in data:
                    values[fld] = data.get(fld)
            session = SimpleNamespace(**values)
            if getattr(session, "id", None) is None and tid is not None:
                session.id = tid
        fid = _as_int(getattr(session, "flow_id", None))
        flow = db.get(Flow, fid) if fid is not None else None
        _, created, updated = detection_service.run_ids(db, flow=flow, dns_records=[], tls_sessions=[session])
        db.commit()
        return created, updated


def _handle_tls_event(event: Any) -> None:
    data = _data_of(event)
    try:
        result = _retry_on_lock("tls ids", lambda: _tls_ids_once(data))
    except Exception:  # noqa: BLE001
        logger.exception("tls event detection failed")
        return
    if result and (result[0] or result[1]):
        logger.info("tls event ids detection: created=%s updated=%s", result[0], result[1])


def _file_av_once(data: dict):
    from app.core import get_setting

    with SessionLocal() as db:
        cfg = get_setting(db, "detection.engines", None) or {}
        if isinstance(cfg, dict) and cfg.get("av", True) is False:
            return None
        nested = _nested(data, "file", "recovered_file")
        fid = _as_int(data.get("file_id"))
        if fid is None:
            fid = _as_int(data.get("recovered_file_id"))
        if fid is None and nested is not None:
            fid = _as_int(nested.get("id") if "id" in nested else nested.get("file_id"))
        if fid is None:
            fid = _as_int(data.get("id"))
        if fid is None:
            return None
        record = db.get(RecoveredFile, fid)
        if record is None:
            return None
        result = detection_service.scan_record(db, record)
        db.commit()
        return fid, result


def _handle_file_event(event: Any) -> None:
    data = _data_of(event)
    try:
        outcome = _retry_on_lock("file av", lambda: _file_av_once(data))
    except Exception:  # noqa: BLE001
        logger.exception("file event detection failed")
        return
    if not outcome:
        return
    fid, result = outcome
    logger.info(
        "file event av scan: file_id=%s verdict=%s matched=%s",
        fid, result.get("av_verdict"), len(result.get("matched", [])),
    )


def _dispatch(event: Any) -> None:
    if not isinstance(event, dict):
        return
    etype = str(event.get("type") or "")
    if etype == "flow.created":
        _handle_flow_event(event)
    elif etype == "dns.created":
        _handle_dns_event(event)
    elif etype == "tls.created":
        _handle_tls_event(event)
    elif etype == "file.recovered":
        _handle_file_event(event)


def subscribe_events() -> None:
    """Idempotently register detection handlers on the event bus."""
    global _subscribed
    with _lock:
        if _subscribed:
            return
        for etype in ("flow.created", "dns.created", "tls.created", "file.recovered"):
            event_bus.subscribe(etype, _dispatch)
        _subscribed = True
        logger.info("detection orchestrator subscribed to capture events")
