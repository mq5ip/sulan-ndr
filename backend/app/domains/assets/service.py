"""Assets domain business logic: inventory, discovery, import/export, risk, profile."""
from __future__ import annotations

import copy
import csv
import io
import json
import re
from datetime import datetime, timedelta
from typing import Any, Iterable

from sqlalchemy import String, cast, func, or_, select, update
from sqlalchemy.orm import Session
from sqlalchemy.orm.attributes import flag_modified

from app.core.outbound import safe_csv_cell

from app.core import (
    AppError,
    ConflictError,
    NotFoundError,
    ValidationAppError,
    ensure_utc,
    page_response,
    to_iso,
    utcnow,
    write_audit,
)
from app.models.alert import Alert
from app.models.asset import Asset, AssetDiscoveryCandidate
from app.models.incident import Incident
from app.models.intel import Ioc
from app.models.log import LogEntry
from app.models.traffic import DnsRecord, Flow, RecoveredFile, TlsSession

from . import network
from .schemas import (
    MAX_SUBNET_HOSTS,
    AssetCreate,
    AssetUpdate,
    SubnetBatchCreate,
    asset_to_dict,
    candidate_to_dict,
    clean_ip,
    clean_mac,
    clean_tags,
    parse_cidr,
    subnet_host_count,
)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
IMPORT_COLUMNS = [
    "ip",
    "mac",
    "hostname",
    "os_guess",
    "device_type",
    "vendor",
    "model",
    "importance",
    "owner",
    "department",
    "group_name",
    "tags",
    "is_internal",
    "notes",
]
IMPORT_TEMPLATE_ROW = [
    "192.168.10.20",
    "00:11:22:33:44:55",
    "web-01",
    "Linux 5.x",
    "server",
    "Dell",
    "PowerEdge R750",
    "high",
    "张三",
    "运维部",
    "生产区",
    "web|critical",
    "true",
    "对外提供 Web 服务的示例资产",
]
DEVICE_TYPES = ("server", "workstation", "network_device", "security_device", "iot", "printer", "unknown")
IMPORTANCE_VALUES = ("critical", "high", "medium", "low")
MAX_IMPORT_BYTES = 2 * 1024 * 1024
MAX_EXPORT_ROWS = 100000
MAX_DISCOVERY_ROWS = 200000
MAX_SUBNET_RESPONSE_ITEMS = 100
SUBNET_LOOKUP_CHUNK = 500
RISKY_PORTS = {21, 23, 135, 139, 445, 1433, 3306, 3389, 5900, 6379, 27017}
SERVER_PORTS = {21, 22, 25, 53, 80, 110, 143, 443, 445, 1433, 3306, 3389, 5432, 6379, 8080, 8443, 27017}
SERVER_APP_PROTOCOLS = {"HTTP", "TLS", "SSH", "FTP", "FTP-DATA", "SMTP", "SMB", "MQTT", "Modbus"}
ANOMALY_ALERT_TYPES = {
    "anomaly",
    "behavior",
    "beacon",
    "dga",
    "exfil",
    "lateral_movement",
    "port_scan",
    "c2",
    "dns_tunnel",
}
SEVERITY_WEIGHT = {"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 1}
OPEN_ALERT_STATUSES = ("new", "acknowledged", "investigating")
HOUR = timedelta(hours=1)

_SORTS = {
    "-risk_score": (Asset.risk_score.desc(), Asset.id.asc()),
    "-last_seen": (Asset.last_seen.desc(), Asset.id.desc()),
    "ip": (Asset.ip.asc(), Asset.id.asc()),
    "hostname": (Asset.hostname.asc(), Asset.id.asc()),
    "-alert_count": (Asset.alert_count.desc(), Asset.id.asc()),
}
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def _utc(dt: datetime | None) -> datetime | None:
    return ensure_utc(dt)


def _dt_key(dt: datetime | None) -> datetime:
    return ensure_utc(dt) or datetime.min.replace(tzinfo=ensure_utc(utcnow()).tzinfo)


def _is_ip_literal(value: Any) -> bool:
    return network.is_valid_ip(value)


# ---------------------------------------------------------------------------
# Filtering / listing
# ---------------------------------------------------------------------------
def _asset_conditions(
    *,
    q: str | None = None,
    status: str | None = None,
    is_internal: bool | None = None,
    device_type: str | None = None,
    importance: str | None = None,
    risk_level: str | None = None,
    group_name: str | None = None,
    department: str | None = None,
    owner: str | None = None,
    include_merged: bool = False,
) -> list[Any]:
    conds: list[Any] = []
    if status:
        conds.append(Asset.status == status)
    elif not include_merged:
        conds.append(Asset.status != "merged")
    if is_internal is not None:
        conds.append(Asset.is_internal.is_(bool(is_internal)))
    if device_type:
        conds.append(Asset.device_type == device_type)
    if importance:
        conds.append(Asset.importance == importance)
    if risk_level:
        conds.append(Asset.risk_level == risk_level)
    if group_name:
        conds.append(Asset.group_name == group_name)
    if department:
        conds.append(Asset.department == department)
    if owner:
        conds.append(Asset.owner == owner)
    if q:
        like = f"%{q.strip()}%"
        conds.append(
            or_(
                Asset.ip.like(like),
                Asset.mac.like(like),
                Asset.hostname.like(like),
                Asset.os_guess.like(like),
                Asset.vendor.like(like),
                Asset.owner.like(like),
                Asset.department.like(like),
                Asset.notes.like(like),
            )
        )
    return conds


def _sort_key(sort: str):
    """Sort key matching the SQL _SORTS definitions, applied after risk refresh."""
    if sort == "-last_seen":
        return lambda a: (0 if a.last_seen is None else -_dt_key(a.last_seen).timestamp(), -a.id)
    if sort == "ip":
        return lambda a: (a.ip or "", a.id)
    if sort == "hostname":
        return lambda a: (a.hostname or "", a.id)
    if sort == "-alert_count":
        return lambda a: (-(a.alert_count or 0), a.id)
    return lambda a: (-(a.risk_score or 0.0), a.id)


def list_assets(db: Session, params: Any, *, filters: dict[str, Any]) -> dict[str, Any]:
    tag = filters.get("tag")
    sort = filters.get("sort") or "-risk_score"
    risk_level = filters.get("risk_level")
    conds = _asset_conditions(**{k: filters.get(k) for k in (
        "q", "status", "is_internal", "device_type", "importance",
        "group_name", "department", "owner", "include_merged",
    )})
    rows = list(db.scalars(select(Asset).where(*conds)).all())
    if tag:
        rows = [a for a in rows if tag in (a.tags or [])]
    # risk score/level are derived from live signals: refresh first so that
    # risk_level filtering and -risk_score sorting reflect current values.
    ctx = _build_risk_context(db, rows) if len(rows) >= 2 else None
    for asset in rows:
        _refresh_risk(db, asset, ctx=ctx)
    if risk_level:
        rows = [a for a in rows if a.risk_level == risk_level]
    rows.sort(key=_sort_key(sort))
    total = len(rows)
    rows = rows[params.offset : params.offset + params.limit]
    items = [asset_to_dict(asset) for asset in rows]
    db.commit()
    return page_response(items, total, params.page, params.page_size)


def get_asset_or_404(db: Session, asset_id: int) -> Asset:
    asset = db.get(Asset, asset_id)
    if asset is None:
        raise NotFoundError("资产不存在", details={"asset_id": asset_id})
    return asset


def _require_active(asset: Asset) -> None:
    if asset.status == "merged":
        raise ConflictError(
            "资产已被合并",
            details={"asset_id": asset.id, "merged_into_id": asset.merged_into_id},
        )


# ---------------------------------------------------------------------------
# Risk scoring
# ---------------------------------------------------------------------------
def _service_ports(services: Iterable[Any]) -> set[int]:
    ports: set[int] = set()
    for item in services or []:
        val: Any = None
        if isinstance(item, bool):
            continue
        if isinstance(item, int):
            val = item
        elif isinstance(item, str):
            text = item.strip()
            if ":" in text:
                text = text.rsplit(":", 1)[-1]
            val = text
        elif isinstance(item, dict):
            for key in ("port", "dst_port", "port_number", "number"):
                if item.get(key) is not None:
                    val = item.get(key)
                    break
        try:
            port = int(val) if val is not None else None
        except (TypeError, ValueError):
            port = None
        if port is not None and 0 < port < 65536:
            ports.add(port)
    return ports


def _incident_matches(incident: Incident, asset: Asset) -> bool:
    ids = incident.affected_asset_ids or []
    try:
        if asset.id in ids:
            return True
    except TypeError:
        pass
    return bool(asset.ip and asset.ip in (incident.src_ip, incident.dst_ip))


class _RiskContext:
    """Bulk-loaded risk inputs shared by every asset in one list request."""

    __slots__ = ("alerts_by_asset", "incident_counts", "ioc_types")

    def __init__(self) -> None:
        self.alerts_by_asset: dict[int, list[Any]] = {}
        self.incident_counts: dict[int, int] = {}
        self.ioc_types: dict[int, list[str]] = {}


def _group_alert_rows(db: Session, asset_ids: set[int], ip_to_assets: dict[str, list[int]]) -> dict[int, list[dict[str, Any]]]:
    """Aggregate matching alerts by asset in SQL.

    The old query fetched every matching Alert ORM row (hundreds of thousands
    of alert rows on production when assets cover many IPs).  Grouping by the
    matching columns and counting in SQL keeps the same scoring semantics
    while returning only distinct (asset/ip/severity/type/source) groups.
    """
    ips = list(ip_to_assets)
    conds = [Alert.asset_id.in_(asset_ids)] if asset_ids else []
    if ips:
        conds.extend([Alert.src_ip.in_(ips), Alert.dst_ip.in_(ips)])
    if not conds:
        return {}
    grouped = db.execute(
        select(
            Alert.asset_id,
            Alert.src_ip,
            Alert.dst_ip,
            Alert.severity,
            Alert.alert_type,
            Alert.source,
            func.count(Alert.id),
            func.max(Alert.last_seen),
            func.max(Alert.first_seen),
        )
        .where(or_(*conds))
        .group_by(
            Alert.asset_id, Alert.src_ip, Alert.dst_ip,
            Alert.severity, Alert.alert_type, Alert.source,
        )
    ).all()
    out: dict[int, list[dict[str, Any]]] = {}
    for (asset_id, src_ip, dst_ip, severity, alert_type, source, count, max_last, max_first) in grouped:
        targets: set[int] = set()
        if asset_id is not None and asset_id in asset_ids:
            targets.add(int(asset_id))
        if src_ip in ip_to_assets:
            targets.update(ip_to_assets[src_ip])
        if dst_ip in ip_to_assets:
            targets.update(ip_to_assets[dst_ip])
        if not targets:
            continue
        entry = {
            "count": int(count or 0),
            "severity": severity,
            "alert_type": alert_type,
            "source": source,
            "last_seen": max_last,
            "first_seen": max_first,
        }
        for target in targets:
            out.setdefault(target, []).append(entry)
    return out


def _build_risk_context(db: Session, assets: list[Asset]) -> _RiskContext:
    """Load alert / incident / IOC signals once for a whole batch of assets."""
    ctx = _RiskContext()
    asset_ids = {a.id for a in assets}
    ip_to_assets: dict[str, list[int]] = {}
    for a in assets:
        if a.ip:
            ip_to_assets.setdefault(a.ip, []).append(a.id)

    ctx.alerts_by_asset = _group_alert_rows(db, asset_ids, ip_to_assets)

    ips = set(ip_to_assets)
    incident_conds = [
        Incident.src_ip.in_(ips),
        Incident.dst_ip.in_(ips),
    ]
    incident_stmt = select(Incident.src_ip, Incident.dst_ip, Incident.affected_asset_ids)
    if asset_ids and len(asset_ids) <= 200:
        incident_conds.extend(
            cast(Incident.affected_asset_ids, String).like(f"%{asset_id}%")
            for asset_id in asset_ids
        )
        incident_stmt = incident_stmt.where(or_(*incident_conds))
    incident_rows = db.execute(incident_stmt).all()
    for inc in incident_rows:
        matched: set[int] = set()
        for x in inc.affected_asset_ids or []:
            try:
                if x in asset_ids:
                    matched.add(x)
            except TypeError:
                continue
        if inc.src_ip in ip_to_assets:
            matched.update(ip_to_assets[inc.src_ip])
        if inc.dst_ip in ip_to_assets:
            matched.update(ip_to_assets[inc.dst_ip])
        for target in matched:
            ctx.incident_counts[target] = ctx.incident_counts.get(target, 0) + 1

    watched_values = {
        value
        for a in assets
        for value in ([a.ip] if a.ip else []) + ([a.hostname] if a.hostname else [])
    }
    watched_values |= {value.lower() for value in watched_values}
    ioc_rows = db.execute(
        select(Ioc.ioc_type, Ioc.value, Ioc.normalized_value).where(
            Ioc.is_active.is_(True),
            or_(
                Ioc.value.in_(watched_values),
                Ioc.normalized_value.in_(watched_values),
            ),
        )
    ).all()
    by_value: dict[str, list[tuple[int, str]]] = {}
    by_norm: dict[str, list[tuple[int, str]]] = {}
    for idx, row in enumerate(ioc_rows):
        entry = (idx, str(row.ioc_type))
        if row.value is not None:
            by_value.setdefault(row.value, []).append(entry)
        if row.normalized_value is not None:
            by_norm.setdefault(row.normalized_value, []).append(entry)
    for a in assets:
        raw = [a.ip] + ([a.hostname] if a.hostname else [])
        found: dict[int, str] = {}
        for value in raw:
            for idx, typ in by_value.get(value, ()):
                found.setdefault(idx, typ)
        for value in [v.lower() for v in raw] + raw:
            for idx, typ in by_norm.get(value, ()):
                found.setdefault(idx, typ)
        if found:
            ctx.ioc_types[a.id] = [found[i] for i in sorted(found)]
    return ctx


def _refresh_risk(
    db: Session, asset: Asset, *, sync_counts: bool = True, ctx: _RiskContext | None = None
) -> dict[str, Any]:
    """Recompute risk score/level from alerts, incidents, IOCs and exposure.

    Pass ``ctx`` (from ``_build_risk_context``) to reuse bulk-loaded signals;
    without it the inputs are queried for this single asset only.
    """
    ip = asset.ip
    if ctx is None:
        alert_rows = _group_alert_rows(db, {asset.id}, {ip: [asset.id]} if ip else {}).get(asset.id, [])
        incident_rows = db.execute(
            select(Incident.src_ip, Incident.dst_ip, Incident.affected_asset_ids)
        ).all()
        incident_count = sum(1 for inc in incident_rows if _incident_matches(inc, asset))
        ioc_values = [ip]
        if asset.hostname:
            ioc_values.append(asset.hostname)
        ioc_rows = db.execute(
            select(Ioc.ioc_type).where(
                Ioc.is_active.is_(True),
                or_(Ioc.value.in_(ioc_values), Ioc.normalized_value.in_([v.lower() for v in ioc_values] + ioc_values)),
            )
        ).all()
        ioc_types = [row.ioc_type for row in ioc_rows]
    else:
        alert_rows = ctx.alerts_by_asset.get(asset.id, [])
        incident_count = ctx.incident_counts.get(asset.id, 0)
        ioc_types = ctx.ioc_types.get(asset.id, [])
    factors: list[dict[str, Any]] = []
    severity_counts: dict[str, int] = {}
    alert_score = 0
    last_alert_at: datetime | None = None
    anomaly_count = 0
    alert_total = 0
    for row in alert_rows:
        if isinstance(row, dict):
            cnt = int(row.get("count") or 0)
            sev = (row.get("severity") or "medium").lower()
            atype = (row.get("alert_type") or "").lower()
            source = row.get("source")
            ts = row.get("last_seen") or row.get("first_seen")
        else:
            cnt = 1
            sev = (row.severity or "medium").lower()
            atype = (row.alert_type or "").lower()
            source = row.source
            ts = row.last_seen or row.first_seen
        alert_total += cnt
        severity_counts[sev] = severity_counts.get(sev, 0) + cnt
        alert_score += SEVERITY_WEIGHT.get(sev, 3) * cnt
        if ts is not None and (last_alert_at is None or _dt_key(ts) > _dt_key(last_alert_at)):
            last_alert_at = ts
        if atype in ANOMALY_ALERT_TYPES or (source or "").lower() == "anomaly":
            anomaly_count += cnt
    alert_score = min(40, alert_score)
    if alert_score:
        detail = "关联告警 %d 条" % alert_total
        parts = [f"{k} {v}" for k, v in sorted(severity_counts.items())]
        if parts:
            detail += "（" + " / ".join(parts) + "）"
        factors.append({"factor": "alerts", "weight": alert_score, "detail": detail})

    incident_score = min(20, 5 * incident_count)
    if incident_score:
        factors.append({
            "factor": "incidents",
            "weight": incident_score,
            "detail": f"关联安全事件 {incident_count} 个",
        })

    ioc_score = min(20, 8 * len(ioc_types))
    if ioc_score:
        factors.append({
            "factor": "threat_intel",
            "weight": ioc_score,
            "detail": f"命中 {len(ioc_types)} 个威胁情报 IOC（{', '.join(str(t) for t in ioc_types[:3])}）",
        })

    anomaly_score = min(12, 4 * anomaly_count)
    if anomaly_score:
        factors.append({
            "factor": "anomalies",
            "weight": anomaly_score,
            "detail": f"异常行为类告警 {anomaly_count} 条",
        })

    exposure_score = 0 if asset.is_internal else 5
    if exposure_score:
        factors.append({"factor": "external_exposure", "weight": exposure_score, "detail": "外部暴露资产"})

    risky = sorted(_service_ports(asset.services) & RISKY_PORTS)
    risky_score = min(10, 3 * len(risky))
    if risky_score:
        factors.append({
            "factor": "risky_services",
            "weight": risky_score,
            "detail": "暴露高风险服务端口: " + ", ".join(str(p) for p in risky),
        })

    importance_score = {"critical": 5, "high": 3}.get(asset.importance or "", 0)
    if importance_score:
        factors.append({
            "factor": "importance",
            "weight": importance_score,
            "detail": f"资产重要级别 {asset.importance}",
        })

    total = round(min(100.0, float(sum(f["weight"] for f in factors))), 1)
    if total >= 80:
        level = "critical"
    elif total >= 60:
        level = "high"
    elif total >= 30:
        level = "medium"
    else:
        level = "low"

    asset.risk_score = total
    asset.risk_level = level
    if sync_counts:
        asset.alert_count = alert_total
        asset.incident_count = incident_count
        asset.last_alert_at = last_alert_at
    return {
        "risk_score": total,
        "risk_level": level,
        "factors": factors,
    }


# ---------------------------------------------------------------------------
# CRUD
# ---------------------------------------------------------------------------
def _normalize_optional_text(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def _asset_from_payload(
    payload: AssetCreate | SubnetBatchCreate,
    ip: str,
    *,
    now: datetime,
    internal_cidrs: list[str],
) -> Asset:
    """Build a new Asset from create payload fields, applied to ``ip``.

    Shared by ``create_asset`` and ``batch_create_subnet`` so both paths apply
    exactly the same normalization and defaults to every field. Mutable JSON
    values are copied per row so assets never share list/dict instances.
    """
    return Asset(
        ip=ip,
        mac=payload.mac,
        hostname=_normalize_optional_text(payload.hostname),
        os_guess=_normalize_optional_text(payload.os_guess),
        device_type=payload.device_type or "unknown",
        vendor=_normalize_optional_text(payload.vendor),
        model=_normalize_optional_text(payload.model),
        importance=payload.importance or "medium",
        owner=_normalize_optional_text(payload.owner),
        department=_normalize_optional_text(payload.department),
        group_name=_normalize_optional_text(payload.group_name),
        tags=list(payload.tags or []),
        is_internal=(
            payload.is_internal
            if payload.is_internal is not None
            else network.infer_is_internal(ip, internal_cidrs)
        ),
        status=payload.status or "confirmed",
        discovery_sources=list(payload.discovery_sources or ["manual"]),
        services=copy.deepcopy(payload.services or []),
        notes=_normalize_optional_text(payload.notes),
        extra=copy.deepcopy(payload.extra or {}),
        first_seen=now,
        last_seen=now,
    )


def create_asset(db: Session, payload: AssetCreate, *, request: Any = None, user: Any = None) -> Asset:
    existing = db.scalar(select(Asset).where(Asset.ip == payload.ip))
    if existing is not None:
        raise ConflictError("该 IP 的资产已存在", details={"existing_id": existing.id, "ip": existing.ip})
    nets = network.get_network_settings(db)
    now = utcnow()
    asset = _asset_from_payload(payload, payload.ip, now=now, internal_cidrs=nets["internal_cidrs"])
    db.add(asset)
    db.flush()
    _refresh_risk(db, asset)
    write_audit(
        db,
        request=request,
        user=user,
        action="asset.create",
        resource_type="asset",
        resource_id=asset.id,
        detail={"ip": asset.ip, "is_internal": asset.is_internal},
    )
    db.commit()
    db.refresh(asset)
    return asset


def batch_create_subnet(
    db: Session,
    payload: SubnetBatchCreate,
    *,
    request: Any = None,
    user: Any = None,
) -> dict[str, Any]:
    """Atomically add one asset per host address of a CIDR block.

    * Host expansion follows stdlib ``ipaddress`` semantics: IPv4 skips the
      network and broadcast addresses (except /31 and /32); IPv6 skips only the
      subnet-router anycast (network) address (except /127 and /128).
    * More than ``MAX_SUBNET_HOSTS`` hosts is rejected with a 422 before any
      write; hosts already present in the inventory are skipped untouched.
    * All new rows, their risk scores and one audit record commit in a single
      transaction. Risk inputs are bulk-loaded once (``_build_risk_context``)
      rather than queried per asset; the response embeds at most
      ``MAX_SUBNET_RESPONSE_ITEMS`` created asset objects.
    """
    try:
        net = parse_cidr(payload.cidr)
    except ValueError as exc:
        message = str(exc)
        raise ValidationAppError(message, details=[{"field": "cidr", "message": message}]) from None
    host_count = subnet_host_count(net)
    if host_count > MAX_SUBNET_HOSTS:
        message = (
            f"网段 {net} 包含 {host_count} 个主机地址，超过单次最大主机数 {MAX_SUBNET_HOSTS}，"
            "请拆分为更小的网段"
        )
        raise ValidationAppError(
            message,
            details=[
                {
                    "field": "cidr",
                    "message": message,
                    "host_count": host_count,
                    "max_hosts": MAX_SUBNET_HOSTS,
                }
            ],
        )
    cidr = str(net)
    hosts = [str(addr) for addr in net.hosts()]

    existing_ips: set[str] = set()
    for start in range(0, len(hosts), SUBNET_LOOKUP_CHUNK):
        chunk = hosts[start : start + SUBNET_LOOKUP_CHUNK]
        existing_ips.update(db.scalars(select(Asset.ip).where(Asset.ip.in_(chunk))).all())
    skipped_ips = [ip for ip in hosts if ip in existing_ips]
    new_ips = [ip for ip in hosts if ip not in existing_ips]

    created: list[Asset] = []
    if new_ips:
        nets = network.get_network_settings(db)
        now = utcnow()
        created = [
            _asset_from_payload(payload, ip, now=now, internal_cidrs=nets["internal_cidrs"])
            for ip in new_ips
        ]
        db.add_all(created)
        db.flush()
        ctx = _build_risk_context(db, created)
        for asset in created:
            _refresh_risk(db, asset, ctx=ctx)

    # Serialize before commit so the response needs no per-row refresh.
    created_items = [asset_to_dict(asset) for asset in created[:MAX_SUBNET_RESPONSE_ITEMS]]
    created_ids = [asset.id for asset in created]
    write_audit(
        db,
        request=request,
        user=user,
        action="asset.batch_subnet",
        resource_type="asset",
        detail={
            "cidr": cidr,
            "host_count": host_count,
            "created_count": len(created),
            "skipped_existing": len(skipped_ips),
            "skipped_ips": skipped_ips[:MAX_SUBNET_RESPONSE_ITEMS],
            "created_ids": created_ids[:MAX_SUBNET_RESPONSE_ITEMS],
        },
    )
    db.commit()
    return {
        "cidr": cidr,
        "host_count": host_count,
        "created_count": len(created),
        "skipped_existing": len(skipped_ips),
        "skipped_ips": skipped_ips,
        "created": created_items,
        "created_truncated": len(created) > len(created_items),
    }


def update_asset(db: Session, asset_id: int, payload: AssetUpdate, *, request: Any = None, user: Any = None) -> Asset:
    asset = get_asset_or_404(db, asset_id)
    _require_active(asset)
    data = payload.model_dump(exclude_unset=True)
    changed: list[str] = []
    for field, value in data.items():
        if field in ("tags", "services", "extra", "discovery_sources"):
            if value is None:
                continue
            setattr(asset, field, value)
            changed.append(field)
        elif field in ("hostname", "os_guess", "vendor", "model", "owner", "department", "group_name", "notes"):
            setattr(asset, field, _normalize_optional_text(value))
            changed.append(field)
        elif field == "mac":
            asset.mac = value
            changed.append(field)
        elif field in ("device_type", "importance", "status", "is_internal"):
            if value is None:
                continue
            setattr(asset, field, value)
            changed.append(field)
        elif field == "ip":  # pragma: no cover - blocked by schema extra="forbid"
            raise ValidationAppError("ip 不可修改", details=[{"field": "ip", "message": "ip 为不可变字段"}])
    _refresh_risk(db, asset)
    write_audit(
        db,
        request=request,
        user=user,
        action="asset.update",
        resource_type="asset",
        resource_id=asset.id,
        detail={"ip": asset.ip, "fields": changed},
    )
    db.commit()
    db.refresh(asset)
    return asset


def delete_asset(db: Session, asset_id: int, *, request: Any = None, user: Any = None) -> None:
    asset = get_asset_or_404(db, asset_id)
    ip = asset.ip
    db.execute(update(Alert).where(Alert.asset_id == asset_id).values(asset_id=None))
    db.execute(update(Flow).where(Flow.src_asset_id == asset_id).values(src_asset_id=None))
    db.execute(update(Flow).where(Flow.dst_asset_id == asset_id).values(dst_asset_id=None))
    db.execute(update(DnsRecord).where(DnsRecord.asset_id == asset_id).values(asset_id=None))
    db.execute(update(TlsSession).where(TlsSession.asset_id == asset_id).values(asset_id=None))
    db.execute(update(LogEntry).where(LogEntry.src_asset_id == asset_id).values(src_asset_id=None))
    db.execute(update(LogEntry).where(LogEntry.dst_asset_id == asset_id).values(dst_asset_id=None))
    db.execute(
        update(AssetDiscoveryCandidate)
        .where(AssetDiscoveryCandidate.asset_id == asset_id)
        .values(asset_id=None)
    )
    for inc in db.scalars(select(Incident)).all():
        ids = list(inc.affected_asset_ids or [])
        if asset_id in ids:
            inc.affected_asset_ids = [x for x in ids if x != asset_id]
            flag_modified(inc, "affected_asset_ids")
    db.delete(asset)
    write_audit(
        db,
        request=request,
        user=user,
        action="asset.delete",
        resource_type="asset",
        resource_id=asset_id,
        detail={"ip": ip},
    )
    db.commit()


def batch_delete_assets(db: Session, asset_ids: list[int], *, request: Any = None, user: Any = None) -> dict[str, Any]:
    """Delete multiple assets in one transaction; missing ids are reported, not fatal.

    Reuses the same reference cleanup as delete_asset but commits once and writes
    a single bulk audit record (plus per-asset outcome summary).
    """
    ids: list[int] = []
    for raw in asset_ids:
        try:
            value = int(raw)
        except (TypeError, ValueError):
            continue
        if value > 0 and value not in ids:
            ids.append(value)
    if not ids:
        raise ValidationAppError("ids 不能为空", details=[{"field": "ids", "message": "至少包含一项"}])
    found = {a.id: a for a in db.scalars(select(Asset).where(Asset.id.in_(ids))).all()}
    deleted_ids: list[int] = []
    missing_ids: list[int] = []
    for asset_id in ids:
        asset = found.get(asset_id)
        if asset is None:
            missing_ids.append(asset_id)
            continue
        ip = asset.ip
        db.execute(update(Alert).where(Alert.asset_id == asset_id).values(asset_id=None))
        db.execute(update(Flow).where(Flow.src_asset_id == asset_id).values(src_asset_id=None))
        db.execute(update(Flow).where(Flow.dst_asset_id == asset_id).values(dst_asset_id=None))
        db.execute(update(DnsRecord).where(DnsRecord.asset_id == asset_id).values(asset_id=None))
        db.execute(update(TlsSession).where(TlsSession.asset_id == asset_id).values(asset_id=None))
        db.execute(update(LogEntry).where(LogEntry.src_asset_id == asset_id).values(src_asset_id=None))
        db.execute(update(LogEntry).where(LogEntry.dst_asset_id == asset_id).values(dst_asset_id=None))
        db.execute(
            update(AssetDiscoveryCandidate)
            .where(AssetDiscoveryCandidate.asset_id == asset_id)
            .values(asset_id=None)
        )
        for inc in db.scalars(select(Incident)).all():
            affected = list(inc.affected_asset_ids or [])
            if asset_id in affected:
                inc.affected_asset_ids = [x for x in affected if x != asset_id]
                flag_modified(inc, "affected_asset_ids")
        db.delete(asset)
        deleted_ids.append(asset_id)
    db.flush()
    write_audit(
        db,
        request=request,
        user=user,
        action="asset.batch_delete",
        resource_type="asset",
        resource_id=None,
        detail={"deleted": len(deleted_ids), "deleted_ids": deleted_ids[:100], "missing_ids": missing_ids[:100]},
    )
    db.commit()
    return {"deleted": len(deleted_ids), "deleted_ids": deleted_ids, "missing_ids": missing_ids}


# ---------------------------------------------------------------------------
# Merge
# ---------------------------------------------------------------------------
def merge_assets(
    db: Session,
    asset_id: int,
    merge_asset_ids: list[int],
    *,
    request: Any = None,
    user: Any = None,
) -> dict[str, Any]:
    target = get_asset_or_404(db, asset_id)
    _require_active(target)
    if asset_id in merge_asset_ids:
        raise ValidationAppError(
            "不能将资产与自身合并",
            details=[{"field": "merge_asset_ids", "message": "目标资产不可出现在被合并列表中"}],
        )
    sources: list[Asset] = []
    for sid in merge_asset_ids:
        src = db.get(Asset, sid)
        if src is None:
            raise NotFoundError("被合并的资产不存在", details={"asset_id": sid})
        if src.status == "merged":
            raise ConflictError("被合并资产已被合并", details={"asset_id": sid, "merged_into_id": src.merged_into_id})
        if src.id == target.id:
            raise ValidationAppError("不能将资产与自身合并", details=[{"field": "merge_asset_ids"}])
        sources.append(src)

    counts = {"alerts": 0, "flows": 0, "dns": 0, "tls": 0, "logs": 0, "files": 0, "incidents": 0}
    for src in sources:
        sid = src.id
        counts["alerts"] += int(
            db.execute(update(Alert).where(Alert.asset_id == sid).values(asset_id=target.id)).rowcount or 0
        )
        counts["flows"] += int(
            db.scalar(
                select(func.count()).select_from(Flow).where(or_(Flow.src_asset_id == sid, Flow.dst_asset_id == sid))
            )
            or 0
        )
        db.execute(update(Flow).where(Flow.src_asset_id == sid).values(src_asset_id=target.id))
        db.execute(update(Flow).where(Flow.dst_asset_id == sid).values(dst_asset_id=target.id))
        counts["dns"] += int(
            db.execute(update(DnsRecord).where(DnsRecord.asset_id == sid).values(asset_id=target.id)).rowcount or 0
        )
        counts["tls"] += int(
            db.execute(update(TlsSession).where(TlsSession.asset_id == sid).values(asset_id=target.id)).rowcount or 0
        )
        counts["logs"] += int(
            db.scalar(
                select(func.count())
                .select_from(LogEntry)
                .where(or_(LogEntry.src_asset_id == sid, LogEntry.dst_asset_id == sid))
            )
            or 0
        )
        db.execute(update(LogEntry).where(LogEntry.src_asset_id == sid).values(src_asset_id=target.id))
        db.execute(update(LogEntry).where(LogEntry.dst_asset_id == sid).values(dst_asset_id=target.id))
        db.execute(
            update(AssetDiscoveryCandidate)
            .where(AssetDiscoveryCandidate.asset_id == sid)
            .values(asset_id=target.id)
        )
        for inc in db.scalars(select(Incident)).all():
            ids = list(inc.affected_asset_ids or [])
            if sid in ids:
                new_ids: list[int] = []
                for x in ids:
                    y = target.id if x == sid else x
                    if y not in new_ids:
                        new_ids.append(y)
                inc.affected_asset_ids = new_ids
                flag_modified(inc, "affected_asset_ids")
                counts["incidents"] += 1

        # cumulative counters
        target.alert_count = int(target.alert_count or 0) + int(src.alert_count or 0)
        target.incident_count = int(target.incident_count or 0) + int(src.incident_count or 0)
        # tags union
        merged_tags = list(target.tags or [])
        for tag in src.tags or []:
            if tag not in merged_tags:
                merged_tags.append(tag)
        target.tags = merged_tags
        # services union by port
        if src.services:
            seen_ports = _service_ports(target.services or [])
            combined = list(target.services or [])
            for svc in src.services:
                svc_ports = _service_ports([svc])
                if not svc_ports or not (svc_ports & seen_ports):
                    combined.append(svc)
                    seen_ports |= svc_ports
            target.services = combined
        # first/last seen span
        candidates_first = [d for d in (target.first_seen, src.first_seen) if d is not None]
        if candidates_first:
            target.first_seen = min(candidates_first, key=_dt_key)
        candidates_last = [d for d in (target.last_seen, src.last_seen) if d is not None]
        if candidates_last:
            target.last_seen = max(candidates_last, key=_dt_key)
        candidates_alert = [d for d in (target.last_alert_at, src.last_alert_at) if d is not None]
        if candidates_alert:
            target.last_alert_at = max(candidates_alert, key=_dt_key)
        src.status = "merged"
        src.merged_into_id = target.id

    _refresh_risk(db, target, sync_counts=False)
    write_audit(
        db,
        request=request,
        user=user,
        action="asset.merge",
        resource_type="asset",
        resource_id=target.id,
        detail={"ip": target.ip, "merged_ids": list(merge_asset_ids), "updated": counts},
    )
    db.commit()
    db.refresh(target)
    return {
        "asset": asset_to_dict(target),
        "merged_ids": list(merge_asset_ids),
        "updated": counts,
    }


# ---------------------------------------------------------------------------
# Profile
# ---------------------------------------------------------------------------
def _alert_brief(a: Alert) -> dict[str, Any]:
    return {
        "id": a.id,
        "alert_uid": a.alert_uid,
        "title": a.title,
        "severity": a.severity,
        "status": a.status,
        "alert_type": a.alert_type,
        "source": a.source,
        "src_ip": a.src_ip,
        "dst_ip": a.dst_ip,
        "first_seen": to_iso(a.first_seen),
        "last_seen": to_iso(a.last_seen),
    }


def get_profile(db: Session, asset_id: int) -> dict[str, Any]:
    asset = get_asset_or_404(db, asset_id)
    risk = _refresh_risk(db, asset)
    db.commit()
    db.refresh(asset)
    ip = asset.ip
    now = utcnow()
    since = now - 24 * HOUR

    # --- alerts ---
    alerts = list(
        db.scalars(select(Alert).where(or_(Alert.asset_id == asset.id, Alert.src_ip == ip, Alert.dst_ip == ip))).all()
    )
    by_severity: dict[str, int] = {}
    for a in alerts:
        sev = a.severity or "unknown"
        by_severity[sev] = by_severity.get(sev, 0) + 1
    open_count = sum(1 for a in alerts if (a.status or "") in OPEN_ALERT_STATUSES)
    recent_alerts = sorted(alerts, key=lambda a: _dt_key(a.last_seen or a.first_seen or a.created_at), reverse=True)[:10]

    # --- incidents ---
    incidents = [inc for inc in db.scalars(select(Incident)).all() if _incident_matches(inc, asset)]
    recent_incidents = sorted(incidents, key=lambda i: _dt_key(i.last_seen or i.first_seen or i.created_at), reverse=True)[:5]

    # --- flows (24h) ---
    flows = list(
        db.scalars(
            select(Flow).where(
                Flow.start_time >= since,
                or_(
                    Flow.src_asset_id == asset.id,
                    Flow.dst_asset_id == asset.id,
                    Flow.src_ip == ip,
                    Flow.dst_ip == ip,
                ),
            )
        ).all()
    )
    bytes_in = 0
    bytes_out = 0
    peers: dict[str, dict[str, Any]] = {}
    for f in flows:
        total_bytes = int(f.bytes_total or 0)
        if f.dst_ip == ip:
            bytes_in += total_bytes
        if f.src_ip == ip:
            bytes_out += total_bytes
        peer_ip = None
        if f.src_ip == ip and f.dst_ip != ip:
            peer_ip = f.dst_ip
        elif f.dst_ip == ip and f.src_ip != ip:
            peer_ip = f.src_ip
        elif f.src_ip != ip:
            peer_ip = f.src_ip
        if peer_ip:
            entry = peers.setdefault(peer_ip, {"ip": peer_ip, "bytes": 0, "count": 0})
            entry["bytes"] += total_bytes
            entry["count"] += 1
    top_peers = sorted(peers.values(), key=lambda x: (-x["bytes"], x["ip"]))[:10]

    # --- logs (24h) ---
    log_conds = or_(
        LogEntry.src_ip == ip, LogEntry.dst_ip == ip,
        LogEntry.src_asset_id == asset.id, LogEntry.dst_asset_id == asset.id,
    )
    logs_total = int(db.scalar(select(func.count()).select_from(LogEntry).where(LogEntry.event_time >= since, log_conds)) or 0)
    recent_logs = list(
        db.scalars(
            select(LogEntry).where(LogEntry.event_time >= since, log_conds)
            .order_by(LogEntry.event_time.desc(), LogEntry.id.desc())
            .limit(5)
        ).all()
    )

    # --- files ---
    files = list(
        db.scalars(
            select(RecoveredFile)
            .where(or_(RecoveredFile.source_ip == ip, RecoveredFile.dest_ip == ip))
            .order_by(RecoveredFile.first_seen.desc(), RecoveredFile.id.desc())
            .limit(10)
        ).all()
    )

    # --- iocs ---
    ioc_values = [ip] + ([asset.hostname] if asset.hostname else [])
    iocs = list(
        db.scalars(
            select(Ioc).where(
                or_(Ioc.value.in_(ioc_values), Ioc.normalized_value.in_([v.lower() for v in ioc_values] + ioc_values))
            )
            .order_by(Ioc.id.desc())
            .limit(10)
        ).all()
    )

    # --- timeline ---
    timeline: list[dict[str, Any]] = []
    if asset.first_seen is not None:
        timeline.append({"time": to_iso(asset.first_seen), "kind": "asset", "title": "资产首次发现", "ref_type": "asset", "ref_id": asset.id})
    for a in sorted(alerts, key=lambda x: _dt_key(x.first_seen or x.created_at), reverse=True)[:20]:
        timeline.append({
            "time": to_iso(a.first_seen or a.created_at),
            "kind": "alert",
            "title": f"告警: {a.title}",
            "ref_type": "alert",
            "ref_id": a.id,
        })
    for inc in sorted(incidents, key=lambda x: _dt_key(x.first_seen or x.created_at), reverse=True)[:10]:
        timeline.append({
            "time": to_iso(inc.first_seen or inc.created_at),
            "kind": "incident",
            "title": f"事件: {inc.title}",
            "ref_type": "incident",
            "ref_id": inc.id,
        })
    for f in files:
        timeline.append({
            "time": to_iso(f.first_seen or f.created_at),
            "kind": "file",
            "title": f"文件还原: {f.filename or 'unknown'}",
            "ref_type": "file",
            "ref_id": f.id,
        })
    for lg in recent_logs:
        timeline.append({
            "time": to_iso(lg.event_time or lg.received_at),
            "kind": "log",
            "title": f"日志: {(lg.message or lg.action or '')[:80]}",
            "ref_type": "log",
            "ref_id": lg.id,
        })
    for ioc in iocs:
        if ioc.last_hit_at is not None:
            timeline.append({
                "time": to_iso(ioc.last_hit_at),
                "kind": "ioc",
                "title": f"命中情报: {ioc.value}",
                "ref_type": "ioc",
                "ref_id": ioc.id,
            })
    timeline = [e for e in timeline if e.get("time")]
    timeline.sort(key=lambda e: e["time"], reverse=True)
    timeline = timeline[:30]

    return {
        "asset": asset_to_dict(asset),
        "risk": risk,
        "alerts": {
            "total": len(alerts),
            "open": open_count,
            "by_severity": by_severity,
            "recent": [_alert_brief(a) for a in recent_alerts],
        },
        "incidents": {
            "total": len(incidents),
            "recent": [
                {
                    "id": i.id,
                    "incident_uid": i.incident_uid,
                    "title": i.title,
                    "severity": i.severity,
                    "status": i.status,
                    "first_seen": to_iso(i.first_seen),
                    "last_seen": to_iso(i.last_seen),
                }
                for i in recent_incidents
            ],
        },
        "flows": {
            "total_24h": len(flows),
            "bytes_in_24h": bytes_in,
            "bytes_out_24h": bytes_out,
            "top_peers": top_peers,
        },
        "logs": {
            "total_24h": logs_total,
            "recent": [
                {
                    "id": lg.id,
                    "event_time": to_iso(lg.event_time or lg.received_at),
                    "host": lg.host,
                    "severity": lg.severity,
                    "src_ip": lg.src_ip,
                    "dst_ip": lg.dst_ip,
                    "message": (lg.message or "")[:300],
                }
                for lg in recent_logs
            ],
        },
        "files": [
            {
                "id": f.id,
                "filename": f.filename,
                "sha256": f.sha256,
                "av_verdict": f.av_verdict,
                "first_seen": to_iso(f.first_seen),
            }
            for f in files
        ],
        "iocs": [
            {
                "ioc_id": ioc.id,
                "ioc_type": ioc.ioc_type,
                "value": ioc.value,
                "threat_type": ioc.threat_type,
                "last_hit_at": to_iso(ioc.last_hit_at),
            }
            for ioc in iocs
        ],
        "timeline": timeline,
        "generated_at": to_iso(now),
    }


# ---------------------------------------------------------------------------
# Stats
# ---------------------------------------------------------------------------
def get_stats(db: Session) -> dict[str, Any]:
    assets = list(db.scalars(select(Asset).where(Asset.status != "merged")).all())
    ctx = _build_risk_context(db, assets) if len(assets) >= 2 else None
    for asset in assets:
        _refresh_risk(db, asset, ctx=ctx)
    db.commit()
    now = utcnow()
    since = now - 24 * HOUR
    by_status: dict[str, int] = {}
    by_importance: dict[str, int] = {}
    by_risk_level: dict[str, int] = {}
    by_device: dict[str, int] = {}
    internal = 0
    external = 0
    new_24h = 0
    for a in assets:
        by_status[a.status] = by_status.get(a.status, 0) + 1
        imp = a.importance or "medium"
        by_importance[imp] = by_importance.get(imp, 0) + 1
        lvl = a.risk_level or "low"
        by_risk_level[lvl] = by_risk_level.get(lvl, 0) + 1
        dtype = a.device_type or "unknown"
        by_device[dtype] = by_device.get(dtype, 0) + 1
        if a.is_internal:
            internal += 1
        else:
            external += 1
        created = ensure_utc(a.created_at)
        if created is not None and created >= since:
            new_24h += 1
    top_risky = sorted(assets, key=lambda a: (-float(a.risk_score or 0), a.id))[:10]
    pending = int(
        db.scalar(
            select(func.count())
            .select_from(AssetDiscoveryCandidate)
            .where(AssetDiscoveryCandidate.status == "pending")
        )
        or 0
    )
    return {
        "total": len(assets),
        "by_status": by_status,
        "by_device_type": [
            {"device_type": k, "count": v}
            for k, v in sorted(by_device.items(), key=lambda kv: (-kv[1], kv[0]))
        ],
        "by_importance": by_importance,
        "by_risk_level": by_risk_level,
        "internal": internal,
        "external": external,
        "new_24h": new_24h,
        "top_risky": [
            {
                "id": a.id,
                "ip": a.ip,
                "hostname": a.hostname,
                "risk_score": round(float(a.risk_score or 0), 1),
                "risk_level": a.risk_level,
                "alert_count": int(a.alert_count or 0),
            }
            for a in top_risky
        ],
        "discovered_candidates_pending": pending,
    }


# ---------------------------------------------------------------------------
# Import / export
# ---------------------------------------------------------------------------
def _parse_bool_text(value: Any, field: str) -> bool | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and value in (0, 1):
        return bool(value)
    text = str(value).strip().lower()
    if text == "":
        return None
    if text in ("true", "1", "yes", "y", "internal", "内网", "内部"):
        return True
    if text in ("false", "0", "no", "n", "external", "外网", "外部"):
        return False
    raise ValueError(f"{field} 必须为布尔值（true/false/1/0/yes/no）")


def _text_field(raw: dict[str, Any], key: str, max_len: int) -> str | None:
    value = raw.get(key)
    if value is None:
        return None
    if isinstance(value, (dict, list)):
        raise ValueError(f"{key} 必须为字符串")
    text = str(value).strip()
    if not text:
        return None
    if len(text) > max_len:
        raise ValueError(f"{key} 长度不得超过 {max_len}")
    return text


def _parse_import_row(raw: dict[str, Any]) -> dict[str, Any]:
    """Validate one import record; raises ValueError with a user-facing message."""
    if not isinstance(raw, dict):
        raise ValueError("数据行必须为对象")
    ip_raw = raw.get("ip")
    if ip_raw is None or str(ip_raw).strip() == "":
        raise ValueError("缺少必填字段 ip")
    try:
        ip = clean_ip(str(ip_raw))
    except ValueError as exc:
        raise ValueError(str(exc)) from None
    row: dict[str, Any] = {"ip": ip}
    mac_raw = raw.get("mac")
    try:
        row["mac"] = clean_mac(mac_raw if mac_raw not in ("",) else None)
    except ValueError as exc:
        raise ValueError(str(exc)) from None
    for key, max_len in (
        ("hostname", 255),
        ("os_guess", 128),
        ("vendor", 128),
        ("model", 128),
        ("owner", 128),
        ("department", 128),
        ("group_name", 128),
        ("notes", 4000),
    ):
        row[key] = _text_field(raw, key, max_len)
    dt_raw = raw.get("device_type")
    dt = None
    if dt_raw is not None and str(dt_raw).strip():
        dt = str(dt_raw).strip()
        if dt not in DEVICE_TYPES:
            raise ValueError(f"device_type 非法: {dt[:32]}（允许 {', '.join(DEVICE_TYPES)}）")
    row["device_type"] = dt
    imp_raw = raw.get("importance")
    imp = None
    if imp_raw is not None and str(imp_raw).strip():
        imp = str(imp_raw).strip()
        if imp not in IMPORTANCE_VALUES:
            raise ValueError(f"importance 非法: {imp[:32]}（允许 {', '.join(IMPORTANCE_VALUES)}）")
    row["importance"] = imp
    tags_raw = raw.get("tags")
    try:
        if tags_raw is None:
            row["tags"] = []
        elif isinstance(tags_raw, (list, tuple)):
            row["tags"] = clean_tags(tags_raw)
        else:
            text = str(tags_raw).strip()
            row["tags"] = clean_tags([p.strip() for p in text.split("|") if p.strip()]) if text else []
    except ValueError as exc:
        raise ValueError(str(exc)) from None
    try:
        row["is_internal"] = _parse_bool_text(raw.get("is_internal"), "is_internal")
    except ValueError as exc:
        raise ValueError(str(exc)) from None
    return row


def _iter_csv_rows(content: str) -> Iterable[tuple[int, dict[str, Any]]]:
    text = content.lstrip("\ufeff")
    stream = io.StringIO(text)
    reader = csv.reader(stream)
    try:
        header = next(reader)
    except StopIteration:
        raise ValidationAppError("CSV 内容为空", details=[{"field": "content", "message": "缺少表头"}]) from None
    columns = [str(c).strip().lower() for c in header]
    if "ip" not in columns:
        raise ValidationAppError(
            "CSV 缺少 ip 列",
            details=[{"field": "content", "message": "首行必须为表头且包含 ip 列"}],
        )
    for values in reader:
        line = reader.line_num
        if not values or all(not str(v).strip() for v in values):
            continue
        record: dict[str, Any] = {}
        for idx, col in enumerate(columns):
            if not col:
                continue
            record[col] = values[idx] if idx < len(values) else ""
        yield line, record


def _iter_json_rows(content: str) -> Iterable[tuple[int, dict[str, Any]]]:
    text = content.lstrip("\ufeff")
    try:
        data = json.loads(text)
    except (ValueError, TypeError):
        raise ValidationAppError("JSON 内容非法", details=[{"field": "content", "message": "无法解析为 JSON"}]) from None
    if not isinstance(data, list):
        raise ValidationAppError(
            "JSON 内容必须为对象数组",
            details=[{"field": "content", "message": "顶层必须为数组"}],
        )
    for idx, item in enumerate(data, start=1):
        if not isinstance(item, dict):
            yield idx, {"__invalid__": "数组元素必须为对象"}
        else:
            yield idx, {str(k).strip().lower(): v for k, v in item.items()}


def import_assets(db: Session, payload: Any, *, request: Any = None, user: Any = None) -> dict[str, Any]:
    content = payload.content or ""
    if len(content.encode("utf-8")) > MAX_IMPORT_BYTES:
        raise AppError(
            413,
            "PAYLOAD_TOO_LARGE",
            "导入内容超过 2MB 上限",
            details={"limit": "2MB", "max_bytes": MAX_IMPORT_BYTES},
        )
    fmt = payload.format
    mode = payload.mode
    dry_run = bool(payload.dry_run)
    rows = list(_iter_csv_rows(content)) if fmt == "csv" else list(_iter_json_rows(content))
    nets = network.get_network_settings(db)
    internal_cidrs = nets["internal_cidrs"]
    now = utcnow()
    created = updated = skipped = failed = 0
    errors: list[dict[str, Any]] = []
    planned_new: set[str] = set()
    for line, raw in rows:
        if "__invalid__" in raw:
            failed += 1
            errors.append({"line": line, "message": raw["__invalid__"]})
            continue
        try:
            parsed = _parse_import_row(raw)
        except ValueError as exc:
            failed += 1
            errors.append({"line": line, "message": str(exc)})
            continue
        ip = parsed["ip"]
        existing = db.scalar(select(Asset).where(Asset.ip == ip))
        exists = existing is not None or (dry_run and ip in planned_new)
        if exists:
            if mode == "skip":
                skipped += 1
                continue
            if existing is not None and not dry_run:
                for key in ("mac", "hostname", "os_guess", "device_type", "vendor", "model", "importance",
                            "owner", "department", "group_name", "tags", "is_internal", "notes"):
                    value = parsed.get(key)
                    if key == "tags":
                        if value:
                            existing.tags = value
                    elif value is not None:
                        setattr(existing, key, value)
                sources = list(existing.discovery_sources or [])
                if "import" not in sources:
                    sources.append("import")
                    existing.discovery_sources = sources
            updated += 1
            continue
        # new asset
        candidate_asset = Asset(
            ip=ip,
            mac=parsed["mac"],
            hostname=parsed["hostname"],
            os_guess=parsed["os_guess"],
            device_type=parsed["device_type"] or "unknown",
            vendor=parsed["vendor"],
            model=parsed["model"],
            importance=parsed["importance"] or "medium",
            owner=parsed["owner"],
            department=parsed["department"],
            group_name=parsed["group_name"],
            tags=parsed["tags"] or [],
            is_internal=(
                parsed["is_internal"]
                if parsed["is_internal"] is not None
                else network.infer_is_internal(ip, internal_cidrs)
            ),
            status="confirmed",
            discovery_sources=["import"],
            services=[],
            notes=parsed["notes"],
            extra={},
            first_seen=now,
            last_seen=now,
        )
        if dry_run:
            planned_new.add(ip)
        else:
            db.add(candidate_asset)
            db.flush()
            _refresh_risk(db, candidate_asset)
        created += 1
    total = created + updated + skipped + failed
    if not dry_run:
        write_audit(
            db,
            request=request,
            user=user,
            action="asset.import",
            resource_type="asset",
            detail={
                "format": fmt,
                "mode": mode,
                "total": total,
                "created": created,
                "updated": updated,
                "skipped": skipped,
                "failed": failed,
            },
        )
        db.commit()
    else:
        # record the dry-run without touching assets: rollback pending state then write audit
        db.rollback()
        write_audit(
            db,
            request=request,
            user=user,
            action="asset.import.preview",
            resource_type="asset",
            detail={
                "format": fmt,
                "mode": mode,
                "dry_run": True,
                "total": total,
                "created": created,
                "updated": updated,
                "skipped": skipped,
                "failed": failed,
            },
        )
        db.commit()
    return {
        "total": total,
        "created": created,
        "updated": updated,
        "skipped": skipped,
        "failed": failed,
        "errors": errors,
        "dry_run": dry_run,
    }


def import_template_csv() -> str:
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(IMPORT_COLUMNS)
    writer.writerow(IMPORT_TEMPLATE_ROW)
    return out.getvalue()


def export_assets(
    db: Session,
    *,
    filters: dict[str, Any],
    fmt: str = "csv",
    request: Any = None,
    user: Any = None,
) -> dict[str, Any]:
    tag = filters.get("tag")
    conds = _asset_conditions(**{k: filters.get(k) for k in (
        "q", "status", "is_internal", "device_type", "importance", "risk_level",
        "group_name", "department", "owner", "include_merged",
    )})
    stmt = select(Asset).where(*conds).order_by(*_SORTS.get(filters.get("sort") or "-risk_score", _SORTS["-risk_score"]))
    rows = list(db.scalars(stmt).all())
    if tag:
        rows = [a for a in rows if tag in (a.tags or [])]
    if len(rows) > MAX_EXPORT_ROWS:
        raise ValidationAppError(
            f"导出数据量超过上限 {MAX_EXPORT_ROWS} 行",
            details={"limit": MAX_EXPORT_ROWS, "reason": "export_too_large"},
        )
    if fmt == "json":
        content = json.dumps([asset_to_dict(a) for a in rows], ensure_ascii=False, indent=2).encode("utf-8")
        media = "application/json; charset=utf-8"
        ext = "json"
    else:
        out = io.StringIO()
        writer = csv.writer(out, lineterminator="\n")
        writer.writerow(IMPORT_COLUMNS)
        for a in rows:
            writer.writerow([
                safe_csv_cell(v)
                for v in (
                    a.ip,
                    a.mac or "",
                    a.hostname or "",
                    a.os_guess or "",
                    a.device_type or "unknown",
                    a.vendor or "",
                    a.model or "",
                    a.importance or "medium",
                    a.owner or "",
                    a.department or "",
                    a.group_name or "",
                    "|".join(a.tags or []),
                    "true" if a.is_internal else "false",
                    a.notes or "",
                )
            ])
        content = out.getvalue().encode("utf-8")
        media = "text/csv; charset=utf-8"
        ext = "csv"
    write_audit(
        db,
        request=request,
        user=user,
        action="asset.export",
        resource_type="asset",
        detail={"format": fmt, "rows": len(rows)},
    )
    db.commit()
    stamp = utcnow().strftime("%Y%m%dT%H%M%SZ")
    return {
        "content": content,
        "media_type": media,
        "filename": f"assets_{stamp}.{ext}",
        "rows": len(rows),
    }


# ---------------------------------------------------------------------------
# Discovery
# ---------------------------------------------------------------------------
def _iter_answer_ips(answers: Any, query_type: str | None = None) -> list[str]:
    out: list[str] = []
    if not answers:
        return out
    if isinstance(answers, str):
        answers = [answers]
    if not isinstance(answers, (list, tuple)):
        return out
    for item in answers:
        val: Any = None
        if isinstance(item, str):
            text = item.strip()
            if network.is_valid_ip(text):
                val = text
            else:
                m = _IPV4_RE.search(text)
                if m:
                    val = m.group(0)
                else:
                    for token in text.replace(",", " ").split():
                        if network.is_valid_ip(token):
                            val = token
                            break
        elif isinstance(item, dict):
            itype = item.get("type") or item.get("record_type") or item.get("qtype")
            if itype is not None and str(itype).upper() not in ("A", "AAAA"):
                continue
            for key in ("value", "data", "address", "ip", "rdata", "a", "answer"):
                if item.get(key) is not None:
                    val = item.get(key)
                    break
            if val is not None and not network.is_valid_ip(val):
                text = str(val)
                m = _IPV4_RE.search(text)
                val = m.group(0) if m else None
        else:
            continue
        if val is not None and network.is_valid_ip(val):
            norm = network.normalize_ip(val)
            if norm and norm not in out:
                out.append(norm)
    return out


def _cn_from_subject(subject: Any) -> str | None:
    if not subject:
        return None
    for part in str(subject).split(","):
        part = part.strip()
        if part.lower().startswith("cn="):
            val = part[3:].strip().strip('"')
            if val and not network.is_valid_ip(val):
                return val[:255]
    return None


def run_discovery(
    db: Session,
    *,
    lookback_hours: int = 24,
    sources: list[str] | None = None,
    request: Any = None,
    user: Any = None,
) -> dict[str, Any]:
    started = utcnow()
    now = started
    since = now - timedelta(hours=lookback_hours)
    enabled = set(sources or ["flows", "dns", "tls", "logs"])
    nets = network.get_network_settings(db)
    internal_cidrs = nets["internal_cidrs"]
    exclude_cidrs = nets["exclude_cidrs"]
    existing_ips = set(db.scalars(select(Asset.ip)).all())
    candidates = list(db.scalars(select(AssetDiscoveryCandidate).order_by(AssetDiscoveryCandidate.id.asc())).all())
    cand_by_ip: dict[str, AssetDiscoveryCandidate] = {}
    for c in candidates:
        prev = cand_by_ip.get(c.ip)
        if prev is None or (c.status == "pending" and prev.status != "pending"):
            cand_by_ip[c.ip] = c

    found: dict[str, dict[str, Any]] = {}

    def add(
        ip_value: Any,
        source: str,
        *,
        hostname: Any = None,
        device_type: Any = None,
        vendor: Any = None,
        mac: Any = None,
    ) -> None:
        ip = network.normalize_ip(ip_value)
        if ip is None or ip in existing_ips:
            return
        if not network.is_discoverable(ip, internal_cidrs, exclude_cidrs):
            return
        entry = found.get(ip)
        if entry is None:
            entry = {"source": source, "hostname": None, "device_type": None, "vendor": None, "mac": None}
            found[ip] = entry
        if hostname and not _is_ip_literal(str(hostname).strip()):
            host = str(hostname).strip()[:255]
            if host and not entry["hostname"]:
                entry["hostname"] = host
        if device_type and not entry["device_type"]:
            entry["device_type"] = str(device_type)[:64]
        if vendor and not entry["vendor"]:
            entry["vendor"] = str(vendor)[:128]
        if mac and not entry["mac"]:
            try:
                entry["mac"] = clean_mac(mac)
            except ValueError:
                pass

    scanned = {"flows": 0, "dns": 0, "tls": 0, "logs": 0}

    if "flows" in enabled:
        rows = db.execute(
            select(Flow.src_ip, Flow.dst_ip, Flow.dst_port, Flow.app_protocol)
            .where(Flow.start_time >= since)
            .limit(MAX_DISCOVERY_ROWS)
        ).all()
        scanned["flows"] = len(rows)
        for r in rows:
            add(r.src_ip, "flow")
            app = (r.app_protocol or "").upper()
            is_server = app in SERVER_APP_PROTOCOLS or (r.dst_port in SERVER_PORTS)
            add(r.dst_ip, "flow", device_type="server" if is_server else None)

    if "dns" in enabled:
        rows = db.execute(
            select(DnsRecord.src_ip, DnsRecord.query_name, DnsRecord.query_type, DnsRecord.answers)
            .where(DnsRecord.query_time >= since)
            .limit(MAX_DISCOVERY_ROWS)
        ).all()
        scanned["dns"] = len(rows)
        for r in rows:
            add(r.src_ip, "dns")
            for answer_ip in _iter_answer_ips(r.answers, r.query_type):
                add(answer_ip, "dns", hostname=r.query_name)

    if "tls" in enabled:
        rows = db.execute(
            select(TlsSession.src_ip, TlsSession.dst_ip, TlsSession.sni, TlsSession.cert_subject)
            .where(TlsSession.handshake_time >= since)
            .limit(MAX_DISCOVERY_ROWS)
        ).all()
        scanned["tls"] = len(rows)
        for r in rows:
            add(r.src_ip, "tls")
            add(
                r.dst_ip,
                "tls",
                hostname=_cn_from_subject(r.cert_subject) or r.sni,
                device_type="server",
            )

    if "logs" in enabled:
        rows = db.execute(
            select(LogEntry.src_ip, LogEntry.dst_ip, LogEntry.host, LogEntry.vendor)
            .where(LogEntry.event_time >= since)
            .limit(MAX_DISCOVERY_ROWS)
        ).all()
        scanned["logs"] = len(rows)
        for r in rows:
            host = r.host if r.host and not _is_ip_literal(r.host) else None
            add(r.src_ip, "log", hostname=host, vendor=r.vendor)
            add(r.dst_ip, "log", hostname=host)

    created = 0
    updated = 0
    for ip in sorted(found.keys()):
        entry = found[ip]
        fields: dict[str, Any] = {}
        if entry.get("hostname"):
            fields["hostname"] = entry["hostname"]
        if entry.get("device_type"):
            fields["device_type"] = entry["device_type"]
        if entry.get("vendor"):
            fields["vendor"] = entry["vendor"]
        if entry.get("mac"):
            fields["mac"] = entry["mac"]
        cand = cand_by_ip.get(ip)
        if cand is not None and cand.status == "ignored":
            continue
        if cand is not None and cand.status == "confirmed":
            if cand.asset_id is not None and db.get(Asset, cand.asset_id) is not None:
                continue
            # the confirmed asset was deleted: re-open the candidate
            cand.status = "pending"
            cand.asset_id = None
        if cand is None:
            cand = AssetDiscoveryCandidate(
                ip=ip,
                mac=entry.get("mac"),
                hostname=entry.get("hostname"),
                suggested_fields=fields,
                source=entry["source"],
                status="pending",
                first_seen=now,
                last_seen=now,
                seen_count=1,
            )
            db.add(cand)
            cand_by_ip[ip] = cand
            created += 1
        else:
            merged = dict(cand.suggested_fields or {})
            for key, value in fields.items():
                if key == "mac":
                    merged["mac"] = merged.get("mac") or value
                elif value and not merged.get(key):
                    merged[key] = value
            cand.suggested_fields = merged
            if not cand.hostname and entry.get("hostname"):
                cand.hostname = entry["hostname"]
            if not cand.mac and entry.get("mac"):
                cand.mac = entry["mac"]
            cand.seen_count = int(cand.seen_count or 0) + 1
            cand.last_seen = now
            if cand.first_seen is None:
                cand.first_seen = now
            updated += 1

    duration_ms = int((utcnow() - started).total_seconds() * 1000)
    write_audit(
        db,
        request=request,
        user=user,
        action="asset.discovery.run",
        resource_type="asset",
        detail={
            "lookback_hours": lookback_hours,
            "sources": sorted(enabled),
            "scanned": scanned,
            "candidates_created": created,
            "candidates_updated": updated,
        },
    )
    db.commit()
    return {
        "scanned_flows": scanned["flows"],
        "scanned_dns": scanned["dns"],
        "scanned_tls": scanned["tls"],
        "scanned_logs": scanned["logs"],
        "candidates_created": created,
        "candidates_updated": updated,
        "duration_ms": duration_ms,
        "created_at": to_iso(now),
    }


def list_candidates(
    db: Session,
    params: Any,
    *,
    status: str | None = "pending",
    source: str | None = None,
    q: str | None = None,
) -> dict[str, Any]:
    conds: list[Any] = []
    if status:
        conds.append(AssetDiscoveryCandidate.status == status)
    if source:
        conds.append(AssetDiscoveryCandidate.source == source)
    if q:
        like = f"%{q.strip()}%"
        conds.append(
            or_(
                AssetDiscoveryCandidate.ip.like(like),
                AssetDiscoveryCandidate.mac.like(like),
                AssetDiscoveryCandidate.hostname.like(like),
                cast(AssetDiscoveryCandidate.suggested_fields, String).like(like),
            )
        )
    total = int(
        db.scalar(select(func.count()).select_from(AssetDiscoveryCandidate).where(*conds)) or 0
    )
    rows = db.scalars(
        select(AssetDiscoveryCandidate)
        .where(*conds)
        .order_by(AssetDiscoveryCandidate.last_seen.desc(), AssetDiscoveryCandidate.id.desc())
        .offset(params.offset)
        .limit(params.limit)
    ).all()
    return page_response([candidate_to_dict(c) for c in rows], total, params.page, params.page_size)


def _get_candidate_or_404(db: Session, candidate_id: int) -> AssetDiscoveryCandidate:
    cand = db.get(AssetDiscoveryCandidate, candidate_id)
    if cand is None:
        raise NotFoundError("发现候选不存在", details={"candidate_id": candidate_id})
    return cand


def confirm_candidate(
    db: Session,
    candidate_id: int,
    payload: Any,
    *,
    request: Any = None,
    user: Any = None,
) -> dict[str, Any]:
    cand = _get_candidate_or_404(db, candidate_id)
    if cand.status != "pending":
        raise ConflictError(
            "候选已处理，无法重复确认",
            details={"candidate_id": cand.id, "status": cand.status, "asset_id": cand.asset_id},
        )
    suggested = dict(cand.suggested_fields or {})
    nets = network.get_network_settings(db)
    now = utcnow()
    data = payload.model_dump(exclude_unset=True) if payload is not None else {}
    asset: Asset | None = None
    merged = bool(data.get("asset_id"))
    if data.get("asset_id"):
        asset = db.get(Asset, int(data["asset_id"]))
        if asset is None:
            raise NotFoundError("目标资产不存在", details={"asset_id": data["asset_id"]})
        _require_active(asset)
        if data.get("importance") is not None:
            asset.importance = data["importance"]
        if data.get("owner") is not None:
            asset.owner = data["owner"] or None
        if data.get("department") is not None:
            asset.department = data["department"] or None
        if data.get("group_name") is not None:
            asset.group_name = data["group_name"] or None
        if data.get("tags") is not None:
            merged_tags = list(asset.tags or [])
            for t in data["tags"] or []:
                if t not in merged_tags:
                    merged_tags.append(t)
            asset.tags = merged_tags
        if data.get("device_type") is not None:
            asset.device_type = data["device_type"]
        if data.get("notes") is not None:
            asset.notes = data["notes"] or None
        sources_list = list(asset.discovery_sources or [])
        if cand.source and cand.source not in sources_list:
            sources_list.append(cand.source)
            asset.discovery_sources = sources_list
    else:
        existing = db.scalar(select(Asset).where(Asset.ip == cand.ip))
        if existing is not None:
            raise ConflictError(
                "该 IP 已存在于资产台账",
                details={"existing_asset_id": existing.id, "ip": existing.ip},
            )
        tags = data.get("tags")
        if tags is None:
            tags = suggested.get("tags") or []
        asset = Asset(
            ip=cand.ip,
            mac=cand.mac or suggested.get("mac"),
            hostname=suggested.get("hostname") or cand.hostname,
            os_guess=suggested.get("os_guess"),
            device_type=data.get("device_type") or suggested.get("device_type") or "unknown",
            vendor=suggested.get("vendor"),
            importance=data.get("importance") or "medium",
            owner=(data.get("owner") or None),
            department=(data.get("department") or None),
            group_name=(data.get("group_name") or None),
            tags=list(tags or []),
            is_internal=network.infer_is_internal(cand.ip, nets["internal_cidrs"]),
            status="confirmed",
            discovery_sources=[cand.source] if cand.source else [],
            services=suggested.get("services") or [],
            notes=(data.get("notes") or None),
            extra={},
            first_seen=cand.first_seen or now,
            last_seen=cand.last_seen or now,
        )
        db.add(asset)
        db.flush()
    _refresh_risk(db, asset)
    cand.status = "confirmed"
    cand.asset_id = asset.id
    write_audit(
        db,
        request=request,
        user=user,
        action="asset.discovery.confirm",
        resource_type="asset",
        resource_id=asset.id,
        detail={"candidate_id": cand.id, "ip": cand.ip, "source": cand.source},
    )
    db.commit()
    db.refresh(asset)
    db.refresh(cand)
    return {"candidate": candidate_to_dict(cand), "asset": asset_to_dict(asset), "merged": merged}


def ignore_candidate(
    db: Session,
    candidate_id: int,
    payload: Any,
    *,
    request: Any = None,
    user: Any = None,
) -> dict[str, Any]:
    cand = _get_candidate_or_404(db, candidate_id)
    if cand.status == "confirmed":
        raise ConflictError(
            "已确认的候选不能忽略",
            details={"candidate_id": cand.id, "status": cand.status, "asset_id": cand.asset_id},
        )
    reason = (getattr(payload, "reason", None) or "").strip() or None
    cand.status = "ignored"
    if reason:
        fields = dict(cand.suggested_fields or {})
        fields["ignore_reason"] = reason
        cand.suggested_fields = fields
    write_audit(
        db,
        request=request,
        user=user,
        action="asset.discovery.ignore",
        resource_type="asset_discovery_candidate",
        resource_id=cand.id,
        detail={"ip": cand.ip, "reason": reason},
    )
    db.commit()
    db.refresh(cand)
    return candidate_to_dict(cand)
