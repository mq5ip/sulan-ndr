"""Service status probing and restart for /system/services.

Non-Linux or non-managed (dev mode) hosts return explicit simulated responses
and never execute real commands without a valid confirmation token.
"""
from __future__ import annotations

import logging
import os
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from fastapi import Response
from sqlalchemy.orm import Session

from app.core.audit import write_audit
from app.core.confirm import require_confirm_token
from app.core.errors import ConflictError, NotFoundError
from app.core.time import ensure_utc, to_iso, utcnow

from . import hostops

logger = logging.getLogger("ndr.system.services")


@dataclass(frozen=True)
class ServiceDef:
    name: str
    display_name: str
    description: str
    unit: str
    optional: bool
    restartable: bool


SERVICE_DEFS: tuple[ServiceDef, ...] = (
    ServiceDef(
        "ndr-api",
        "溯澜 NDR 后端服务",
        "Web API、采集、检测与调度核心进程",
        "ndr-api.service",
        False,
        True,
    ),
    ServiceDef(
        "ndr-capture",
        "流量采集服务",
        "旁路镜像流量采集进程（可选独立单元）",
        "ndr-capture.service",
        True,
        True,
    ),
    ServiceDef(
        "ndr-probe",
        "分布式探针服务",
        "探针代理服务（可选）",
        "ndr-probe.service",
        True,
        True,
    ),
    ServiceDef(
        "postgresql",
        "PostgreSQL 数据库",
        "后台数据库服务（可选，SQLite 部署时不存在）",
        "postgresql.service",
        True,
        True,
    ),
    ServiceDef(
        "docker",
        "Docker 引擎",
        "容器运行时（Docker 部署时可选）",
        "docker.service",
        True,
        True,
    ),
)

SERVICE_BY_NAME: dict[str, ServiceDef] = {d.name: d for d in SERVICE_DEFS}

SIMULATED_RESTART_MESSAGE = "当前平台不支持服务管理，已模拟重启"

_STATUS_MAP = {
    "active": "running",
    "activating": "degraded",
    "reloading": "degraded",
    "refreshing": "degraded",
    "failed": "degraded",
    "inactive": "stopped",
    "deactivating": "stopped",
    "maintenance": "degraded",
}


def _map_active_state(active: str) -> str:
    return _STATUS_MAP.get((active or "").strip().lower(), "unknown")


def _parse_systemd_time(value: str) -> datetime | None:
    text = (value or "").strip()
    if not text or text == "n/a":
        return None
    for fmt in ("%a %Y-%m-%d %H:%M:%S %Z", "%a %Y-%m-%d %H:%M:%S"):
        try:
            parsed = datetime.strptime(text, fmt)
            return ensure_utc(parsed)
        except ValueError:
            continue
    return None


def _probe_systemd_unit(defn: ServiceDef) -> dict[str, str] | None:
    result = hostops.run_command(
        [
            "systemctl",
            "show",
            defn.unit,
            "-p",
            "LoadState,ActiveState,SubState,MainPID,ActiveEnterTimestamp",
        ],
        timeout=5.0,
    )
    if not result.ok:
        return None
    values: dict[str, str] = {}
    for line in (result.stdout or "").splitlines():
        if "=" in line:
            key, _, val = line.partition("=")
            values[key.strip()] = val.strip()
    if not values or values.get("LoadState") in (None, "", "not-found"):
        return None
    return values


def _dev_api_item(linux: bool, detail: str) -> dict[str, Any]:
    return {
        "name": "ndr-api",
        "display_name": SERVICE_BY_NAME["ndr-api"].display_name,
        "description": SERVICE_BY_NAME["ndr-api"].description,
        "status": "running",
        "managed": False,
        "pid": os.getpid(),
        "uptime_seconds": None,
        "restartable": False,
        "requires_confirm": True,
        "on_linux": linux,
        "simulated": True,
        "last_checked_at": to_iso(utcnow()),
        "detail": detail,
    }


def list_services() -> dict[str, Any]:
    linux = hostops.is_linux()
    systemd = hostops.systemd_available()
    docker = hostops.is_docker()
    platform_info = {
        "is_linux": linux,
        "is_docker": docker,
        "systemd_available": systemd,
    }
    if not linux:
        items = [_dev_api_item(False, "当前平台不支持服务管理（开发/模拟模式），不执行真实重启")]
        return {"items": items, "platform": platform_info}

    now = utcnow()
    items: list[dict[str, Any]] = []
    api_found = False
    if systemd:
        for defn in SERVICE_DEFS:
            info = _probe_systemd_unit(defn)
            if info is None:
                continue
            load = info.get("LoadState", "")
            active = info.get("ActiveState", "")
            sub = info.get("SubState", "")
            managed = load == "loaded"
            restartable = bool(defn.restartable and managed)
            pid_raw = info.get("MainPID", "") or ""
            pid = int(pid_raw) if pid_raw.isdigit() and int(pid_raw) > 0 else None
            started = _parse_systemd_time(info.get("ActiveEnterTimestamp", ""))
            uptime = None
            if started is not None:
                uptime = round(max(0.0, (now - started).total_seconds()), 1)
            if defn.name == "ndr-api":
                api_found = True
            items.append(
                {
                    "name": defn.name,
                    "display_name": defn.display_name,
                    "description": defn.description,
                    "status": _map_active_state(active),
                    "managed": managed,
                    "pid": pid,
                    "uptime_seconds": uptime,
                    "restartable": restartable,
                    "requires_confirm": True,
                    "on_linux": True,
                    "simulated": not managed,
                    "last_checked_at": to_iso(now),
                    "detail": (
                        f"systemd: {active}/{sub}" if managed else f"单元状态异常（LoadState={load}），不执行真实重启"
                    ),
                }
            )
    if not api_found:
        detail = (
            "未检测到 ndr-api.service 单元，开发模式运行（不执行真实重启）"
            if systemd
            else "未检测到 systemd，开发/容器模式运行（不执行真实重启）"
        )
        items.insert(0, _dev_api_item(True, detail))
    return {"items": items, "platform": platform_info}


def _restart_unit(unit: str) -> None:
    result = hostops.run_command(["systemctl", "restart", unit], timeout=30.0)
    if not result.ok:
        logger.warning("systemctl restart %s failed: %s", unit, result.error)


def restart_service(
    db: Session,
    name: str,
    *,
    request: Any,
    user: Any,
    response: Response,
    token_source: Any = None,
) -> dict[str, Any]:
    defn = SERVICE_BY_NAME.get(name)
    if defn is None:
        raise NotFoundError("服务不存在", details={"service": name})
    listing = list_services()
    item = next((entry for entry in listing["items"] if entry["name"] == name), None)
    if item is None:
        raise NotFoundError("服务不存在或未在该主机部署", details={"service": name})

    if item.get("simulated") or not item.get("managed"):
        write_audit(
            db,
            request=request,
            user=user,
            action="system.service.restart",
            resource_type="service",
            resource_id=name,
            outcome="success",
            status_code=200,
            detail={"service": name, "executed": False, "simulated": True},
        )
        db.commit()
        return {
            "name": name,
            "status": "simulated",
            "executed": False,
            "simulated": True,
            "message": SIMULATED_RESTART_MESSAGE,
        }

    if not item.get("restartable"):
        raise ConflictError("该服务不支持重启", details={"reason": "not_restartable", "service": name})

    unit = defn.unit
    require_confirm_token(
        db, token_source if token_source is not None else request, "service.restart", name, user=user
    )
    db.commit()  # persist token consumption before executing

    if name == "ndr-api":
        hostops.schedule_background(1.0, lambda: _restart_unit(unit), name="service-restart-ndr-api")
        message = "服务重启指令已提交，API 将在约 1 秒后重启"
        command = ["systemctl", "restart", unit]
    else:
        result = hostops.run_command(["systemctl", "restart", unit], timeout=30.0)
        if not result.ok:
            write_audit(
                db,
                request=request,
                user=user,
                action="system.service.restart",
                resource_type="service",
                resource_id=name,
                outcome="failure",
                status_code=409,
                detail={
                    "service": name,
                    "unit": unit,
                    "executed": False,
                    "simulated": False,
                    "error": (result.error or result.stderr or "")[:300],
                },
            )
            db.commit()
            raise ConflictError(
                "服务重启失败",
                details={"reason": "restart_failed", "service": name, "error": (result.error or "")[:300]},
            )
        message = "服务重启指令已执行"
        command = ["systemctl", "restart", unit]

    write_audit(
        db,
        request=request,
        user=user,
        action="system.service.restart",
        resource_type="service",
        resource_id=name,
        outcome="success",
        status_code=202,
        detail={"service": name, "unit": unit, "executed": True, "simulated": False, "command": command},
    )
    db.commit()
    response.status_code = 202
    return {
        "name": name,
        "status": "restarting",
        "executed": True,
        "simulated": False,
        "message": message,
    }
