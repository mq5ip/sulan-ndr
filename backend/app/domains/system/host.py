"""Host power operations (reboot). Gated by env + setting + confirmation token."""
from __future__ import annotations

import logging
from datetime import timedelta
from typing import Any

from fastapi import Response
from sqlalchemy.orm import Session

from app.core.audit import write_audit
from app.core.confirm import require_confirm_token
from app.core.errors import AppError
from app.core.settings_service import get_setting
from app.core.time import to_iso, utcnow

from . import hostops

logger = logging.getLogger("ndr.system.host")

SIMULATED_REBOOT_MESSAGE = "当前平台不支持主机重启，已模拟"


def _host_ops_disabled_error(db: Session) -> AppError:
    env_on = hostops.host_ops_env_enabled()
    try:
        setting_on = bool(get_setting(db, "host.ops_enabled", False))
    except Exception:
        setting_on = False
    return AppError(
        409,
        "HOST_OPS_DISABLED",
        "主机级真实操作未启用（需要环境变量 NDR_HOST_OPS_ENABLED=true 且设置 host.ops_enabled=true）",
        details={
            "reason": "host_ops_disabled",
            "env_enabled": env_on,
            "setting_enabled": setting_on,
        },
    )


def _do_reboot() -> None:
    result = hostops.run_command(["systemctl", "reboot"], timeout=20.0)
    if not result.ok:
        hostops.run_command(["shutdown", "-r", "now"], timeout=20.0)


def reboot_host(
    db: Session,
    *,
    delay_seconds: int,
    token_source: Any,
    request: Any,
    user: Any,
    response: Response,
) -> dict[str, Any]:
    available, _reason = hostops.host_ops_available(db)
    if not available:
        raise _host_ops_disabled_error(db)

    if not hostops.is_linux():
        write_audit(
            db,
            request=request,
            user=user,
            action="system.host.reboot",
            resource_type="host",
            resource_id="host",
            outcome="success",
            status_code=200,
            detail={"delay_seconds": delay_seconds, "executed": False, "simulated": True},
        )
        db.commit()
        return {"executed": False, "simulated": True, "message": SIMULATED_REBOOT_MESSAGE}

    require_confirm_token(db, token_source, "host.reboot", "host", user=user)
    db.commit()  # persist token consumption before scheduling
    scheduled = utcnow() + timedelta(seconds=int(delay_seconds))
    hostops.schedule_background(float(delay_seconds), _do_reboot, name="host-reboot")
    write_audit(
        db,
        request=request,
        user=user,
        action="system.host.reboot",
        resource_type="host",
        resource_id="host",
        outcome="success",
        status_code=202,
        detail={
            "delay_seconds": int(delay_seconds),
            "scheduled_at": to_iso(scheduled),
            "executed": True,
            "simulated": False,
        },
    )
    db.commit()
    response.status_code = 202
    return {
        "executed": True,
        "simulated": False,
        "scheduled_at": to_iso(scheduled),
        "message": f"系统将在 {int(delay_seconds)} 秒后重启",
    }
