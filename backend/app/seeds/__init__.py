"""溯澜 NDR 演示种子（t18）。

`run_demo_seeds()` 由应用启动钩子（`main._run_seed_hook`，当 `NDR_SEED_DEMO=true`）或
`scripts/seed_demo.py` 调用。种子只通过各域的真实服务函数与采集回放生成演示数据：

    资产 → IOC → 响应设备/策略 → 演示流量回放 → 事件/攻击链 → 日志 → 通知/播报 → 探针 → AI 研判

约束：
- 不伪造响应成功状态：响应动作只由策略/服务真实创建（dry_run/审批语义不变，设备为 simulated）。
- AI 研判在无可用远程模型时走内置本地引擎（is_fallback=true）。
- 幂等：步骤标记与整体标记保存在 system_settings 的内部键 `demo.seed.*`（不在设置注册表，
  不通过 /system/settings 暴露），并配合自然键（资产 IP、IOC 值、名称等）检查。
- 单步失败不抛出（启动钩子不因种子失败而阻断），结果中的 ok=false 与 failed 步骤供脚本/测试判断。
"""
from __future__ import annotations

import importlib
import logging
import shutil
import time
from pathlib import Path
from typing import Any, Callable

from sqlalchemy import select

from app.core.db import session_scope
from app.core.time import to_iso, utcnow
from app.models import SystemSetting

from .data import SEED_VERSION

logger = logging.getLogger("ndr.seeds")

MARKER_VERSION_KEY = "demo.seed.version"
STEP_MARKER_PREFIX = "demo.seed.step."

# (step name, label, "module:function") — order matters: policies are enabled before
# the traffic replay; incidents/logs/notifications/probe/ai run after the replay.
STEPS: list[tuple[str, str, str]] = [
    ("assets", "业务资产", "app.seeds.assets:seed_assets"),
    ("iocs", "威胁情报 IOC", "app.seeds.iocs:seed_iocs"),
    ("response", "响应设备与策略", "app.seeds.response:seed_response"),
    ("traffic", "演示流量回放", "app.seeds.traffic:seed_traffic"),
    ("incidents", "事件研判与攻击链", "app.seeds.incidents:seed_incidents"),
    ("logs", "日志接入", "app.seeds.logs:seed_logs"),
    ("notifications", "通知渠道与播报", "app.seeds.notifications:seed_notifications"),
    ("probe", "演示探针节点", "app.seeds.probe:seed_probe"),
    ("ai", "AI 研判（本地降级）", "app.seeds.ai:seed_ai"),
]

# Runtime data sub-directories cleared by `scripts/seed_demo.py --reset` BEFORE the
# application lifespan starts (startup hooks rebuild builtin signatures/rules).
RESET_SUBDIRS: tuple[str, ...] = (
    "pcap", "files", "logs", "reports", "exports", "uploads", "signatures", "upgrade", "geoip",
)
RESET_FILES: tuple[str, ...] = ("detection_state.json",)


def _read_marker(db, key: str) -> Any:
    row = db.scalar(select(SystemSetting).where(SystemSetting.key == key))
    if row is None:
        return None
    return row.value


def _write_marker(db, key: str, value: Any) -> None:
    row = db.scalar(select(SystemSetting).where(SystemSetting.key == key))
    now = utcnow()
    if row is None:
        row = SystemSetting(
            key=key,
            value=value,
            category="demo",
            description="内部演示种子标记（不属于设置注册表，不通过 API 暴露）",
            is_secret=False,
            updated_by=None,
            created_at=now,
            updated_at=now,
        )
        db.add(row)
    else:
        row.value = value
        row.updated_at = now
    db.flush()


def _load_step(spec: str) -> Callable[[], dict[str, Any]]:
    module_name, func_name = spec.split(":", 1)
    module = importlib.import_module(module_name)
    return getattr(module, func_name)


def clear_demo_runtime_files(data_dir: str | Path | None = None) -> dict[str, int]:
    """Delete runtime files that belong to the demo data set (for `--reset`).

    Keep the database contents, `.secret`, certs and other non-demo files. Call this
    together with `app.core.db.reset_db()` and BEFORE the app lifespan starts, so
    startup hooks re-create builtin signature packages and correlation rules.
    Returns a mapping of `removed_files` / `removed_dirs` counts.
    """
    from app.core.config import settings

    root = Path(data_dir) if data_dir is not None else Path(settings.data_dir)
    removed_files = 0
    removed_dirs = 0
    for name in RESET_SUBDIRS:
        target = root / name
        if not target.exists():
            continue
        if target.is_dir():
            # count files before removal
            for p in target.rglob("*"):
                if p.is_file():
                    removed_files += 1
            shutil.rmtree(target, ignore_errors=True)
            target.mkdir(parents=True, exist_ok=True)
            removed_dirs += 1
        else:
            try:
                target.unlink()
                removed_files += 1
            except OSError:
                pass
    for name in RESET_FILES:
        f = root / name
        if f.is_file():
            try:
                f.unlink()
                removed_files += 1
            except OSError:
                pass
    return {"removed_files": removed_files, "removed_dirs": removed_dirs}


def run_demo_seeds() -> dict[str, Any]:
    """Run all demo seed steps (idempotent). Never raises."""
    started = time.monotonic()
    result: dict[str, Any] = {
        "ok": True,
        "version": SEED_VERSION,
        "already_seeded": False,
        "steps": {},
        "warnings": [],
        "duration_ms": 0,
    }
    try:
        with session_scope() as db:
            marker = _read_marker(db, MARKER_VERSION_KEY)
    except Exception as exc:  # noqa: BLE001 - seeding must not break startup
        logger.exception("demo seed: failed to read version marker")
        result["ok"] = False
        result["warnings"].append(f"读取种子标记失败: {exc}")
        result["duration_ms"] = int((time.monotonic() - started) * 1000)
        return result

    if isinstance(marker, dict) and marker.get("version") == SEED_VERSION:
        result["already_seeded"] = True
        for name, label, _spec in STEPS:
            result["steps"][name] = {"status": "skipped", "label": label, "duration_ms": 0}
        result["duration_ms"] = int((time.monotonic() - started) * 1000)
        return result

    for name, label, spec in STEPS:
        t0 = time.monotonic()
        try:
            with session_scope() as db:
                done = _read_marker(db, STEP_MARKER_PREFIX + name)
        except Exception as exc:  # noqa: BLE001
            done = None
            logger.warning("demo seed: failed to read marker for %s: %s", name, exc)
        if done is not None:
            result["steps"][name] = {"status": "skipped", "label": label, "duration_ms": 0}
            continue
        try:
            fn = _load_step(spec)
            info = fn() or {}
            if not isinstance(info, dict):
                info = {"value": info}
        except Exception as exc:  # noqa: BLE001 - seeding must not break startup
            logger.exception("demo seed step %s failed", name)
            result["ok"] = False
            result["steps"][name] = {
                "status": "failed",
                "label": label,
                "error": f"{exc.__class__.__name__}: {exc}",
                "duration_ms": int((time.monotonic() - t0) * 1000),
            }
            result["warnings"].append(f"步骤 {name} 失败: {exc}")
            break
        try:
            with session_scope() as db:
                _write_marker(db, STEP_MARKER_PREFIX + name, {"finished_at": to_iso(utcnow()), **info})
        except Exception as exc:  # noqa: BLE001
            logger.exception("demo seed: failed to write marker for %s", name)
            result["ok"] = False
            result["warnings"].append(f"写入步骤 {name} 标记失败: {exc}")
            result["steps"][name] = {
                "status": "failed",
                "label": label,
                "error": f"marker write failed: {exc}",
                "info": info,
                "duration_ms": int((time.monotonic() - t0) * 1000),
            }
            break
        result["steps"][name] = {
            "status": "done",
            "label": label,
            "info": info,
            "duration_ms": int((time.monotonic() - t0) * 1000),
        }

    if result["ok"]:
        try:
            with session_scope() as db:
                _write_marker(
                    db,
                    MARKER_VERSION_KEY,
                    {
                        "version": SEED_VERSION,
                        "finished_at": to_iso(utcnow()),
                        "steps": {name: result["steps"][name].get("status") for name, _label, _spec in STEPS},
                    },
                )
        except Exception as exc:  # noqa: BLE001
            logger.exception("demo seed: failed to write version marker")
            result["ok"] = False
            result["warnings"].append(f"写入种子版本标记失败: {exc}")
    result["duration_ms"] = int((time.monotonic() - started) * 1000)
    return result


__all__ = [
    "SEED_VERSION",
    "MARKER_VERSION_KEY",
    "STEP_MARKER_PREFIX",
    "STEPS",
    "RESET_SUBDIRS",
    "RESET_FILES",
    "clear_demo_runtime_files",
    "run_demo_seeds",
]