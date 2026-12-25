"""GET /system/info implementation: host overview and feature switches."""
from __future__ import annotations

import importlib
import os
import platform
import socket
import threading
import time
from datetime import datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.pagination import MAX_PAGE_SIZE
from app.core.settings_service import get_env_gates, get_setting
from app.core.time import to_iso, utcnow
from app.core.tsdb import tsdb_status
from app.core.version import APP_NAME_ZH, API_VERSION, STARTED_AT, get_version, uptime_seconds

from . import hostops


def _safe(fn: Any, default: Any = None) -> Any:
    try:
        return fn()
    except Exception:  # pragma: no cover - defensive against psutil quirks
        return default


# Optional third-party capabilities: never let an absent optional dependency
# break /system/info.  Each entry reports availability and why it is missing.
_OPTIONAL_CAPABILITIES: dict[str, str] = {
    "tls_cert_parse": "cryptography",
    "ssh_cli": "paramiko",
}


def _optional_dependency(module_name: str) -> dict[str, Any]:
    """Probe an optional dependency without importing it at module import time."""
    try:
        module = importlib.import_module(module_name)
    except ModuleNotFoundError as exc:
        return {
            "available": False,
            "module": module_name,
            "reason": "missing",
            "detail": f"未安装可选依赖 {module_name}（{exc.name or module_name}）",
        }
    except Exception as exc:  # broken install / import-time failure
        return {
            "available": False,
            "module": module_name,
            "reason": "import_error",
            "detail": f"可选依赖 {module_name} 导入失败：{type(exc).__name__}",
        }
    version = getattr(module, "__version__", None)
    result: dict[str, Any] = {
        "available": True,
        "module": module_name,
        "reason": None,
    }
    if isinstance(version, str) and version:
        result["version"] = version
    return result


def _capabilities() -> dict[str, dict[str, Any]]:
    return {name: _optional_dependency(module) for name, module in _OPTIONAL_CAPABILITIES.items()}


def _raw_capture_available() -> bool:
    try:
        from app.domains.capture.interfaces import raw_capture_available

        return bool(raw_capture_available())
    except Exception:
        return False


_PROBE_CACHE: dict[str, tuple[float, Any]] = {}
_PROBE_CACHE_LOCK = threading.Lock()
_PROBE_TTL_SECONDS = 30.0


def _cached_probe(key: str, fn: Any, ttl: float = _PROBE_TTL_SECONDS) -> Any:
    """Cache a slow system probe for a few seconds across /system/info calls.

    offline_upgrade.get_status() shells out to ``systemctl is-active`` (3s
    timeout) and scans upgrade job files; on a loaded host two of those took
    several seconds inside every /system/info request and the frontend polls
    it from multiple components.  Capability flags are not second-level data.
    """
    now = time.monotonic()
    with _PROBE_CACHE_LOCK:
        hit = _PROBE_CACHE.get(key)
        if hit is not None and hit[0] > now:
            return hit[1]
    try:
        value = fn()
    except Exception:
        value = None
    # Cache only positive/structured results.  A negative feature probe is
    # cheap to re-check (and frequently reflects a temporarily inactive unit
    # or a monkeypatched test state), while the expensive case is the normal
    # healthy host where the probe succeeds every /system/info call.
    if value not in (None, False):
        with _PROBE_CACHE_LOCK:
            _PROBE_CACHE[key] = (time.monotonic() + max(0.0, float(ttl)), value)
    return value


def clear_probe_cache() -> None:
    """Reset cached /system/info probes (tests / settings changes)."""
    with _PROBE_CACHE_LOCK:
        _PROBE_CACHE.clear()


def _offline_upgrade_available() -> bool:
    def _probe() -> bool:
        from . import offline_upgrade

        return bool(offline_upgrade.get_status().get("supported"))

    return bool(_cached_probe("offline_upgrade", _probe))


def _online_upgrade_available() -> bool:
    def _probe() -> bool:
        from . import online_upgrade

        return bool(online_upgrade.get_status().get("available"))

    return bool(_cached_probe("online_upgrade", _probe))


def _raw_capture_cached() -> bool:
    def _probe() -> bool:
        return _raw_capture_available()

    value = _cached_probe("raw_capture", _probe, ttl=15.0)
    return bool(value) if value is not None else _raw_capture_available()


def _local_ip_addresses() -> list[str]:
    ips: list[str] = []

    def _collect() -> None:
        import psutil

        for addrs in psutil.net_if_addrs().values():
            for addr in addrs:
                fam = getattr(addr, "family", None)
                if fam == socket.AF_INET:
                    ip = getattr(addr, "address", None)
                    if ip and not ip.startswith("127.") and ip not in ips:
                        ips.append(ip)

    _safe(_collect)
    if not ips:
        def _host() -> None:
            for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
                ip = info[4][0]
                if ip and not ip.startswith("127.") and ip not in ips:
                    ips.append(ip)

        _safe(_host)
    return ips[:20]


def _ai_remote(db: Session) -> bool:
    try:
        from app.models.ai import AiProvider

        count = db.scalar(
            select(func.count())
            .select_from(AiProvider)
            .where(AiProvider.enabled.is_(True), AiProvider.provider_type != "local")
        )
        return bool(count)
    except Exception:
        return False


def _utc_offset(tz_name: str, now: datetime) -> str | None:
    try:
        from zoneinfo import ZoneInfo

        zone = ZoneInfo(tz_name)
        offset = now.astimezone(zone).utcoffset()
        if offset is None:
            return None
        total = int(offset.total_seconds())
        sign = "+" if total >= 0 else "-"
        total = abs(total)
        return f"{sign}{total // 3600:02d}:{(total % 3600) // 60:02d}"
    except Exception:
        return None


def _host_info() -> dict[str, Any]:
    data_dir = str(settings.data_dir)
    info: dict[str, Any] = {
        "hostname": socket.gethostname(),
        "ip_addresses": _local_ip_addresses(),
        "cpu_count": os.cpu_count() or 0,
        "memory_total_bytes": 0,
        "disk_total_bytes": 0,
        "data_dir": data_dir,
        "load_avg": None,
    }

    def _cpu() -> None:
        import psutil

        value = psutil.cpu_percent(interval=None)
        if value is not None:
            info["cpu_percent"] = round(float(value), 2)

    def _mem() -> None:
        import psutil

        vm = psutil.virtual_memory()
        info["memory_total_bytes"] = int(vm.total)
        info["memory_used_bytes"] = int(vm.total - vm.available)

    def _disk() -> None:
        import psutil

        usage = psutil.disk_usage(data_dir if os.path.isdir(data_dir) else os.path.abspath(os.sep))
        info["disk_total_bytes"] = int(usage.total)
        info["disk_used_bytes"] = int(usage.used)
        info["data_dir_free_bytes"] = int(usage.free)

    _safe(_cpu)
    _safe(_mem)
    _safe(_disk)

    try:
        getloadavg = getattr(os, "getloadavg", None)
        if getloadavg is not None:
            info["load_avg"] = [round(float(v), 2) for v in getloadavg()]
    except Exception:
        info["load_avg"] = None
    return info


def _host_info_cached() -> dict[str, Any]:
    def _probe() -> dict[str, Any]:
        return _host_info()

    value = _cached_probe("host_info", _probe, ttl=10.0)
    return dict(value) if isinstance(value, dict) else _host_info()


def get_system_info(db: Session) -> dict[str, Any]:
    now = utcnow()
    linux = hostops.is_linux()
    raw_available = _raw_capture_cached()
    demo_mode = bool(settings.demo_mode)
    edition = str(getattr(settings, "edition", "standard") or "standard")
    real_capture = bool(raw_available and not demo_mode)
    timezone_name = str(get_setting(db, "site.timezone", "Asia/Shanghai") or "Asia/Shanghai")
    env_gates = get_env_gates(db)
    host_ops_on, _reason = hostops.host_ops_available(db)
    response_live = (
        bool(settings.response_live_enabled) and bool(get_setting(db, "response.live_enabled", False))
    ) or bool(env_gates["response_live_enabled"]["effective"])
    host_ops_on = bool(host_ops_on) or bool(env_gates["host_ops_enabled"]["effective"])
    capabilities = _capabilities()

    features = {
        "demo_mode": demo_mode,
        "demo_features": edition != "release",
        "real_capture": real_capture,
        "simulated_capture": not real_capture,
        "live_response": response_live,
        "host_ops": bool(host_ops_on),
        "raw_socket": raw_available,
        "ai_remote": _ai_remote(db),
        "ai_enabled": bool(get_setting(db, "ai.enabled", True)),
        "tts_enabled": bool(get_setting(db, "broadcast.tts_enabled", True)),
        "notifications_enabled": bool(get_setting(db, "notification.enabled", True)),
        "offline_signature_upgrade": True,
        "offline_upgrade": _offline_upgrade_available(),
        "online_upgrade": _online_upgrade_available(),
        "sandbox_dynamic": False,
        "tls_cert_parse": bool(capabilities["tls_cert_parse"]["available"]),
        "tls_decrypt": bool(capabilities["tls_cert_parse"]["available"]),
        "ssh_cli": bool(capabilities["ssh_cli"]["available"]),
        "dashboard_realtime": True,
        "env_gates": env_gates,
    }

    def _int_setting(key: str, default: int) -> int:
        try:
            return int(get_setting(db, key, default))
        except Exception:
            return default

    limits = {
        "page_size_max": MAX_PAGE_SIZE,
        "request_body_max_mb": 10,
        "capture_upload_max_mb": _int_setting("capture.max_upload_mb", 200),
        "probe_batch_max_mb": _int_setting("probe.batch_max_mb", 50),
        "probe_pcap_max_mb": _int_setting("probe.pcap_max_mb", 200),
        "pcap_extract_max_packets": 1000000,
    }

    return {
        "edition": edition,
        "app": {
            "name": APP_NAME_ZH,
            "version": get_version(),
            "api_version": API_VERSION,
            "edition": edition,
            "started_at": to_iso(STARTED_AT),
            "uptime_seconds": uptime_seconds(),
        },
        "platform": {
            "system": platform.system(),
            "release": platform.release(),
            "machine": platform.machine(),
            "python_version": platform.python_version(),
            "hostname": socket.gethostname(),
            "is_linux": linux,
        },
        "host": _host_info_cached(),
        "features": features,
        "capabilities": capabilities,
        "limits": limits,
        # t32: additive topology profile (never throws; error/degraded is
        # reported honestly when the extension or hypertables are absent).
        "tsdb": tsdb_status(db),
        "time": {
            "server_time": to_iso(now),
            "timezone": timezone_name,
            "utc_offset": _utc_offset(timezone_name, now),
        },
    }
