"""Host real-time runtime and performance metrics for GET /system/host/metrics.

Design:
- HostMetricsSampler owns a ring buffer (deque, 1024 points; at 2s sampling this
  covers ~34 minutes, more than the 30 minute / 1800s maximum query window),
  previous counter state for rate calculation, and a thread-safe lock.
- All rates are computed from adjacent counter deltas divided by elapsed time.
  The first sample (or a clock rollback) has no previous counters: rate fields
  are returned as 0.0 and capabilities.rates_available is false with a note.
- The collector is injectable (fake collector + fake clock for deterministic
  tests). PsutilCollector gathers real data via psutil only: it never runs
  shell commands, never accesses the network, and never returns environment
  variables, command lines or secrets. Process fields are limited to
  pid/name/username/cpu_percent/memory_percent/rss_bytes.
- On Windows per-process psutil calls are slow, so process enumeration runs on
  a single-flight daemon thread with an adaptive refresh interval and the
  latest cached process snapshot is merged into samples. Linux refreshes
  process data synchronously on each sample.
- The sampling job is registered with the core scheduler under a stable name
  (system.host_metrics) using the project pattern has_job -> register, so
  repeated startup hooks or repeated ensure calls never register duplicates.
"""
from __future__ import annotations

import copy
import logging
import os
import platform
import socket
import sys
import threading
import time as _time
from collections import deque
from datetime import datetime, timezone
from typing import Any, Callable

from app.core.time import to_iso

logger = logging.getLogger("ndr.system.hostmetrics")

try:  # psutil is a declared backend dependency; missing psutil degrades cleanly.
    import psutil as _psutil
except Exception:  # pragma: no cover - exercised by substituting None
    _psutil = None
    _psutil_import_error: str | None = "psutil 未安装"
else:
    _psutil_import_error = None

SAMPLE_INTERVAL_SECONDS = 2.0
BUFFER_MAX_POINTS = 1024
# When a snapshot is stale, snapshot() triggers one single-flight background
# refresh and waits at most this long for it. Fast collectors answer with the
# fresh sample; slow process enumeration on a loaded host falls back to the
# recent cached snapshot instead of blocking the HTTP request.
BG_REFRESH_WAIT_SECONDS = 0.25
DEFAULT_WINDOW_SECONDS = 300
WINDOW_MIN_SECONDS = 60
WINDOW_MAX_SECONDS = 1800
DEFAULT_TOP_N = 5
TOP_N_MIN = 1
TOP_N_MAX = 20
MAX_PROCESSES_TOP = TOP_N_MAX
SCHEDULER_JOB_NAME = "system.host_metrics"
SCHEDULER_ENV = "NDR_HOST_METRICS_SCHEDULER"
PROCESS_REFRESH_MIN_SECONDS = 2.0
PROCESS_REFRESH_MAX_SECONDS = 60.0

_CPU_IGNORED_FIELDS = ("guest", "guest_nice")


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------
def _iso(epoch: float | None) -> str | None:
    if epoch is None:
        return None
    try:
        return to_iso(datetime.fromtimestamp(float(epoch), tz=timezone.utc))
    except Exception:
        return None


def _round(value: Any, digits: int = 2) -> float:
    try:
        return round(float(value), digits)
    except Exception:
        return 0.0


def _clamp_percent(value: float) -> float:
    if value < 0.0:
        return 0.0
    if value > 100.0:
        return 100.0
    return round(value, 2)


def _times_total(times: dict[str, Any]) -> float:
    total = 0.0
    for key, value in (times or {}).items():
        if key in _CPU_IGNORED_FIELDS:
            continue
        try:
            total += float(value)
        except Exception:
            continue
    return total


def _times_idle(times: dict[str, Any]) -> float:
    total = 0.0
    for key in ("idle", "iowait"):
        try:
            total += float((times or {}).get(key, 0.0) or 0.0)
        except Exception:
            continue
    return total


def _cpu_percent_delta(prev: dict[str, Any] | None, cur: dict[str, Any] | None) -> float | None:
    if not cur:
        return None
    if not prev:
        return 0.0
    total_delta = _times_total(cur) - _times_total(prev)
    if total_delta <= 0:
        return 0.0
    idle_delta = _times_idle(cur) - _times_idle(prev)
    busy = total_delta - idle_delta
    return _clamp_percent(busy / total_delta * 100.0)


def _counter_rate(cur: dict[str, Any] | None, prev: dict[str, Any] | None, key: str, dt: float | None) -> float | None:
    if cur is None:
        return None
    if prev is None or dt is None or dt <= 0:
        return 0.0
    try:
        cur_val = float(cur.get(key, 0.0) or 0.0)
        prev_val = float(prev.get(key, 0.0) or 0.0)
    except Exception:
        return 0.0
    delta = cur_val - prev_val
    if delta < 0:
        delta = 0.0
    return max(0.0, delta / dt)


def _empty_processes(include_note: bool = False) -> dict[str, Any]:
    return {
        "total": None,
        "running": None,
        "top": [],
        "collected_at": None,
        "refreshing": False,
    }


def _empty_meta() -> dict[str, Any]:
    return {
        "psutil_available": False,
        "psutil_version": None,
        "cpu": False,
        "per_core": False,
        "load_avg": False,
        "memory": False,
        "swap": False,
        "disks": False,
        "disk_io": False,
        "network": False,
        "network_speed": False,
        "processes": False,
        "process_username": False,
        "sensors_temperature": False,
        "sensors_fans": False,
        "sensors_battery": False,
    }


def _empty_raw(error: str | None = None) -> dict[str, Any]:
    host = {
        "hostname": socket.gethostname(),
        "boot_time": None,
        "os": platform.system() or "Unknown",
        "kernel": platform.release() or "",
        "arch": platform.machine() or "",
        "cpu_model": platform.processor() or platform.machine() or "unknown",
        "cpu_count": os.cpu_count() or 0,
    }
    return {
        "meta": _empty_meta(),
        "host": host,
        "cpu_times": None,
        "load_avg": None,
        "memory": None,
        "disks": [],
        "disk_io": None,
        "network": None,
        "processes": None,
        "sensors": {"temperatures": [], "fans": [], "battery": None},
        "limitations": ([f"采集异常: {error}"] if error else []),
    }


# ---------------------------------------------------------------------------
# Real collector (psutil only; no shell commands, no network calls)
# ---------------------------------------------------------------------------
class PsutilCollector:
    """Collect raw host metrics with psutil.

    The returned raw dict is intentionally simple so tests can inject a fake
    collector producing the same shape.
    """

    def __init__(
        self,
        psutil_module: Any = _psutil,
        *,
        process_refresh_seconds: float = PROCESS_REFRESH_MIN_SECONDS,
        platform_name: str | None = None,
        importerror: str | None = _psutil_import_error,
    ) -> None:
        self._ps = psutil_module
        self._import_error = importerror
        self.process_refresh_seconds = float(process_refresh_seconds)
        self._platform_name = platform_name or platform.system()
        self._static_host: dict[str, Any] | None = None
        self._proc_lock = threading.Lock()
        self._proc_cache: dict[str, Any] | None = None
        self._proc_refreshing = False
        self._proc_next_refresh = 0.0
        self._proc_refresh_interval = self.process_refresh_seconds
        self._proc_last_error: str | None = None
        self._bg_refresh_running = False

    # -- helpers -----------------------------------------------------------
    @staticmethod
    def _safe(fn: Callable[[], Any], default: Any = None) -> Any:
        try:
            return fn()
        except Exception:
            return default

    def _psutil_available(self) -> bool:
        return self._ps is not None

    def _cpu_model(self) -> str:
        if self._platform_name == "Linux":
            try:
                with open("/proc/cpuinfo", "r", encoding="utf-8", errors="replace") as fh:
                    for line in fh:
                        if line.lower().startswith("model name"):
                            parts = line.split(":", 1)
                            if len(parts) == 2 and parts[1].strip():
                                return parts[1].strip()[:200]
            except Exception:
                pass
        try:
            value = platform.processor() or ""
        except Exception:
            value = ""
        if not value:
            try:
                value = platform.machine() or ""
            except Exception:
                value = ""
        return (value or "unknown")[:200]

    def _host_static(self) -> dict[str, Any]:
        if self._static_host is not None:
            return copy.deepcopy(self._static_host)
        ps = self._ps
        boot_time = None
        cpu_count = 0
        if ps is not None:
            boot = self._safe(lambda: ps.boot_time())
            if boot is not None:
                try:
                    boot_time = float(boot)
                except Exception:
                    boot_time = None
            logical = self._safe(lambda: ps.cpu_count(logical=True))
            if logical:
                cpu_count = int(logical)
        if not cpu_count:
            cpu_count = int(os.cpu_count() or 0)
        host = {
            "hostname": self._safe(socket.gethostname, "") or "",
            "boot_time": boot_time,
            "os": platform.system() or "Unknown",
            "kernel": platform.release() or "",
            "arch": platform.machine() or "",
            "cpu_model": self._cpu_model(),
            "cpu_count": cpu_count,
        }
        self._static_host = host
        return copy.deepcopy(host)

    @staticmethod
    def _iface_addresses(entries: Any) -> list[str]:
        out: list[str] = []
        for addr in entries or []:
            try:
                fam = getattr(addr, "family", None)
                if fam not in (socket.AF_INET, socket.AF_INET6):
                    continue
                value = getattr(addr, "address", None)
                if not value:
                    continue
                text = str(value)
                if ":" in text:
                    text = text.split("%", 1)[0]
                if text and text not in out:
                    out.append(text)
            except Exception:
                continue
        return out

    # -- processes ---------------------------------------------------------
    def _collect_processes_sync(self, ps: Any) -> dict[str, Any]:
        attrs = ["pid", "name", "username", "cpu_percent", "memory_percent", "memory_info", "status"]
        total = 0
        running = 0
        entries: list[dict[str, Any]] = []
        running_name = getattr(ps, "STATUS_RUNNING", "running")
        for proc in ps.process_iter(attrs, ad_value=None):
            try:
                info = proc.info
            except Exception:
                continue
            total += 1
            status = info.get("status")
            if status == running_name or status == "running":
                running += 1
            mem_info = info.get("memory_info")
            try:
                rss = int(getattr(mem_info, "rss", 0) or 0) if mem_info is not None else 0
            except Exception:
                rss = 0
            try:
                cpu = float(info.get("cpu_percent") or 0.0)
            except Exception:
                cpu = 0.0
            try:
                mempct = float(info.get("memory_percent") or 0.0)
            except Exception:
                mempct = 0.0
            username = info.get("username")
            entries.append(
                {
                    "pid": int(info.get("pid") or 0),
                    "name": str(info.get("name") or ""),
                    "username": str(username) if username is not None else None,
                    "cpu_percent": round(cpu, 2),
                    "memory_percent": round(mempct, 2),
                    "rss_bytes": rss,
                }
            )
        entries.sort(key=lambda e: (-e["cpu_percent"], -e["memory_percent"], -e["rss_bytes"], e["pid"]))
        return {
            "total": total,
            "running": running,
            "top": entries[:MAX_PROCESSES_TOP],
            "collected_at": _time.time(),
            "refreshing": False,
        }

    def _refresh_processes_worker(self, ps: Any) -> None:
        started = _time.monotonic()
        try:
            data = self._collect_processes_sync(ps)
            duration = max(0.0, _time.monotonic() - started)
            with self._proc_lock:
                self._proc_cache = data
                self._proc_refresh_interval = min(
                    PROCESS_REFRESH_MAX_SECONDS,
                    max(self.process_refresh_seconds, duration * 4.0),
                )
                self._proc_next_refresh = _time.monotonic() + self._proc_refresh_interval
                self._proc_refreshing = False
                self._proc_last_error = None
        except Exception as exc:  # pragma: no cover - defensive
            logger.warning("host metrics process refresh failed: %s", exc)
            with self._proc_lock:
                self._proc_refreshing = False
                self._proc_next_refresh = _time.monotonic() + self._proc_refresh_interval
                self._proc_last_error = f"{type(exc).__name__}: {exc}"

    def _processes_async(self, ps: Any) -> dict[str, Any]:
        with self._proc_lock:
            now = _time.monotonic()
            due = self._proc_cache is None or now >= self._proc_next_refresh
            if due and not self._proc_refreshing:
                self._proc_refreshing = True
                thread = threading.Thread(
                    target=self._refresh_processes_worker,
                    args=(ps,),
                    name="ndr-host-processes",
                    daemon=True,
                )
                thread.start()
            refreshing = self._proc_refreshing
            cached = copy.deepcopy(self._proc_cache) if self._proc_cache is not None else None
        if cached is not None:
            cached["refreshing"] = refreshing
            return cached
        total = None
        try:
            total = len(ps.pids())
        except Exception:
            total = None
        return {
            "total": total,
            "running": None,
            "top": [],
            "collected_at": None,
            "refreshing": refreshing,
        }

    def _processes_sync_cached(self, ps: Any) -> dict[str, Any]:
        with self._proc_lock:
            now = _time.monotonic()
            if self._proc_cache is not None and now < self._proc_next_refresh:
                cached = copy.deepcopy(self._proc_cache)
                cached["refreshing"] = False
                return cached
        try:
            data = self._collect_processes_sync(ps)
        except Exception as exc:
            logger.warning("host metrics process collection failed: %s", exc)
            with self._proc_lock:
                cached = copy.deepcopy(self._proc_cache) if self._proc_cache is not None else None
            if cached is not None:
                cached["refreshing"] = False
                return cached
            return {"total": None, "running": None, "top": [], "collected_at": None, "refreshing": False}
        with self._proc_lock:
            self._proc_cache = data
            self._proc_next_refresh = _time.monotonic() + self.process_refresh_seconds
        return copy.deepcopy(data)

    # -- main collection ---------------------------------------------------
    def collect(self, top_n: int = MAX_PROCESSES_TOP, include_processes: bool = True) -> dict[str, Any]:
        ps = self._ps
        host = self._host_static()
        if ps is None:
            raw = _empty_raw()
            raw["host"] = host
            return raw

        meta = _empty_meta()
        meta["psutil_available"] = True
        meta["psutil_version"] = self._safe(lambda: getattr(ps, "__version__", None))

        raw: dict[str, Any] = {
            "meta": meta,
            "host": host,
            "cpu_times": None,
            "load_avg": None,
            "memory": None,
            "disks": [],
            "disk_io": None,
            "network": None,
            "processes": None,
            "sensors": {"temperatures": [], "fans": [], "battery": None},
            "limitations": [],
        }

        # CPU times (percent is computed later from adjacent deltas).
        total_times = self._safe(lambda: ps.cpu_times()._asdict())
        per_core_times = self._safe(lambda: [t._asdict() for t in ps.cpu_times(percpu=True)])
        if total_times:
            meta["cpu"] = True
            per_core_clean: list[dict[str, float]] = []
            for item in per_core_times or []:
                try:
                    per_core_clean.append({str(k): float(v) for k, v in item.items()})
                except Exception:
                    continue
            meta["per_core"] = bool(per_core_clean)
            try:
                raw["cpu_times"] = {
                    "total": {str(k): float(v) for k, v in total_times.items()},
                    "per_core": per_core_clean,
                }
            except Exception:
                meta["cpu"] = False

        # Load average.
        load = self._safe(lambda: [round(float(v), 2) for v in ps.getloadavg()]) if hasattr(ps, "getloadavg") else None
        if load is not None and len(load) >= 3:
            raw["load_avg"] = load[:3]
            meta["load_avg"] = True

        # Memory and swap.
        vm = self._safe(lambda: ps.virtual_memory())
        sw = self._safe(lambda: ps.swap_memory())
        if vm is not None:
            try:
                total = int(vm.total)
                available = int(vm.available)
                memory: dict[str, Any] = {
                    "total": total,
                    "used": max(0, total - available),
                    "available": available,
                    "percent": _round(vm.percent),
                    "swap_total": None,
                    "swap_used": None,
                    "swap_percent": None,
                }
                meta["memory"] = True
                if sw is not None:
                    memory["swap_total"] = int(sw.total)
                    memory["swap_used"] = int(sw.used)
                    memory["swap_percent"] = _round(sw.percent)
                    meta["swap"] = True
                raw["memory"] = memory
            except Exception:
                meta["memory"] = False

        # Disks (usage per mounted partition).
        try:
            parts = ps.disk_partitions(all=False)
            meta["disks"] = True
        except Exception:
            parts = None
        for part in parts or []:
            if len(raw["disks"]) >= 64:
                break
            try:
                mountpoint = str(getattr(part, "mountpoint", None) or "")
                if not mountpoint:
                    continue
                usage = ps.disk_usage(mountpoint)
                if not usage.total:
                    continue
                raw["disks"].append(
                    {
                        "device": str(getattr(part, "device", None) or ""),
                        "mountpoint": mountpoint,
                        "fstype": str(getattr(part, "fstype", None) or ""),
                        "total": int(usage.total),
                        "used": int(usage.used),
                        "free": int(usage.free),
                        "percent": _round(usage.percent),
                    }
                )
            except Exception:
                continue

        # Disk I/O counters.
        dio = self._safe(lambda: ps.disk_io_counters())
        if dio is not None:
            try:
                raw["disk_io"] = {
                    "read_bytes": int(dio.read_bytes),
                    "write_bytes": int(dio.write_bytes),
                    "read_count": int(dio.read_count),
                    "write_count": int(dio.write_count),
                }
                meta["disk_io"] = True
            except Exception:
                raw["disk_io"] = None

        # Network: per-interface counters, link state/speed and IP addresses.
        net_io = self._safe(lambda: ps.net_io_counters(pernic=True))
        net_stats = self._safe(lambda: ps.net_if_stats()) or {}
        net_addrs = self._safe(lambda: ps.net_if_addrs()) or {}
        if net_io is not None:
            interfaces: dict[str, Any] = {}
            speed_any = False
            for name in net_io.keys():
                counters = net_io.get(name)
                if counters is None:
                    continue
                stats = net_stats.get(name) if isinstance(net_stats, dict) else None
                speed = getattr(stats, "speed", None) if stats is not None else None
                try:
                    speed_val = float(speed) if speed is not None and float(speed) > 0 else None
                except Exception:
                    speed_val = None
                if speed_val is not None:
                    speed_any = True
                interfaces[str(name)] = {
                    "is_up": bool(getattr(stats, "isup", False)) if stats is not None else False,
                    "speed_mbps": speed_val,
                    "bytes_sent": int(getattr(counters, "bytes_sent", 0) or 0),
                    "bytes_recv": int(getattr(counters, "bytes_recv", 0) or 0),
                    "packets_sent": int(getattr(counters, "packets_sent", 0) or 0),
                    "packets_recv": int(getattr(counters, "packets_recv", 0) or 0),
                    "errin": int(getattr(counters, "errin", 0) or 0),
                    "errout": int(getattr(counters, "errout", 0) or 0),
                    "dropin": int(getattr(counters, "dropin", 0) or 0),
                    "dropout": int(getattr(counters, "dropout", 0) or 0),
                    "addresses": self._iface_addresses(net_addrs.get(name) if isinstance(net_addrs, dict) else None),
                }
            raw["network"] = {"interfaces": interfaces}
            meta["network"] = True
            meta["network_speed"] = speed_any

        # Processes: only pid/name/username/cpu_percent/memory_percent/rss_bytes.
        if include_processes:
            try:
                if self._platform_name == "Windows":
                    raw["processes"] = self._processes_async(ps)
                else:
                    raw["processes"] = self._processes_sync_cached(ps)
                proc = raw["processes"]
                meta["processes"] = bool(proc is not None and proc.get("total") is not None)
                meta["process_username"] = bool(proc is not None and proc.get("total") is not None)
            except Exception:
                raw["processes"] = None
                meta["processes"] = False

        # Sensors (temperatures / fans / battery); empty + flagged when unsupported.
        sensors = {"temperatures": [], "fans": [], "battery": None}
        if hasattr(ps, "sensors_temperatures"):
            try:
                data = ps.sensors_temperatures() or {}
                meta["sensors_temperature"] = True
                for chip, entries in data.items():
                    for entry in entries or []:
                        if len(sensors["temperatures"]) >= 64:
                            break
                        try:
                            current = getattr(entry, "current", None)
                            high = getattr(entry, "high", None)
                            critical = getattr(entry, "critical", None)
                            sensors["temperatures"].append(
                                {
                                    "chip": str(chip),
                                    "label": str(getattr(entry, "label", None) or chip),
                                    "current_c": _round(current) if current is not None else None,
                                    "high_c": _round(high) if high is not None else None,
                                    "critical_c": _round(critical) if critical is not None else None,
                                }
                            )
                        except Exception:
                            continue
            except Exception:
                meta["sensors_temperature"] = False
        if hasattr(ps, "sensors_fans"):
            try:
                data = ps.sensors_fans() or {}
                meta["sensors_fans"] = True
                for chip, entries in data.items():
                    for entry in entries or []:
                        if len(sensors["fans"]) >= 64:
                            break
                        try:
                            sensors["fans"].append(
                                {
                                    "chip": str(chip),
                                    "label": str(getattr(entry, "label", None) or chip),
                                    "current_rpm": int(getattr(entry, "current", 0) or 0),
                                }
                            )
                        except Exception:
                            continue
            except Exception:
                meta["sensors_fans"] = False
        if hasattr(ps, "sensors_battery"):
            try:
                bat = ps.sensors_battery()
                if bat is not None:
                    secsleft = getattr(bat, "secsleft", None)
                    if not isinstance(secsleft, int) or secsleft < 0:
                        secsleft = None
                    plugged = getattr(bat, "power_plugged", None)
                    sensors["battery"] = {
                        "percent": _round(getattr(bat, "percent", 0.0) or 0.0),
                        "power_plugged": bool(plugged) if plugged is not None else None,
                        "secsleft_seconds": secsleft,
                    }
                    meta["sensors_battery"] = True
            except Exception:
                meta["sensors_battery"] = False

        raw["sensors"] = sensors
        return raw


# ---------------------------------------------------------------------------
# Sampler: rate calculation + ring buffer + response assembly
# ---------------------------------------------------------------------------
class HostMetricsSampler:
    """Collects host metrics, keeps sampled history and assembles API responses."""

    def __init__(
        self,
        collector: Any = None,
        clock: Callable[[], float] | None = None,
        *,
        interval_seconds: float = SAMPLE_INTERVAL_SECONDS,
        buffer_size: int = BUFFER_MAX_POINTS,
    ) -> None:
        self.collector = collector if collector is not None else PsutilCollector()
        self._clock = clock if clock is not None else _time.time
        self.interval_seconds = float(interval_seconds)
        self._buffer_size = int(buffer_size)
        self._lock = threading.RLock()
        self._history: deque[dict[str, Any]] = deque(maxlen=self._buffer_size)
        self._prev: dict[str, Any] | None = None
        self._latest_core: dict[str, Any] | None = None
        self._latest_ts: float | None = None
        self._sample_count = 0
        self._last_error: str | None = None
        # Single-flight flag for the snapshot() background refresh path; must
        # exist before the first snapshot() call.
        self._bg_refresh_running = False

    # -- introspection -----------------------------------------------------
    @property
    def sample_count(self) -> int:
        with self._lock:
            return self._sample_count

    @property
    def buffer_size(self) -> int:
        return self._buffer_size

    def _now(self) -> float:
        try:
            return float(self._clock())
        except Exception:
            return _time.time()

    def reset(self) -> None:
        with self._lock:
            self._history.clear()
            self._prev = None
            self._latest_core = None
            self._latest_ts = None
            self._sample_count = 0
            self._last_error = None

    # -- sampling ----------------------------------------------------------
    def _call_collector(self) -> tuple[dict[str, Any], str | None]:
        try:
            raw = self.collector.collect(top_n=MAX_PROCESSES_TOP, include_processes=True)
            if not isinstance(raw, dict):
                raise ValueError("collector.collect 返回值必须是 dict")
            return raw, None
        except Exception as exc:
            message = f"{type(exc).__name__}: {exc}"
            logger.warning("host metrics collector failed: %s", message)
            return _empty_raw(message), message

    def _sample_locked(self, now: float) -> dict[str, Any]:
        raw, error = self._call_collector()
        if error is not None:
            raw = _empty_raw(error)
        meta = raw.get("meta") if isinstance(raw.get("meta"), dict) else _empty_meta()
        psutil_available = bool(meta.get("psutil_available", False))
        prev = self._prev
        dt: float | None = None
        if prev is not None:
            candidate = now - float(prev.get("ts", 0.0))
            if candidate > 0:
                dt = candidate
        rates_available = dt is not None and dt > 0

        # ---- host -------------------------------------------------------
        host_raw = raw.get("host") if isinstance(raw.get("host"), dict) else {}
        boot_epoch = host_raw.get("boot_time")
        boot_iso = None
        uptime = None
        if boot_epoch is not None:
            try:
                boot_val = float(boot_epoch)
                boot_iso = _iso(boot_val)
                uptime = max(0, int(round(now - boot_val)))
            except Exception:
                boot_iso = None
                uptime = None
        cpu_count = 0
        try:
            cpu_count = int(host_raw.get("cpu_count") or 0)
        except Exception:
            cpu_count = 0
        host = {
            "hostname": str(host_raw.get("hostname") or ""),
            "boot_time": boot_iso,
            "uptime_seconds": uptime,
            "os": str(host_raw.get("os") or ""),
            "kernel": str(host_raw.get("kernel") or ""),
            "arch": str(host_raw.get("arch") or ""),
            "cpu_model": str(host_raw.get("cpu_model") or ""),
            "cpu_count": cpu_count,
        }

        # ---- cpu --------------------------------------------------------
        cpu_raw = raw.get("cpu_times") if isinstance(raw.get("cpu_times"), dict) else None
        cpu_ok = bool(cpu_raw and isinstance(cpu_raw.get("total"), dict) and cpu_raw.get("total"))
        cpu_percent: float | None = None
        per_core: list[float] = []
        if cpu_ok:
            cur_total = cpu_raw.get("total") or {}
            cur_cores = cpu_raw.get("per_core") or []
            prev_cpu = prev.get("cpu") if isinstance(prev, dict) and isinstance(prev.get("cpu"), dict) else None
            if prev_cpu and rates_available:
                cpu_percent = _cpu_percent_delta(prev_cpu.get("total"), cur_total)
                if cpu_percent is None:
                    cpu_percent = 0.0
                prev_cores = prev_cpu.get("per_core") or []
                if prev_cores and cur_cores:
                    for idx, cur_core in enumerate(cur_cores):
                        prev_core = prev_cores[idx] if idx < len(prev_cores) else None
                        value = _cpu_percent_delta(prev_core, cur_core)
                        per_core.append(0.0 if value is None else value)
                else:
                    per_core = [0.0 for _ in cur_cores]
            else:
                cpu_percent = 0.0
                per_core = [0.0 for _ in cur_cores]
        load_raw = raw.get("load_avg")
        load_avg: list[float] | None = None
        if isinstance(load_raw, (list, tuple)) and len(load_raw) >= 3:
            try:
                load_avg = [round(float(v), 2) for v in load_raw[:3]]
            except Exception:
                load_avg = None
        logical_cores = max(cpu_count, len(per_core))
        cpu = {
            "percent": cpu_percent,
            "per_core": per_core,
            "load_avg": load_avg,
            "logical_cores": logical_cores,
        }

        # ---- memory -----------------------------------------------------
        mem_raw = raw.get("memory") if isinstance(raw.get("memory"), dict) else None
        if mem_raw is None:
            memory: dict[str, Any] = {
                "total": None,
                "used": None,
                "available": None,
                "percent": None,
                "swap_total": None,
                "swap_used": None,
                "swap_percent": None,
            }
            memory_ok = False
        else:
            memory = {
                "total": mem_raw.get("total"),
                "used": mem_raw.get("used"),
                "available": mem_raw.get("available"),
                "percent": _round(mem_raw.get("percent")) if mem_raw.get("percent") is not None else None,
                "swap_total": mem_raw.get("swap_total"),
                "swap_used": mem_raw.get("swap_used"),
                "swap_percent": _round(mem_raw.get("swap_percent")) if mem_raw.get("swap_percent") is not None else None,
            }
            memory_ok = memory.get("total") is not None and memory.get("percent") is not None

        # ---- disks ------------------------------------------------------
        disks: list[dict[str, Any]] = []
        disks_raw = raw.get("disks") if isinstance(raw.get("disks"), list) else []
        for item in disks_raw:
            if not isinstance(item, dict):
                continue
            try:
                disks.append(
                    {
                        "device": str(item.get("device") or ""),
                        "mountpoint": str(item.get("mountpoint") or ""),
                        "fstype": str(item.get("fstype") or ""),
                        "total": int(item.get("total") or 0),
                        "used": int(item.get("used") or 0),
                        "free": int(item.get("free") or 0),
                        "percent": _round(item.get("percent")),
                    }
                )
            except Exception:
                continue
            if len(disks) >= 64:
                break

        # ---- disk io ----------------------------------------------------
        dio_raw = raw.get("disk_io") if isinstance(raw.get("disk_io"), dict) else None
        prev_dio = prev.get("disk_io") if isinstance(prev, dict) else None
        if dio_raw is None:
            disk_io: dict[str, Any] = {
                "read_bytes_per_sec": None,
                "write_bytes_per_sec": None,
                "read_iops": None,
                "write_iops": None,
                "read_bytes_total": None,
                "write_bytes_total": None,
            }
        else:
            r_bps = _counter_rate(dio_raw, prev_dio, "read_bytes", dt)
            w_bps = _counter_rate(dio_raw, prev_dio, "write_bytes", dt)
            r_iops = _counter_rate(dio_raw, prev_dio, "read_count", dt)
            w_iops = _counter_rate(dio_raw, prev_dio, "write_count", dt)
            disk_io = {
                "read_bytes_per_sec": _round(r_bps),
                "write_bytes_per_sec": _round(w_bps),
                "read_iops": _round(r_iops),
                "write_iops": _round(w_iops),
                "read_bytes_total": int(dio_raw.get("read_bytes") or 0),
                "write_bytes_total": int(dio_raw.get("write_bytes") or 0),
            }

        # ---- network ----------------------------------------------------
        net_raw = raw.get("network") if isinstance(raw.get("network"), dict) else None
        prev_net = prev.get("network") if isinstance(prev, dict) and isinstance(prev.get("network"), dict) else None
        interfaces_out: list[dict[str, Any]] = []
        if not net_raw or not isinstance(net_raw.get("interfaces"), dict):
            network: dict[str, Any] = {
                "interfaces": [],
                "total_sent_per_sec": None,
                "total_recv_per_sec": None,
            }
            net_ok = False
        else:
            net_ok = True
            total_sent = 0.0
            total_recv = 0.0
            for name, iface in net_raw["interfaces"].items():
                if not isinstance(iface, dict):
                    continue
                prev_c = prev_net.get(name) if isinstance(prev_net, dict) and rates_available else None
                sent_rate = _counter_rate(iface, prev_c, "bytes_sent", dt) or 0.0
                recv_rate = _counter_rate(iface, prev_c, "bytes_recv", dt) or 0.0
                pkt_sent_rate = _counter_rate(iface, prev_c, "packets_sent", dt) or 0.0
                pkt_recv_rate = _counter_rate(iface, prev_c, "packets_recv", dt) or 0.0
                speed = iface.get("speed_mbps")
                try:
                    speed_val = float(speed) if speed is not None and float(speed) > 0 else None
                except Exception:
                    speed_val = None
                err = int(iface.get("errin") or 0) + int(iface.get("errout") or 0)
                drop = int(iface.get("dropin") or 0) + int(iface.get("dropout") or 0)
                addresses = [str(a) for a in (iface.get("addresses") or []) if a]
                interfaces_out.append(
                    {
                        "name": str(name),
                        "is_up": bool(iface.get("is_up", False)),
                        "speed_mbps": speed_val,
                        "bytes_sent_per_sec": _round(sent_rate),
                        "bytes_recv_per_sec": _round(recv_rate),
                        "packets_sent_per_sec": _round(pkt_sent_rate),
                        "packets_recv_per_sec": _round(pkt_recv_rate),
                        "err": err,
                        "drop": drop,
                        "addresses": addresses,
                    }
                )
                total_sent += sent_rate
                total_recv += recv_rate
            network = {
                "interfaces": interfaces_out,
                "total_sent_per_sec": _round(total_sent),
                "total_recv_per_sec": _round(total_recv),
            }

        # ---- processes --------------------------------------------------
        proc_raw = raw.get("processes") if isinstance(raw.get("processes"), dict) else None
        if proc_raw is None:
            processes = _empty_processes()
            procs_ok = False
        else:
            top_items: list[dict[str, Any]] = []
            for item in proc_raw.get("top") or []:
                if not isinstance(item, dict):
                    continue
                username = item.get("username")
                try:
                    top_items.append(
                        {
                            "pid": int(item.get("pid") or 0),
                            "name": str(item.get("name") or ""),
                            "username": str(username) if username is not None else None,
                            "cpu_percent": _round(item.get("cpu_percent")),
                            "memory_percent": _round(item.get("memory_percent")),
                            "rss_bytes": int(item.get("rss_bytes") or 0),
                        }
                    )
                except Exception:
                    continue
            top_items.sort(
                key=lambda e: (-e["cpu_percent"], -e["memory_percent"], -e["rss_bytes"], e["pid"])
            )
            total_val = proc_raw.get("total")
            running_val = proc_raw.get("running")
            collected_epoch = proc_raw.get("collected_at")
            processes = {
                "total": int(total_val) if total_val is not None else None,
                "running": int(running_val) if running_val is not None else None,
                "top": top_items[:MAX_PROCESSES_TOP],
                "collected_at": _iso(collected_epoch) if collected_epoch is not None else None,
                "refreshing": bool(proc_raw.get("refreshing", False)),
            }
            procs_ok = processes["total"] is not None

        # ---- sensors ----------------------------------------------------
        sensors_raw = raw.get("sensors") if isinstance(raw.get("sensors"), dict) else {}
        temperatures: list[dict[str, Any]] = []
        for item in sensors_raw.get("temperatures") or []:
            if not isinstance(item, dict):
                continue
            try:
                cur = item.get("current_c")
                high = item.get("high_c")
                crit = item.get("critical_c")
                temperatures.append(
                    {
                        "chip": str(item.get("chip") or ""),
                        "label": str(item.get("label") or ""),
                        "current_c": _round(cur) if cur is not None else None,
                        "high_c": _round(high) if high is not None else None,
                        "critical_c": _round(crit) if crit is not None else None,
                    }
                )
            except Exception:
                continue
            if len(temperatures) >= 64:
                break
        fans: list[dict[str, Any]] = []
        for item in sensors_raw.get("fans") or []:
            if not isinstance(item, dict):
                continue
            try:
                fans.append(
                    {
                        "chip": str(item.get("chip") or ""),
                        "label": str(item.get("label") or ""),
                        "current_rpm": int(item.get("current_rpm") or 0),
                    }
                )
            except Exception:
                continue
            if len(fans) >= 64:
                break
        battery_raw = sensors_raw.get("battery") if isinstance(sensors_raw.get("battery"), dict) else None
        battery = None
        if battery_raw is not None:
            secsleft = battery_raw.get("secsleft_seconds")
            try:
                secsleft_val = int(secsleft) if secsleft is not None and int(secsleft) >= 0 else None
            except Exception:
                secsleft_val = None
            plugged = battery_raw.get("power_plugged")
            battery = {
                "percent": _round(battery_raw.get("percent")),
                "power_plugged": bool(plugged) if plugged is not None else None,
                "secsleft_seconds": secsleft_val,
            }
        sensors = {"temperatures": temperatures, "fans": fans, "battery": battery}

        # ---- capabilities / limitations / notes -------------------------
        limitations: list[str] = [str(x) for x in (raw.get("limitations") or []) if x]
        notes: list[str] = []
        if error is not None:
            if f"采集异常: {error}" not in limitations:
                limitations.append(f"采集异常: {error}")
        if not psutil_available:
            limitations.append("psutil 不可用，仅返回基础主机信息；CPU/内存/磁盘/网络/进程/传感器指标不可用")
        else:
            if not cpu_ok:
                limitations.append("CPU 指标不可用")
            if not memory_ok:
                limitations.append("内存指标不可用")
            if not meta.get("swap", False) or memory.get("swap_total") is None:
                limitations.append("交换分区（swap）指标不可用")
            if not disks and not meta.get("disks", False):
                limitations.append("磁盘使用量指标不可用")
            if dio_raw is None:
                limitations.append("磁盘 I/O 指标不可用")
            if not net_ok:
                limitations.append("网络指标不可用")
            elif not any(i["speed_mbps"] is not None for i in interfaces_out):
                limitations.append("网卡速率（speed_mbps）不可用")
            if proc_raw is None:
                limitations.append("进程指标不可用")
            elif not procs_ok or (processes["refreshing"] and not processes["top"]):
                limitations.append("进程指标暂不可用（首次采集进行中或权限不足）")
            if load_avg is None:
                limitations.append("负载均值不可用（平台不支持）")
            if not temperatures:
                limitations.append("温度传感器不可用（平台不支持或权限不足）")
            if not fans:
                limitations.append("风扇转速传感器不可用（平台不支持或权限不足）")
        if psutil_available and not rates_available:
            notes.append("无前值采样（首次采样或时钟回退）：速率类指标以 0 占位，capabilities.rates_available=false")
        if error is not None and prev is not None:
            notes.append("本次采集异常，前值已重置，后续采样重新建立速率基线")
        if load_avg is not None and (host.get("os") != "Linux"):
            notes.append("非 Linux 平台 load_avg 由 psutil 估算或模拟")

        capabilities = {
            "psutil_available": psutil_available,
            "psutil_version": meta.get("psutil_version"),
            "cpu": cpu_ok,
            "cpu_per_core": bool(cpu_ok and per_core and meta.get("per_core", True)),
            "load_avg": load_avg is not None,
            "memory": memory_ok,
            "swap": bool(memory_ok and memory.get("swap_total") is not None),
            "disks": bool(meta.get("disks", bool(disks))),
            "disk_io": dio_raw is not None,
            "network": net_ok,
            "network_speed": bool(net_ok and any(i["speed_mbps"] is not None for i in interfaces_out)),
            "processes": bool(procs_ok),
            "process_username": bool(
                meta.get("process_username", False)
                and any(p.get("username") for p in processes.get("top", []))
            )
            or bool(
                meta.get("process_username", False)
                and processes.get("total") is not None
                and not processes.get("top")
                and processes.get("refreshing")
            ),
            "sensors_temperature": bool(temperatures),
            "sensors_fans": bool(fans),
            "sensors_battery": battery is not None,
            "rates_available": bool(rates_available),
        }

        core: dict[str, Any] = {
            "collected_at": _iso(now),
            "sample_interval_seconds": self.interval_seconds,
            "host": host,
            "cpu": cpu,
            "memory": memory,
            "disks": disks,
            "disk_io": disk_io,
            "network": network,
            "processes": processes,
            "sensors": sensors,
            "capabilities": capabilities,
            "degraded": bool(limitations),
            "limitations": limitations,
            "notes": notes,
        }

        # ---- history point ----------------------------------------------
        point = {
            "ts_epoch": now,
            "ts": _iso(now),
            "cpu_percent": cpu["percent"],
            "memory_percent": memory["percent"] if memory_ok else None,
            "net_sent_bps": network["total_sent_per_sec"] if net_ok else None,
            "net_recv_bps": network["total_recv_per_sec"] if net_ok else None,
            "disk_read_bps": disk_io["read_bytes_per_sec"] if dio_raw is not None else None,
            "disk_write_bps": disk_io["write_bytes_per_sec"] if dio_raw is not None else None,
            "load_1": load_avg[0] if load_avg else None,
        }
        self._history.append(point)

        # ---- previous counters ------------------------------------------
        if error is not None:
            self._prev = None
        else:
            prev_net_state: dict[str, Any] | None = None
            if net_ok and isinstance(net_raw.get("interfaces"), dict):
                prev_net_state = {}
                for name, iface in net_raw["interfaces"].items():
                    if not isinstance(iface, dict):
                        continue
                    prev_net_state[str(name)] = {
                        "bytes_sent": int(iface.get("bytes_sent") or 0),
                        "bytes_recv": int(iface.get("bytes_recv") or 0),
                        "packets_sent": int(iface.get("packets_sent") or 0),
                        "packets_recv": int(iface.get("packets_recv") or 0),
                    }
            self._prev = {
                "ts": now,
                "cpu": (
                    {
                        "total": dict(cpu_raw.get("total") or {}),
                        "per_core": [dict(c) for c in (cpu_raw.get("per_core") or []) if isinstance(c, dict)],
                    }
                    if cpu_ok and cpu_raw is not None
                    else None
                ),
                "disk_io": dict(dio_raw) if dio_raw is not None else None,
                "network": prev_net_state,
            }

        self._latest_core = core
        self._latest_ts = now
        self._sample_count += 1
        self._last_error = error
        return core

    def sample(self) -> dict[str, Any]:
        """Take one sample immediately and return a copy of the core snapshot."""
        with self._lock:
            core = self._sample_locked(self._now())
            return copy.deepcopy(core)

    def _history_slice(self, anchor: float, window_seconds: int) -> list[dict[str, Any]]:
        start = float(anchor) - float(window_seconds)
        out: list[dict[str, Any]] = []
        for point in self._history:
            try:
                ts_epoch = float(point.get("ts_epoch", 0.0))
            except Exception:
                continue
            if ts_epoch >= start - 1e-6:
                out.append({k: v for k, v in point.items() if k != "ts_epoch"})
        return out

    def history(self, window_seconds: int = DEFAULT_WINDOW_SECONDS) -> list[dict[str, Any]]:
        with self._lock:
            if self._latest_ts is None:
                return []
            return self._history_slice(self._latest_ts, window_seconds)

    def _sample_background(self) -> None:
        # Do not hold the sampler lock while collecting: a slow psutil
        # enumeration must never block snapshot()/sample() callers.  The
        # regular sample() path already uses the lock; here we collect first
        # and swap in the result under the lock.
        try:
            now = self._now()
            with self._lock:
                # Serialise against the scheduler sample; if it already
                # refreshed while we waited, skip the duplicate work.
                if self._latest_ts is not None and (now - self._latest_ts) < self.interval_seconds:
                    return
                self._sample_locked(now)
        except Exception:
            logger.debug("host metrics background sample failed", exc_info=True)
        finally:
            with self._lock:
                self._bg_refresh_running = False

    def snapshot(
        self,
        window_seconds: int = DEFAULT_WINDOW_SECONDS,
        top_n: int = DEFAULT_TOP_N,
        include_processes: bool = True,
        *,
        force_sample: bool = False,
    ) -> dict[str, Any]:
        if not isinstance(window_seconds, int) or isinstance(window_seconds, bool):
            raise ValueError("window_seconds 必须是整数")
        if not isinstance(top_n, int) or isinstance(top_n, bool):
            raise ValueError("top_n 必须是整数")
        if window_seconds < WINDOW_MIN_SECONDS or window_seconds > WINDOW_MAX_SECONDS:
            raise ValueError(f"window_seconds 必须在 {WINDOW_MIN_SECONDS}-{WINDOW_MAX_SECONDS} 之间")
        if top_n < TOP_N_MIN or top_n > TOP_N_MAX:
            raise ValueError(f"top_n 必须在 {TOP_N_MIN}-{TOP_N_MAX} 之间")
        refresh_thread: threading.Thread | None = None
        stale_core: dict[str, Any] | None = None
        stale_anchor: float | None = None
        stale_history: list[dict[str, Any]] = []
        with self._lock:
            now = self._now()
            if (
                self._latest_core is None
                or self._latest_ts is None
                or force_sample
            ):
                self._sample_locked(now)
            elif (now - self._latest_ts) >= self.interval_seconds:
                # The scheduler samples every 2s; on a loaded host a process
                # enumeration can take seconds.  Never block an HTTP request
                # indefinitely on a synchronous re-sample while a recent
                # snapshot exists: trigger one single-flight background refresh
                # and wait only a bounded amount for it.
                if not self._bg_refresh_running:
                    stale_core = copy.deepcopy(self._latest_core)
                    stale_anchor = self._latest_ts
                    stale_history = self._history_slice(stale_anchor, window_seconds)
                    try:
                        self._bg_refresh_running = True
                        refresh_thread = threading.Thread(
                            target=self._sample_background, name="ndr-hostmetrics-refresh", daemon=True
                        )
                        refresh_thread.start()
                    except Exception:
                        self._bg_refresh_running = False
                        refresh_thread = None
        if refresh_thread is not None:
            refresh_thread.join(BG_REFRESH_WAIT_SECONDS)
            if refresh_thread.is_alive() and stale_core is not None:
                # The collector is slow (loaded host): serve the cached
                # snapshot immediately; the background refresh will swap in
                # fresh data when it finishes.
                core = stale_core
                anchor = stale_anchor if stale_anchor is not None else now
                history_slice = stale_history
            else:
                with self._lock:
                    core = copy.deepcopy(self._latest_core)
                    anchor = self._latest_ts if self._latest_ts is not None else now
                    history_slice = self._history_slice(anchor, window_seconds)
        else:
            with self._lock:
                core = copy.deepcopy(self._latest_core)
                anchor = self._latest_ts if self._latest_ts is not None else now
                history_slice = self._history_slice(anchor, window_seconds)
        processes = core.get("processes")
        if isinstance(processes, dict):
            top_items = list(processes.get("top") or [])
            if include_processes:
                processes["top"] = top_items[:top_n]
            else:
                processes["top"] = []
                processes["total"] = None
                processes["running"] = None
                processes["collected_at"] = None
                processes["refreshing"] = False
                notes = list(core.get("notes") or [])
                skip_note = "include_processes=false：响应未包含进程指标"
                if skip_note not in notes:
                    notes.append(skip_note)
                core["notes"] = notes
                limitations = [x for x in (core.get("limitations") or []) if "进程指标" not in x]
                core["limitations"] = limitations
                core["degraded"] = bool(limitations)
                caps = core.get("capabilities")
                if isinstance(caps, dict):
                    caps["processes"] = False
                    caps["process_username"] = False
        core["history"] = history_slice
        core["window_seconds"] = window_seconds
        core["top_n"] = top_n
        core["include_processes"] = bool(include_processes)
        return core


# ---------------------------------------------------------------------------
# Global sampler + scheduler integration
# ---------------------------------------------------------------------------
_sampler: HostMetricsSampler | None = None
_sampler_lock = threading.Lock()


def get_sampler() -> HostMetricsSampler:
    global _sampler
    if _sampler is None:
        with _sampler_lock:
            if _sampler is None:
                _sampler = HostMetricsSampler()
    return _sampler


def set_sampler(sampler: HostMetricsSampler | None) -> None:
    """Replace the process-wide sampler (tests / embeddings)."""
    global _sampler
    with _sampler_lock:
        _sampler = sampler


def get_metrics(
    window_seconds: int = DEFAULT_WINDOW_SECONDS,
    top_n: int = DEFAULT_TOP_N,
    include_processes: bool = True,
) -> dict[str, Any]:
    return get_sampler().snapshot(
        window_seconds=window_seconds,
        top_n=top_n,
        include_processes=include_processes,
    )


def scheduler_enabled() -> bool:
    raw = os.environ.get(SCHEDULER_ENV, "1")
    return str(raw).strip().lower() not in ("0", "false", "no", "off")


def sample_tick() -> None:
    """Core scheduler job: take one sample. Never raises into the scheduler."""
    try:
        if not scheduler_enabled():
            return
        get_sampler().sample()
    except Exception:  # pragma: no cover - defensive
        logger.exception("host metrics sampling tick failed")


def ensure_scheduler_job() -> bool:
    """Register the 2s sampling job once (idempotent across repeated startups)."""
    try:
        from app.core.scheduler import scheduler as core_scheduler

        if core_scheduler.has_job(SCHEDULER_JOB_NAME):
            return False
        core_scheduler.register(
            SCHEDULER_JOB_NAME,
            sample_tick,
            SAMPLE_INTERVAL_SECONDS,
            initial_delay=SAMPLE_INTERVAL_SECONDS,
        )
        return True
    except Exception:  # pragma: no cover - defensive
        logger.exception("failed to register host metrics scheduler job")
        return False


def on_startup(app: Any = None) -> None:
    """System domain startup hook: register the 2s sampling job once.

    No synchronous sample is taken here: the first scheduler tick happens after
    SAMPLE_INTERVAL_SECONDS and GET /system/host/metrics samples on demand when
    the buffer is empty or stale. That keeps application startup fast and avoids
    paying a psutil cold-start cost in every test that boots the app.
    """
    try:
        if not scheduler_enabled():
            return
        ensure_scheduler_job()
    except Exception:  # pragma: no cover - startup must not fail on metrics
        logger.exception("host metrics startup hook failed")
