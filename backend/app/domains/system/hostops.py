"""Allowlisted host operation helpers for the system and network domains.

Security boundary: every real host command is executed with shell=False from
an argv list built from validated values. Only a fixed allowlist of binaries
may be executed. On non-Linux platforms (or when the feature switch is off)
callers return explicit simulated responses and never call into this module.
"""
from __future__ import annotations

import logging
import re
import shutil
import subprocess
import sys
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

logger = logging.getLogger("ndr.hostops")

ALLOWED_BINARIES: frozenset[str] = frozenset(
    {
        "systemctl",
        "ip",
        "shutdown",
        "reboot",
        "poweroff",
        "docker",
        "dhclient",
        "nmcli",
    }
)

_BAD_ARG_CHARS = re.compile(r"[\x00\r\n]")
MAX_ARG_LENGTH = 512
DEFAULT_TIMEOUT = 15.0


class HostOpsError(Exception):
    """Raised when a command is not allowlisted or malformed."""


@dataclass
class CommandResult:
    ok: bool
    returncode: int | None = None
    stdout: str = ""
    stderr: str = ""
    error: str | None = None
    argv: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "argv": list(self.argv),
            "returncode": self.returncode,
            "error": self.error,
            "stderr": (self.stderr or "")[:300],
        }


def is_linux() -> bool:
    return sys.platform.startswith("linux")


def systemd_available() -> bool:
    if not is_linux():
        return False
    try:
        return Path("/run/systemd/system").is_dir() and shutil.which("systemctl") is not None
    except OSError:  # pragma: no cover - depends on host
        return False


def is_docker() -> bool:
    if not is_linux():
        return False
    try:
        if Path("/.dockerenv").exists():
            return True
        cgroup = Path("/proc/1/cgroup")
        if cgroup.is_file():
            text = cgroup.read_text(encoding="utf-8", errors="ignore")
            return "docker" in text or "kubepods" in text or "containerd" in text
    except OSError:  # pragma: no cover - depends on host
        pass
    return False


def host_ops_env_enabled() -> bool:
    from app.core.config import settings

    return bool(settings.host_ops_enabled)


def host_ops_available(db: Any) -> tuple[bool, str | None]:
    """Return (available, reason). Requires env switch AND host.ops_enabled."""
    if not host_ops_env_enabled():
        return False, "环境变量 NDR_HOST_OPS_ENABLED 未开启"
    try:
        from app.core.settings_service import get_setting

        enabled = bool(get_setting(db, "host.ops_enabled", False))
    except Exception:  # pragma: no cover - defensive
        enabled = False
    if not enabled:
        return False, "设置 host.ops_enabled 未开启"
    return True, None


def validate_argv(argv: list[str] | tuple[str, ...]) -> list[str]:
    """Validate an argv list against the allowlist; raises HostOpsError."""
    if not isinstance(argv, (list, tuple)) or not argv:
        raise HostOpsError("命令必须为非空 argv 列表")
    out: list[str] = []
    for item in argv:
        if not isinstance(item, str):
            raise HostOpsError("命令参数必须为字符串")
        if len(item) > MAX_ARG_LENGTH:
            raise HostOpsError("命令参数过长")
        if _BAD_ARG_CHARS.search(item):
            raise HostOpsError("命令参数包含非法字符")
        out.append(item)
    binary = out[0]
    if "/" in binary or "\\" in binary:
        raise HostOpsError("命令必须使用白名单内的可执行文件名")
    if binary not in ALLOWED_BINARIES:
        raise HostOpsError(f"不允许执行的命令: {binary}")
    return out


def run_command(
    argv: list[str] | tuple[str, ...],
    timeout: float = DEFAULT_TIMEOUT,
    input_text: str | None = None,
) -> CommandResult:
    """Run an allowlisted command without a shell; never raises on failures."""
    raw_argv = list(argv) if isinstance(argv, (list, tuple)) else []
    try:
        args = validate_argv(argv)
    except HostOpsError as exc:
        return CommandResult(ok=False, error=str(exc), argv=raw_argv)
    try:
        completed = subprocess.run(
            args,
            shell=False,
            capture_output=True,
            text=True,
            timeout=float(timeout),
            check=False,
            input=input_text,
        )
    except FileNotFoundError:
        return CommandResult(ok=False, error=f"命令不存在: {args[0]}", argv=args)
    except subprocess.TimeoutExpired:
        return CommandResult(ok=False, error=f"命令执行超时: {args[0]}", argv=args)
    except Exception as exc:  # pragma: no cover - defensive
        return CommandResult(ok=False, error=f"命令执行失败: {exc}", argv=args)
    stdout = completed.stdout or ""
    stderr = completed.stderr or ""
    ok = completed.returncode == 0
    error = None if ok else ((stderr.strip() or f"exit {completed.returncode}")[:300])
    return CommandResult(
        ok=ok,
        returncode=completed.returncode,
        stdout=stdout,
        stderr=stderr,
        error=error,
        argv=args,
    )


# ---------------------------------------------------------------------------
# Background delayed host operations (threading.Timer, daemon threads)
# ---------------------------------------------------------------------------
_bg_lock = threading.Lock()
_bg_timers: set[threading.Timer] = set()


def schedule_background(
    delay_seconds: float,
    func: Callable[[], Any],
    *,
    name: str = "host-op",
) -> threading.Timer:
    """Run func after delay_seconds on a daemon timer thread."""
    delay = max(0.0, float(delay_seconds))

    def _runner() -> None:
        try:
            func()
        except Exception:  # pragma: no cover - logged only
            logger.exception("background host operation failed: %s", name)
        finally:
            with _bg_lock:
                _bg_timers.discard(timer)

    timer = threading.Timer(delay, _runner)
    timer.daemon = True
    timer.name = f"ndr-{name}"
    with _bg_lock:
        _bg_timers.add(timer)
    timer.start()
    return timer


def pending_background_tasks() -> int:
    with _bg_lock:
        return len(_bg_timers)


def cancel_background_tasks() -> int:
    """Cancel pending delayed operations (used by tests / shutdown cleanup)."""
    with _bg_lock:
        timers = list(_bg_timers)
        _bg_timers.clear()
    cancelled = 0
    for timer in timers:
        try:
            timer.cancel()
            cancelled += 1
        except Exception:  # pragma: no cover
            pass
    return cancelled
