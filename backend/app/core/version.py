"""Version and build information."""
from __future__ import annotations

import platform
from pathlib import Path
from typing import Any

from .config import REPO_ROOT, settings
from . import config as config_module
from .time import to_iso, utcnow

APP_NAME = "Sulan NDR"
APP_NAME_ZH = "溯澜 NDR"
API_VERSION = "v1"
STARTED_AT = utcnow()


def _read_version() -> str:
    for candidate in (REPO_ROOT / "VERSION", REPO_ROOT / "backend" / "VERSION"):
        try:
            if candidate.is_file():
                value = candidate.read_text(encoding="utf-8").strip().splitlines()[0].strip()
                if value:
                    return value
        except OSError:  # pragma: no cover
            continue
    try:
        import app as app_pkg

        return str(getattr(app_pkg, "__version__", "1.0.0"))
    except Exception:  # pragma: no cover
        return "1.0.0"


def get_version() -> str:
    return _read_version()


def uptime_seconds() -> float:
    return round((utcnow() - STARTED_AT).total_seconds(), 3)


def get_version_info() -> dict[str, Any]:
    return {
        "name": APP_NAME,
        "version": get_version(),
        "api_version": API_VERSION,
        "edition": config_module.settings.edition,
        "build": settings.build or "dev",
        "git_commit": settings.git_commit or None,
        "python_version": platform.python_version(),
        "started_at": to_iso(STARTED_AT),
    }
