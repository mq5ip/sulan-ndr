"""Backend service for the native offline full-machine upgrade queue (t74).

This module owns the *backend half* of the system-screen offline upgrade:
  * capability/status reporting (read-only),
  * multipart package upload, streaming SHA256 verification and ZIP validation,
  * writing a job JSON + queue trigger for the root helper
    (``<install_home>/deploy/offline_upgrade_helper.py``, systemd path unit
    ``sulan-ndr-offline-upgrade.path``),
  * paginated job listing / detail merged from ``upgrade/jobs`` + ``upgrade/status``,
  * a periodic observer that writes exactly-once completion/failure audits.

No database tables, no root operations and no shell invocation for upgrades:
all privileged work is delegated to the root helper. See docs/API.md and
docs/modules/system.md.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import platform
import re
import secrets
import shutil
import stat
import subprocess
import sys
import threading
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, BinaryIO

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core import config as config_module
from app.core.audit import write_audit
from app.core.confirm import require_confirm_token
from app.core.db import session_scope
from app.core.errors import AppError, NotFoundError
from app.core.pagination import page_response

logger = logging.getLogger("ndr.offline_upgrade")

# --- contract constants (keep in sync with deploy/offline_upgrade_helper.py) ---
SCHEMA = 1
MAX_ZIP_BYTES = 512 * 1024 * 1024
MAX_UNCOMPRESSED_BYTES = 1024 * 1024 * 1024
MAX_ENTRIES = 20000
MAX_JOB_BYTES = 256 * 1024
MAX_STATUS_BYTES = 512 * 1024
MAX_MANIFEST_BYTES = 128 * 1024
MAX_RELEASE_BYTES = 64 * 1024
MAX_SHA_FILE_BYTES = 256 * 1024
MAX_SHA_TEXT_BYTES = 256 * 1024
MAX_FILENAME_ORIGINAL_CHARS = 512
MAX_LOG_TAIL_LINES = 50
MAX_LOG_TAIL_BYTES = 8192
PRODUCT = "Sulan NDR"
LICENSE_ID = "MPL-2.0"
ALLOWED_EDITIONS = frozenset({"standard", "community", "enterprise", "all", "offline", "full", "release"})
JOB_ID_RE = re.compile(r"^upg-[0-9]{8}-[0-9]{6}-[0-9a-f]{12}$")
FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.zip$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
VERSION_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+([.+-][A-Za-z0-9._+-]+)?$")
REQUIRED_FILES = (
    "RELEASE.json",
    "VERSION",
    "LICENSE",
    "install.sh",
    "backend/app/main.py",
    "frontend/dist/index.html",
)
# ALL_ARCHES 保留历史 aarch64 标签用于兼容解析旧清单/返回明确的不匹配错误；
# 运行期仅支持 x86_64（SUPPORTED_ARCHES 唯一），新发布物也不再有 aarch64 包。
ALL_ARCHES = ("all", "x86_64", "aarch64")
SUPPORTED_ARCHES = ("x86_64",)

CONFIRM_ACTION = "system.offline_upgrade"
CONFIRM_TARGET = "system"
AUDIT_SUBMIT_ACTION = "system.offline_upgrade.submit"
AUDIT_COMPLETED_ACTION = "system.offline_upgrade.completed"
AUDIT_FAILED_ACTION = "system.offline_upgrade.failed"
OBSERVER_JOB_NAME = "system.offline_upgrade_observer"
OBSERVER_INTERVAL_SECONDS = 3.0
SYSTEMCTL_TIMEOUT_SECONDS = 3.0
HELPER_RELPATH = ("deploy", "offline_upgrade_helper.py")
PATH_UNIT_NAME = "sulan-ndr-offline-upgrade.path"

QUEUED_STATUS = "queued"
ALLOWED_STATUSES = frozenset(
    {"queued", "validating", "upgrading", "restarting", "succeeded", "failed", "rolled_back"}
)
TERMINAL_STATUSES = frozenset({"succeeded", "failed", "rolled_back"})

_JOB_LOCK = threading.RLock()
_UPLOAD_CHUNK = 1024 * 1024

_REDACT_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)(Bearer\s+)([A-Za-z0-9._~+/=-]+)"), r"\1[REDACTED]"),
    (re.compile(r"([A-Za-z][A-Za-z0-9+.-]*://[^/\s:@]+:)([^/\s@]+)(@)"), r"\1[REDACTED]\3"),
    (
        re.compile(
            r"(?i)((?:password|passwd|pwd|secret|token|access_token|refresh_token|api[_-]?key|authorization|cookie|set-cookie|ndr_initial_admin_password|ws[_-]?ticket|confirm[_-]?token|totp|otp|x-api-key)\s*[=:]\s*)([^\s,;]+)"
        ),
        r"\1[REDACTED]",
    ),
)


# ---------------------------------------------------------------------------
# Small utilities
# ---------------------------------------------------------------------------
def _utcnow() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _redact_text(value: str) -> str:
    out = str(value)
    for pattern, repl in _REDACT_PATTERNS:
        out = pattern.sub(repl, out)
    return out


def redact_line(line: Any) -> str:
    return _redact_text(str(line)).replace("\r", " ").replace("\n", " ")


def _sanitize_log_tail(lines: Any) -> list[str]:
    """Redact, cap line count and bytes of helper-provided log lines."""
    if not isinstance(lines, (list, tuple)):
        return []
    cleaned = [redact_line(item) for item in lines if isinstance(item, (str, int, float))][-MAX_LOG_TAIL_LINES:]
    joined = "\n".join(cleaned)
    raw = joined.encode("utf-8", errors="ignore")
    if len(raw) > MAX_LOG_TAIL_BYTES:
        raw = raw[-MAX_LOG_TAIL_BYTES:]
        joined = raw.decode("utf-8", errors="ignore")
        cleaned = joined.split("\n")[-MAX_LOG_TAIL_LINES:]
    return cleaned


def _normalize_arch() -> str:
    try:
        machine = os.uname().machine.lower() if hasattr(os, "uname") else platform.machine().lower()
    except Exception:
        machine = (platform.machine() or "").lower()
    machine = machine.strip()
    if machine in ("amd64", "x64", "x86-64"):
        return "x86_64"
    if machine in ("arm64",):
        return "aarch64"
    return machine


def _is_linux() -> bool:
    return sys.platform.startswith("linux")


def _systemd_path_active() -> bool:
    """Return True when the root offline upgrade path unit is active."""
    try:
        cp = subprocess.run(
            ["systemctl", "is-active", "--quiet", PATH_UNIT_NAME],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=SYSTEMCTL_TIMEOUT_SECONDS,
            check=False,
        )
        return cp.returncode == 0
    except Exception:
        return False


def install_home() -> Path:
    raw = getattr(config_module.settings, "install_home", "/opt/sulan-ndr") or "/opt/sulan-ndr"
    try:
        expanded = Path(str(raw)).expanduser()
        return Path(os.path.realpath(str(expanded)))
    except Exception:
        return Path(str(raw))


def _upgrade_dir(home: Path) -> Path:
    return home / "upgrade"


def _lstat(path: Path) -> os.stat_result | None:
    try:
        return os.lstat(path)
    except OSError:
        return None


def _is_regular_nofollow(path: Path) -> bool:
    st = _lstat(path)
    return bool(st is not None and stat.S_ISREG(st.st_mode))


def _is_dir_nofollow(path: Path) -> bool:
    st = _lstat(path)
    return bool(st is not None and stat.S_ISDIR(st.st_mode))


def _read_json_small(path: Path, limit: int) -> dict[str, Any] | None:
    st = _lstat(path)
    if st is None or not stat.S_ISREG(st.st_mode) or st.st_size > limit:
        return None
    try:
        raw = path.read_bytes()
        obj = json.loads(raw.decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError):
        return None
    return obj if isinstance(obj, dict) else None


def _atomic_write_bytes(path: Path, data: bytes, mode: int = 0o640) -> None:
    tmp = path.parent / ("." + path.name + ".tmp." + secrets.token_hex(4))
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), mode)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            try:
                os.fsync(fh.fileno())
            except OSError:
                pass
        try:
            os.chmod(tmp, mode)
        except OSError:
            pass
        os.replace(tmp, path)
    except Exception:
        try:
            if os.path.exists(tmp):
                os.unlink(tmp)
        except OSError:
            pass
        raise


# ---------------------------------------------------------------------------
# Manifest / capability status
# ---------------------------------------------------------------------------
def _manifest(home: Path) -> dict[str, Any] | None:
    return _read_json_small(home / "install.json", MAX_MANIFEST_BYTES)


def _current_info(manifest: dict[str, Any] | None) -> dict[str, Any]:
    from app.core.version import get_version

    version = manifest.get("version") if isinstance(manifest, dict) else None
    build = manifest.get("build") if isinstance(manifest, dict) else None
    arch = manifest.get("arch") if isinstance(manifest, dict) else None
    if not isinstance(version, str) or not version:
        version = get_version()
    if not isinstance(build, str) or not build:
        build = str(getattr(config_module.settings, "build", "dev") or "dev")
    if not isinstance(arch, str) or not arch:
        arch = _normalize_arch()
    edition = str(getattr(config_module.settings, "edition", "standard") or "standard")
    return {"version": version, "build": build, "edition": edition, "arch": arch}


def _layout_invalid(home: Path) -> bool:
    """Return True when upgrade/ or a fixed subdirectory is a symlink or wrong type."""
    upgrade = _upgrade_dir(home)
    st = _lstat(upgrade)
    if st is not None and (stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode)):
        return True
    for name in ("jobs", "queue", "status", "files", "logs"):
        st = _lstat(upgrade / name)
        if st is not None and (stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode)):
            return True
    return False


def get_status() -> dict[str, Any]:
    """Read-only capability + status snapshot. Must never raise or create files."""
    home = install_home()
    manifest = _manifest(home)
    current = _current_info(manifest)
    deployment = "unknown"
    if isinstance(manifest, dict) and manifest.get("mode") in ("native", "docker"):
        deployment = str(manifest.get("mode"))
    supported = False
    reason: str | None = None
    guidance: str | None = None
    if not _is_linux():
        reason = "not_linux"
        guidance = "系统内离线升级仅支持 Linux 原生安装（systemd + root 升级助手）；Windows/开发环境请使用离线包手工升级或演示环境。"
    elif manifest is None:
        reason = "not_installed"
        guidance = "未检测到正式安装（缺少 install.json）。请先使用 install.sh install 完成原生安装后再使用系统内离线升级。"
    elif deployment == "docker":
        reason = "helper_not_installed"
        guidance = "当前为 Docker 部署，不支持系统内离线升级；请在维护窗口使用 ndrctl upgrade --bundle <离线包> 升级，或改用原生模式安装。"
    elif _layout_invalid(home):
        reason = "layout_invalid"
        guidance = "升级目录布局异常（upgrade 或其子目录为符号链接/非目录）。请检查安装目录权限与内容后重试。"
    else:
        deploy_dir = home / "deploy"
        helper = deploy_dir / HELPER_RELPATH[1]
        if not (_is_dir_nofollow(deploy_dir) and _is_regular_nofollow(helper)):
            reason = "helper_not_installed"
            guidance = "未检测到离线升级助手（<安装目录>/deploy/offline_upgrade_helper.py）。请重新执行 install.sh install 修复安装资产，或改用 ndrctl upgrade --bundle <离线包>。"
        elif not _systemd_path_active():
            reason = "helper_inactive"
            guidance = "离线升级队列监听未运行（systemd 单元 sulan-ndr-offline-upgrade.path 未激活）。请在服务器执行 systemctl enable --now sulan-ndr-offline-upgrade.path 后重试。"
        else:
            supported = True
    active = _active_jobs(home)
    active_summary = _summary(active[0]) if active else None
    return {
        "supported": bool(supported),
        "reason": reason,
        "guidance": guidance,
        "current": current,
        "limits": {
            "max_zip_bytes": MAX_ZIP_BYTES,
            "max_uncompressed_bytes": MAX_UNCOMPRESSED_BYTES,
            "max_entries": MAX_ENTRIES,
        },
        "active_job": active_summary,
        "deployment": deployment,
    }


# ---------------------------------------------------------------------------
# Jobs / status files
# ---------------------------------------------------------------------------
def _jobs_dir(home: Path) -> Path:
    return _upgrade_dir(home) / "jobs"


def _status_dir(home: Path) -> Path:
    return _upgrade_dir(home) / "status"


def _status_path(home: Path, job_id: str) -> Path:
    return _status_dir(home) / (job_id + ".json")


def _job_path(home: Path, job_id: str) -> Path:
    return _jobs_dir(home) / (job_id + ".json")


def _marker_path(home: Path, job_id: str) -> Path:
    return _jobs_dir(home) / (".audited-" + job_id)


def _read_job_file(path: Path) -> dict[str, Any] | None:
    job = _read_json_small(path, MAX_JOB_BYTES)
    if not job:
        return None
    if job.get("schema") != SCHEMA:
        return None
    job_id = path.stem
    if job.get("job_id") != job_id or not JOB_ID_RE.match(str(job.get("job_id") or "")):
        return None
    return job


def _load_all_jobs(home: Path) -> list[dict[str, Any]]:
    jobs_dir = _jobs_dir(home)
    if not _is_dir_nofollow(jobs_dir):
        return []
    out: list[dict[str, Any]] = []
    try:
        entries = list(os.scandir(jobs_dir))
    except OSError:
        return []
    for entry in entries:
        name = entry.name
        if not name.endswith(".json") or name.startswith("."):
            continue
        job_id = name[:-5]
        if not JOB_ID_RE.match(job_id):
            continue
        try:
            st = entry.stat(follow_symlinks=False)
        except OSError:
            continue
        if not stat.S_ISREG(st.st_mode):
            continue
        job = _read_job_file(Path(entry.path))
        if job is not None:
            out.append(job)
    out.sort(key=lambda j: (str(j.get("requested_at") or ""), str(j.get("job_id") or "")), reverse=True)
    return out


def _read_status_file(home: Path, job_id: str) -> dict[str, Any] | None:
    data = _read_json_small(_status_path(home, job_id), MAX_STATUS_BYTES)
    if not data:
        return None
    if data.get("schema") not in (None, SCHEMA):
        return None
    if data.get("job_id") not in (None, job_id):
        return None
    return data


def _coerce_progress(value: Any) -> int:
    try:
        if isinstance(value, bool):
            return 0
        num = int(value)
    except (TypeError, ValueError):
        return 0
    return max(0, min(100, num))


def _merge_job(home: Path, job: dict[str, Any], *, include_log_tail: bool = True) -> dict[str, Any]:
    job_id = str(job.get("job_id"))
    requested_at = job.get("requested_at") if isinstance(job.get("requested_at"), str) else None
    st = _read_status_file(home, job_id)
    if st is None:
        status_val = QUEUED_STATUS
        stage = QUEUED_STATUS
        progress = 0
        message = "等待升级助手处理"
        error = None
        updated_at = requested_at
        finished_at = None
        backup_name = None
        exit_code = None
        log_tail: list[str] = []
    else:
        raw_status = st.get("status")
        status_val = raw_status if raw_status in ALLOWED_STATUSES else QUEUED_STATUS
        stage = st.get("stage") if isinstance(st.get("stage"), str) and st.get("stage") else status_val
        progress = _coerce_progress(st.get("progress"))
        message = st.get("message") if isinstance(st.get("message"), str) else ""
        if not message:
            message = "等待升级助手处理" if status_val == QUEUED_STATUS else status_val
        error = st.get("error") if isinstance(st.get("error"), str) and st.get("error") else None
        if error:
            error = _redact_text(error)[:2000]
        updated_at = st.get("updated_at") if isinstance(st.get("updated_at"), str) else requested_at
        finished_at = st.get("finished_at") if isinstance(st.get("finished_at"), str) and st.get("finished_at") else None
        backup_name = st.get("backup_name") if isinstance(st.get("backup_name"), str) and st.get("backup_name") else None
        raw_exit = st.get("exit_code")
        exit_code = int(raw_exit) if isinstance(raw_exit, int) and not isinstance(raw_exit, bool) else None
        log_tail = _sanitize_log_tail(st.get("log_tail"))
    active = status_val not in TERMINAL_STATUSES
    detail: dict[str, Any] = {
        "job_id": job_id,
        "status": status_val,
        "stage": stage,
        "progress": progress,
        "message": message,
        "error": error,
        "active": active,
        "terminal": not active,
        "created_at": requested_at,
        "updated_at": updated_at,
        "finished_at": finished_at,
        "filename": job.get("filename"),
        "zip_sha256": job.get("zip_sha256"),
        "target": {
            "version": job.get("target_version"),
            "build": job.get("target_build"),
            "arch": job.get("target_arch"),
            "edition": job.get("target_edition"),
        },
        "current": {
            "version": job.get("current_version"),
            "build": job.get("current_build"),
        },
        "backup_name": backup_name,
        "exit_code": exit_code,
    }
    if include_log_tail:
        detail["log_tail"] = log_tail
    return detail


def _summary(detail: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in detail.items() if k != "log_tail"}


def _active_jobs(home: Path) -> list[dict[str, Any]]:
    active: list[dict[str, Any]] = []
    for job in _load_all_jobs(home):
        try:
            detail = _merge_job(home, job, include_log_tail=False)
        except Exception:  # pragma: no cover - defensive
            continue
        if detail["active"]:
            active.append(detail)
    return active


def list_jobs(page: int, page_size: int) -> dict[str, Any]:
    home = install_home()
    jobs = _load_all_jobs(home)
    total = len(jobs)
    start = (page - 1) * page_size
    page_jobs = jobs[start : start + page_size]
    items: list[dict[str, Any]] = []
    for job in page_jobs:
        try:
            items.append(_summary(_merge_job(home, job, include_log_tail=False)))
        except Exception:  # pragma: no cover - defensive
            continue
    return page_response(items, total, page, page_size)


def get_job(job_id: str) -> dict[str, Any]:
    if not isinstance(job_id, str) or not JOB_ID_RE.match(job_id):
        raise NotFoundError("升级作业不存在")
    home = install_home()
    job = _read_job_file(_job_path(home, job_id))
    if job is None or job.get("job_id") != job_id:
        raise NotFoundError("升级作业不存在")
    return _merge_job(home, job, include_log_tail=True)


# ---------------------------------------------------------------------------
# SHA256 input handling
# ---------------------------------------------------------------------------
def _sha_error(message: str, details: dict[str, Any] | None = None) -> AppError:
    return AppError(422, "SHA256_INVALID", message, details=details or {"field": "sha256"})


def _decode_sha_text(raw: bytes, field: str) -> str:
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise _sha_error("SHA256 校验文本必须为 UTF-8 编码", {"field": field})
    if "\x00" in text:
        raise _sha_error("SHA256 校验文本包含非法字符", {"field": field})
    return text


def resolve_sha_text(text: str, filename_candidates: list[str]) -> str | None:
    """Resolve a bare 64-hex digest or one SHA256SUMS line matching a filename."""
    cleaned = (text or "").replace("\ufeff", "").strip()
    if not cleaned:
        return None
    if "\n" not in cleaned and "\r" not in cleaned:
        single = cleaned.strip()
        if re.match(r"^[0-9a-fA-F]{64}$", single):
            return single.lower()
    for line in cleaned.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = stripped.split(None, 1)
        if len(parts) != 2:
            continue
        digest, name = parts[0], parts[1].strip()
        if not re.match(r"^[0-9a-fA-F]{64}$", digest):
            continue
        if name.startswith("*"):
            name = name[1:].strip()
        if name in filename_candidates:
            return digest.lower()
    return None


def _read_sha_file(upload: Any) -> bytes:
    fh: BinaryIO | None = getattr(upload, "file", None)
    if fh is None:
        raise _sha_error("sha256_file 无法读取", {"field": "sha256_file"})
    try:
        data = fh.read(MAX_SHA_FILE_BYTES + 1)
    except Exception:
        raise _sha_error("sha256_file 读取失败", {"field": "sha256_file"})
    if isinstance(data, str):
        data = data.encode("utf-8")
    if len(data) > MAX_SHA_FILE_BYTES:
        raise AppError(
            413,
            "PAYLOAD_TOO_LARGE",
            "sha256_file 超过大小限制（最大 256 KiB）",
            details={"field": "sha256_file", "max_bytes": MAX_SHA_FILE_BYTES},
        )
    return data


# ---------------------------------------------------------------------------
# Package validation
# ---------------------------------------------------------------------------
def _pkg_invalid(message: str, reason: str, **extra: Any) -> AppError:
    return AppError(422, "PACKAGE_INVALID", message, details={"reason": reason, **extra})


def validate_wheel_name(name: str, arch: str) -> bool:
    lower = name.lower()
    if not lower.endswith(".whl"):
        return False
    if any(bad in lower for bad in ("win_amd64", "win32", "win_arm64", "macosx")):
        return False
    parts = lower[:-4].split("-")
    if len(parts) < 5:
        return False
    py_tag, abi_tag, plat_tag = parts[-3], parts[-2], parts[-1]
    if "none" in abi_tag and "any" in plat_tag:
        return True
    if arch not in plat_tag:
        return False
    if "abi3" in abi_tag:
        return True
    if "cp311" in py_tag:
        return True
    if "py3" in py_tag or "py2.py3" in py_tag:
        return True
    return False


def validate_zip_package(zip_path: Path, current: dict[str, Any]) -> dict[str, Any]:
    """Validate the uploaded upgrade ZIP; mirrors deploy/offline_upgrade_helper.py."""
    st = _lstat(zip_path)
    if st is None or not stat.S_ISREG(st.st_mode) or stat.S_ISLNK(st.st_mode):
        raise _pkg_invalid("升级包文件不可用", "zip_missing")
    if st.st_size <= 0:
        raise _pkg_invalid("升级包为空", "empty_zip")
    if st.st_size > MAX_ZIP_BYTES:
        raise AppError(
            413,
            "PAYLOAD_TOO_LARGE",
            "升级包超过压缩大小限制",
            details={"field": "file", "max_zip_bytes": MAX_ZIP_BYTES},
        )
    try:
        zf = zipfile.ZipFile(zip_path, "r")
    except (zipfile.BadZipFile, OSError):
        raise _pkg_invalid("升级包不是有效的 ZIP 文件", "bad_zip")
    with zf:
        try:
            infos = zf.infolist()
        except Exception:
            raise _pkg_invalid("升级包不是有效的 ZIP 文件", "bad_zip")
        if not infos:
            raise _pkg_invalid("升级包为空", "empty_zip")
        if len(infos) > MAX_ENTRIES:
            raise AppError(
                413,
                "PAYLOAD_TOO_LARGE",
                "升级包条目数量超过限制",
                details={"field": "file", "max_entries": MAX_ENTRIES},
            )
        names: set[str] = set()
        top: str | None = None
        total = 0
        for zi in infos:
            raw_name = zi.filename
            if not raw_name or "\x00" in raw_name or "\\" in raw_name:
                raise _pkg_invalid("升级包包含非法条目名", "illegal_entry", entry=str(raw_name)[:120])
            if raw_name.startswith("/") or re.match(r"^[A-Za-z]:", raw_name):
                raise _pkg_invalid("升级包包含绝对路径条目", "absolute_path", entry=raw_name[:120])
            raw_parts = raw_name.split("/")
            if any(p == ".." for p in raw_parts):
                raise _pkg_invalid("升级包包含路径穿越条目", "path_traversal", entry=raw_name[:120])
            parts = [p for p in raw_parts if p not in ("", ".")]
            if not parts:
                raise _pkg_invalid("升级包包含非法条目名", "illegal_entry", entry=raw_name[:120])
            if zi.flag_bits & 0x1:
                raise _pkg_invalid("升级包包含加密条目", "encrypted_entry", entry=raw_name[:120])
            mode = (zi.external_attr >> 16) & 0xFFFF
            if mode and stat.S_ISLNK(mode):
                raise _pkg_invalid("升级包包含符号链接条目", "symlink_entry", entry=raw_name[:120])
            if raw_name.endswith("/") or stat.S_ISDIR(mode):
                is_dir = True
            else:
                file_type = mode & 0o170000
                if mode and file_type not in (0, 0o100000):
                    raise _pkg_invalid("升级包包含特殊文件条目", "special_entry", entry=raw_name[:120])
                is_dir = False
            if len(parts) == 1:
                if not is_dir:
                    raise _pkg_invalid("升级包顶层必须为单一目录", "single_top_dir")
                if top is None:
                    top = parts[0]
                elif top != parts[0]:
                    raise _pkg_invalid("升级包包含多个顶层目录", "multiple_top_dirs")
                continue
            if top is None:
                top = parts[0]
            elif parts[0] != top:
                raise _pkg_invalid("升级包包含多个顶层目录", "multiple_top_dirs")
            total += int(zi.file_size)
            if total > MAX_UNCOMPRESSED_BYTES:
                raise AppError(
                    413,
                    "PAYLOAD_TOO_LARGE",
                    "升级包解压后大小超过限制",
                    details={"field": "file", "max_uncompressed_bytes": MAX_UNCOMPRESSED_BYTES},
                )
            if zi.compress_size == 0 and zi.file_size > 0:
                raise _pkg_invalid("升级包包含异常压缩条目", "abnormal_compression", entry=raw_name[:120])
            norm = "/".join(parts)
            if norm in names and not is_dir:
                raise _pkg_invalid("升级包包含重复条目", "duplicate_entry", entry=norm[:120])
            names.add(norm)
        if not top:
            raise _pkg_invalid("升级包顶层目录缺失", "missing_top_dir")
        top_prefix = top + "/"
        for req in REQUIRED_FILES:
            if top_prefix + req not in names:
                raise _pkg_invalid("升级包缺少必要文件：" + req, "missing_required_file", missing=req)
        def _read_member(rel: str, limit: int, reason: str) -> bytes:
            try:
                with zf.open(top_prefix + rel, "r") as mf:
                    data = mf.read(limit + 1)
            except (KeyError, OSError, RuntimeError, zipfile.BadZipFile):
                raise _pkg_invalid("升级包元数据无法读取：" + rel, reason)
            if len(data) > limit:
                raise _pkg_invalid("升级包文件超过大小限制：" + rel, reason)
            return data
        rel_raw = _read_member("RELEASE.json", MAX_RELEASE_BYTES, "release_too_large")
        try:
            release = json.loads(rel_raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise _pkg_invalid("RELEASE.json 无法解析", "release_unparseable")
        if not isinstance(release, dict):
            raise _pkg_invalid("RELEASE.json 顶层必须为对象", "release_unparseable")
        if release.get("product") != PRODUCT:
            raise AppError(422, "PRODUCT_MISMATCH", "升级包产品不匹配", details={"expected": PRODUCT, "actual": str(release.get("product"))[:80]})
        pkg_fmt = release.get("package_format")
        if isinstance(pkg_fmt, bool) or str(pkg_fmt) != "1":
            raise _pkg_invalid("升级包 package_format 非法", "package_format_invalid")
        if release.get("license") != LICENSE_ID:
            raise _pkg_invalid("升级包许可证标识非法", "license_invalid")
        version = release.get("version")
        build = release.get("build")
        arch = release.get("arch")
        edition = release.get("edition")
        if not isinstance(version, str) or not VERSION_RE.match(version):
            raise _pkg_invalid("RELEASE.json version 非法", "version_invalid")
        if not isinstance(build, str) or not build or len(build) > 128:
            raise _pkg_invalid("RELEASE.json build 非法", "build_invalid")
        if arch not in ALL_ARCHES:
            raise AppError(422, "ARCH_MISMATCH", "RELEASE.json arch 非法", details={"arch": str(arch)[:80], "allowed": list(ALL_ARCHES)})
        machine = _normalize_arch()
        if machine not in SUPPORTED_ARCHES:
            raise AppError(422, "ARCH_MISMATCH", "不支持的本机架构", details={"machine": machine[:40], "supported": list(SUPPORTED_ARCHES)})
        if arch not in ("all", machine):
            raise AppError(422, "ARCH_MISMATCH", "升级包架构与本机架构不匹配", details={"package_arch": arch, "machine": machine})
        if edition is not None and (not isinstance(edition, str) or edition not in ALLOWED_EDITIONS):
            raise AppError(422, "EDITION_INVALID", "RELEASE.json edition 非法", details={"allowed": sorted(ALLOWED_EDITIONS)})
        ver_raw = _read_member("VERSION", 4096, "version_unparseable")
        try:
            ver_text = ver_raw.decode("utf-8").strip()
        except UnicodeDecodeError:
            raise _pkg_invalid("VERSION 文件无法解析", "version_unparseable")
        if ver_text != version:
            raise _pkg_invalid("VERSION 与 RELEASE.json 版本不一致", "version_mismatch")
        # wheelhouse check
        wheel_prefix = top_prefix + "deploy/wheelhouse/" + machine + "/"
        wheels = [n for n in names if n.startswith(wheel_prefix) and n.endswith(".whl")]
        if not wheels:
            raise _pkg_invalid("升级包缺少本机架构离线 wheelhouse", "wheelhouse_missing", machine=machine)
        for wheel in wheels:
            base = wheel.rsplit("/", 1)[-1]
            if not validate_wheel_name(base, machine):
                raise _pkg_invalid("wheelhouse 包含不适用于本机/Python 3.11 的轮子：" + base[:80], "wheelhouse_incompatible", wheel=base[:80])
        wh_arches = release.get("wheelhouse_arches")
        if isinstance(wh_arches, str) and wh_arches:
            arches = [a.strip() for a in wh_arches.split(",") if a.strip()]
            if machine not in arches and "all" not in arches:
                raise AppError(422, "ARCH_MISMATCH", "升级包 wheelhouse_arches 不支持本机架构", details={"wheelhouse_arches": wh_arches[:120], "machine": machine})
        return {
            "version": version,
            "build": build,
            "arch": arch,
            "edition": edition,
            "product": release.get("product"),
            "package_format": str(pkg_fmt),
            "license": release.get("license"),
        }


def _version_tuple(version: str) -> tuple[int, int, int] | None:
    m = re.match(r"^(\d+)\.(\d+)\.(\d+)", str(version or ""))
    if not m:
        return None
    return int(m.group(1)), int(m.group(2)), int(m.group(3))


def _build_sort_key(build: str) -> tuple[int, tuple[int, ...], str]:
    raw = str(build or "")
    nums = tuple(int(n) for n in re.findall(r"\d+", raw))
    return (1 if nums else 0, nums, raw)


def _check_version_policy(target: dict[str, Any], current: dict[str, Any]) -> None:
    tv, cv = _version_tuple(target["version"]), _version_tuple(current.get("version", ""))
    if tv is not None and cv is not None:
        if tv < cv:
            raise AppError(
                422,
                "VERSION_TOO_OLD",
                "不允许降级升级：目标版本低于当前已安装版本",
                details={"reason": "version_downgrade", "current_version": current.get("version"), "current_build": current.get("build"), "target_version": target["version"], "target_build": target["build"]},
            )
        if tv == cv:
            cur_key = _build_sort_key(str(current.get("build") or ""))
            tgt_key = _build_sort_key(str(target.get("build") or ""))
            if tgt_key < cur_key:
                raise AppError(
                    422,
                    "VERSION_TOO_OLD",
                    "不允许降级升级：目标构建早于当前同版本构建",
                    details={"reason": "build_downgrade", "current_version": current.get("version"), "current_build": current.get("build"), "target_version": target["version"], "target_build": target["build"]},
                )


# ---------------------------------------------------------------------------
# Layout + filename + audit helpers
# ---------------------------------------------------------------------------
def _ensure_layout(home: Path) -> Path:
    if not _is_dir_nofollow(home):
        raise AppError(409, "OFFLINE_UPGRADE_UNSUPPORTED", "安装目录不存在，无法创建升级暂存目录", details={"reason": "layout_invalid", "guidance": "请检查安装目录是否存在且权限正确。"})
    upgrade = _upgrade_dir(home)
    for index, path in enumerate([upgrade] + [upgrade / n for n in ("jobs", "queue", "status", "files", "logs")]):
        st = _lstat(path)
        if st is not None:
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
                raise AppError(409, "OFFLINE_UPGRADE_UNSUPPORTED", "升级目录布局异常", details={"reason": "layout_invalid", "guidance": "升级目录或其子目录为符号链接/非目录，请检查安装目录。"})
            continue
        try:
            os.mkdir(path, 0o750)
        except FileExistsError:
            continue
        except OSError as exc:
            raise AppError(409, "OFFLINE_UPGRADE_UNSUPPORTED", "无法创建升级目录（权限不足或磁盘异常）", details={"reason": "layout_invalid", "guidance": "请检查安装目录权限（服务用户需要对 upgrade/ 有写权限）：" + exc.__class__.__name__})
        try:
            os.chmod(path, 0o750)
        except OSError:
            pass
    return upgrade


def sanitize_filename(original: str | None, job_id: str) -> str:
    raw = str(original or "").replace("\\", "/").rsplit("/", 1)[-1].strip()
    raw = raw[:MAX_FILENAME_ORIGINAL_CHARS]
    if FILENAME_RE.match(raw):
        return raw
    return f"upgrade-{job_id[-12:]}.zip"


def _display_filename(original: str | None) -> str:
    raw = str(original or "").replace("\\", "/").rsplit("/", 1)[-1]
    raw = re.sub(r"[\x00-\x1f\x7f]", "", raw)[:160]
    return raw or "upgrade.zip"


def _new_job_id(home: Path) -> str:
    for _ in range(16):
        now = datetime.now(timezone.utc)
        job_id = "upg-" + now.strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(6)
        if _lstat(_job_path(home, job_id)) is None and _lstat(_upgrade_dir(home) / "files" / job_id) is None:
            return job_id
    raise AppError(500, "INTERNAL_ERROR", "无法生成唯一升级作业编号")


def _audit_submit(
    db: Session,
    request: Any,
    user: Any,
    outcome: str,
    status_code: int,
    detail: dict[str, Any],
) -> None:
    try:
        write_audit(
            db,
            request=request,
            user=user,
            action=AUDIT_SUBMIT_ACTION,
            resource_type="offline_upgrade_job",
            resource_id=detail.get("job_id"),
            outcome=outcome,
            status_code=status_code,
            detail=dict(detail),
        )
        db.commit()
    except Exception:
        logger.exception("failed to write offline upgrade submit audit")
        try:
            db.rollback()
        except Exception:
            pass


def _audit_detail(job_id: str | None, filename: str | None, sha256: str | None, target_version: str | None, target_build: str | None, **extra: Any) -> dict[str, Any]:
    detail: dict[str, Any] = {
        "job_id": job_id,
        "filename": filename,
        "sha256": sha256,
        "target_version": target_version,
        "target_build": target_build,
    }
    for key, value in extra.items():
        if value is not None:
            detail[key] = value
    return detail


# ---------------------------------------------------------------------------
# Submit workflow
# ---------------------------------------------------------------------------
def _unsupported_error(status: dict[str, Any]) -> AppError:
    reason = status.get("reason") or "unsupported"
    guidance = status.get("guidance") or "当前环境不支持系统内离线升级"
    return AppError(
        409,
        "OFFLINE_UPGRADE_UNSUPPORTED",
        "当前环境不支持系统内离线升级",
        details={"reason": reason, "guidance": guidance},
    )


def _active_conflict(active: list[dict[str, Any]]) -> AppError:
    summary = _summary(active[0])
    return AppError(
        409,
        "UPGRADE_IN_PROGRESS",
        "已有离线升级作业正在执行，请等待完成后再提交",
        details={"active_job_id": summary.get("job_id"), "active_job": summary},
    )


def _write_job_and_trigger(home: Path, job: dict[str, Any], zip_path: Path) -> None:
    job_bytes = (json.dumps(job, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    job_path = _job_path(home, job["job_id"])
    trigger_path = _upgrade_dir(home) / "queue" / (job["job_id"] + ".trigger")
    _atomic_write_bytes(job_path, job_bytes, 0o640)
    trigger_written = False
    try:
        _atomic_write_bytes(trigger_path, b"", 0o640)
        trigger_written = True
    except Exception:
        try:
            if trigger_written and trigger_path.exists():
                trigger_path.unlink()
        except OSError:
            pass
        try:
            if job_path.exists():
                job_path.unlink()
        except OSError:
            pass
        raise


def submit_upgrade(
    db: Session,
    request: Any,
    user: Any,
    upload: Any,
    sha256_text: str | None = None,
    sha256_file: Any = None,
) -> dict[str, Any]:
    """Validate and enqueue one offline upgrade job. Raises AppError on failure."""
    display_name = _display_filename(getattr(upload, "filename", None))
    # 1) single-use confirmation token (428/422 errors are audited as denied)
    try:
        require_confirm_token(db, request, CONFIRM_ACTION, CONFIRM_TARGET, user)
    except AppError as exc:
        _audit_submit(
            db,
            request,
            user,
            "denied",
            exc.status_code,
            _audit_detail(None, display_name, None, None, None, reason="confirmation_rejected"),
        )
        raise
    except Exception:
        _audit_submit(
            db,
            request,
            user,
            "denied",
            428,
            _audit_detail(None, display_name, None, None, None, reason="confirmation_rejected"),
        )
        raise
    home = install_home()
    # 2) capability check
    status = get_status()
    if not status.get("supported"):
        exc = _unsupported_error(status)
        _audit_submit(db, request, user, "denied", 409, _audit_detail(None, display_name, None, None, None, reason=status.get("reason")))
        raise exc
    # 3) fast active-job check (also re-checked under the lock before enqueue)
    active = _active_jobs(home)
    if active:
        exc = _active_conflict(active)
        _audit_submit(db, request, user, "denied", 409, _audit_detail(None, display_name, None, None, None, reason="upgrade_in_progress"))
        raise exc
    job_id = _new_job_id(home)
    safe_name = sanitize_filename(getattr(upload, "filename", None), job_id)
    ctx: dict[str, Any] = {
        "job_id": job_id,
        "filename": safe_name,
        "sha256": None,
        "target_version": None,
        "target_build": None,
    }
    upgrade = _upgrade_dir(home)
    job_dir = upgrade / "files" / job_id
    job_dir_created = False
    job_file_written = False
    enqueued = False
    trigger_path = upgrade / "queue" / (job_id + ".trigger")
    try:
        # 4) resolve expected SHA256 sources
        candidates = []
        for cand in (display_name, safe_name):
            if cand and cand not in candidates:
                candidates.append(cand)
        file_digest: str | None = None
        file_present = sha256_file is not None and getattr(sha256_file, "filename", None) is not None
        if file_present:
            raw_file = _read_sha_file(sha256_file)
            file_text = _decode_sha_text(raw_file, "sha256_file")
            file_digest = resolve_sha_text(file_text, candidates)
            if file_digest is None:
                raise _sha_error("sha256_file 内容无效：需为 64 位十六进制摘要或匹配当前文件名的 SHA256SUMS 条目", {"field": "sha256_file"})
        text_digest: str | None = None
        text_present = sha256_text is not None and str(sha256_text).strip() != ""
        if text_present:
            text_value = str(sha256_text)
            if len(text_value.encode("utf-8", errors="ignore")) > MAX_SHA_TEXT_BYTES:
                raise AppError(413, "PAYLOAD_TOO_LARGE", "sha256 校验文本超过大小限制（最大 256 KiB）", details={"field": "sha256", "max_bytes": MAX_SHA_TEXT_BYTES})
            _decode_sha_text(text_value.encode("utf-8", errors="ignore"), "sha256")
            text_digest = resolve_sha_text(text_value, candidates)
            if text_digest is None:
                raise _sha_error("sha256 内容无效：需为 64 位十六进制摘要或匹配当前文件名的 SHA256SUMS 条目", {"field": "sha256"})
        if file_digest and text_digest and file_digest != text_digest:
            raise AppError(422, "SHA256_MISMATCH", "sha256 与 sha256_file 提供的摘要不一致", details={"field": "sha256_file"})
        expected = file_digest or text_digest
        if not expected:
            raise AppError(400, "SHA256_REQUIRED", "缺少 SHA256 校验值：请提供 sha256 文本或 sha256_file", details={"fields": ["sha256", "sha256_file"]})
        sha_source = "file" if file_digest else "text"
        ctx["sha256"] = expected
        # 5) upload to an exclusive per-job directory, streaming hash
        try:
            upgrade = _ensure_layout(home)
            files_dir = upgrade / "files"
            if files_dir.is_symlink() or not _is_dir_nofollow(files_dir):
                raise AppError(409, "OFFLINE_UPGRADE_UNSUPPORTED", "升级暂存目录不可用", details={"reason": "layout_invalid"})
            os.mkdir(job_dir, 0o750)
            try:
                os.chmod(job_dir, 0o750)
            except OSError:
                pass
            job_dir_created = True
        except FileExistsError:
            raise AppError(409, "UPGRADE_IN_PROGRESS", "升级作业暂存目录冲突，请重试", details={"reason": "job_dir_exists"})
        except OSError:
            raise AppError(409, "OFFLINE_UPGRADE_UNSUPPORTED", "无法创建升级暂存目录（权限不足或磁盘异常）", details={"reason": "layout_invalid", "guidance": "请检查安装目录权限与磁盘空间。"})
        tmp_path = job_dir / ("." + job_id + ".upload.part")
        zip_path = job_dir / safe_name
        fh: BinaryIO | None = getattr(upload, "file", None)
        if fh is None:
            raise AppError(400, "UPLOAD_FAILED", "上传文件不可读")
        hasher = hashlib.sha256()
        total_bytes = 0
        try:
            with open(tmp_path, "xb") as out_fh:
                while True:
                    chunk = fh.read(_UPLOAD_CHUNK)
                    if not chunk:
                        break
                    if isinstance(chunk, str):
                        chunk = chunk.encode("utf-8")
                    total_bytes += len(chunk)
                    if total_bytes > MAX_ZIP_BYTES:
                        raise AppError(
                            413,
                            "PAYLOAD_TOO_LARGE",
                            "升级包超过大小限制",
                            details={"field": "file", "max_zip_bytes": MAX_ZIP_BYTES},
                        )
                    hasher.update(chunk)
                    out_fh.write(chunk)
                out_fh.flush()
                try:
                    os.fsync(out_fh.fileno())
                except OSError:
                    pass
            if total_bytes == 0:
                raise _pkg_invalid("升级包为空", "empty_zip")
            try:
                os.chmod(tmp_path, 0o640)
            except OSError:
                pass
            os.replace(tmp_path, zip_path)
        except AppError:
            raise
        except OSError:
            raise AppError(400, "UPLOAD_FAILED", "上传文件写入失败")
        except Exception:
            raise AppError(400, "UPLOAD_FAILED", "上传文件读取失败")
        actual = hasher.hexdigest()
        ctx["sha256"] = actual
        if actual != expected:
            raise AppError(
                422,
                "SHA256_MISMATCH",
                "升级包 SHA256 校验失败",
                details={"expected": expected, "actual": actual},
            )
        # 6) validate ZIP structure + release metadata
        pkg = validate_zip_package(zip_path, {})
        ctx["target_version"] = pkg["version"]
        ctx["target_build"] = pkg["build"]
        manifest = _manifest(home) or {}
        current = _current_info(manifest)
        _check_version_policy(pkg, current)
        now = _utcnow()
        username = getattr(user, "username", None)
        job = {
            "schema": SCHEMA,
            "job_id": job_id,
            "filename": safe_name,
            "zip_path": str(zip_path),
            "zip_sha256": actual,
            "sha256_source": sha_source,
            "requested_by": username,
            "requested_at": now,
            "current_version": current["version"],
            "current_build": current["build"],
            "target_version": pkg["version"],
            "target_build": pkg["build"],
            "target_edition": pkg["edition"],
            "target_arch": pkg["arch"],
        }
        with _JOB_LOCK:
            current_active = _active_jobs(home)
            if current_active:
                raise _active_conflict(current_active)
            _write_job_and_trigger(home, job, zip_path)
            job_file_written = True
            enqueued = True
        _audit_submit(
            db,
            request,
            user,
            "success",
            202,
            _audit_detail(job_id, safe_name, actual, pkg["version"], pkg["build"]),
        )
        return {
            "job_id": job_id,
            "status": QUEUED_STATUS,
            "package": {
                "filename": safe_name,
                "sha256": actual,
                "version": pkg["version"],
                "build": pkg["build"],
                "arch": pkg["arch"],
                "edition": pkg["edition"],
            },
            "current": current,
        }
    except AppError as exc:
        _cleanup_failed_submission(job_dir, job_dir_created, job_id, job_file_written, trigger_path)
        _audit_submit(db, request, user, "failed", exc.status_code, _audit_detail(ctx["job_id"], ctx["filename"], ctx["sha256"], ctx["target_version"], ctx["target_build"], reason=exc.code))
        raise
    except Exception as exc:
        logger.exception("offline upgrade submission failed")
        _cleanup_failed_submission(job_dir, job_dir_created, job_id, job_file_written, trigger_path)
        _audit_submit(db, request, user, "failed", 500, _audit_detail(ctx["job_id"], ctx["filename"], ctx["sha256"], ctx["target_version"], ctx["target_build"], reason="internal_error"))
        raise AppError(500, "INTERNAL_ERROR", "离线升级作业提交失败", details=None) from exc
    finally:
        if not enqueued and job_dir_created:
            shutil.rmtree(job_dir, ignore_errors=True)


def _cleanup_failed_submission(job_dir: Path, job_dir_created: bool, job_id: str, job_file_written: bool, trigger_path: Path) -> None:
    try:
        if job_file_written:
            for p in (_job_path(install_home(), job_id), trigger_path):
                try:
                    if p.exists() or p.is_symlink():
                        p.unlink()
                except OSError:
                    pass
        if job_dir_created:
            shutil.rmtree(job_dir, ignore_errors=True)
    except Exception:  # pragma: no cover - defensive
        pass


# ---------------------------------------------------------------------------
# Observer (exactly-once completion/failure audits)
# ---------------------------------------------------------------------------
def _claim_marker(marker: Path, payload: dict[str, Any]) -> bool:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(marker, flags, 0o640)
    except FileExistsError:
        return False
    except OSError:
        return False
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write((json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8"))
        return True
    except OSError:
        try:
            os.unlink(marker)
        except OSError:
            pass
        return False


def _remove_marker(marker: Path) -> None:
    try:
        os.unlink(marker)
    except OSError:
        pass


def _audit_terminal_job(job: dict[str, Any], st: dict[str, Any]) -> bool:
    job_id = str(job["job_id"])
    status_val = str(st.get("status"))
    succeeded = status_val == "succeeded"
    action = AUDIT_COMPLETED_ACTION if succeeded else AUDIT_FAILED_ACTION
    error = st.get("error")
    if isinstance(error, str) and error:
        error = _redact_text(error)[:300]
    else:
        error = None
    detail: dict[str, Any] = {
        "job_id": job_id,
        "filename": job.get("filename"),
        "sha256": job.get("zip_sha256"),
        "target_version": job.get("target_version"),
        "target_build": job.get("target_build"),
        "status": status_val,
        "outcome": "success" if succeeded else "failed",
        "current_version": job.get("current_version"),
        "current_build": job.get("current_build"),
        "backup_name": st.get("backup_name") if isinstance(st.get("backup_name"), str) else None,
        "exit_code": st.get("exit_code") if isinstance(st.get("exit_code"), int) and not isinstance(st.get("exit_code"), bool) else None,
        "finished_at": st.get("finished_at") if isinstance(st.get("finished_at"), str) else None,
        "error": error,
    }
    from app.models.auth import AuditLog

    try:
        with session_scope() as adb:
            write_audit(
                adb,
                user=None,
                action=action,
                resource_type="offline_upgrade_job",
                resource_id=job_id,
                outcome="success" if succeeded else "failure",
                detail=detail,
                actor_type="system",
                status_code=200 if succeeded else 500,
            )
            row_id = adb.scalar(
                select(AuditLog.id)
                .where(AuditLog.action == action, AuditLog.resource_id == job_id)
                .order_by(AuditLog.id.desc())
                .limit(1)
            )
            if row_id is None:
                return False
    except Exception:
        logger.exception("failed to audit offline upgrade job %s", job_id)
        return False
    return True


def observe_once() -> int:
    """Scan terminal jobs once and write each terminal audit exactly once."""
    try:
        home = install_home()
        jobs_dir = _jobs_dir(home)
        if not _is_dir_nofollow(jobs_dir):
            return 0
        processed = 0
        with _JOB_LOCK:
            for job in _load_all_jobs(home):
                job_id = str(job["job_id"])
                try:
                    st = _read_status_file(home, job_id)
                except Exception:
                    continue
                if not st or st.get("status") not in TERMINAL_STATUSES:
                    continue
                marker = _marker_path(home, job_id)
                if _lstat(marker) is not None:
                    continue
                payload = {
                    "job_id": job_id,
                    "status": st.get("status"),
                    "claimed_at": _utcnow(),
                }
                if not _claim_marker(marker, payload):
                    continue
                ok = _audit_terminal_job(job, st)
                if not ok:
                    _remove_marker(marker)
                    continue
                processed += 1
        return processed
    except Exception:  # pragma: no cover - scheduler job must never crash
        logger.exception("offline upgrade observer cycle failed")
        return 0


def observer_tick() -> int:
    return observe_once()


# Backwards-friendly aliases for tests/tools.
run_observer_once = observe_once

__all__ = [
    "get_status",
    "submit_upgrade",
    "list_jobs",
    "get_job",
    "observe_once",
    "observer_tick",
    "run_observer_once",
    "validate_zip_package",
    "validate_wheel_name",
    "resolve_sha_text",
    "sanitize_filename",
    "OBSERVER_JOB_NAME",
    "OBSERVER_INTERVAL_SECONDS",
    "CONFIRM_ACTION",
    "CONFIRM_TARGET",
]
