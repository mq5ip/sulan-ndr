#!/usr/bin/env python3
"""Sulan NDR 系统内离线整机升级 root 助手。

设计约束：
- 由 systemd path unit 触发的 root oneshot service 调用，只处理
  <install_home>/upgrade/queue/*.trigger，绝不从环境变量读取安装目录或脚本路径。
- 仅标准库；脚本位于 <install_home>/deploy/offline_upgrade_helper.py（root 所有、不可被 ndr 修改）。
- 只调用 <install_home>/install.sh upgrade --bundle <staged_zip> --yes（参数数组，不经过 shell）。
- 作业状态/日志文件持久化在 upgrade/ 下；终态清理暂存 zip 与 queue trigger。
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import time
import zipfile
from collections import deque
from datetime import datetime, timezone
from pathlib import Path

sys.dont_write_bytecode = True

SCHEMA = 1
MAX_ZIP_BYTES = 512 * 1024 * 1024
MAX_TOTAL_UNCOMPRESSED = 1024 * 1024 * 1024
MAX_ENTRIES = 20000
MAX_JOB_BYTES = 256 * 1024
MAX_RELEASE_BYTES = 64 * 1024
MAX_MANIFEST_BYTES = 128 * 1024
MAX_LOG_TAIL_LINES = 50
MAX_LOG_TAIL_BYTES = 8192
PRODUCT = "Sulan NDR"
LICENSE_ID = "MPL-2.0"
ALLOWED_EDITIONS = {"standard", "community", "enterprise", "all", "offline", "full", "release"}
JOB_ID_RE = re.compile(r"^upg-[0-9]{8}-[0-9]{6}-[0-9a-f]{12}$")
FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.zip$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
VERSION_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+([.+-][A-Za-z0-9._+-]+)?$")
RESTART_MARKERS = ("重启服务", "启用开机自启", "启动服务（", "健康检查")


class JobError(Exception):
    """可预期的作业失败（校验或执行失败），消息可安全写入状态。"""


def utcnow() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def log(message: str) -> None:
    print("[offline-upgrade] " + message, flush=True)


def normalize_arch() -> str:
    m = os.uname().machine.lower() if hasattr(os, "uname") else os.environ.get("PROCESSOR_ARCHITECTURE", "").lower()
    if m in ("x86_64", "amd64", "x64"):
        return "x86_64"
    if m in ("aarch64", "arm64"):
        return "aarch64"
    return m or "unknown"


def redact_line(line: str) -> str:
    """对可能含凭据的行做保守脱敏（状态 log_tail 与持久日志均使用）。"""
    if not line:
        return line
    out = line
    out = re.sub(r"(?i)(Bearer\s+)([A-Za-z0-9._~+/=-]+)", r"\1[REDACTED]", out)
    out = re.sub(r"([A-Za-z][A-Za-z0-9+.-]*://[^/\s:@]+:)([^/\s@]+)(@)", r"\1[REDACTED]\3", out)
    out = re.sub(r"(?i)((?:password|passwd|pwd|secret|token|api[_-]?key|authorization|ndr_initial_admin_password|ws[_-]?ticket|confirm[_-]?token)\s*[=:]\s*)([^\s,;]+)", r"\1[REDACTED]", out)
    return out


def read_small_file(path: Path, limit: int) -> bytes:
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise JobError("无法读取文件：" + exc.__class__.__name__)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise JobError("文件不是普通文件或为符号链接")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        raise JobError("无法打开文件（可能是符号链接或权限不足）")
    try:
        with os.fdopen(fd, "rb") as fh:
            data = fh.read(limit + 1)
    except OSError:
        raise JobError("读取文件失败")
    if len(data) > limit:
        raise JobError("文件超过大小限制")
    return data


def read_json_small(path: Path, limit: int) -> dict:
    raw = read_small_file(path, limit)
    try:
        obj = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise JobError("JSON 文件无法解析")
    if not isinstance(obj, dict):
        raise JobError("JSON 文件顶层必须为对象")
    return obj


def resolve_owner(home: Path):
    if os.name != "posix":
        return None
    try:
        import pwd
        user = "ndr"
        try:
            manifest = read_json_small(home / "install.json", MAX_MANIFEST_BYTES)
            if isinstance(manifest.get("user"), str) and re.match(r"^[a-z_][a-z0-9_-]{0,30}$", manifest["user"]):
                user = manifest["user"]
        except Exception:
            pass
        entry = pwd.getpwnam(user)
        return entry.pw_uid, entry.pw_gid
    except Exception:
        return None


def set_owner_mode(path: Path, mode: int, owner) -> None:
    try:
        os.chmod(path, mode)
    except OSError:
        pass
    if owner is not None and hasattr(os, "chown"):
        try:
            os.chown(path, owner[0], owner[1])
        except OSError:
            pass


def ensure_layout(home: Path) -> Path:
    if not home.is_dir():
        raise RuntimeError("安装目录不存在")
    upgrade = home / "upgrade"
    if upgrade.is_symlink():
        raise RuntimeError("upgrade 目录不能是符号链接")
    if upgrade.exists() and not upgrade.is_dir():
        raise RuntimeError("upgrade 路径不是目录")
    upgrade.mkdir(mode=0o750, exist_ok=True)
    owner = resolve_owner(home)
    set_owner_mode(upgrade, 0o750, owner)
    for name in ("jobs", "queue", "files", "status", "logs"):
        sub = upgrade / name
        if sub.is_symlink():
            raise RuntimeError("upgrade/" + name + " 不能是符号链接")
        if sub.exists() and not sub.is_dir():
            raise RuntimeError("upgrade/" + name + " 不是目录")
        sub.mkdir(mode=0o750, exist_ok=True)
        set_owner_mode(sub, 0o750, owner)
    return upgrade


def safe_subdir(upgrade: Path, name: str) -> Path:
    path = upgrade / name
    if path.is_symlink() or not path.is_dir():
        raise JobError("升级目录结构异常：" + name)
    real_upgrade = os.path.realpath(upgrade)
    real_path = os.path.realpath(path)
    if not (real_path == os.path.join(real_upgrade, name)):
        raise JobError("升级目录越界")
    return path


def ensure_regular_nofollow(path: Path) -> os.stat_result:
    try:
        st = os.lstat(path)
    except OSError:
        raise JobError("文件不存在")
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise JobError("目标不是普通文件或为符号链接")
    return st


def acquire_lock(home: Path):
    lock_path = home / ".offline-upgrade.lock"
    try:
        st = os.lstat(lock_path)
        if stat.S_ISLNK(st.st_mode):
            raise RuntimeError("锁文件不能是符号链接")
    except FileNotFoundError:
        pass
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    deadline = time.time() + 120.0
    # Windows 上另一进程短暂持有锁文件句柄时 os.open 可能瞬时失败；与非阻塞锁获取共用同一等待期限。
    while True:
        try:
            fd = os.open(lock_path, flags, 0o600)
            break
        except OSError as exc:
            if os.name == "posix":
                raise
            if time.time() > deadline:
                raise RuntimeError("打开升级锁文件超时: " + exc.__class__.__name__)
            time.sleep(0.1)
    try:
        os.chmod(lock_path, 0o600)
    except OSError:
        pass
    if os.name == "posix":
        import fcntl
        fcntl.flock(fd, fcntl.LOCK_EX)
    else:
        import msvcrt
        if os.fstat(fd).st_size == 0:
            os.write(fd, b"0")
        while True:
            try:
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                break
            except OSError:
                if time.time() > deadline:
                    os.close(fd)
                    raise RuntimeError("获取升级锁超时")
                time.sleep(0.1)
    return fd


def release_lock(fd) -> None:
    try:
        if os.name == "posix":
            import fcntl
            fcntl.flock(fd, fcntl.LOCK_UN)
        else:
            try:
                import msvcrt
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
            except OSError:
                pass
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


class StatusWriter:
    def __init__(self, upgrade: Path, job_id: str, owner):
        self.status_dir = safe_subdir(upgrade, "status")
        self.job_id = job_id
        self.owner = owner
        self.path = self.status_dir / (job_id + ".json")
        self.data = {
            "schema": SCHEMA,
            "job_id": job_id,
            "status": "validating",
            "progress": 0,
            "stage": "validating",
            "message": "",
            "error": None,
            "started_at": utcnow(),
            "updated_at": utcnow(),
            "finished_at": None,
            "from_version": None,
            "from_build": None,
            "to_version": None,
            "to_build": None,
            "backup_name": None,
            "exit_code": None,
            "log_tail": [],
        }
        self._last_write = 0.0

    def update(self, *, force: bool = True, **fields) -> None:
        self.data.update(fields)
        now = utcnow()
        self.data["updated_at"] = now
        if not force and time.time() - self._last_write < 0.05:
            return
        self._write()
        self._last_write = time.time()

    def _write(self) -> None:
        if self.status_dir.is_symlink():
            raise RuntimeError("status 目录不能是符号链接")
        tmp = self.status_dir / ("." + self.job_id + ".json.tmp." + str(os.getpid()))
        flags = os.O_CREAT | os.O_WRONLY | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
        try:
            try:
                os.unlink(tmp)
            except FileNotFoundError:
                pass
            fd = os.open(tmp, flags, 0o640)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(self.data, fh, ensure_ascii=False, indent=2)
                fh.write("\n")
            set_owner_mode(tmp, 0o640, self.owner)
            os.replace(tmp, self.path)
            set_owner_mode(self.path, 0o640, self.owner)
        except Exception:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise


def validate_job(upgrade: Path, job_id: str) -> tuple[dict, Path]:
    jobs_dir = safe_subdir(upgrade, "jobs")
    job_path = jobs_dir / (job_id + ".json")
    ensure_regular_nofollow(job_path)
    job = read_json_small(job_path, MAX_JOB_BYTES)
    if job.get("schema") != SCHEMA:
        raise JobError("作业 schema 非法")
    if job.get("job_id") != job_id:
        raise JobError("作业 job_id 与触发标记不一致")
    filename = job.get("filename")
    if not isinstance(filename, str) or not FILENAME_RE.match(filename):
        raise JobError("升级包文件名非法")
    sha = job.get("zip_sha256")
    if not isinstance(sha, str) or not HEX64_RE.match(sha):
        raise JobError("作业 zip_sha256 非法")
    if job.get("sha256_source") not in ("text", "file", None):
        raise JobError("sha256_source 非法")
    expected_zip = upgrade / "files" / job_id / filename
    zip_path_raw = job.get("zip_path")
    if not isinstance(zip_path_raw, str):
        raise JobError("作业 zip_path 非法")
    try:
        same = os.path.normcase(os.path.normpath(zip_path_raw)) == os.path.normcase(os.path.normpath(str(expected_zip)))
    except Exception:
        same = False
    if not same:
        raise JobError("作业 zip_path 与受控暂存路径不一致")
    files_dir = safe_subdir(upgrade, "files")
    job_dir = files_dir / job_id
    if job_dir.is_symlink():
        raise JobError("暂存目录不能是符号链接")
    try:
        st_dir = os.lstat(job_dir)
    except OSError:
        raise JobError("暂存目录不存在")
    if not stat.S_ISDIR(st_dir.st_mode):
        raise JobError("暂存路径不是目录")
    real_files = os.path.realpath(files_dir)
    real_job_dir = os.path.realpath(job_dir)
    if real_job_dir != os.path.join(real_files, job_id):
        raise JobError("暂存目录越界")
    if expected_zip.is_symlink():
        raise JobError("升级包不能是符号链接")
    ensure_regular_nofollow(expected_zip)
    return job, expected_zip


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(path, flags)
    try:
        with os.fdopen(fd, "rb") as fh:
            while True:
                chunk = fh.read(1024 * 1024)
                if not chunk:
                    break
                h.update(chunk)
    except OSError:
        raise JobError("读取升级包失败")
    return h.hexdigest()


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


def validate_zip_package(zip_path: Path, job: dict) -> dict:
    try:
        st = ensure_regular_nofollow(zip_path)
    except JobError:
        raise
    if st.st_size <= 0:
        raise JobError("升级包为空")
    if st.st_size > MAX_ZIP_BYTES:
        raise JobError("升级包超过压缩大小限制")
    try:
        zf = zipfile.ZipFile(zip_path, "r")
    except (zipfile.BadZipFile, OSError):
        raise JobError("升级包不是有效 ZIP 文件")
    with zf:
        infos = zf.infolist()
        if not infos:
            raise JobError("升级包为空")
        if len(infos) > MAX_ENTRIES:
            raise JobError("升级包条目数量超过限制")
        names = set()
        top = None
        total = 0
        for zi in infos:
            raw_name = zi.filename
            if not raw_name or "\x00" in raw_name or "\\" in raw_name:
                raise JobError("升级包包含非法条目名")
            if raw_name.startswith("/") or re.match(r"^[A-Za-z]:", raw_name):
                raise JobError("升级包包含绝对路径条目")
            parts = [p for p in raw_name.split("/") if p not in ("", ".")]
            if not parts or any(p == ".." for p in raw_name.split("/")):
                raise JobError("升级包包含路径穿越条目")
            if zi.flag_bits & 0x1:
                raise JobError("升级包包含加密条目")
            mode = (zi.external_attr >> 16) & 0xFFFF
            if mode and stat.S_ISLNK(mode):
                raise JobError("升级包包含符号链接条目")
            if raw_name.endswith("/") or stat.S_ISDIR(mode):
                is_dir = True
            else:
                file_type = mode & 0o170000
                if mode and file_type not in (0, 0o100000):
                    raise JobError("升级包包含特殊文件条目")
                is_dir = False
            if len(parts) == 1:
                if not is_dir:
                    raise JobError("升级包顶层必须为单一目录")
                if top is None:
                    top = parts[0]
                elif top != parts[0]:
                    raise JobError("升级包包含多个顶层目录")
                continue
            if top is None:
                top = parts[0]
            elif parts[0] != top:
                raise JobError("升级包包含多个顶层目录")
            total += int(zi.file_size)
            if total > MAX_TOTAL_UNCOMPRESSED:
                raise JobError("升级包解压后大小超过限制")
            if zi.compress_size == 0 and zi.file_size > 0:
                raise JobError("升级包包含异常压缩条目")
            norm = "/".join(parts)
            if norm in names and not is_dir:
                raise JobError("升级包包含重复条目")
            names.add(norm)
        if not top:
            raise JobError("升级包顶层目录缺失")
        top_prefix = top + "/"
        required = ("RELEASE.json", "VERSION", "LICENSE", "install.sh", "backend/app/main.py", "frontend/dist/index.html")
        for req in required:
            if top_prefix + req not in names:
                raise JobError("升级包缺少必要文件：" + req)
        try:
            rel_raw = zf.read(top_prefix + "RELEASE.json")
            ver_raw = zf.read(top_prefix + "VERSION")
        except (KeyError, OSError, RuntimeError):
            raise JobError("无法读取升级包元数据")
        if len(rel_raw) > MAX_RELEASE_BYTES:
            raise JobError("RELEASE.json 超过大小限制")
        try:
            release = json.loads(rel_raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise JobError("RELEASE.json 无法解析")
        if not isinstance(release, dict):
            raise JobError("RELEASE.json 顶层必须为对象")
        if release.get("product") != PRODUCT:
            raise JobError("升级包产品不匹配")
        pkg_fmt = release.get("package_format")
        if str(pkg_fmt) != "1":
            raise JobError("升级包 package_format 非法")
        if release.get("license") != LICENSE_ID:
            raise JobError("升级包许可证标识非法")
        version = release.get("version")
        build = release.get("build")
        arch = release.get("arch")
        edition = release.get("edition")
        if not isinstance(version, str) or not VERSION_RE.match(version):
            raise JobError("RELEASE.json version 非法")
        if not isinstance(build, str) or not build or len(build) > 128:
            raise JobError("RELEASE.json build 非法")
        if arch not in ("all", "x86_64", "aarch64"):
            raise JobError("RELEASE.json arch 非法")
        machine = normalize_arch()
        if machine not in ("x86_64", "aarch64"):
            raise JobError("不支持的本机架构：" + machine)
        if arch not in ("all", machine):
            raise JobError("升级包架构与本机架构不匹配")
        if edition is not None and (not isinstance(edition, str) or edition not in ALLOWED_EDITIONS):
            raise JobError("RELEASE.json edition 非法")
        try:
            ver_text = ver_raw.decode("utf-8").strip()
        except UnicodeDecodeError:
            raise JobError("VERSION 文件无法解析")
        if ver_text != version:
            raise JobError("VERSION 与 RELEASE.json 版本不一致")
        target_version = job.get("target_version")
        target_build = job.get("target_build")
        target_edition = job.get("target_edition")
        if isinstance(target_version, str) and target_version and target_version != version:
            raise JobError("升级包版本与作业目标版本不一致")
        if isinstance(target_build, str) and target_build and target_build != build:
            raise JobError("升级包构建与作业目标构建不一致")
        if isinstance(target_edition, str) and target_edition and edition is not None and target_edition != edition:
            raise JobError("升级包 edition 与作业目标不一致")
        wheel_prefix = top_prefix + "deploy/wheelhouse/" + machine + "/"
        wheels = [n for n in names if n.startswith(wheel_prefix) and n.endswith(".whl")]
        if not wheels:
            raise JobError("升级包缺少本机架构离线 wheelhouse")
        for wheel in wheels:
            base = wheel.rsplit("/", 1)[-1]
            if not validate_wheel_name(base, machine):
                raise JobError("wheelhouse 包含不适用于本机/Python 3.11 的轮子：" + base[:80])
        wh_arches = release.get("wheelhouse_arches")
        if isinstance(wh_arches, str) and wh_arches:
            arches = [a.strip() for a in wh_arches.split(",") if a.strip()]
            if machine not in arches and "all" not in arches:
                raise JobError("升级包 wheelhouse_arches 不支持本机架构")
        return {
            "version": version,
            "build": build,
            "arch": arch,
            "edition": edition,
            "product": release.get("product"),
            "package_format": str(pkg_fmt),
            "license": release.get("license"),
        }


def read_manifest(home: Path) -> dict:
    try:
        return read_json_small(home / "install.json", MAX_MANIFEST_BYTES)
    except JobError:
        return {}


def cleanup_staged(upgrade: Path, job_id: str, zip_path: Path, trigger: Path) -> None:
    try:
        if trigger.exists() or trigger.is_symlink():
            trigger.unlink()
    except OSError:
        pass
    try:
        if zip_path is not None and (zip_path.exists() or zip_path.is_symlink()):
            if not zip_path.is_symlink() and zip_path.is_file():
                zip_path.unlink()
    except OSError:
        pass
    try:
        job_dir = upgrade / "files" / job_id
        if job_dir.is_dir() and not job_dir.is_symlink():
            real_files = os.path.realpath(upgrade / "files")
            if os.path.realpath(job_dir) == os.path.join(real_files, job_id):
                shutil.rmtree(job_dir, ignore_errors=True)
    except OSError:
        pass


def read_log_tail(log_path: Path) -> list:
    try:
        st = os.lstat(log_path)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            return []
        with open(log_path, "rb") as fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            fh.seek(max(0, size - 262144))
            data = fh.read()
    except OSError:
        return []
    text = data.decode("utf-8", errors="replace")
    lines = text.splitlines()[-MAX_LOG_TAIL_LINES:]
    while lines:
        joined = "\n".join(lines)
        if len(joined.encode("utf-8")) <= MAX_LOG_TAIL_BYTES:
            return [redact_line(l) for l in lines]
        lines = lines[1:]
    return []


def _is_wsl_bash(path: str) -> bool:
    low = str(path).replace("\\", "/").lower()
    return "windows/system32" in low or low.endswith("/system32/bash.exe")


def find_bash() -> str:
    for envname in ("ProgramFiles", "ProgramFiles(x86)"):
        base = os.environ.get(envname)
        if base:
            for rel in (("Git", "bin", "bash.exe"), ("Git", "usr", "bin", "bash.exe")):
                cand = os.path.join(base, *rel)
                if os.path.isfile(cand) and not _is_wsl_bash(cand):
                    return cand
    for cand in ("C:/Program Files/Git/bin/bash.exe", "C:/Program Files/Git/usr/bin/bash.exe"):
        if os.path.isfile(cand) and not _is_wsl_bash(cand):
            return cand
    for found in (shutil.which("bash"), shutil.which("bash.exe")):
        if found and not _is_wsl_bash(found):
            return found
    return ""


def installer_command(home: Path, zip_path: Path):
    install_sh = home / "install.sh"
    st = ensure_regular_nofollow(install_sh)
    if os.name == "posix" and os.geteuid() == 0 and st.st_uid != 0:
        raise JobError("install.sh 必须为 root 所有")
    helper_self = Path(__file__).resolve()
    if os.name == "posix" and os.geteuid() == 0:
        try:
            self_st = os.stat(helper_self)
            if self_st.st_uid != 0:
                raise JobError("升级助手必须为 root 所有")
        except OSError:
            raise JobError("无法校验升级助手属主")
    if os.name == "posix":
        return [str(install_sh), "upgrade", "--bundle", str(zip_path), "--yes"]
    bash = find_bash()
    if not bash:
        raise JobError("测试环境缺少 bash，无法执行 install.sh")
    return [bash, Path(install_sh).as_posix(), "upgrade", "--bundle", Path(zip_path).as_posix(), "--yes"]


def installer_env(home: Path) -> dict:
    if os.name == "posix":
        env = {
            "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "HOME": "/root",
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
            "PYTHONDONTWRITEBYTECODE": "1",
            "NDR_INSTALL_HOME": str(home),
        }
        return env
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["NDR_INSTALL_HOME"] = str(home)
    return env


def run_installer(home: Path, job: dict, zip_path: Path, status: StatusWriter, upgrade: Path, owner, log_path: Path) -> tuple[int, list, str]:
    cmd = installer_command(home, zip_path)
    if os.name == "posix" and os.geteuid() == 0:
        log_st = os.lstat(Path(__file__).resolve())
        if log_st.st_uid != 0:
            raise JobError("升级助手必须为 root 所有")
    flags = os.O_CREAT | os.O_WRONLY | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(log_path, flags, 0o640)
    except OSError:
        raise JobError("无法创建升级日志文件（可能是符号链接）")
    set_owner_mode(log_path, 0o640, owner)
    tail_buffer = deque(maxlen=200)
    restarting = False
    backup_name = None
    rc = -1
    try:
        env = installer_env(home)
        proc = subprocess.Popen(cmd, cwd=str(home), env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace", bufsize=1)
        with os.fdopen(fd, "w", encoding="utf-8", errors="replace") as lf:
            lf.write("[offline-upgrade] job=" + str(job.get("job_id")) + " start=" + utcnow() + "\n")
            lf.flush()
            if proc.stdout is not None:
                for raw_line in iter(proc.stdout.readline, ""):
                    safe = redact_line(raw_line)
                    lf.write(safe)
                    lf.flush()
                    tail_buffer.append(safe.rstrip("\r\n"))
                    if not restarting and any(marker in raw_line for marker in RESTART_MARKERS) and "停止服务" not in raw_line:
                        restarting = True
                        status.update(status="restarting", progress=90, stage="restarting", message="正在重启服务并执行健康检查")
                    m = re.search(r"升级前备份已创建[:：]\s*(\S+)", raw_line)
                    if m:
                        backup_name = os.path.basename(m.group(1).strip())
            rc = proc.wait()
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
    tail = []
    for line in list(tail_buffer)[-MAX_LOG_TAIL_LINES:]:
        safe = redact_line(line)
        tail.append(safe)
        while tail and len("\n".join(tail).encode("utf-8")) > MAX_LOG_TAIL_BYTES:
            tail.pop(0)
    return rc, tail, backup_name or ""


def process_trigger(upgrade: Path, queue_dir: Path, trigger: Path, owner) -> None:
    stem = trigger.name[:-len(".trigger")]
    if not JOB_ID_RE.match(stem):
        log("忽略并移除非法触发标记: " + trigger.name[:120])
        try:
            trigger.unlink()
        except OSError:
            pass
        return
    job_id = stem
    status = StatusWriter(upgrade, job_id, owner)
    zip_path = None
    try:
        status.update(status="validating", progress=5, stage="validating", message="正在校验队列作业与升级包")
        job, zip_path = validate_job(upgrade, job_id)
        manifest_before = read_manifest(upgrade.parent)
        from_version = manifest_before.get("version") if isinstance(manifest_before.get("version"), str) else job.get("current_version")
        from_build = manifest_before.get("build") if isinstance(manifest_before.get("build"), str) else job.get("current_build")
        status.update(from_version=from_version, from_build=from_build, message="正在校验升级包摘要与内容")
        actual = sha256_file(zip_path)
        if actual != job.get("zip_sha256"):
            raise JobError("SHA256_MISMATCH: 升级包实际 SHA256 与作业声明不一致")
        pkg = validate_zip_package(zip_path, job)
        status.update(to_version=pkg["version"], to_build=pkg["build"], message="升级包校验通过，准备执行升级")
        log_path = safe_subdir(upgrade, "logs") / (job_id + ".log")
        status.update(status="upgrading", progress=20, stage="upgrading", message="正在执行离线升级（install.sh upgrade）", exit_code=None)
        rc, tail, backup_name = run_installer(upgrade.parent, job, zip_path, status, upgrade, owner, log_path)
        manifest_after = read_manifest(upgrade.parent)
        final_version = manifest_after.get("version") if isinstance(manifest_after.get("version"), str) else None
        final_build = manifest_after.get("build") if isinstance(manifest_after.get("build"), str) else None
        status.update(exit_code=rc, log_tail=redact_lines(tail), backup_name=backup_name or None)
        if rc == 0:
            if final_version != pkg["version"] or final_build != pkg["build"]:
                raise JobError("升级脚本返回成功，但 install.json 版本/构建与目标不一致")
            status.update(status="succeeded", progress=100, stage="complete", message="升级完成，版本与健康检查校验通过", error=None, log_tail=redact_lines(tail), finished_at=utcnow())
            log("作业成功: " + job_id + " -> " + str(pkg["version"]) + " " + str(pkg["build"]))
        else:
            log_text = ""
            try:
                log_text = read_log_tail(log_path)
                log_text = "\n".join(log_text)
            except Exception:
                log_text = ""
            rollback_signal = any(k in log_text for k in ("开始回滚", "回滚成功", "回滚到旧版本", "旧版本仍未通过", "已恢复"))
            restored_old = bool(from_version or from_build) and final_version == from_version and final_build == from_build
            if rc != 5 and restored_old and (rollback_signal or rc == 1):
                status.update(status="rolled_back", progress=100, stage="rolled_back", message="升级失败，已自动回滚到原版本", error="INSTALL_FAILED_ROLLED_BACK: install.sh 退出码 " + str(rc) + "，已回滚", log_tail=redact_lines(tail), finished_at=utcnow())
                log("作业回滚: " + job_id + " rc=" + str(rc))
            else:
                status.update(status="failed", progress=100, stage="failed", message="升级失败" + ("，回滚未成功" if rc == 5 else ""), error="INSTALL_FAILED: install.sh 退出码 " + str(rc), log_tail=redact_lines(tail), finished_at=utcnow())
                log("作业失败: " + job_id + " rc=" + str(rc))
    except JobError as exc:
        msg = str(exc) or "升级校验失败"
        status.update(status="failed", progress=100, stage="failed", message="升级校验失败", error=msg[:500], finished_at=utcnow())
        log("作业校验失败: " + job_id + " (" + msg[:120] + ")")
    except Exception as exc:
        status.update(status="failed", progress=100, stage="failed", message="升级助手内部错误", error="HELPER_ERROR: " + exc.__class__.__name__, finished_at=utcnow())
        log("作业助手异常: " + job_id + " (" + exc.__class__.__name__ + ")")
    finally:
        cleanup_staged(upgrade, job_id, zip_path, trigger)


def redact_lines(lines) -> list:
    return [redact_line(l) for l in (lines or [])]


def list_triggers(queue_dir: Path) -> list:
    triggers = []
    try:
        entries = list(os.scandir(queue_dir))
    except OSError:
        return triggers
    for entry in entries:
        name = entry.name
        if entry.is_symlink():
            try:
                os.unlink(entry.path)
            except OSError:
                pass
            continue
        if not name.endswith(".trigger") or not entry.is_file(follow_symlinks=False):
            continue
        triggers.append(Path(entry.path))
    triggers.sort(key=lambda p: p.name)
    return triggers


def main() -> int:
    if os.name == "posix" and os.geteuid() != 0:
        log("必须由 root 运行（请通过 systemd sulan-ndr-offline-upgrade.service 触发）")
        return 1
    helper_path = Path(__file__).resolve()
    if helper_path.parent.name != "deploy":
        log("升级助手必须安装在 <install_home>/deploy/offline_upgrade_helper.py")
        return 1
    home = helper_path.parent.parent
    try:
        lock_fd = acquire_lock(home)
    except Exception as exc:
        log("获取升级锁失败: " + exc.__class__.__name__ + ": " + str(exc))
        return 1
    try:
        try:
            upgrade = ensure_layout(home)
        except Exception as exc:
            log("升级目录校验失败: " + str(exc))
            return 1
        owner = resolve_owner(home)
        while True:
            triggers = list_triggers(safe_subdir(upgrade, "queue"))
            if not triggers:
                break
            process_trigger(upgrade, safe_subdir(upgrade, "queue"), triggers[0], owner)
        return 0
    finally:
        release_lock(lock_fd)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
