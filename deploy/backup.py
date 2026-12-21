#!/usr/bin/env python3
"""溯澜 NDR 备份工具（仅标准库）。

用法：
  backup.py create --data-dir DIR --certs-dir DIR --output FILE [--version V] [--build B] [--label L] [--include-pcap] [--compresslevel N]
  backup.py inspect FILE
  backup.py prune --dir BACKUPS_DIR [--keep-upgrade N] [--keep-manual N] [--keep-restore N]
                  [--max-age-days D] [--max-total-mb M] [--protect FILE]... [--dry-run]

配置 NDR_DATABASE_URL（或 --database-url / --env-file）时，create 调用 PostgreSQL 的
pg_dump --format=custom 生成一致性数据库备份（密码通过子进程环境变量传入，不进入 argv），
并用 pg_restore --list 校验归档完整后，把 data/、certs/ 与 backup/postgresql.dump 打包。
未配置 PostgreSQL 的本地开发/旧测试环境仍保留旧 SQLite 在线热备回退（manifest 会如实标注
database_engine=sqlite-legacy）；生产安装器只为 PostgreSQL 环境创建备份。
默认不打包 data/pcap（体积最大的抓包证据目录），确需完整取证备份时传 --include-pcap。
manifest 的 excluded_pcap / pcap_included / excluded 记录排除策略；旧包没有这些字段，按全量包对待。

prune 按“类别数量 + 最大年龄 + 总大小”清理本工具创建的备份
（backup_*.tar.gz / pre_upgrade_*.tar.gz / pre_restore_*.tar.gz），永远保留最新一份备份、
最新一份 pre_restore 恢复安全备份与 --protect 指定的文件；其它文件一律不碰。
默认 dry-run 关闭，加 --dry-run 只预览；输出 JSON。
"""

from __future__ import annotations

import sys as _sys
_sys.dont_write_bytecode = True  # never leave .pyc in the source tree or release

import argparse
import io
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path

PRODUCT = "Sulan NDR"
SQLITE_FILES = ("ndr.db", "ndr.db-wal", "ndr.db-shm", "ndr.db-journal")
PG_ARCHIVE_MEMBER = "backup/postgresql.dump"
PG_ARCHIVE_RESERVED = "postgresql.dump"
PCAP_NAME = "pcap"
PCAP_ARCNAME = "data/pcap"

# 仅这些前缀 + .tar.gz 的文件才是本工具创建的备份，prune 绝不碰其它文件。
MANAGED_PREFIXES = (
    ("pre_upgrade_", "upgrade"),
    ("pre_restore_", "restore"),
    ("backup_", "manual"),
)

DEFAULT_KEEP_UPGRADE = 3
DEFAULT_KEEP_MANUAL = 5
DEFAULT_KEEP_RESTORE = 2
DEFAULT_MAX_AGE_DAYS = 30.0
DEFAULT_MAX_TOTAL_MB = 5120.0


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _read_env_file(path: str) -> dict:
    values = {}
    p = Path(path)
    if not p.is_file():
        return values
    for raw in p.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        values[key.strip()] = value
    return values


def _pg_settings(args):
    """Return libpq connection settings from env/args, or None for legacy mode.

    The connection URL/password is never printed or put in argv.  Only the
    individual PG* variables are passed to the pg_dump child process.
    """
    env = dict(os.environ)
    if getattr(args, "env_file", ""):
        env = {**_read_env_file(args.env_file), **env}
    raw = getattr(args, "database_url", "") or env.get("NDR_DATABASE_URL") or env.get("DATABASE_URL") or ""
    if raw:
        try:
            parsed = urllib.parse.urlsplit(raw)
        except ValueError:
            raise RuntimeError("数据库连接地址格式无效（未回显）")
        if parsed.scheme.split("+", 1)[0] not in ("postgresql", "postgres"):
            return None
        if not parsed.hostname or not parsed.path.lstrip("/"):
            raise RuntimeError("PostgreSQL 连接地址缺少主机或数据库名")
        q = urllib.parse.parse_qs(parsed.query)
        result = {"host": parsed.hostname, "port": str(parsed.port or 5432),
                  "user": urllib.parse.unquote(parsed.username or ""),
                  "password": urllib.parse.unquote(parsed.password or ""),
                  "dbname": urllib.parse.unquote(parsed.path.lstrip("/"))}
        if q.get("options"):
            result["options"] = q["options"][-1]
        if q.get("sslmode"):
            result["sslmode"] = q["sslmode"][-1]
        return result
    host, dbname = env.get("NDR_PG_HOST", ""), env.get("NDR_PG_DB", "")
    if host and dbname:
        return {"host": host, "port": env.get("NDR_PG_PORT", "5432"),
                "user": env.get("NDR_PG_USER", "postgres"),
                "password": env.get("NDR_PG_PASSWORD", ""), "dbname": dbname}
    return None


def _find_pg_tool(name: str, args) -> str:
    candidates = []
    for base in (getattr(args, "pg_bin_dir", ""), os.environ.get("NDR_PG_BIN_DIR", "")):
        if base:
            candidates.append(str(Path(base) / (name + ".exe" if os.name == "nt" else name)))
    which = shutil.which(name)
    if which:
        candidates.append(which)
    candidates += [f"/usr/pgsql-{v}/bin/{name}" for v in (17, 16, 15, 14)]
    candidates += [f"/usr/lib/postgresql/{v}/bin/{name}" for v in (17, 16, 15, 14)]
    candidates.append(f"/usr/bin/{name}")
    for candidate in candidates:
        if candidate and os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    raise RuntimeError(f"找不到 {name}；请安装 PostgreSQL 客户端工具或设置 NDR_PG_BIN_DIR")


def _pg_child_env(settings: dict) -> dict:
    env = dict(os.environ)
    env.update({"PGHOST": settings["host"], "PGPORT": str(settings.get("port") or 5432),
                "PGUSER": settings.get("user") or "postgres", "PGDATABASE": settings["dbname"]})
    if settings.get("password"):
        env["PGPASSWORD"] = settings["password"]
    else:
        env.pop("PGPASSWORD", None)
    if settings.get("options"):
        env["PGOPTIONS"] = settings["options"]
    if settings.get("sslmode"):
        env["PGSSLMODE"] = settings["sslmode"]
    return env


def _safe_pg_message(text: str) -> str:
    text = re.sub(r"(?i)(password\s*=\s*)\S+", r"\1***", text or "")
    text = re.sub(r"(postgres(?:ql)?(?:\+[a-z0-9]+)?://[^:/@\s]+:)[^@\s]+@", r"\1***@", text)
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    return lines[-1][:300] if lines else "pg_dump failed"


def _postgres_dump(snapshot: Path, args, settings: dict) -> dict:
    dump_bin = _find_pg_tool("pg_dump", args)
    restore_bin = _find_pg_tool("pg_restore", args)
    env = _pg_child_env(settings)
    timeout = int(getattr(args, "pg_timeout", 3600) or 3600)
    try:
        proc = subprocess.run(
            [dump_bin, "--format=custom", "--no-owner", "--no-acl",
             "--lock-wait-timeout=30000", "--file", str(snapshot)],
            env=env, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"pg_dump 超时（{timeout}s），备份已中止；未生成可用备份")
    except OSError as exc:
        raise RuntimeError(f"无法执行 pg_dump: {exc.strerror or exc}")
    if proc.returncode != 0 or not snapshot.is_file() or snapshot.stat().st_size <= 0:
        raise RuntimeError("pg_dump 失败: " + _safe_pg_message(proc.stderr))
    try:
        check = subprocess.run([restore_bin, "--list", str(snapshot)], capture_output=True, text=True,
                               encoding="utf-8", errors="replace", timeout=120)
    except (subprocess.TimeoutExpired, OSError) as exc:
        raise RuntimeError(f"pg_restore --list 校验失败: {exc}")
    if check.returncode != 0:
        raise RuntimeError("pg_restore --list 校验失败: " + _safe_pg_message(check.stderr))
    try:
        ver = subprocess.run([dump_bin, "--version"], capture_output=True, text=True, timeout=15).stdout.strip()
    except Exception:
        ver = "pg_dump"
    return {"pg_dump_version": ver, "bytes": snapshot.stat().st_size, "toc_verified": True}


def cmd_create(args) -> int:
    data_dir = Path(args.data_dir).resolve()
    certs_dir = Path(args.certs_dir).resolve() if args.certs_dir else None
    out = Path(args.output).resolve()
    if not data_dir.is_dir():
        print(f"[backup] 数据目录不存在: {data_dir}", file=sys.stderr)
        return 2
    out.parent.mkdir(parents=True, exist_ok=True)
    include_pcap = bool(getattr(args, "include_pcap", False))
    pcap_present = (data_dir / PCAP_NAME).exists()
    compresslevel = int(getattr(args, "compresslevel", 6) or 6)
    if compresslevel < 1 or compresslevel > 9:
        print("[backup] --compresslevel 必须在 1-9 之间", file=sys.stderr)
        return 2

    with tempfile.TemporaryDirectory(prefix="ndr-backup-") as td:
        td_path = Path(td)
        db_path = data_dir / "ndr.db"
        snapshot = td_path / "ndr.db"
        has_db = False
        pg_info = None
        try:
            pg_settings = _pg_settings(args)
        except RuntimeError as exc:
            print(f"[backup] {exc}", file=sys.stderr)
            return 1
        pg_snapshot = td_path / PG_ARCHIVE_RESERVED
        if pg_settings is not None:
            try:
                pg_info = _postgres_dump(pg_snapshot, args, pg_settings)
            except RuntimeError as exc:
                print(f"[backup] {exc}", file=sys.stderr)
                return 1
        else:
            has_db = db_path.is_file()
        if pg_settings is None and has_db:
            try:
                src = sqlite3.connect(str(db_path), timeout=30)
                dst = sqlite3.connect(str(snapshot))
                try:
                    src.backup(dst)
                finally:
                    dst.close()
                    src.close()
            except sqlite3.Error as exc:
                print(f"[backup] SQLite 在线备份失败: {exc}", file=sys.stderr)
                return 1

        def _skip_db(member: tarfile.TarInfo):
            if Path(member.name).name in SQLITE_FILES:
                return None
            return member

        # 直接写到输出目录的临时文件再原子改名：少一次整包复制（大备份下省一份临时空间与 IO）。
        tmp_out = out.with_name(out.name + ".tmp")
        try:
            with tarfile.open(tmp_out, "w:gz", compresslevel=compresslevel) as tar:
                for entry in sorted(data_dir.iterdir(), key=lambda p: p.name):
                    if entry.name in SQLITE_FILES:
                        continue
                    if entry.name == PCAP_NAME and not include_pcap:
                        continue
                    tar.add(str(entry), arcname=f"data/{entry.name}", filter=_skip_db, recursive=True)
                if pg_settings is not None:
                    tar.add(str(pg_snapshot), arcname=PG_ARCHIVE_MEMBER)
                elif has_db:
                    tar.add(str(snapshot), arcname="data/ndr.db")
                cert_count = 0
                if certs_dir and certs_dir.is_dir():
                    for entry in sorted(certs_dir.iterdir(), key=lambda p: p.name):
                        tar.add(str(entry), arcname=f"certs/{entry.name}", recursive=True)
                        cert_count += 1
                manifest = {
                    "product": PRODUCT,
                    "format": 1,
                    "created_at": _now(),
                    "label": args.label,
                    "version": args.version,
                    "build": args.build,
                    "format": 2 if pg_settings is not None else 1,
                    "database_engine": "postgresql" if pg_settings is not None else ("sqlite-legacy" if has_db else "none"),
                    "sqlite_snapshot": has_db,
                    "postgres_dump": pg_settings is not None,
                    "postgres_dump_member": PG_ARCHIVE_MEMBER if pg_settings is not None else None,
                    "pg_dump_version": pg_info["pg_dump_version"] if pg_info else None,
                    "postgres_backup_bytes": pg_info["bytes"] if pg_info else 0,
                    "backup_method": "pg_dump_custom" if pg_settings is not None else ("sqlite_online_backup_legacy" if has_db else "files_only"),
                    "certs_entries": cert_count,
                    "host": os.uname().nodename if hasattr(os, "uname") else "",
                    # ---- 以下为排除 PCAP 后的加性字段；旧包没有这些键，按全量包对待 ----
                    "excluded_pcap": not include_pcap,
                    "pcap_included": include_pcap,
                    "pcap_present": pcap_present,
                    "compresslevel": compresslevel,
                    "excluded": [] if include_pcap else [PCAP_ARCNAME],
                }
                payload = json.dumps(manifest, ensure_ascii=False, indent=2).encode("utf-8")
                info = tarfile.TarInfo("manifest.json")
                info.size = len(payload)
                info.mtime = int(time.time())
                info.mode = 0o644
                tar.addfile(info, io.BytesIO(payload))
            os.replace(tmp_out, out)
        except (OSError, tarfile.TarError) as exc:
            print(f"[backup] 写入备份文件失败: {exc}", file=sys.stderr)
            try:
                tmp_out.unlink()
            except OSError:
                pass
            return 1

    result = {
        "ok": True,
        "file": str(out),
        "size": out.stat().st_size,
        "version": args.version,
        "build": args.build,
        "label": args.label,
        "sqlite_snapshot": has_db,
        "postgres_dump": pg_settings is not None,
        "database_engine": "postgresql" if pg_settings is not None else ("sqlite-legacy" if has_db else "none"),
        "backup_method": "pg_dump_custom" if pg_settings is not None else ("sqlite_online_backup_legacy" if has_db else "files_only"),
        "postgres_backup_bytes": pg_info["bytes"] if pg_info else 0,
        "created_at": _now(),
        "excluded_pcap": not include_pcap,
        "pcap_included": include_pcap,
        "pcap_present": pcap_present,
        "compresslevel": compresslevel,
    }
    print(json.dumps(result, ensure_ascii=False))
    return 0


def _manifest_excludes_pcap(manifest: dict) -> bool:
    """读取 manifest 的排除策略；旧包（无字段）返回 False（全量包）。"""
    if isinstance(manifest.get("excluded_pcap"), bool):
        return manifest["excluded_pcap"]
    if isinstance(manifest.get("pcap_included"), bool):
        return not manifest["pcap_included"]
    excluded = manifest.get("excluded")
    if isinstance(excluded, list):
        return any(str(x).rstrip("/") == PCAP_ARCNAME for x in excluded)
    return False


def cmd_inspect(args) -> int:
    path = Path(args.archive)
    if not path.is_file():
        print(f"[backup] 备份文件不存在: {path}", file=sys.stderr)
        return 2
    try:
        with tarfile.open(path, "r:gz") as tar:
            names = tar.getnames()
            manifest = {}
            if "manifest.json" in names:
                f = tar.extractfile("manifest.json")
                if f is not None:
                    manifest = json.loads(f.read().decode("utf-8"))
    except (tarfile.TarError, OSError, ValueError) as exc:
        print(f"[backup] 无效的备份文件: {exc}", file=sys.stderr)
        return 1
    if not isinstance(manifest, dict):
        manifest = {}
    has_db = "data/ndr.db" in names
    has_pg_dump = PG_ARCHIVE_MEMBER in names
    has_data = any(n.startswith("data/") for n in names)
    has_pcap = any(n == PCAP_ARCNAME or n.startswith(PCAP_ARCNAME + "/") for n in names)
    excluded_pcap = _manifest_excludes_pcap(manifest)
    summary = {
        "ok": bool(has_data),
        "file": str(path),
        "size": path.stat().st_size,
        "manifest": manifest,
        "members": len(names),
        "has_data": has_data,
        "has_sqlite_db": has_db,
        "has_postgres_dump": has_pg_dump,
        "database_engine": "postgresql" if has_pg_dump else ("sqlite-legacy" if has_db else "none"),
        "has_certs": any(n.startswith("certs/") for n in names),
        # 排除 PCAP 的新包：excluded_pcap=true；旧包/全量包：false。
        "excluded_pcap": excluded_pcap,
        "pcap_included": not excluded_pcap,
        "has_pcap": has_pcap,
        # restore 的合并语义提示：merge=保留未入包数据，replace=旧式整目录替换。
        "restore_mode": "merge" if excluded_pcap else "replace",
    }
    print(json.dumps(summary, ensure_ascii=False))
    return 0 if has_data else 1


def _backup_category(name: str):
    """本工具备份命名 → 类别；其它名字返回 None（绝不删除）。"""
    for prefix, category in MANAGED_PREFIXES:
        if name.startswith(prefix) and name.endswith(".tar.gz") and len(name) > len(prefix) + 7:
            return category
    return None


def _human_size(n: int) -> str:
    return f"{n / (1024 * 1024):.2f} MiB"


def cmd_prune(args) -> int:
    """按数量 / 年龄 / 总大小清理备份；只动本工具命名的 .tar.gz。

    保护（任何规则都不得删除）：
      1. 最新一份受管备份（mtime 最新）——最新的可恢复点；
      2. 最新一份 pre_restore_* 恢复安全备份；
      3. --protect 指定的文件（例如刚创建/正在使用的备份）。
    受保护项不计入数量配额；总大小仍按“剩余全部文件”核算，
    若只剩受保护项仍超限，则保留它们并在结果里 within_limit=false。
    """
    root = Path(args.dir)
    if not root.exists():
        print(json.dumps({"ok": True, "dir": str(root), "dry_run": bool(args.dry_run),
                          "deleted": [], "kept": [], "skipped": [], "total_bytes": 0,
                          "freed_bytes": 0, "within_limit": True, "note": "backups_dir_missing"},
                         ensure_ascii=False))
        return 0
    if not root.is_dir():
        print(f"[backup] 备份目录不是目录: {root}", file=sys.stderr)
        return 2

    explicit_protect = set()
    for raw in args.protect or []:
        try:
            explicit_protect.add(Path(raw).resolve())
        except OSError:
            continue

    items = []
    skipped = []
    for entry in root.iterdir():
        category = _backup_category(entry.name)
        if category is None:
            continue
        try:
            if entry.is_symlink() or not entry.is_file():
                skipped.append({"file": entry.name, "reason": "not_regular_file"})
                continue
            st = entry.stat()
        except OSError as exc:
            skipped.append({"file": entry.name, "reason": f"stat_failed: {exc}"})
            continue
        items.append({
            "path": entry,
            "name": entry.name,
            "category": category,
            "mtime": st.st_mtime,
            "size": st.st_size,
        })

    # 新 → 旧；同一 mtime 按文件名倒序，保证确定性。
    items.sort(key=lambda it: (it["mtime"], it["name"]), reverse=True)

    protected_reason = {}
    if items:
        protected_reason[items[0]["name"]] = "latest_backup"
        for it in items:
            if it["category"] == "restore":
                protected_reason.setdefault(it["name"], "latest_restore_safety")
                break
    for it in items:
        try:
            if it["path"].resolve() in explicit_protect:
                protected_reason.setdefault(it["name"], "explicit_protect")
        except OSError:
            continue

    delete_reason = {}
    now = time.time()
    max_age_days = args.max_age_days if args.max_age_days and args.max_age_days > 0 else None
    if max_age_days is not None:
        for it in items:
            if it["name"] in protected_reason:
                continue
            if now - it["mtime"] > max_age_days * 86400:
                delete_reason[it["name"]] = "age"

    limits = {
        "upgrade": args.keep_upgrade,
        "manual": args.keep_manual,
        "restore": args.keep_restore,
    }
    for category, keep in limits.items():
        if keep is None or keep < 0:
            continue  # 负数 = 不按数量限制
        seen = 0
        for it in items:  # 新 → 旧
            if it["category"] != category:
                continue
            if it["name"] in protected_reason:
                continue  # 受保护项不占配额
            seen += 1
            if seen <= keep:
                continue
            delete_reason.setdefault(it["name"], "count")

    max_total_mb = args.max_total_mb if args.max_total_mb and args.max_total_mb > 0 else None
    limit_bytes = int(max_total_mb * 1024 * 1024) if max_total_mb is not None else None
    remaining = [it for it in items if it["name"] not in delete_reason]
    total = sum(it["size"] for it in remaining)
    if limit_bytes is not None:
        for it in reversed(items):  # 旧 → 新
            if total <= limit_bytes:
                break
            if it["name"] in protected_reason or it["name"] in delete_reason:
                continue
            delete_reason[it["name"]] = "total_size"
            total -= it["size"]

    deleted = []
    kept = []
    for it in items:
        name = it["name"]
        if name in delete_reason:
            if not args.dry_run:
                try:
                    it["path"].unlink()
                except OSError as exc:
                    skipped.append({"file": name, "reason": f"delete_failed: {exc}"})
                    kept.append({"file": name, "category": it["category"], "size": it["size"],
                                 "protected": protected_reason.get(name)})
                    continue
            deleted.append({"file": name, "category": it["category"], "size": it["size"],
                            "reason": delete_reason[name]})
        else:
            kept.append({"file": name, "category": it["category"], "size": it["size"],
                         "protected": protected_reason.get(name)})

    remaining_total = sum(k["size"] for k in kept)
    freed = sum(d["size"] for d in deleted)
    within_limit = limit_bytes is None or remaining_total <= limit_bytes
    result = {
        "ok": True,
        "dir": str(root),
        "dry_run": bool(args.dry_run),
        "deleted": deleted,
        "kept": kept,
        "skipped": skipped,
        "total_bytes": remaining_total,
        "freed_bytes": freed,
        "within_limit": within_limit,
        "policy": {
            "keep_upgrade": args.keep_upgrade,
            "keep_manual": args.keep_manual,
            "keep_restore": args.keep_restore,
            "max_age_days": args.max_age_days,
            "max_total_mb": args.max_total_mb,
        },
    }
    if not within_limit:
        result["note"] = "受保护备份本身超过总大小上限；未删除受保护项"
    print(json.dumps(result, ensure_ascii=False))
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Sulan NDR backup tool")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_create = sub.add_parser("create", help="create a backup archive")
    p_create.add_argument("--data-dir", required=True)
    p_create.add_argument("--certs-dir", default="")
    p_create.add_argument("--output", required=True)
    p_create.add_argument("--database-url", default="", help="PostgreSQL URL（优先用 NDR_DATABASE_URL 避免密码进入 argv）")
    p_create.add_argument("--env-file", default="", help="从中读取 NDR_DATABASE_URL / NDR_PG_*（只读）")
    p_create.add_argument("--pg-bin-dir", default="", help="pg_dump/pg_restore 所在目录；默认 PATH 与常见安装路径")
    p_create.add_argument("--pg-timeout", type=int, default=3600, help="pg_dump 超时秒数（默认 3600）")
    p_create.add_argument("--version", default="")
    p_create.add_argument("--build", default="")
    p_create.add_argument("--label", default="manual")
    p_create.add_argument("--include-pcap", action="store_true",
                          help="include data/pcap in the archive (default: excluded)")
    p_create.add_argument("--compresslevel", type=int, default=6,
                          help="gzip compression level 1-9 (default: 6; 1 is fastest)")
    p_create.set_defaults(func=cmd_create)

    p_inspect = sub.add_parser("inspect", help="inspect a backup archive")
    p_inspect.add_argument("archive")
    p_inspect.set_defaults(func=cmd_inspect)

    p_prune = sub.add_parser("prune", help="apply backup retention policy (managed archives only)")
    p_prune.add_argument("--dir", required=True, help="backups directory")
    p_prune.add_argument("--keep-upgrade", type=int, default=DEFAULT_KEEP_UPGRADE,
                         help="keep newest N pre_upgrade_* backups (default 3; negative = unlimited)")
    p_prune.add_argument("--keep-manual", type=int, default=DEFAULT_KEEP_MANUAL,
                         help="keep newest N backup_* backups (default 5; negative = unlimited)")
    p_prune.add_argument("--keep-restore", type=int, default=DEFAULT_KEEP_RESTORE,
                         help="keep newest N pre_restore_* safety backups (default 2; negative = unlimited)")
    p_prune.add_argument("--max-age-days", type=float, default=DEFAULT_MAX_AGE_DAYS,
                         help="delete unprotected backups older than D days (default 30; <=0 disables)")
    p_prune.add_argument("--max-total-mb", type=float, default=DEFAULT_MAX_TOTAL_MB,
                         help="evict oldest unprotected backups above this total MiB (default 5120; <=0 disables)")
    p_prune.add_argument("--protect", action="append", default=[],
                         help="extra archive path to protect (repeatable)")
    p_prune.add_argument("--dry-run", action="store_true", help="report only, delete nothing")
    p_prune.set_defaults(func=cmd_prune)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
