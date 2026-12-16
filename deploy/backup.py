#!/usr/bin/env python3
"""溯澜 NDR 备份工具（仅标准库）。

用法：
  backup.py create --data-dir DIR --certs-dir DIR --output FILE [--version V] [--build B] [--label L]
  backup.py inspect FILE

create 会用 sqlite3 在线备份 API 对 <data>/ndr.db 做一致性热备（WAL 内容合并进快照），
再把 data/（含 .secret 与快照 ndr.db）和 certs/ 打包为 tar.gz，并在包根写入 manifest.json。
"""

from __future__ import annotations

import sys as _sys
_sys.dont_write_bytecode = True  # never leave .pyc in the source tree or release

import argparse
import io
import json
import os
import shutil
import sqlite3
import sys
import tarfile
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

PRODUCT = "Sulan NDR"
SQLITE_FILES = ("ndr.db", "ndr.db-wal", "ndr.db-shm", "ndr.db-journal")


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def cmd_create(args) -> int:
    data_dir = Path(args.data_dir).resolve()
    certs_dir = Path(args.certs_dir).resolve() if args.certs_dir else None
    out = Path(args.output).resolve()
    if not data_dir.is_dir():
        print(f"[backup] 数据目录不存在: {data_dir}", file=sys.stderr)
        return 2
    out.parent.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="ndr-backup-") as td:
        td_path = Path(td)
        db_path = data_dir / "ndr.db"
        snapshot = td_path / "ndr.db"
        has_db = db_path.is_file()
        if has_db:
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

        tmp_archive = td_path / "archive.tar.gz"
        try:
            with tarfile.open(tmp_archive, "w:gz") as tar:
                for entry in sorted(data_dir.iterdir(), key=lambda p: p.name):
                    if entry.name in SQLITE_FILES:
                        continue
                    tar.add(str(entry), arcname=f"data/{entry.name}", filter=_skip_db, recursive=True)
                if has_db:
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
                    "sqlite_snapshot": has_db,
                    "certs_entries": cert_count,
                    "host": os.uname().nodename if hasattr(os, "uname") else "",
                }
                payload = json.dumps(manifest, ensure_ascii=False, indent=2).encode("utf-8")
                info = tarfile.TarInfo("manifest.json")
                info.size = len(payload)
                info.mtime = int(time.time())
                info.mode = 0o644
                tar.addfile(info, io.BytesIO(payload))
        except (OSError, tarfile.TarError) as exc:
            print(f"[backup] 打包失败: {exc}", file=sys.stderr)
            return 1

        tmp_out = out.with_name(out.name + ".tmp")
        try:
            shutil.copyfile(tmp_archive, tmp_out)
            os.replace(tmp_out, out)
        except OSError as exc:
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
        "created_at": _now(),
    }
    print(json.dumps(result, ensure_ascii=False))
    return 0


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
    has_db = "data/ndr.db" in names
    has_data = any(n.startswith("data/") for n in names)
    summary = {
        "ok": bool(has_data),
        "file": str(path),
        "size": path.stat().st_size,
        "manifest": manifest,
        "members": len(names),
        "has_data": has_data,
        "has_sqlite_db": has_db,
        "has_certs": any(n.startswith("certs/") for n in names),
    }
    print(json.dumps(summary, ensure_ascii=False))
    return 0 if has_data else 1


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Sulan NDR backup tool")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_create = sub.add_parser("create", help="create a backup archive")
    p_create.add_argument("--data-dir", required=True)
    p_create.add_argument("--certs-dir", default="")
    p_create.add_argument("--output", required=True)
    p_create.add_argument("--version", default="")
    p_create.add_argument("--build", default="")
    p_create.add_argument("--label", default="manual")
    p_create.set_defaults(func=cmd_create)

    p_inspect = sub.add_parser("inspect", help="inspect a backup archive")
    p_inspect.add_argument("archive")
    p_inspect.set_defaults(func=cmd_inspect)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
