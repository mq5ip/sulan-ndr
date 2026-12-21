#!/usr/bin/env python3
"""Provision a LOCAL PostgreSQL/TimescaleDB database for a native NDR install.

Run as root on a host where PostgreSQL is already installed and running. Uses
local peer auth via runuser -u postgres; no DBA password is accepted on argv.
The generated application password is written only to the 0600 env file. The
superuser performs CREATE EXTENSION once; application startup owns all
hypertable/compression DDL. Never rotates an existing PostgreSQL URL.
"""
from __future__ import annotations
import argparse, os, re, secrets, shutil, subprocess, sys
from pathlib import Path
from urllib.parse import quote

ROLE = "sulan_ndr"
DB = "sulan_ndr"

def _set(lines, key, value):
    pat = re.compile(r"^[ \t]*(?:export[ \t]+)?" + re.escape(key) + r"=")
    out, found = [], False
    for line in lines:
        if pat.match(line):
            if not found: out.append(f"{key}={value}"); found = True
        else: out.append(line)
    if not found: out.append(f"{key}={value}")
    return out

def _value(lines, key):
    for line in lines:
        if line.startswith(key + "="): return line.split("=", 1)[1].strip()
    return ""

def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--env-file", required=True)
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=5432)
    p.add_argument("--skip-provision", action="store_true", help="URL already provisioned externally; just retain it")
    p.add_argument("--migrate-legacy-url", action="store_true", help="explicit upgrade consent: replace a local sqlite:// URL with the newly provisioned PostgreSQL URL; existing PostgreSQL URLs are never changed")
    a = p.parse_args(argv)
    env_path = Path(a.env_file)
    try: lines = env_path.read_text(encoding="utf-8").splitlines()
    except OSError as e: print(f"postgres_setup: 无法读取环境文件: {e.strerror}", file=sys.stderr); return 1
    existing = _value(lines, "NDR_DATABASE_URL")
    if existing:
        if not existing.startswith("postgresql+psycopg://") and not (a.migrate_legacy_url and existing.startswith("sqlite://")):
            print("postgres_setup: 现有 NDR_DATABASE_URL 不是 PostgreSQL，拒绝覆盖", file=sys.stderr); return 1
        print("POSTGRES_SETUP existing_url_preserved"); return 0
    if a.skip_provision: print("postgres_setup: 缺少外部提供的 NDR_DATABASE_URL", file=sys.stderr); return 1
    if a.host not in ("127.0.0.1", "localhost") or a.port < 1 or a.port > 65535:
        print("postgres_setup: 本机自动建库仅支持 loopback；其他主机请由 DBA 预建并写入 NDR_DATABASE_URL", file=sys.stderr); return 1
    psql = shutil.which("psql")
    if not psql: print("postgres_setup: 未安装 psql；请先由 DBA 安装 PostgreSQL/TimescaleDB 并预建数据库", file=sys.stderr); return 1
    prefix = ["runuser", "-u", "postgres", "--"] if getattr(os, "geteuid", lambda: 1)() == 0 else []
    if prefix and not shutil.which("runuser"): print("postgres_setup: 缺少 runuser，无法以 postgres 超级用户建库", file=sys.stderr); return 1
    base = prefix + [psql, "-X", "-q", "-v", "ON_ERROR_STOP=1"]
    password = secrets.token_urlsafe(24)
    safe_pw = password.replace("'", "''")
    sql = "\n".join([
        "SELECT format('CREATE ROLE %I LOGIN', '" + ROLE + "') WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='" + ROLE + "')\\gexec",
        "ALTER ROLE " + ROLE + " LOGIN PASSWORD '" + safe_pw + "';",
        "SELECT format('CREATE DATABASE %I OWNER %I', '" + DB + "', '" + ROLE + "') WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname='" + DB + "')\\gexec",
    ]) + "\n"
    try:
        first = subprocess.run(base + ["-d", "postgres"], input=sql, text=True, encoding="utf-8", capture_output=True, timeout=60)
        if first.returncode != 0:
            # psql diagnostics never echo the SQL; keep only a short safe tail.
            detail = (first.stderr or "").replace(password, "***").strip().splitlines()[-1:] or ["psql error"]
            print("postgres_setup: 建角色/数据库失败: " + detail[0][:240], file=sys.stderr); return 1
        ext = subprocess.run(base + ["-d", DB, "-c", "CREATE EXTENSION IF NOT EXISTS timescaledb"], text=True, encoding="utf-8", capture_output=True, timeout=60)
        if ext.returncode != 0:
            print("postgres_setup: 创建 timescaledb 扩展失败；请安装扩展并设置 shared_preload_libraries=timescaledb 后重启 PostgreSQL", file=sys.stderr); return 1
    except (OSError, subprocess.TimeoutExpired) as e:
        print("postgres_setup: PostgreSQL 管理命令失败（超时或不可执行）", file=sys.stderr); return 1
    url = "postgresql+psycopg://" + ROLE + ":" + quote(password, safe="") + "@" + a.host + ":" + str(a.port) + "/" + DB
    lines = _set(lines, "NDR_DATABASE_URL", url)
    lines = _set(lines, "NDR_TSDB_ENABLED", "1")
    tmp = env_path.with_name(env_path.name + ".tmp-" + str(os.getpid()))
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f: f.write("\n".join(lines) + "\n"); f.flush(); os.fsync(f.fileno())
        os.replace(tmp, env_path); os.chmod(env_path, 0o600)
    except OSError:
        try: tmp.unlink()
        except OSError: pass
        print("postgres_setup: 写入环境文件失败", file=sys.stderr); return 1
    print("POSTGRES_SETUP provisioned database=sulan_ndr extension=timescaledb")
    return 0

if __name__ == "__main__": raise SystemExit(main())