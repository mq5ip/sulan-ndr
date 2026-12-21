#!/usr/bin/env python3
"""Offline SQLite -> PostgreSQL/TimescaleDB migration for Sulan NDR.

The source SQLite file is opened read-only.  Target tables come from the new
release's SQLAlchemy metadata (never from a hand-maintained column list); every
source business table must exist there.  Values are converted according to the
target column types, sent in bounded chunks, and the whole migration is one
PostgreSQL transaction.  Existing equal rows are skipped by primary key, making
a repeat run idempotent.  Row counts are checked before commit.

This tool moves data only. Table DDL, including composite primary keys and
hypertable creation, belongs to the release's SQLAlchemy metadata and
app.core.tsdb; the deploy script never issues create_hypertable or invents
PK/FK constraints. --require-timescale checks that the superuser-provisioned
extension is installed, then aborts if not; --no-timescale is for plain PG
protocol tests. Secrets never appear in output.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sqlite3
import sys
from datetime import date, datetime, time, timezone
from decimal import Decimal
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

class MigrationError(RuntimeError):
    pass

def _read_env_file(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise MigrationError(f"无法读取环境文件 {path}: {exc.strerror or exc}") from None
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        name, value = line.split("=", 1)
        name, value = name.strip(), value.strip()
        if value[:1] == value[-1:] and value[:1] in ("\"", "'") and len(value) >= 2:
            value = value[1:-1]
        values[name] = value
    return values

def _psycopg_url(url: str):
    from sqlalchemy.engine import make_url
    try:
        parsed = make_url(url)
    except Exception:
        raise MigrationError("数据库连接地址格式无效（未回显）") from None
    if parsed.drivername.split("+", 1)[0] not in ("postgresql", "postgres"):
        raise MigrationError("迁移仅支持 PostgreSQL 连接地址")
    parsed = parsed.set(drivername="postgresql+psycopg")
    if not parsed.host or not parsed.database:
        raise MigrationError("数据库连接地址必须包含主机与数据库名")
    return parsed

def _database_url(args) -> Any:
    from sqlalchemy.engine import URL
    env = dict(os.environ)
    if args.env_file:
        env = {**_read_env_file(Path(args.env_file)), **env}
    raw = args.database_url or env.get("NDR_DATABASE_URL") or env.get("DATABASE_URL")
    if raw:
        return _psycopg_url(raw)
    host = env.get("NDR_PG_HOST")
    database = env.get("NDR_PG_DB") or env.get("NDR_PG_DATABASE")
    if host and database:
        return URL.create(
            drivername="postgresql+psycopg", username=env.get("NDR_PG_USER", "postgres"),
            password=env.get("NDR_PG_PASSWORD") or None, host=host,
            port=int(env.get("NDR_PG_PORT", "5432") or "5432"), database=database,
        )
    raise MigrationError("缺少 NDR_DATABASE_URL（或 NDR_PG_HOST/PORT/USER/PASSWORD/DB）")

def _scrub(text: str, url: Any) -> str:
    for secret in (getattr(url, "password", None),):
        if secret:
            text = text.replace(str(secret), "***").replace(quote(str(secret), safe=""), "***")
    return re.sub(r"(postgres(?:ql)?(?:\+[a-z0-9]+)?://[^:\s/@]+:)[^@\s]+@", r"\1***@", text)

def _db_error(exc: BaseException) -> str:
    orig = getattr(exc, "orig", None)
    if orig is not None:
        diag = getattr(orig, "diag", None)
        primary = getattr(diag, "message_primary", None) if diag is not None else None
        code = getattr(orig, "sqlstate", None) or getattr(orig, "pgcode", None)
        if primary:
            return f"{type(orig).__name__}: {primary}" + (f" [SQLSTATE {code}]" if code else "")
    raw = str(exc).splitlines()[0] if str(exc) else ""
    return f"{type(exc).__name__}: {raw[:240]}"

def _converter(column):
    """Return a conservative source-to-target converter for one column."""
    from sqlalchemy import Boolean, Date, DateTime, Float, Integer, JSON, LargeBinary, Numeric, String, Time
    typ = column.type
    if isinstance(typ, JSON):
        def conv(v):
            if v is None or isinstance(v, (dict, list, int, float, bool)):
                return v
            if isinstance(v, (bytes, bytearray, memoryview)):
                v = bytes(v).decode("utf-8")
            if not isinstance(v, str):
                raise ValueError("JSON value is not text")
            return json.loads(v)
        return conv
    if isinstance(typ, Boolean):
        def conv(v):
            if v is None or isinstance(v, bool):
                return v
            if isinstance(v, int): return bool(v)
            s = str(v).strip().lower()
            if s in ("1", "true", "t", "yes", "y", "on"): return True
            if s in ("0", "false", "f", "no", "n", "off"): return False
            raise ValueError("invalid boolean")
        return conv
    if isinstance(typ, DateTime):
        aware_target = bool(getattr(typ, "timezone", False))
        def conv(v):
            if v is None or isinstance(v, datetime):
                dt = v
            elif isinstance(v, (int, float)) and not isinstance(v, bool):
                dt = datetime.fromtimestamp(v, tz=timezone.utc)
            elif isinstance(v, str):
                s = v.strip()
                if not s: raise ValueError("empty timestamp")
                dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
            else:
                raise ValueError("invalid timestamp")
            if dt is None: return None
            if dt.tzinfo is None: dt = dt.replace(tzinfo=timezone.utc)
            dt = dt.astimezone(timezone.utc)
            return dt if aware_target else dt.replace(tzinfo=None)
        return conv
    if isinstance(typ, Date):
        return lambda v: None if v is None else (v if isinstance(v, date) else date.fromisoformat(str(v)[:10]))
    if isinstance(typ, Time):
        return lambda v: None if v is None else (v if isinstance(v, time) else time.fromisoformat(str(v)))
    if isinstance(typ, String):
        def conv(v):
            if v is None or isinstance(v, str):
                return v
            # t31: alerts.rule_id changed from INTEGER to String(64). SQLite's
            # INTEGER affinity returns the legacy numeric IDs as int; preserve
            # their exact decimal representation for the PostgreSQL VARCHAR.
            # Probe-provided opaque strings and nullable values pass through.
            if isinstance(v, int) and not isinstance(v, bool):
                return str(v)
            if isinstance(v, (bytes, bytearray, memoryview)):
                return bytes(v).decode("utf-8")
            raise ValueError("string column value is not text, integer, bytes, or null")
        return conv
    if isinstance(typ, Integer):
        return lambda v: None if v is None else (int(v) if not isinstance(v, bool) else int(v))
    if isinstance(typ, (Float, Numeric)):
        return lambda v: None if v is None else (float(v) if isinstance(typ, Float) else Decimal(str(v)))
    if isinstance(typ, LargeBinary):
        return lambda v: None if v is None else (v if isinstance(v, bytes) else bytes(v))
    return lambda v: bytes(v) if isinstance(v, memoryview) else v

def _quote_ident(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'

def _timescale_readiness(conn, args) -> dict[str, Any]:
    """Report deployment readiness; app.core.tsdb owns every Timescale DDL."""
    from sqlalchemy import text
    mode = "off" if args.no_timescale else ("require" if args.require_timescale else "auto")
    if mode == "off":
        return {"mode": mode, "extension": False, "status": "disabled", "owner": "app.core.tsdb"}
    installed = bool(conn.execute(text("SELECT 1 FROM pg_extension WHERE extname='timescaledb'")).scalar())
    if not installed:
        if mode == "require":
            raise MigrationError("目标 PostgreSQL 未安装 timescaledb 扩展；请由 DBA 设置 shared_preload_libraries、重启并 CREATE EXTENSION")
        print("WARNING: TimescaleDB 扩展未安装；本次仅完成 PostgreSQL 数据搬迁，未启用时序能力。", file=sys.stderr)
        return {"mode": mode, "extension": False, "status": "unavailable_pg_only", "owner": "app.core.tsdb"}
    return {"mode": mode, "extension": True, "status": "ready_for_app", "owner": "app.core.tsdb"}

def migrate(args) -> dict[str, Any]:
    from sqlalchemy import create_engine, text, inspect as sa_inspect
    from sqlalchemy import JSON
    from app import models  # noqa: F401 -- register every mapper
    from app.models import Base
    url = _database_url(args)
    source = Path(args.sqlite).expanduser().resolve()
    if not source.is_file():
        raise MigrationError(f"找不到 SQLite 源库: {source}")
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", args.schema):
        raise MigrationError("--schema 仅允许字母数字下划线")
    chunk = int(args.chunk_size)
    if chunk < 1 or chunk > 100000:
        raise MigrationError("--chunk-size 必须在 1..100000")
    # mode=ro guarantees SQLite itself rejects accidental writes.
    uri = source.as_uri() + ("&" if "?" in source.as_uri() else "?") + "mode=ro"
    src = sqlite3.connect(uri, uri=True)
    try:
        src.execute("PRAGMA query_only=ON")
        rows = src.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name").fetchall()
        source_tables = [r[0] for r in rows]
        if not source_tables:
            raise MigrationError("源 SQLite 不含任何业务表")
        unknown = [name for name in source_tables if name not in Base.metadata.tables]
        if unknown:
            raise MigrationError("源库存在目标模型未定义的业务表，拒绝丢数据: " + ", ".join(unknown))
        engine = create_engine(url, pool_size=1, max_overflow=0, pool_pre_ping=True)
        try:
            conn = engine.connect()
            try:
                trans = conn.begin()
                try:
                    conn.execute(text("SELECT pg_advisory_xact_lock(hashtext(:key))"), {"key": "sulan-ndr-sqlite-to-pg"})
                    if args.schema != "public":
                        conn.execute(text("CREATE SCHEMA IF NOT EXISTS " + _quote_ident(args.schema)))
                    conn.execute(text("SET LOCAL search_path TO " + _quote_ident(args.schema) + ", public"))
                    Base.metadata.create_all(conn)
                    got = set(sa_inspect(conn).get_table_names(schema=args.schema))
                    missing_after_create = [t for t in source_tables if t not in got]
                    if missing_after_create:
                        raise MigrationError("建表后仍缺少: " + ", ".join(missing_after_create))
                    # Defer only the target metadata FK constraints until all rows exist.  DDL is transactional.
                    fk_rows = conn.execute(text("""
                        SELECT cl.oid::regclass::text AS tbl, c.conname, pg_get_constraintdef(c.oid)
                        FROM pg_constraint c JOIN pg_class cl ON cl.oid=c.conrelid
                        JOIN pg_namespace n ON n.oid=cl.relnamespace
                        WHERE c.contype='f' AND n.nspname=:schema ORDER BY cl.oid, c.conname
                    """), {"schema": args.schema}).all()
                    for tbl, name, _definition in fk_rows:
                        conn.execute(text("ALTER TABLE " + tbl + " DROP CONSTRAINT " + _quote_ident(name)))
                    report: dict[str, Any] = {"status": "dry_run" if args.dry_run else "ok", "schema": args.schema, "tables": {}, "total_source_rows": 0, "total_inserted": 0, "total_skipped": 0}
                    for table_name in source_tables:
                        table = Base.metadata.tables[table_name]
                        src_info = src.execute("PRAGMA table_info(" + _quote_ident(table_name) + ")").fetchall()
                        source_cols = [r[1] for r in src_info]
                        by_name = {c.name: c for c in table.columns}
                        extras = [c for c in source_cols if c not in by_name]
                        if extras:
                            raise MigrationError(f"源表 {table_name} 含目标不存在的列: {extras}")
                        cols = [c for c in source_cols if c in by_name]
                        target_cols = [by_name[c] for c in cols]
                        if not cols:
                            raise MigrationError(f"源表 {table_name} 与目标无公共列")
                        pk_cols = list(table.primary_key.columns)
                        if not pk_cols or any(c.name not in cols for c in pk_cols):
                            raise MigrationError(f"表 {table_name} 主键缺失，无法幂等迁移")
                        count_source = int(src.execute("SELECT COUNT(*) FROM " + _quote_ident(table_name)).fetchone()[0])
                        converters = [_converter(c) for c in target_cols]
                        json_flags = [isinstance(c.type, JSON) for c in target_cols]
                        insert_sql = (
                            "INSERT INTO " + _quote_ident(args.schema) + "." + _quote_ident(table_name)
                            + " (" + ", ".join(_quote_ident(c.name) for c in target_cols) + ") VALUES ("
                            + ", ".join(["%s"] * len(target_cols)) + ") ON CONFLICT ("
                            + ", ".join(_quote_ident(c.name) for c in pk_cols) + ") DO NOTHING"
                        )
                        cursor = src.execute("SELECT " + ", ".join(_quote_ident(c) for c in cols) + " FROM " + _quote_ident(table_name))
                        inserted = skipped = seen = 0
                        # psycopg's executemany pipelines one row per execute; measured ~12-15x
                        # faster than SQLAlchemy's 1000-row multi-VALUES/RETURNING statement
                        # for the same INSERT ... ON CONFLICT DO NOTHING semantics and rowcount.
                        dbapi_cursor = conn.connection.dbapi_connection.cursor()
                        try:
                            while True:
                                raw_batch = cursor.fetchmany(chunk)
                                if not raw_batch:
                                    break
                                params = []
                                for row in raw_batch:
                                    values = []
                                    for idx, (src_col, dst_col, conv) in enumerate(zip(cols, target_cols, converters)):
                                        try:
                                            value = conv(row[idx])
                                        except Exception as exc:
                                            raise MigrationError(f"表 {table_name} 第 {seen + len(params) + 1} 行的 {src_col} 值无法按目标类型转换（{type(exc).__name__}）") from None
                                        if json_flags[idx] and value is not None:
                                            value = json.dumps(value)
                                        values.append(value)
                                    params.append(tuple(values))
                                dbapi_cursor.executemany(insert_sql, params)
                                n = dbapi_cursor.rowcount
                                if n is None or n < 0:
                                    raise MigrationError(f"表 {table_name} 批量写入未返回可信的插入行数")
                                inserted += n
                                skipped += len(params) - n
                                seen += len(params)
                                if args.progress_every and not args.quiet and not args.json and (seen // chunk) % args.progress_every == 0:
                                    print(f"[{table_name}] {seen}/{count_source} inserted={inserted} skipped={skipped}", flush=True)
                        finally:
                            dbapi_cursor.close()
                        src.rollback()
                        count_target = int(conn.execute(text("SELECT COUNT(*) FROM " + _quote_ident(args.schema) + "." + _quote_ident(table_name))).scalar_one())
                        if count_target != count_source:
                            raise MigrationError(f"表 {table_name} 行数校验失败: source={count_source} target={count_target}；目标已有额外行或唯一冲突被跳过")
                        # Serial/identity primary-key sequence, only when a owned sequence exists.
                        if len(pk_cols) == 1:
                            seq = conn.execute(text("SELECT pg_get_serial_sequence(:tbl, :col)"), {"tbl": f"{_quote_ident(args.schema)}.{_quote_ident(table_name)}", "col": pk_cols[0].name}).scalar()
                            if seq:
                                conn.execute(text("SELECT setval(CAST(:seq AS regclass), COALESCE((SELECT MAX(" + _quote_ident(pk_cols[0].name) + ") FROM " + _quote_ident(args.schema) + "." + _quote_ident(table_name) + "), 0) + 1, false)"), {"seq": seq})
                        report["tables"][table_name] = {"source": count_source, "target": count_target, "inserted": inserted, "skipped": skipped}
                        report["total_source_rows"] += count_source
                        report["total_inserted"] += inserted
                        report["total_skipped"] += skipped
                        if not args.quiet:
                            print(f"[OK] {table_name}: source={count_source} target={count_target} inserted={inserted} skipped={skipped}", flush=True)
                    report["timescale"] = _timescale_readiness(conn, args)
                    # Validate the target metadata FK constraints, then restore exactly those constraints.
                    for tbl, name, definition in fk_rows:
                        conn.execute(text("ALTER TABLE " + tbl + " ADD CONSTRAINT " + _quote_ident(name) + " " + definition))
                    fk_violations = conn.execute(text("SELECT COUNT(*) FROM pg_constraint WHERE contype='f' AND connamespace=CAST(:schema AS regnamespace) AND NOT convalidated"), {"schema": args.schema}).scalar_one()
                    if fk_violations:
                        raise MigrationError(f"恢复后有 {fk_violations} 个外键未验证")
                    if args.dry_run:
                        trans.rollback()
                        report["status"] = "dry_run"
                    else:
                        trans.commit()
                    return report
                except BaseException:
                    if trans.is_active:
                        trans.rollback()
                    raise
            finally:
                conn.close()
        finally:
            engine.dispose()
    finally:
        src.close()

def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Sulan NDR SQLite -> PostgreSQL/TimescaleDB migration (transactional)")
    p.add_argument("--sqlite", required=True, help="旧 SQLite 文件（只读打开）")
    p.add_argument("--database-url", help="PostgreSQL SQLAlchemy URL；建议改用 NDR_DATABASE_URL 避免进入 argv")
    p.add_argument("--env-file", help="读取 NDR_DATABASE_URL / NDR_PG_* 的 ndr.env（只读）")
    p.add_argument("--schema", default="public")
    p.add_argument("--chunk-size", type=int, default=1000)
    p.add_argument("--progress-every", type=int, default=1, help="每 N 个批次输出进度，0 关闭批次进度")
    p.add_argument("--dry-run", action="store_true", help="完整演练后在提交前回滚")
    p.add_argument("--no-timescale", action="store_true", help="仅 PostgreSQL 协议测试，明确禁用")
    p.add_argument("--require-timescale", action="store_true", help="生产严格模式：DBA 未预装 timescaledb 扩展即中止（不创建 hypertable）")
    p.add_argument("--quiet", action="store_true")
    p.add_argument("--json", action="store_true", help="stdout 仅输出 JSON 摘要")
    return p

def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    url = None
    try:
        url = _database_url(args)
        report = migrate(args)
        if args.json:
            print(json.dumps(report, ensure_ascii=False, sort_keys=True))
        else:
            print(f"MIGRATION_{report['status'].upper()} tables={len(report['tables'])} rows={report['total_source_rows']} inserted={report['total_inserted']} skipped={report['total_skipped']} timescale={report['timescale']['status']}")
        return 0
    except MigrationError as exc:
        print("MIGRATION_FAILED: " + _scrub(str(exc), url), file=sys.stderr)
        return 1
    except Exception as exc:  # never echo SQL parameters or credentials
        print("MIGRATION_FAILED: " + _scrub(_db_error(exc), url), file=sys.stderr)
        return 1

if __name__ == "__main__":
    raise SystemExit(main())
