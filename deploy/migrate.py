#!/usr/bin/env python3
"""溯澜 NDR 数据库兼容迁移 + 初始化脚本（部署/升级时由 install.sh 调用）。

策略（仅增量、向后兼容）：
  1. Base.metadata.create_all：补建缺失的新表；
  2. 对已存在的旧表，按 SQLAlchemy 模型定义用 ALTER TABLE ADD COLUMN 补齐新增列
     （SQLite / PostgreSQL 均支持）；DDL 在事务内执行，失败整体回滚；
  3. 调用应用自身 init_db()：建缺失表、补齐默认设置（settings 注册表）与初始管理员（users 为空时）。

不删除、不改名、不改类型；破坏性变更需要人工迁移（见 docs/DEPLOYMENT.md）。
退出码：0 成功；1 迁移失败；2 参数/环境错误。
"""

from __future__ import annotations

import sys as _sys
_sys.dont_write_bytecode = True  # never leave .pyc in the source tree or release

import argparse
import json
import os
import sys
from pathlib import Path

# Explicit additive columns for the 2FA rollout and older schema compat. These
# take precedence over the generic reflection loop so boolean/timestamp DDL is
# valid on both SQLite and PostgreSQL.
EXPLICIT_ADD_COLUMNS = {
    "users": {
        "token_version": "INTEGER NOT NULL DEFAULT 0",
        "totp_secret": "TEXT",
        "totp_enabled": "BOOLEAN NOT NULL DEFAULT {bool_false}",
        "totp_confirmed_at": "{timestamp}",
        "totp_recovery_hashes": "JSON",
        "totp_last_used_step": "INTEGER",
    },
    "capture_tasks": {
        "restart_policy": "VARCHAR(16) NOT NULL DEFAULT 'none'",
    },
    "flows": {
        "src_mac": "VARCHAR(17)",
        "dst_mac": "VARCHAR(17)",
    },
    "tls_sessions": {
        "decrypt_status": "VARCHAR(32) NOT NULL DEFAULT 'not_attempted'",
        "decrypted_protocol": "VARCHAR(16)",
        "decrypt_error": "VARCHAR(128)",
    },
}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Sulan NDR additive DB migration")
    parser.add_argument("--dry-run", action="store_true", help="只打印计划执行的 DDL，不修改数据库")
    args = parser.parse_args(argv)

    release_root = Path(__file__).resolve().parents[1]
    backend = release_root / "backend"
    if not (backend / "app").is_dir():
        print(f"[migrate] 找不到 backend/app: {backend}", file=sys.stderr)
        return 2
    sys.path.insert(0, str(backend))
    os.environ.setdefault("NDR_ENV", "production")
    # 导入应用前确保数据目录可解析（config 使用 NDR_DATA_DIR；安装脚本会显式传入）
    try:
        from sqlalchemy import inspect, text

        from app.core.db import engine, init_db
        from app.models import Base
    except Exception as exc:  # pragma: no cover - 环境问题
        print(f"[migrate] 导入应用失败: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2

    added_tables: list[str] = []
    added_columns: list[dict] = []
    backfills: list[dict] = []
    warnings: list[str] = []
    try:
        inspector = inspect(engine)
        existing_tables = set(inspector.get_table_names())
        dialect_name = engine.dialect.name
        is_postgres = dialect_name == "postgresql"
        explicit_values = {
            "bool_false": "FALSE" if is_postgres else "0",
            "timestamp": "TIMESTAMP WITH TIME ZONE" if is_postgres else "DATETIME",
        }
        for table in Base.metadata.sorted_tables:
            if table.name not in existing_tables:
                added_tables.append(table.name)
        for table in Base.metadata.sorted_tables:
            if table.name not in existing_tables:
                continue
            cols = {c["name"] for c in inspector.get_columns(table.name)}
            explicit = EXPLICIT_ADD_COLUMNS.get(table.name, {})
            for col in table.columns:
                if col.name in cols:
                    continue
                if col.name in explicit:
                    col_sql = explicit[col.name].format(**explicit_values)
                    ddl = 'ALTER TABLE "%s" ADD COLUMN "%s" %s' % (table.name, col.name, col_sql)
                    added_columns.append({"table": table.name, "column": col.name, "ddl": ddl})
                    continue
                coltype = col.type.compile(dialect=engine.dialect)
                ddl = 'ALTER TABLE "%s" ADD COLUMN "%s" %s' % (table.name, col.name, coltype)
                default_sql = None
                if col.default is not None and getattr(col.default, "is_scalar", False):
                    val = col.default.arg
                    if isinstance(val, bool):
                        default_sql = "1" if val else "0"
                    elif isinstance(val, (int, float)):
                        default_sql = str(val)
                    elif isinstance(val, str):
                        default_sql = "'" + val.replace("'", "''") + "'"
                elif col.server_default is not None:
                    raw = getattr(col.server_default, "arg", None)
                    if raw is not None:
                        txt = str(raw).strip()
                        upper = txt.upper()
                        if "(" not in txt and "CURRENT_" not in upper:
                            default_sql = txt
                if default_sql is not None:
                    ddl += " DEFAULT " + default_sql
                    if not col.nullable:
                        ddl += " NOT NULL"
                elif not col.nullable:
                    warnings.append(
                        "列 %s.%s 为非空且无标量默认值，按可空列添加（应用层需自行兜底）" % (table.name, col.name)
                    )
                added_columns.append({"table": table.name, "column": col.name, "ddl": ddl})
    except Exception as exc:
        print(f"[migrate] 分析数据库结构失败: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1

    summary = {
        "ok": True,
        "dialect": dialect_name,
        "dry_run": bool(args.dry_run),
        "added_tables": added_tables,
        "added_columns": added_columns,
        "backfills": backfills,
        "warnings": warnings,
    }
    if args.dry_run:
        print(json.dumps(summary, ensure_ascii=False))
        return 0

    try:
        if added_columns:
            with engine.begin() as conn:
                for item in added_columns:
                    conn.execute(text(item["ddl"]))
                newly_added = {(item["table"], item["column"]) for item in added_columns}
                # Legacy running live capture tasks (interrupted by the old
                # service) are the only rows flagged for boot restore.
                if ("capture_tasks", "restart_policy") in newly_added:
                    sql = (
                        "UPDATE capture_tasks SET restart_policy = 'on_boot' "
                        "WHERE mode = 'live' AND status = 'running' "
                        "AND is_simulated = " + explicit_values["bool_false"]
                    )
                    result = conn.execute(text(sql))
                    backfills.append({"table": "capture_tasks", "column": "restart_policy", "rows": int(result.rowcount or 0)})
        # 应用自身初始化：补建缺失表 + 默认设置 + 初始管理员（幂等）
        init_db()
    except Exception as exc:
        print(f"[migrate] 迁移失败: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1

    # 迁移后自检：模型中所有列都必须存在
    try:
        inspector2 = inspect(engine)
        tables_now = set(inspector2.get_table_names())
        missing: list[str] = []
        for table in Base.metadata.sorted_tables:
            if table.name not in tables_now:
                missing.append(table.name + ".*")
                continue
            cols = {c["name"] for c in inspector2.get_columns(table.name)}
            for col in table.columns:
                if col.name not in cols:
                    missing.append(table.name + "." + col.name)
        total_tables = len(tables_now)
    except Exception as exc:
        print(f"[migrate] 迁移后自检失败: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    if missing:
        print(f"[migrate] 迁移后仍缺少结构: {', '.join(missing)}", file=sys.stderr)
        return 1
    summary["tables_total"] = total_tables
    print(json.dumps(summary, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
