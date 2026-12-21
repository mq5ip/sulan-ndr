#!/usr/bin/env python3
"""Restore a Sulan NDR backup's PostgreSQL custom dump into the configured database.

Only the fixed archive member backup/postgresql.dump is read. Credentials go to
libpq through the child environment; pg_restore receives no password in argv.
Run only while the application is stopped. Exits non-zero on any failure.
"""
from __future__ import annotations
import argparse, json, os, shutil, subprocess, sys, tarfile, tempfile
from pathlib import Path
from types import SimpleNamespace
sys.path.insert(0, str(Path(__file__).resolve().parent))
from backup import PG_ARCHIVE_MEMBER, _find_pg_tool, _pg_child_env, _pg_settings, _safe_pg_message

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--archive', required=True)
    p.add_argument('--env-file', default='')
    p.add_argument('--database-url', default='')
    p.add_argument('--pg-bin-dir', default='')
    p.add_argument('--pg-timeout', type=int, default=3600)
    a=p.parse_args(argv)
    try:
        settings=_pg_settings(SimpleNamespace(env_file=a.env_file,database_url=a.database_url))
        if settings is None: raise RuntimeError('未配置 PostgreSQL 连接，无法恢复非 SQLite 备份')
        restore_bin=_find_pg_tool('pg_restore',a)
        env=_pg_child_env(settings)
        with tempfile.TemporaryDirectory(prefix='ndr-pg-restore-') as td:
            dest=Path(td)/'postgresql.dump'
            with tarfile.open(a.archive,'r:gz') as tf:
                member=tf.getmember(PG_ARCHIVE_MEMBER)
                if not member.isfile(): raise RuntimeError('归档中的 PostgreSQL 备份不是普通文件')
                src=tf.extractfile(member)
                if src is None: raise RuntimeError('无法读取归档中的 PostgreSQL 备份')
                with open(dest,'wb') as out: shutil.copyfileobj(src,out)
            check=subprocess.run([restore_bin,'--list',str(dest)],capture_output=True,text=True,encoding='utf-8',errors='replace',timeout=120)
            if check.returncode!=0: raise RuntimeError('pg_restore --list 校验失败: '+_safe_pg_message(check.stderr))
            proc=subprocess.run([restore_bin,'--clean','--if-exists','--no-owner','--no-acl','--exit-on-error','--single-transaction','--dbname',settings['dbname'],str(dest)],env=env,capture_output=True,text=True,encoding='utf-8',errors='replace',timeout=a.pg_timeout)
            if proc.returncode!=0: raise RuntimeError('pg_restore 失败: '+_safe_pg_message(proc.stderr))
        print(json.dumps({'ok':True,'database_engine':'postgresql','restored':True}))
        return 0
    except (RuntimeError,OSError,ValueError,tarfile.TarError,subprocess.TimeoutExpired) as exc:
        msg=_safe_pg_message(str(exc)) if not str(exc).startswith(('归档','无法读取','未配置')) else str(exc)[:300]
        print('[restore_postgres] '+msg,file=sys.stderr)
        return 1
if __name__=='__main__':
    raise SystemExit(main())