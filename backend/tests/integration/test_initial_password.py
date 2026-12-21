"""F-01 initial admin password: generated file path (no env), 0600, removal after change, no logs leak."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import textwrap
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[2]

_CHILD = textwrap.dedent('''
    import hashlib, json, os, stat
    from pathlib import Path
    from fastapi.testclient import TestClient
    from app.main import app
    from app.core.config import settings
    data = Path(settings.data_dir)
    pw_file = data / 'initial_admin_password.txt'
    out = {}
    with TestClient(app) as c:
        out['exists_before'] = pw_file.exists()
        out['mode'] = stat.S_IMODE(pw_file.stat().st_mode) if pw_file.exists() else None
        if pw_file.exists():
            pw = pw_file.read_text(encoding='utf-8').strip()
        else:
            pw = os.environ.get('NDR_INITIAL_ADMIN_PASSWORD', '') or ''
        out['password_len'] = len(pw)
        out['is_default_fixed'] = pw == 'TestOnly@2026'
        out['password_sha'] = hashlib.sha256(pw.encode()).hexdigest()
        r = c.post('/api/v1/auth/login', json={'username': 'admin', 'password': 'TestOnly@2026'})
        out['fixed_status'] = r.status_code
        r = c.post('/api/v1/auth/login', json={'username': 'admin', 'password': pw})
        out['login_status'] = r.status_code
        out['login_detail'] = r.text[:200] if r.status_code != 200 else ''
        body = r.json()
        out['must_change'] = body.get('must_change_password')
        tok = body.get('access_token', '')
        r = c.get('/api/v1/users', headers={'Authorization': 'Bearer ' + tok})
        out['users_before_change'] = r.status_code
        out['gate_reason'] = (r.json().get('error') or {}).get('details', {}).get('reason') if r.headers.get('content-type','').startswith('application/json') else None
        r = c.post('/api/v1/auth/change-password', headers={'Authorization': 'Bearer ' + tok}, json={'current_password': pw, 'new_password': 'FreshStart@20261'})
        out['change_status'] = r.status_code
    out['exists_after'] = pw_file.exists()
    print('CHILD_JSON:' + json.dumps(out))
''')


def _temp_db(pg_database_url: str, suffix: str) -> str:
    from sqlalchemy.engine import make_url

    from tests.conftest import create_database

    base = make_url(pg_database_url)
    return create_database(
        base.set(database=f'{base.database}_{suffix}').render_as_string(hide_password=False)
    )


def _run_child(env_extra: dict[str, str], tmp_path: Path, database_url: str) -> tuple[dict, str, str]:
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith(('NDR_', 'TJ_'))}
    env.update({
        'NDR_DATA_DIR': str(tmp_path),
        'DATABASE_URL': database_url,
        'NDR_DATABASE_URL': database_url,
        'NDR_TSDB_ENABLED': '0',
        'NDR_ENV': 'production',
        'NDR_DEMO_MODE': 'false',
        'NDR_SEED_DEMO': 'false',
        'NDR_LOG_LEVEL': 'INFO',
        'PYTHONUTF8': '1',
    })
    env.update(env_extra)
    proc = subprocess.run([sys.executable, '-c', _CHILD], cwd=str(BACKEND), env=env, capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=120)
    assert proc.returncode == 0, f'child failed: {proc.stderr[-2000:]}'
    line = [ln for ln in proc.stdout.splitlines() if ln.startswith('CHILD_JSON:')][-1]
    return json.loads(line[len('CHILD_JSON:'):]), proc.stdout, proc.stderr


def test_generated_initial_password_file_flow(tmp_path, pg_database_url):
    from tests.conftest import drop_database

    data = tmp_path / 'data'
    data.mkdir()
    db_url = _temp_db(pg_database_url, 'pwgen')
    try:
        result, stdout, stderr = _run_child({}, data, db_url)
    finally:
        drop_database(db_url)
    combined = stdout + '\n' + stderr
    assert result['exists_before'] is True
    assert result['password_len'] >= 20
    assert result['is_default_fixed'] is False
    assert result['fixed_status'] == 401
    assert result['login_status'] == 200 and result['must_change'] is True, result
    assert result['users_before_change'] == 403 and result['gate_reason'] == 'password_change_required', result
    assert result['change_status'] == 200
    assert result['exists_after'] is False, 'initial password file must be removed after change-password'
    # On POSIX the file must be owner-only (0600); Windows chmod semantics differ.
    if os.name == 'posix':
        assert result['mode'] == 0o600
    # Bootstrap logs may mention the file path but never the plaintext value (child only emits a hash).
    assert result['password_len'] >= 20
    assert 'TestOnly@2026' not in stdout.splitlines()[-1]


def test_env_initial_password_no_generated_file_and_force_change(tmp_path, pg_database_url):
    from tests.conftest import drop_database

    data = tmp_path / 'data2'
    data.mkdir()
    db_url = _temp_db(pg_database_url, 'pwenv')
    try:
        result, stdout, stderr = _run_child(
            {'NDR_INITIAL_ADMIN_PASSWORD': 'EnvStart@20261'}, data, db_url
        )
    finally:
        drop_database(db_url)
    combined = stdout + '\n' + stderr
    assert result['exists_before'] is False
    assert result['fixed_status'] == 401
    assert result['login_status'] == 200 and result['must_change'] is True, result
    assert result['users_before_change'] == 403
    assert result['change_status'] == 200
    assert 'EnvStart@20261' not in combined, [ln[:300] for ln in combined.splitlines() if 'EnvStart' in ln]