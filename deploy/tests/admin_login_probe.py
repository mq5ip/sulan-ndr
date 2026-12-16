#!/usr/bin/env python3
"""T59 isolated admin login probe for verify_deploy.sh.

Copies the SQLite database and .secret into a temporary data directory, boots
the real backend application with FastAPI TestClient, and attempts logins using
cases supplied via the ADMIN_LOGIN_PROBE_CASES environment variable (JSON list of
{label, username, password}). Output contains only label/status/must_change flags;
passwords and password hashes are never printed. Only the temporary copy is used.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import tempfile
import warnings


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--backend", required=True)
    parser.add_argument("--data-dir", required=True)
    args = parser.parse_args()
    try:
        cases = json.loads(os.environ.get("ADMIN_LOGIN_PROBE_CASES", "[]"))
    except Exception as exc:
        print(f"LOGIN_PROBE_ERROR bad cases json: {exc}")
        return 2
    if not isinstance(cases, list) or not cases:
        print("LOGIN_PROBE_ERROR no cases")
        return 2
    source = os.path.abspath(args.data_dir)
    backend = os.path.abspath(args.backend)
    if not os.path.isfile(os.path.join(source, "ndr.db")):
        print("LOGIN_PROBE_ERROR ndr.db missing")
        return 2
    warnings.filterwarnings("ignore")
    with tempfile.TemporaryDirectory(prefix="ndr-login-probe-", ignore_cleanup_errors=True) as tmp:
        for name in ("ndr.db", "ndr.db-wal", "ndr.db-shm", ".secret"):
            src = os.path.join(source, name)
            if os.path.isfile(src):
                shutil.copy2(src, os.path.join(tmp, name))
        env_keys = ("NDR_DATA_DIR", "NDR_ENV", "NDR_DEMO_MODE", "NDR_SEED_DEMO",
                    "NDR_LOG_LEVEL", "NDR_INITIAL_ADMIN_PASSWORD", "NDR_ADMIN_PASSWORD",
                    "NDR_ENABLE_DOCS", "NDR_CAPTURE_AUTO_CREATE", "NDR_HOST_METRICS_SCHEDULER",
                    "NDR_RESPONSE_LIVE_ENABLED", "NDR_HOST_OPS_ENABLED", "DATABASE_URL",
                    "NDR_DATABASE_URL", "NDR_SECRET_KEY")
        for key in env_keys:
            os.environ.pop(key, None)
        os.environ.update({
            "NDR_DATA_DIR": tmp,
            "NDR_ENV": "production",
            "NDR_DEMO_MODE": "false",
            "NDR_SEED_DEMO": "false",
            "NDR_LOG_LEVEL": "CRITICAL",
            "NDR_ENABLE_DOCS": "0",
            "NDR_CAPTURE_AUTO_CREATE": "0",
            "NDR_HOST_METRICS_SCHEDULER": "0",
        })
        sys.path.insert(0, backend)
        try:
            from fastapi.testclient import TestClient
            from app.main import create_app
            app = create_app()
            with TestClient(app) as client:
                for case in cases:
                    label = str(case.get("label", "case"))
                    username = str(case.get("username", "admin"))
                    password = str(case.get("password", ""))
                    resp = client.post("/api/v1/auth/login", json={"username": username, "password": password})
                    body = resp.json() if resp.headers.get("content-type", "").startswith("application/json") else {}
                    must_change = body.get("must_change_password") if isinstance(body, dict) else None
                    if must_change is None and isinstance(body, dict) and isinstance(body.get("user"), dict):
                        must_change = body["user"].get("must_change_password")
                    print(f"{label}={resp.status_code} must_change={str(must_change).lower()}")
            try:
                from app.core.db import dispose_engine
                dispose_engine()
            except Exception:
                pass
        except Exception as exc:
            print(f"LOGIN_PROBE_ERROR {type(exc).__name__}: {exc}")
            return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
