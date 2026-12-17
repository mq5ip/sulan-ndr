"""CAPTCHA after repeated failures and TOTP two-factor authentication (T35)."""
from __future__ import annotations

import base64
import json
import os
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

import pytest
from sqlalchemy import create_engine, inspect, select
from sqlalchemy.orm import Session

from app.core import db as db_module
from app.core.crypto import SecretDecryptError, decrypt_secret, encrypt_secret
from app.core.db import SessionLocal
from app.core.totp import hotp, totp_code, verify_totp
from app.domains.auth import captcha as captcha_module
from app.domains.auth import two_factor
from app.models.auth import AuditLog, User
from tests.conftest import TEST_PASSWORD, login

API = "/api/v1"
REPO_ROOT = Path(__file__).resolve().parents[3]


def _captcha(client, answer="ABCDE"):
    r = client.get(f"{API}/auth/captcha")
    assert r.status_code == 200, r.text
    return {"captcha_id": r.json()["captcha_id"], "captcha_code": answer}


def _login_cap(client, username, password, answer="ABCDE"):
    return client.post(
        f"{API}/auth/login",
        json={"username": username, "password": password, **_captcha(client, answer)},
    )


def _db_user(user_id):
    db = SessionLocal()
    try:
        db.expire_all()
        return db.get(User, user_id)
    finally:
        db.close()


def _audit_rows():
    db = SessionLocal()
    try:
        db.expire_all()
        rows = db.scalars(select(AuditLog).order_by(AuditLog.id)).all()
        return [
            (a.action, a.outcome, json.dumps(a.detail or {}, ensure_ascii=False))
            for a in rows
        ]
    finally:
        db.close()


def test_totp_rfc6238_vectors_and_secret_encryption():
    secret = base64.b32encode(b"12345678901234567890").decode().rstrip("=")
    assert hotp(secret, 59 // 30, digits=8) == "94287082"
    assert hotp(secret, 1111111109 // 30, digits=8) == "07081804"
    assert hotp(secret, 1234567890 // 30, digits=8) == "89005924"
    assert totp_code(secret, at=59) == "287082"
    assert verify_totp(secret, "287082", at=59, window=0) == 1
    # the same step must not be accepted twice
    assert verify_totp(secret, "287082", at=59, window=1, last_used_step=1) is None
    # window allows the next step
    assert verify_totp(secret, totp_code(secret, at=89), at=59, window=1) == 2
    assert verify_totp(secret, "not-a-code", at=59, window=1) is None

    token1 = encrypt_secret("S3CRET-TOTP-KEY")
    token2 = encrypt_secret("S3CRET-TOTP-KEY")
    assert token1.startswith("tjenc:v1:")
    assert "S3CRET-TOTP-KEY" not in token1
    assert token1 != token2
    assert decrypt_secret(token1) == "S3CRET-TOTP-KEY"
    replacement = "A" if token1[-1] != "A" else "B"
    with pytest.raises(SecretDecryptError):
        decrypt_secret(token1[:-1] + replacement)
    with pytest.raises(SecretDecryptError):
        decrypt_secret("tjenc:v1:not-a-valid-token")


def test_captcha_issue_verify_one_time_svg_and_expiry(client, monkeypatch):
    monkeypatch.setattr(captcha_module, "generate_captcha_answer", lambda length=5: "ABCDE")
    fake = {"t": 1000.0}
    monkeypatch.setattr(captcha_module.captcha_store, "_clock", lambda: fake["t"])
    r = client.get(f"{API}/auth/captcha")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["captcha_id"].startswith("cap_")
    assert body["expires_in"] == 120
    assert body["length"] == 5
    svg = body["image_svg"]
    assert svg.lstrip().startswith("<svg") and svg.rstrip().endswith("</svg>")
    assert "ABCDE" not in svg
    assert "<text" not in svg
    assert "no-store" in r.headers.get("cache-control", "")

    # one-time: a wrong code consumes the challenge; the same id is then unknown
    issued = captcha_module.captcha_store.issue(ip="unit-test")
    cid = issued["captcha_id"]
    assert captcha_module.captcha_store.verify(cid, "ZZZZZ") == "invalid"
    assert captcha_module.captcha_store.verify(cid, "ABCDE") == "not_found"

    issued2 = captcha_module.captcha_store.issue(ip="unit-test")
    assert captcha_module.captcha_store.verify(issued2["captcha_id"], "abcde") == "ok"
    assert captcha_module.captcha_store.verify(issued2["captcha_id"], "ABCDE") == "not_found"

    issued3 = captcha_module.captcha_store.issue(ip="unit-test")
    fake["t"] += 121.0
    assert captcha_module.captcha_store.verify(issued3["captcha_id"], "ABCDE") == "expired"


def test_captcha_required_after_failures_and_success_resets(client, users, monkeypatch):
    monkeypatch.setattr(captcha_module, "generate_captcha_answer", lambda length=5: "ABCDE")
    username = users["viewer"].username
    uid = users["viewer"].id
    for attempt in range(3):
        r = login(client, username, "WrongPassword!1")
        assert r.status_code == 401
        details = r.json()["error"]["details"]
        assert details["reason"] == "invalid_credentials"
        assert ("captcha_required" in details) == (attempt == 2)

    # 4th attempt: correct password but no captcha -> 400 CAPTCHA_REQUIRED
    r = login(client, username, TEST_PASSWORD)
    assert r.status_code == 400
    err = r.json()["error"]
    assert err["code"] == "CAPTCHA_REQUIRED"
    assert err["details"]["captcha_required"] is True
    assert err["details"]["reason"] == "captcha_required"

    # wrong captcha -> 400 and does not increment the account failure/lock counter
    r = _login_cap(client, username, TEST_PASSWORD, answer="ZZZZZ")
    assert r.status_code == 400
    err = r.json()["error"]
    assert err["code"] == "CAPTCHA_REQUIRED"
    assert err["details"]["captcha_required"] is True
    assert err["details"]["reason"] == "captcha_invalid"
    assert _db_user(uid).failed_login_count == 3

    # valid captcha + correct password succeeds and resets the tracker
    r = _login_cap(client, username, TEST_PASSWORD)
    assert r.status_code == 200, r.text
    assert r.json()["access_token"]
    r = login(client, username, "WrongPassword!1")
    assert r.status_code == 401
    assert "captcha_required" not in r.json()["error"]["details"]
    assert login(client, username, TEST_PASSWORD).status_code == 200

    # unknown users are tracked identically (no enumeration through captcha)
    ghost = "ghost_2fa_user"
    for _ in range(3):
        assert login(client, ghost, "WrongPassword!1").status_code == 401
    r = login(client, ghost, "WrongPassword!1")
    assert r.status_code == 400
    assert r.json()["error"]["code"] == "CAPTCHA_REQUIRED"
    r = _login_cap(client, ghost, "WrongPassword!1")
    assert r.status_code == 401
    assert r.json()["error"]["details"]["captcha_required"] is True


def test_captcha_and_2fa_settings_defaults_and_switches(
    client, users, admin_headers, viewer_headers, monkeypatch
):
    monkeypatch.setattr(captcha_module, "generate_captcha_answer", lambda length=5: "ABCDE")
    r = client.get(f"{API}/system/settings", headers=admin_headers)
    assert r.status_code == 200
    items = {i["key"]: i for i in r.json()["items"]}
    expected = {
        "security.login.captcha_enabled": True,
        "security.login.captcha_after_failures": 3,
        "security.two_factor.enabled": True,
        "security.two_factor.issuer": "溯澜 NDR",
        "security.two_factor.window": 1,
    }
    for key, value in expected.items():
        assert key in items, key
        assert items[key]["value"] == value, key

    # viewer may not change settings
    r = client.put(
        f"{API}/system/settings",
        headers=viewer_headers,
        json={"items": [{"key": "security.login.captcha_after_failures", "value": 2}]},
    )
    assert r.status_code == 403

    r = client.put(
        f"{API}/system/settings",
        headers=admin_headers,
        json={"items": [{"key": "security.login.captcha_after_failures", "value": 2}]},
    )
    assert r.status_code == 200, r.text
    username = users["viewer"].username
    for _ in range(2):
        assert login(client, username, "WrongPassword!1").status_code == 401
    r = login(client, username, TEST_PASSWORD)
    assert r.status_code == 400
    assert r.json()["error"]["code"] == "CAPTCHA_REQUIRED"
    r = _login_cap(client, username, TEST_PASSWORD)
    assert r.status_code == 200, r.text

    # disabling the captcha removes the requirement
    r = client.put(
        f"{API}/system/settings",
        headers=admin_headers,
        json={"items": [{"key": "security.login.captcha_enabled", "value": False}]},
    )
    assert r.status_code == 200
    analyst = users["analyst"].username
    for _ in range(3):
        assert login(client, analyst, "WrongPassword!1").status_code == 401
    r = login(client, analyst, TEST_PASSWORD)
    assert r.status_code == 200, r.text


def test_2fa_full_lifecycle_recovery_disable_regenerate_reset(
    client, users, viewer_headers, analyst_headers, admin_headers, monkeypatch
):
    viewer = users["viewer"]
    uid = viewer.id
    username = viewer.username
    base = int(time.time() // 30) * 30
    clock = {"t": float(base)}
    monkeypatch.setattr(two_factor, "_now", lambda: clock["t"])

    def advance():
        clock["t"] += 30.0

    def challenge():
        r = login(client, username, TEST_PASSWORD)
        assert r.status_code == 200, r.text
        body = r.json()
        assert body.get("two_factor_required") is True, body
        return body["two_factor_token"]

    def step2(token, value):
        return client.post(
            f"{API}/auth/login/2fa", json={"two_factor_token": token, "code": value}
        )

    H = viewer_headers
    r = client.get(f"{API}/auth/2fa/status", headers=H)
    assert r.status_code == 200
    st = r.json()
    assert st["enabled"] is False and st["available"] is True
    assert st["setup_pending"] is False and st["recovery_codes_remaining"] == 0
    assert st["issuer"] == "溯澜 NDR"

    r = client.post(f"{API}/auth/2fa/setup", headers=H)
    assert r.status_code == 200, r.text
    assert "no-store" in r.headers.get("cache-control", "")
    setup1 = r.json()
    secret1 = setup1["secret"]
    uri1 = setup1["otpauth_uri"]
    assert uri1.startswith("otpauth://totp/")
    assert "secret=" + secret1 in uri1
    assert "issuer=" in uri1 and "digits=6" in uri1 and "period=30" in uri1
    assert "algorithm=SHA1" in uri1
    assert setup1["issuer"] == "溯澜 NDR" and setup1["account"] == username
    assert setup1["digits"] == 6 and setup1["period"] == 30 and setup1["algorithm"] == "SHA1"

    row = _db_user(uid)
    assert row.totp_secret and row.totp_secret.startswith("tjenc:v1:")
    assert row.totp_secret != secret1 and secret1 not in row.totp_secret
    assert decrypt_secret(row.totp_secret) == secret1
    assert row.totp_enabled is False
    audits = _audit_rows()
    setup_audits = [a for a in audits if a[0] == "auth.2fa.setup"]
    assert setup_audits and all(secret1 not in a[2] for a in setup_audits)
    st = client.get(f"{API}/auth/2fa/status", headers=H).json()
    assert st["setup_pending"] is True and st["enabled"] is False

    # re-running setup overwrites the pending secret
    r = client.post(f"{API}/auth/2fa/setup", headers=H)
    assert r.status_code == 200, r.text
    secret = r.json()["secret"]
    assert secret != secret1
    assert decrypt_secret(_db_user(uid).totp_secret) == secret

    valid_now = totp_code(secret, at=clock["t"])
    bad_code = "000000" if valid_now != "000000" else "111111"
    r = client.post(f"{API}/auth/2fa/enable", headers=H, json={"code": bad_code})
    assert r.status_code == 400
    assert r.json()["error"]["details"]["reason"] == "invalid_code"
    assert _db_user(uid).totp_enabled is False

    r = client.post(f"{API}/auth/2fa/enable", headers=H, json={"code": valid_now})
    assert r.status_code == 200, r.text
    enabled = r.json()
    assert enabled["enabled"] is True
    codes1 = enabled["recovery_codes"]
    assert len(codes1) == 10 and enabled["recovery_codes_remaining"] == 10
    assert enabled.get("confirmed_at")
    row = _db_user(uid)
    assert row.totp_enabled is True
    assert isinstance(row.totp_recovery_hashes, list) and len(row.totp_recovery_hashes) == 10
    for c in codes1:
        assert c not in row.totp_recovery_hashes
        assert (
            two_factor.hash_recovery_code(two_factor.normalize_recovery_code(c))
            in row.totp_recovery_hashes
        )
    assert row.totp_last_used_step == int(clock["t"] // 30)
    audits = _audit_rows()
    enable_audits = [a for a in audits if a[0] == "auth.2fa.enable"]
    assert enable_audits and all(
        secret not in a[2] and codes1[0] not in a[2] for a in enable_audits
    )

    # password login now returns a challenge without tokens
    tokenA = challenge()
    r = client.post(f"{API}/auth/login", json={"username": username, "password": TEST_PASSWORD})
    assert r.status_code == 200
    body = r.json()
    assert body["two_factor_required"] is True
    assert body["expires_in"] == 300
    assert body["methods"] == ["totp", "recovery_code"]
    assert "access_token" not in body and "refresh_token" not in body
    assert "no-store" in r.headers.get("cache-control", "")

    # the challenge token is not an access token
    for path in (f"{API}/auth/me", f"{API}/assets"):
        rr = client.get(path, headers={"Authorization": f"Bearer {tokenA}"})
        assert rr.status_code == 401, path
    access_hdr = viewer_headers["Authorization"].split(" ", 1)[1]
    rr = step2(access_hdr, "123456")
    assert rr.status_code == 401
    assert rr.json()["error"]["details"]["reason"] == "invalid_two_factor"
    rr = step2(tokenA, bad_code)
    assert rr.status_code == 401
    assert rr.json()["error"]["details"] == {"reason": "invalid_two_factor"}

    # S1: correct TOTP succeeds; the challenge token is single-use
    advance()
    tokenB = challenge()
    codeB = totp_code(secret, at=clock["t"])
    rr = step2(tokenB, codeB)
    assert rr.status_code == 200, rr.text
    tokens_b = rr.json()
    assert tokens_b["access_token"] and tokens_b["refresh_token"]
    assert tokens_b["user"]["username"] == username
    assert _db_user(uid).totp_last_used_step == int(clock["t"] // 30)
    rr = step2(tokenB, codeB)
    assert rr.status_code == 401
    assert rr.json()["error"]["details"]["reason"] == "invalid_two_factor"

    # TOTP step replay is rejected for a fresh challenge; failure keeps the token
    tokenC = challenge()
    rr = step2(tokenC, codeB)
    assert rr.status_code == 401
    advance()
    rr = step2(tokenC, totp_code(secret, at=clock["t"]))
    assert rr.status_code == 200, rr.text

    # recovery codes are single-use
    tokenD = challenge()
    rr = step2(tokenD, codes1[0])
    assert rr.status_code == 200, rr.text
    tokens_d = rr.json()
    row = _db_user(uid)
    assert len(row.totp_recovery_hashes) == 9
    assert (
        two_factor.hash_recovery_code(two_factor.normalize_recovery_code(codes1[0]))
        not in row.totp_recovery_hashes
    )
    tokenE = challenge()
    rr = step2(tokenE, codes1[0])
    assert rr.status_code == 401
    assert rr.json()["error"]["details"]["reason"] == "invalid_two_factor"
    assert len(_db_user(uid).totp_recovery_hashes) == 9

    # disable requires password + a fresh second factor
    Ha = {"Authorization": f"Bearer {tokens_d['access_token']}"}
    rr = client.post(
        f"{API}/auth/2fa/disable",
        headers=Ha,
        json={"password": "WrongPassword!1", "code": "123456"},
    )
    assert rr.status_code == 400
    assert rr.json()["error"]["details"]["reason"] == "invalid_credentials"
    rr = client.post(
        f"{API}/auth/2fa/disable", headers=Ha, json={"password": TEST_PASSWORD, "code": codeB}
    )
    assert rr.status_code == 400
    assert rr.json()["error"]["details"]["reason"] == "invalid_code"
    advance()
    rr = client.post(
        f"{API}/auth/2fa/disable",
        headers=Ha,
        json={"password": TEST_PASSWORD, "code": totp_code(secret, at=clock["t"])},
    )
    assert rr.status_code == 200, rr.text
    assert rr.json() == {"enabled": False, "disabled": True}
    row = _db_user(uid)
    assert row.totp_secret is None and row.totp_enabled is False
    assert row.totp_confirmed_at is None and row.totp_recovery_hashes is None
    assert row.totp_last_used_step is None
    r = login(client, username, TEST_PASSWORD)
    assert r.status_code == 200 and "access_token" in r.json()

    # re-enable, regenerate recovery codes, old codes become invalid
    r = client.post(f"{API}/auth/2fa/setup", headers=H)
    assert r.status_code == 200, r.text
    secret2 = r.json()["secret"]
    r = client.post(
        f"{API}/auth/2fa/enable",
        headers=H,
        json={"code": totp_code(secret2, at=clock["t"])},
    )
    assert r.status_code == 200, r.text
    codes_old = r.json()["recovery_codes"]
    advance()
    rr = client.post(
        f"{API}/auth/2fa/recovery-codes/regenerate",
        headers=H,
        json={"password": TEST_PASSWORD, "code": totp_code(secret2, at=clock["t"])},
    )
    assert rr.status_code == 200, rr.text
    regen = rr.json()
    codes_new = regen["recovery_codes"]
    assert len(codes_new) == 10 and regen["recovery_codes_remaining"] == 10
    assert set(codes_new) != set(codes_old)
    row = _db_user(uid)
    assert len(row.totp_recovery_hashes) == 10
    assert (
        two_factor.hash_recovery_code(two_factor.normalize_recovery_code(codes_old[0]))
        not in row.totp_recovery_hashes
    )

    tokenF = challenge()
    rr = step2(tokenF, codes_old[0])
    assert rr.status_code == 401
    advance()
    rr = step2(tokenF, totp_code(secret2, at=clock["t"]))
    assert rr.status_code == 200, rr.text
    tokenG = challenge()
    rr = step2(tokenG, codes_new[0])
    assert rr.status_code == 200, rr.text

    # administrator reset; non-admins are forbidden
    rr = client.post(f"{API}/users/{uid}/2fa/reset", headers=H)
    assert rr.status_code == 403
    rr = client.post(f"{API}/users/{uid}/2fa/reset", headers=analyst_headers)
    assert rr.status_code == 403
    rr = client.post(f"{API}/users/{uid}/2fa/reset", headers=admin_headers)
    assert rr.status_code == 200, rr.text
    assert rr.json() == {
        "ok": True,
        "user_id": uid,
        "username": username,
        "two_factor_enabled": False,
    }
    row = _db_user(uid)
    assert row.totp_secret is None and row.totp_enabled is False
    assert row.totp_recovery_hashes is None and row.totp_last_used_step is None
    r = login(client, username, TEST_PASSWORD)
    assert r.status_code == 200 and "access_token" in r.json()

    audits = _audit_rows()
    actions = {a[0] for a in audits}
    for expected_action in (
        "auth.2fa.setup",
        "auth.2fa.enable",
        "auth.2fa.disable",
        "auth.2fa.regenerate",
        "auth.2fa.login",
        "auth.2fa.challenge",
        "user.reset_2fa",
    ):
        assert expected_action in actions, expected_action
    twofa_text = "\n".join(
        a[2] for a in audits if a[0].startswith("auth.2fa") or a[0] == "user.reset_2fa"
    )
    assert secret1 not in twofa_text and secret2 not in twofa_text
    for c in codes1 + codes_old + codes_new:
        assert c not in twofa_text


def test_two_factor_feature_switch(
    client, users, viewer_headers, admin_headers, monkeypatch
):
    viewer = users["viewer"]
    uid = viewer.id
    username = viewer.username
    base = int(time.time() // 30) * 30
    clock = {"t": float(base)}
    monkeypatch.setattr(two_factor, "_now", lambda: clock["t"])
    r = client.post(f"{API}/auth/2fa/enable", headers=viewer_headers, json={"code": "123456"})
    assert r.status_code == 409
    assert r.json()["error"]["details"]["reason"] == "setup_required"
    r = client.post(f"{API}/auth/2fa/setup", headers=viewer_headers)
    assert r.status_code == 200, r.text
    secret = r.json()["secret"]
    r = client.post(
        f"{API}/auth/2fa/enable",
        headers=viewer_headers,
        json={"code": totp_code(secret, at=clock["t"])},
    )
    assert r.status_code == 200, r.text
    rr = client.post(
        f"{API}/auth/2fa/recovery-codes/regenerate",
        headers=viewer_headers,
        json={"password": "WrongPassword!1", "code": "123456"},
    )
    assert rr.status_code == 400
    assert rr.json()["error"]["details"]["reason"] == "invalid_credentials"
    r = login(client, username, TEST_PASSWORD)
    assert r.status_code == 200 and r.json().get("two_factor_required") is True
    old_token = r.json()["two_factor_token"]

    r = client.put(
        f"{API}/system/settings",
        headers=viewer_headers,
        json={"items": [{"key": "security.two_factor.enabled", "value": False}]},
    )
    assert r.status_code == 403
    r = client.put(
        f"{API}/system/settings",
        headers=admin_headers,
        json={"items": [{"key": "security.two_factor.enabled", "value": False}]},
    )
    assert r.status_code == 200, r.text

    # feature off: login issues tokens directly and management endpoints refuse
    r = login(client, username, TEST_PASSWORD)
    assert r.status_code == 200, r.text
    assert "access_token" in r.json() and r.json().get("two_factor_required") is not True
    st = client.get(f"{API}/auth/2fa/status", headers=viewer_headers).json()
    assert st["available"] is False and st["enabled"] is True
    r = client.post(f"{API}/auth/2fa/setup", headers=viewer_headers)
    assert r.status_code == 409
    assert r.json()["error"]["details"]["reason"] == "two_factor_disabled"
    r = client.post(
        f"{API}/auth/login/2fa", json={"two_factor_token": old_token, "code": "123456"}
    )
    assert r.status_code == 401
    assert r.json()["error"]["details"]["reason"] == "invalid_two_factor"

    # restore the switch and reset the user's 2FA
    r = client.put(
        f"{API}/system/settings",
        headers=admin_headers,
        json={"items": [{"key": "security.two_factor.enabled", "value": True}]},
    )
    assert r.status_code == 200
    r = client.post(f"{API}/users/{uid}/2fa/reset", headers=admin_headers)
    assert r.status_code == 200 and r.json()["two_factor_enabled"] is False
    r = login(client, username, TEST_PASSWORD)
    assert r.status_code == 200 and "access_token" in r.json()


LEGACY_USERS_SQL = """
CREATE TABLE users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username VARCHAR(64) NOT NULL UNIQUE,
    email VARCHAR(255),
    display_name VARCHAR(128),
    password_hash VARCHAR(255) NOT NULL,
    role VARCHAR(16) NOT NULL DEFAULT 'viewer',
    is_active BOOLEAN NOT NULL DEFAULT 1,
    must_change_password BOOLEAN NOT NULL DEFAULT 0,
    failed_login_count INTEGER NOT NULL DEFAULT 0,
    locked_until DATETIME,
    last_login_at DATETIME,
    last_login_ip VARCHAR(64),
    created_at DATETIME,
    updated_at DATETIME
)
"""


def _make_legacy_db(path: Path) -> None:
    conn = sqlite3.connect(str(path))
    try:
        conn.execute(LEGACY_USERS_SQL)
        conn.execute(
            "INSERT INTO users (username, password_hash, role, is_active, "
            "must_change_password, failed_login_count, created_at, updated_at) "
            "VALUES ('legacy-user', 'x', 'analyst', 1, 0, 0, "
            "'2026-01-01 00:00:00', '2026-01-01 00:00:00')"
        )
        conn.commit()
    finally:
        conn.close()


def _clean_env(data_dir: Path, db_path: Path) -> dict:
    env = os.environ.copy()
    for key in list(env):
        if key.startswith("NDR_") or key.startswith("TJ_"):
            env.pop(key, None)
    env.update(
        {
            "NDR_DATA_DIR": str(data_dir),
            "DATABASE_URL": "sqlite:///" + db_path.as_posix(),
            "NDR_ENV": "production",
            "NDR_DEMO_MODE": "false",
            "NDR_SEED_DEMO": "false",
            "NDR_LOG_LEVEL": "CRITICAL",
            "PYTHONUTF8": "1",
            "PYTHONIOENCODING": "utf-8",
        }
    )
    return env


def test_migration_adds_totp_columns_to_legacy_users_table(tmp_path, monkeypatch):
    # 1) in-process startup compatibility helper adds the missing columns
    db_path = tmp_path / "legacy.db"
    _make_legacy_db(db_path)
    legacy_engine = create_engine(
        "sqlite:///" + db_path.as_posix(), connect_args={"check_same_thread": False}
    )
    try:
        before = {c["name"] for c in inspect(legacy_engine).get_columns("users")}
        assert "totp_secret" not in before and "token_version" not in before
        monkeypatch.setattr(db_module, "engine", legacy_engine)
        db_module._ensure_schema_compat()
        after = {c["name"] for c in inspect(legacy_engine).get_columns("users")}
        for col in (
            "token_version",
            "totp_secret",
            "totp_enabled",
            "totp_confirmed_at",
            "totp_recovery_hashes",
            "totp_last_used_step",
        ):
            assert col in after, col
        with Session(legacy_engine) as s:
            user = s.scalar(select(User).where(User.username == "legacy-user"))
            assert user is not None
            assert user.totp_enabled is False
            assert user.totp_secret is None
            assert user.token_version == 0
            user.totp_enabled = True
            s.commit()
        raw = sqlite3.connect(str(db_path))
        try:
            value = raw.execute(
                "SELECT totp_enabled FROM users WHERE username = 'legacy-user'"
            ).fetchone()[0]
            assert value == 1
        finally:
            raw.close()
    finally:
        legacy_engine.dispose()

    # 2) deploy/migrate.py --dry-run lists DDL and leaves the database untouched
    mig_db = tmp_path / "migrate.db"
    _make_legacy_db(mig_db)
    data_dir = tmp_path / "migrate-data"
    data_dir.mkdir()
    env = _clean_env(data_dir, mig_db)
    script = str(REPO_ROOT / "deploy" / "migrate.py")

    def run_migrate(*extra):
        proc = subprocess.run(
            [sys.executable, script, *extra],
            cwd=str(REPO_ROOT),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=180,
        )
        lines = [ln for ln in proc.stdout.splitlines() if ln.strip().startswith("{")]
        payload = json.loads(lines[-1]) if lines else None
        return proc, payload

    proc, plan = run_migrate("--dry-run")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert plan is not None and plan["dry_run"] is True and plan["ok"] is True
    users_ddl = {
        c["column"]: c["ddl"] for c in plan["added_columns"] if c["table"] == "users"
    }
    for col in (
        "token_version",
        "totp_secret",
        "totp_enabled",
        "totp_confirmed_at",
        "totp_recovery_hashes",
        "totp_last_used_step",
    ):
        assert col in users_ddl, col
    assert "DEFAULT 0" in users_ddl["totp_enabled"].upper()
    cols_before = {c["name"] for c in inspect(create_engine("sqlite:///" + mig_db.as_posix())).get_columns("users")}
    assert "totp_secret" not in cols_before

    # 3) real migration is additive, keeps data and is idempotent
    proc, summary = run_migrate()
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert summary is not None and summary["ok"] is True
    assert summary["tables_total"] == 61
    assert summary["added_columns"] and any(
        c["table"] == "users" and c["column"] == "totp_enabled"
        for c in summary["added_columns"]
    )
    raw = sqlite3.connect(str(mig_db))
    try:
        cols = {row[1] for row in raw.execute("PRAGMA table_info(users)").fetchall()}
        for col in (
            "token_version",
            "totp_secret",
            "totp_enabled",
            "totp_confirmed_at",
            "totp_recovery_hashes",
            "totp_last_used_step",
        ):
            assert col in cols, col
        row = raw.execute(
            "SELECT username, totp_enabled, token_version FROM users WHERE username = 'legacy-user'"
        ).fetchone()
        assert row == ("legacy-user", 0, 0)
    finally:
        raw.close()

    proc, second = run_migrate()
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert second is not None and second["ok"] is True
    assert second["added_columns"] == [] and second["added_tables"] == []
    assert second["tables_total"] == 61
