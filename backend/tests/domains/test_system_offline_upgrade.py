"""Tests for the t74 offline full-machine upgrade backend API."""
from __future__ import annotations

import hashlib
import io
import json
import os
import re
import shutil
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from sqlalchemy import select

from app.core.scheduler import scheduler
from app.domains.system import offline_upgrade
from app.models.auth import AuditLog
from app.models.system import ConfirmationToken

API = "/api/v1"
JOB_ID_RE = re.compile(r"^upg-[0-9]{8}-[0-9]{6}-[0-9a-f]{12}$")
SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.zip$")


# ---------------------------------------------------------------------------
# Fixtures / helpers
# ---------------------------------------------------------------------------
def _write_manifest(home: Path, **overrides) -> None:
    home.mkdir(parents=True, exist_ok=True)
    manifest = {
        "product": "Sulan NDR",
        "installed": True,
        "version": "1.0.0",
        "build": "1.0.0.20261215000000.nogit",
        "arch": "x86_64",
        "mode": "native",
        "install_dir": str(home),
        "user": "ndr",
    }
    manifest.update(overrides)
    (home / "install.json").write_text(json.dumps(manifest), encoding="utf-8")


def _create_layout(home: Path, *, helper: bool = True) -> None:
    (home / "deploy").mkdir(parents=True, exist_ok=True)
    if helper:
        (home / "deploy" / "offline_upgrade_helper.py").write_text("# helper\n", encoding="utf-8")
    for name in ("jobs", "queue", "status", "files", "logs"):
        (home / "upgrade" / name).mkdir(parents=True, exist_ok=True)


@pytest.fixture()
def upgrade_home(client, tmp_path, monkeypatch):
    home = tmp_path / "install"
    _write_manifest(home)
    _create_layout(home)
    real_home = Path(os.path.realpath(str(home)))
    monkeypatch.setattr(offline_upgrade, "install_home", lambda: real_home)
    monkeypatch.setattr(offline_upgrade, "_is_linux", lambda: True)
    monkeypatch.setattr(offline_upgrade, "_systemd_path_active", lambda: True)
    monkeypatch.setattr(offline_upgrade, "_normalize_arch", lambda: "x86_64")
    scheduler.unregister(offline_upgrade.OBSERVER_JOB_NAME)
    return home


def _issue(client, headers, action=None, target=None):
    resp = client.post(
        f"{API}/system/confirmations",
        headers=headers,
        json={
            "action": action or offline_upgrade.CONFIRM_ACTION,
            "target": target or offline_upgrade.CONFIRM_TARGET,
        },
    )
    assert resp.status_code == 201, resp.text
    return resp.json()


def _set_zip_flag(raw: bytes, target: str, flag: int) -> bytes:
    data = bytearray(raw)
    pos = 0
    while True:
        pos = data.find(b"PK\x01\x02", pos)
        if pos < 0:
            raise AssertionError(f"central directory entry not found: {target}")
        name_len = int.from_bytes(data[pos + 28 : pos + 30], "little")
        name = bytes(data[pos + 46 : pos + 46 + name_len]).decode("utf-8", "replace")
        if name == target:
            flags = int.from_bytes(data[pos + 8 : pos + 10], "little")
            data[pos + 8 : pos + 10] = (flags | flag).to_bytes(2, "little")
            return bytes(data)
        pos += 4


def _make_zip(
    *,
    version: str = "1.2.0",
    build: str = "1.0.0.20261216100000.nogit",
    arch: str = "x86_64",
    edition: str = "standard",
    include_edition: bool = True,
    product: str = "Sulan NDR",
    package_format="1",
    license_id: str = "MPL-2.0",
    wheelhouse_arches="x86_64",
    top: str = "sulan-ndr-1.2.0",
    omit=(),
    extra_entries=(),
    wheel_name: str | None = "sulan_ndr_demo-1.0-py3-none-any.whl",
    wheelhouse_arch: str = "x86_64",
    version_file: str | None = None,
    flag_entries=(),
) -> bytes:
    release = {
        "product": product,
        "package_format": package_format,
        "license": license_id,
        "version": version,
        "build": build,
        "arch": arch,
    }
    if include_edition:
        release["edition"] = edition
    if wheelhouse_arches is not None:
        release["wheelhouse_arches"] = wheelhouse_arches
    files = {
        "VERSION": (version_file if version_file is not None else version + "\n").encode("utf-8"),
        "RELEASE.json": json.dumps(release).encode("utf-8"),
        "LICENSE": b"MPL-2.0\n",
        "install.sh": b"#!/bin/sh\n",
        "backend/app/main.py": b"# main\n",
        "frontend/dist/index.html": b"<html></html>\n",
    }
    if wheel_name:
        files[f"deploy/wheelhouse/{wheelhouse_arch}/{wheel_name}"] = b"wheel-bytes"
    for rel in omit:
        files.pop(rel, None)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        def add(name: str, data: bytes, mode: int) -> None:
            zi = zipfile.ZipInfo(name)
            zi.create_system = 3
            zi.external_attr = (mode & 0xFFFF) << 16
            zi.compress_type = zipfile.ZIP_DEFLATED
            zf.writestr(zi, data)

        add(top + "/", b"", 0o040755)
        for rel, data in files.items():
            add(top + "/" + rel, data, 0o100644)
        for entry in extra_entries:
            name, data = entry[0], entry[1]
            if len(entry) > 2:
                mode = entry[2]
            else:
                mode = 0o040755 if name.endswith("/") else 0o100644
            add(name, data, mode)
    raw = buf.getvalue()
    for target in flag_entries:
        raw = _set_zip_flag(raw, target, 0x1)
    return raw


def _upload(
    client,
    headers,
    zip_bytes: bytes,
    *,
    filename: str = "sulan-ndr-1.2.0.zip",
    sha: str | None = None,
    sha_file: bytes | None = None,
    sha_file_name: str = "SHA256SUMS",
    token: str | None = None,
    issue: bool = True,
    action: str | None = None,
    target: str | None = None,
):
    h = dict(headers)
    if token is not None:
        h["X-Confirm-Token"] = token
    elif issue:
        h["X-Confirm-Token"] = _issue(client, headers, action, target)["token"]
    form = {}
    if sha is not None:
        form["sha256"] = sha
    files = {"file": (filename, zip_bytes, "application/zip")}
    if sha_file is not None:
        files["sha256_file"] = (sha_file_name, sha_file, "text/plain")
    return client.post(f"{API}/system/upgrade/offline", headers=h, data=form, files=files)


def _submit_ok(client, headers, zip_bytes: bytes, **kwargs):
    sha = kwargs.pop("sha", hashlib.sha256(zip_bytes).hexdigest())
    resp = _upload(client, headers, zip_bytes, sha=sha, **kwargs)
    assert resp.status_code == 202, resp.text
    body = resp.json()
    assert JOB_ID_RE.match(body["job_id"])
    return body


def _assert_error(resp, status: int, code: str):
    assert resp.status_code == status, resp.text
    err = resp.json()["error"]
    assert err["code"] == code, err
    return err


def _write_status(home: Path, job_id: str, **fields) -> None:
    status = {"schema": 1, "job_id": job_id}
    status.update(fields)
    path = home / "upgrade" / "status" / f"{job_id}.json"
    path.write_text(json.dumps(status, ensure_ascii=False), encoding="utf-8")


def _mark_terminal(home: Path, job_id: str, status: str = "succeeded") -> None:
    _write_status(
        home,
        job_id,
        status=status,
        stage="complete" if status == "succeeded" else "failed",
        progress=100,
        message=status,
        updated_at="2026-12-16T00:00:05Z",
        finished_at="2026-12-16T00:00:05Z",
        exit_code=0 if status == "succeeded" else 1,
        log_tail=[],
    )


def _assert_no_staging(home: Path) -> None:
    files = home / "upgrade" / "files"
    assert [p.name for p in files.iterdir()] == []
    assert [p.name for p in (home / "upgrade" / "queue").iterdir()] == []
    assert list((home / "upgrade" / "jobs").glob("*.json")) == []


def _audits(db, action: str):
    db.rollback()
    rows = db.scalars(select(AuditLog).where(AuditLog.action == action).order_by(AuditLog.id)).all()
    return list(rows)


# ---------------------------------------------------------------------------
# Capability status / permissions
# ---------------------------------------------------------------------------
def test_offline_upgrade_capability_reasons(client, viewer_headers, tmp_path, monkeypatch):
    home = tmp_path / "cap-home"
    home.mkdir()
    monkeypatch.setattr(offline_upgrade, "install_home", lambda: home)
    monkeypatch.setattr(offline_upgrade, "_normalize_arch", lambda: "x86_64")
    monkeypatch.setattr(offline_upgrade, "_is_linux", lambda: True)
    monkeypatch.setattr(offline_upgrade, "_systemd_path_active", lambda: True)

    resp = client.get(f"{API}/system/upgrade/offline/status", headers=viewer_headers)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["supported"] is False and body["reason"] == "not_installed"
    assert body["deployment"] == "unknown"

    monkeypatch.setattr(offline_upgrade, "_is_linux", lambda: False)
    body = client.get(f"{API}/system/upgrade/offline/status", headers=viewer_headers).json()
    assert body["supported"] is False and body["reason"] == "not_linux"
    info = client.get(f"{API}/system/info", headers=viewer_headers)
    assert info.status_code == 200, info.text
    assert info.json()["features"]["offline_upgrade"] is False
    monkeypatch.setattr(offline_upgrade, "_is_linux", lambda: True)

    _write_manifest(home, mode="docker")
    body = client.get(f"{API}/system/upgrade/offline/status", headers=viewer_headers).json()
    assert body["supported"] is False and body["reason"] == "helper_not_installed"
    assert body["deployment"] == "docker"
    assert "ndrctl upgrade" in body["guidance"]

    _write_manifest(home, mode="native")
    body = client.get(f"{API}/system/upgrade/offline/status", headers=viewer_headers).json()
    assert body["supported"] is False and body["reason"] == "helper_not_installed"
    assert body["deployment"] == "native"

    _create_layout(home, helper=True)
    monkeypatch.setattr(offline_upgrade, "_systemd_path_active", lambda: False)
    body = client.get(f"{API}/system/upgrade/offline/status", headers=viewer_headers).json()
    assert body["supported"] is False and body["reason"] == "helper_inactive"
    assert "sulan-ndr-offline-upgrade.path" in body["guidance"]

    monkeypatch.setattr(offline_upgrade, "_systemd_path_active", lambda: True)
    resp = client.get(f"{API}/system/upgrade/offline/status", headers=viewer_headers)
    assert resp.status_code == 200
    body = resp.json()
    assert body["supported"] is True and body["reason"] is None and body["guidance"] is None
    assert body["deployment"] == "native"
    assert body["current"]["version"] == "1.0.0"
    assert body["current"]["build"] == "1.0.0.20261215000000.nogit"
    assert body["current"]["arch"] == "x86_64"
    assert body["limits"]["max_zip_bytes"] == offline_upgrade.MAX_ZIP_BYTES
    assert body["limits"]["max_uncompressed_bytes"] == offline_upgrade.MAX_UNCOMPRESSED_BYTES
    assert body["limits"]["max_entries"] == offline_upgrade.MAX_ENTRIES
    assert body["active_job"] is None
    info = client.get(f"{API}/system/info", headers=viewer_headers).json()
    assert info["features"]["offline_upgrade"] is True

    # A wrong-type upgrade directory makes the layout invalid without raising.
    shutil.rmtree(home / "upgrade")
    (home / "upgrade").write_text("not-a-directory", encoding="utf-8")
    body = client.get(f"{API}/system/upgrade/offline/status", headers=viewer_headers).json()
    assert body["supported"] is False and body["reason"] == "layout_invalid"


def test_offline_upgrade_permissions_and_readonly_status(
    client, upgrade_home, viewer_headers, analyst_headers, admin_headers
):
    assert client.get(f"{API}/system/upgrade/offline/status").status_code == 401
    resp = client.get(f"{API}/system/upgrade/offline/status", headers=viewer_headers)
    assert resp.status_code == 200 and resp.json()["supported"] is True

    for headers in (viewer_headers, analyst_headers):
        assert client.get(f"{API}/system/upgrade/offline/jobs", headers=headers).status_code == 403
        assert (
            client.get(f"{API}/system/upgrade/offline/jobs/upg-20261216-000000-000000000000", headers=headers).status_code
            == 403
        )

    zip_bytes = _make_zip()
    digest = hashlib.sha256(zip_bytes).hexdigest()
    for headers in (viewer_headers, analyst_headers):
        resp = _upload(client, headers, zip_bytes, sha=digest, issue=False)
        assert resp.status_code == 403, resp.text
    assert [p.name for p in (upgrade_home / "upgrade" / "files").iterdir()] == []

    resp = client.get(f"{API}/system/upgrade/offline/jobs", headers=admin_headers)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["items"] == [] and body["total"] == 0 and body["page"] == 1
    assert set(body) >= {"items", "total", "page", "page_size", "pages"}
    for job_id in ("upg-20261216-000000-000000000000", "bad-id"):
        resp = client.get(f"{API}/system/upgrade/offline/jobs/{job_id}", headers=admin_headers)
        err = _assert_error(resp, 404, "NOT_FOUND")
        assert err["message"] == "升级作业不存在"


# ---------------------------------------------------------------------------
# Submit / confirm / audit
# ---------------------------------------------------------------------------
def test_offline_upgrade_success_enqueues_job_and_audits(
    client, upgrade_home, admin_headers, viewer_headers, db_session
):
    zip_bytes = _make_zip()
    digest = hashlib.sha256(zip_bytes).hexdigest()
    tok = _issue(client, admin_headers)
    resp = _upload(client, admin_headers, zip_bytes, sha=digest, token=tok["token"])
    assert resp.status_code == 202, resp.text
    body = resp.json()
    job_id = body["job_id"]
    assert JOB_ID_RE.match(job_id)
    assert body["status"] == "queued"
    assert body["package"] == {
        "filename": "sulan-ndr-1.2.0.zip",
        "sha256": digest,
        "version": "1.2.0",
        "build": "1.0.0.20261216100000.nogit",
        "arch": "x86_64",
        "edition": "standard",
    }
    assert body["current"] == {
        "version": "1.0.0",
        "build": "1.0.0.20261215000000.nogit",
        "edition": "standard",
        "arch": "x86_64",
    }

    job_file = upgrade_home / "upgrade" / "jobs" / f"{job_id}.json"
    trigger = upgrade_home / "upgrade" / "queue" / f"{job_id}.trigger"
    staged_zip = upgrade_home / "upgrade" / "files" / job_id / "sulan-ndr-1.2.0.zip"
    assert job_file.is_file() and trigger.is_file() and staged_zip.is_file()
    assert staged_zip.read_bytes() == zip_bytes
    job = json.loads(job_file.read_text(encoding="utf-8"))
    assert job["schema"] == 1 and job["job_id"] == job_id
    assert job["filename"] == "sulan-ndr-1.2.0.zip"
    assert job["zip_sha256"] == digest
    assert job["sha256_source"] == "text"
    assert job["requested_by"] == "t_admin"
    assert job["requested_at"].endswith("Z")
    assert job["target_version"] == "1.2.0"
    assert job["target_build"] == "1.0.0.20261216100000.nogit"
    assert job["target_edition"] == "standard"
    assert job["target_arch"] == "x86_64"
    assert job["current_version"] == "1.0.0"
    assert job["zip_path"] == str(staged_zip)

    audits = _audits(db_session, offline_upgrade.AUDIT_SUBMIT_ACTION)
    assert len(audits) == 1
    row = audits[0]
    assert row.outcome == "success" and row.status_code == 202
    assert row.resource_type == "offline_upgrade_job" and row.resource_id == job_id
    detail = row.detail
    assert detail["job_id"] == job_id
    assert detail["filename"] == "sulan-ndr-1.2.0.zip"
    assert detail["sha256"] == digest
    assert detail["target_version"] == "1.2.0"
    assert detail["target_build"] == "1.0.0.20261216100000.nogit"
    serialized = json.dumps(detail, ensure_ascii=False)
    assert tok["token"] not in serialized and "TestOnly@12345" not in serialized

    # status reports the active queued job, readable by viewer
    status = client.get(f"{API}/system/upgrade/offline/status", headers=viewer_headers).json()
    assert status["active_job"]["job_id"] == job_id
    assert status["active_job"]["status"] == "queued"
    assert status["active_job"]["terminal"] is False

    # queued detail before any helper status file exists
    detail_resp = client.get(f"{API}/system/upgrade/offline/jobs/{job_id}", headers=admin_headers)
    assert detail_resp.status_code == 200, detail_resp.text
    detail = detail_resp.json()
    assert detail["status"] == "queued" and detail["stage"] == "queued"
    assert detail["progress"] == 0 and detail["active"] is True and detail["terminal"] is False
    assert detail["message"] == "等待升级助手处理"
    assert detail["error"] is None and detail["log_tail"] == []
    assert detail["created_at"] == job["requested_at"]
    assert detail["updated_at"] == job["requested_at"]
    assert detail["finished_at"] is None
    assert detail["target"] == {
        "version": "1.2.0",
        "build": "1.0.0.20261216100000.nogit",
        "arch": "x86_64",
        "edition": "standard",
    }
    assert detail["current"] == {"version": "1.0.0", "build": "1.0.0.20261215000000.nogit"}
    for key in (
        "job_id", "status", "stage", "progress", "message", "error", "active", "terminal",
        "created_at", "updated_at", "finished_at", "filename", "zip_sha256", "target",
        "current", "backup_name", "exit_code", "log_tail",
    ):
        assert key in detail, key

    # list summary omits log_tail
    listing = client.get(f"{API}/system/upgrade/offline/jobs", headers=admin_headers).json()
    assert listing["total"] == 1 and listing["pages"] == 1
    assert listing["items"][0]["job_id"] == job_id
    assert "log_tail" not in listing["items"][0]

    # single-use token is rejected before the active-job check
    reused = _upload(client, admin_headers, zip_bytes, sha=digest, token=tok["token"], issue=False)
    err = _assert_error(reused, 428, "CONFIRMATION_REQUIRED")
    assert err["details"]["reason"] == "used"

    # a fresh token gets 409 UPGRADE_IN_PROGRESS; no extra job/staging remains
    conflict = _upload(client, admin_headers, zip_bytes, sha=digest)
    err = _assert_error(conflict, 409, "UPGRADE_IN_PROGRESS")
    assert err["details"]["active_job_id"] == job_id
    assert err["details"]["active_job"]["job_id"] == job_id
    assert [p.name for p in (upgrade_home / "upgrade" / "files").iterdir()] == [job_id]
    assert [p.name for p in (upgrade_home / "upgrade" / "queue").iterdir()] == [f"{job_id}.trigger"]
    audits = _audits(db_session, offline_upgrade.AUDIT_SUBMIT_ACTION)
    assert [a.outcome for a in audits] == ["success", "denied", "denied"]
    assert audits[-1].detail["reason"] == "upgrade_in_progress"


def test_offline_upgrade_confirmation_errors_and_audits(
    client, upgrade_home, admin_headers, db_session
):
    zip_bytes = _make_zip()
    digest = hashlib.sha256(zip_bytes).hexdigest()

    missing = _upload(client, admin_headers, zip_bytes, sha=digest, issue=False)
    err = _assert_error(missing, 428, "CONFIRMATION_REQUIRED")
    assert err["details"]["reason"] == "missing"

    wrong = _issue(client, admin_headers, "host.reboot", "host")
    mismatch = _upload(client, admin_headers, zip_bytes, sha=digest, token=wrong["token"], issue=False)
    err = _assert_error(mismatch, 422, "CONFIRMATION_REQUIRED")
    assert err["details"]["reason"] == "mismatch"

    expired = _issue(client, admin_headers)
    row = db_session.scalar(select(ConfirmationToken).order_by(ConfirmationToken.id.desc()).limit(1))
    assert row is not None
    row.expires_at = datetime.now(timezone.utc) - timedelta(seconds=10)
    db_session.commit()
    exp_resp = _upload(client, admin_headers, zip_bytes, sha=digest, token=expired["token"], issue=False)
    err = _assert_error(exp_resp, 428, "CONFIRMATION_REQUIRED")
    assert err["details"]["reason"] == "expired"

    malformed = _upload(client, admin_headers, zip_bytes, sha=digest, token="short", issue=False)
    err = _assert_error(malformed, 428, "CONFIRMATION_REQUIRED")
    assert err["details"]["reason"] == "invalid"

    audits = _audits(db_session, offline_upgrade.AUDIT_SUBMIT_ACTION)
    assert len(audits) == 4
    for audit, expected_status in zip(audits, (428, 422, 428, 428)):
        assert audit.outcome == "denied" and audit.status_code == expected_status
        assert audit.detail["reason"] == "confirmation_rejected"
        serialized = json.dumps(audit.detail, ensure_ascii=False)
        assert expired["token"] not in serialized and wrong["token"] not in serialized
    _assert_no_staging(upgrade_home)


# ---------------------------------------------------------------------------
# SHA256 inputs and uploads
# ---------------------------------------------------------------------------
def test_offline_upgrade_sha256_inputs(client, upgrade_home, admin_headers, db_session):
    zip_bytes = _make_zip()
    digest = hashlib.sha256(zip_bytes).hexdigest()
    name = "sulan-ndr-1.2.0.zip"

    err = _assert_error(_upload(client, admin_headers, zip_bytes, sha=None), 400, "SHA256_REQUIRED")
    assert err["details"]["fields"] == ["sha256", "sha256_file"]
    _assert_no_staging(upgrade_home)

    err = _assert_error(_upload(client, admin_headers, zip_bytes, sha="not-a-digest"), 422, "SHA256_INVALID")
    assert err["details"]["field"] == "sha256"
    _assert_no_staging(upgrade_home)

    err = _assert_error(_upload(client, admin_headers, zip_bytes, sha_file=b"garbage"), 422, "SHA256_INVALID")
    assert err["details"]["field"] == "sha256_file"
    _assert_no_staging(upgrade_home)

    err = _assert_error(
        _upload(client, admin_headers, zip_bytes, sha_file=f"{digest}  other-file.zip\n".encode()),
        422,
        "SHA256_INVALID",
    )
    assert err["details"]["field"] == "sha256_file"
    _assert_no_staging(upgrade_home)

    err = _assert_error(_upload(client, admin_headers, zip_bytes, sha="0" * 64), 422, "SHA256_MISMATCH")
    assert err["details"]["expected"] == "0" * 64
    assert err["details"]["actual"] == digest
    _assert_no_staging(upgrade_home)

    other = "1" * 64
    err = _assert_error(
        _upload(client, admin_headers, zip_bytes, sha=digest, sha_file=f"{other}  {name}\n".encode()),
        422,
        "SHA256_MISMATCH",
    )
    assert err["details"]["field"] == "sha256_file"
    _assert_no_staging(upgrade_home)

    failed_audits = [a for a in _audits(db_session, offline_upgrade.AUDIT_SUBMIT_ACTION) if a.outcome == "failed"]
    assert len(failed_audits) == 6
    mismatch_audit = [a for a in failed_audits if a.detail.get("reason") == "SHA256_MISMATCH"][0]
    assert mismatch_audit.status_code == 422
    assert JOB_ID_RE.match(mismatch_audit.detail["job_id"])
    assert mismatch_audit.detail["filename"] == name
    assert mismatch_audit.detail["sha256"] == digest
    assert "target_version" in mismatch_audit.detail and "target_build" in mismatch_audit.detail

    # SHA256SUMS text matching the uploaded filename
    sums_text = f"# comment\n{digest}  {name}\n"
    body = _submit_ok(client, admin_headers, zip_bytes, sha=sums_text)
    assert body["package"]["sha256"] == digest
    job1 = body["job_id"]
    job = json.loads((upgrade_home / "upgrade" / "jobs" / f"{job1}.json").read_text(encoding="utf-8"))
    assert job["sha256_source"] == "text"
    _mark_terminal(upgrade_home, job1)

    # sha256_file with binary marker and uppercase digest is normalized
    body = _submit_ok(
        client, admin_headers, zip_bytes, sha_file_name="SHA256SUMS",
        sha=None, sha_file=f"{digest.upper()} *{name}\n".encode(),
    )
    assert body["package"]["sha256"] == digest
    job2 = body["job_id"]
    job = json.loads((upgrade_home / "upgrade" / "jobs" / f"{job2}.json").read_text(encoding="utf-8"))
    assert job["sha256_source"] == "file"


def test_offline_upgrade_sha_limits(client, upgrade_home, admin_headers, monkeypatch):
    zip_bytes = _make_zip()
    digest = hashlib.sha256(zip_bytes).hexdigest()
    monkeypatch.setattr(offline_upgrade, "MAX_SHA_FILE_BYTES", 16)
    err = _assert_error(
        _upload(client, admin_headers, zip_bytes, sha_file=b"x" * 100), 413, "PAYLOAD_TOO_LARGE"
    )
    assert err["details"]["field"] == "sha256_file"
    _assert_no_staging(upgrade_home)
    monkeypatch.setattr(offline_upgrade, "MAX_SHA_FILE_BYTES", 256 * 1024)

    monkeypatch.setattr(offline_upgrade, "MAX_SHA_TEXT_BYTES", 16)
    err = _assert_error(
        _upload(client, admin_headers, zip_bytes, sha=digest), 413, "PAYLOAD_TOO_LARGE"
    )
    assert err["details"]["field"] == "sha256"
    _assert_no_staging(upgrade_home)


# ---------------------------------------------------------------------------
# ZIP / package validation
# ---------------------------------------------------------------------------
def test_offline_upgrade_rejects_invalid_packages(client, upgrade_home, admin_headers):
    top = "sulan-ndr-1.2.0"
    cases = [
        ("missing required", _make_zip(omit=["LICENSE"]), "PACKAGE_INVALID", "missing_required_file"),
        ("bad zip", b"not a zip at all", "PACKAGE_INVALID", "bad_zip"),
        ("product mismatch", _make_zip(product="Other NDR"), "PRODUCT_MISMATCH", None),
        ("arch mismatch", _make_zip(arch="aarch64"), "ARCH_MISMATCH", None),
        ("edition invalid", _make_zip(edition="ultimate"), "EDITION_INVALID", None),
        ("package format", _make_zip(package_format="2"), "PACKAGE_INVALID", "package_format_invalid"),
        ("license invalid", _make_zip(license_id="MIT"), "PACKAGE_INVALID", "license_invalid"),
        ("version mismatch", _make_zip(version_file="1.2.1\n"), "PACKAGE_INVALID", "version_mismatch"),
        ("wheelhouse missing", _make_zip(wheel_name=None), "PACKAGE_INVALID", "wheelhouse_missing"),
        (
            "wheel incompatible",
            _make_zip(wheel_name="demo-1.0-cp311-cp311-win_amd64.whl"),
            "PACKAGE_INVALID",
            "wheelhouse_incompatible",
        ),
        (
            "path traversal",
            _make_zip(extra_entries=[(f"{top}/../evil.txt", b"x")]),
            "PACKAGE_INVALID",
            "path_traversal",
        ),
        ("absolute path", _make_zip(extra_entries=[("/evil.txt", b"x")]), "PACKAGE_INVALID", "absolute_path"),
        (
            "symlink entry",
            _make_zip(extra_entries=[(f"{top}/link", b"target", 0o120777)]),
            "PACKAGE_INVALID",
            "symlink_entry",
        ),
        (
            "encrypted entry",
            _make_zip(flag_entries=[f"{top}/LICENSE"]),
            "PACKAGE_INVALID",
            "encrypted_entry",
        ),
        ("multiple top dirs", _make_zip(extra_entries=[("other/file.txt", b"x")]), "PACKAGE_INVALID", "multiple_top_dirs"),
        (
            "duplicate entry",
            _make_zip(extra_entries=[(f"{top}/LICENSE", b"dup")]),
            "PACKAGE_INVALID",
            "duplicate_entry",
        ),
    ]
    for label, zip_bytes, code, reason in cases:
        digest = hashlib.sha256(zip_bytes).hexdigest()
        resp = _upload(client, admin_headers, zip_bytes, sha=digest)
        err = _assert_error(resp, 422, code)
        if reason is not None:
            assert err["details"]["reason"] == reason, (label, err)
        _assert_no_staging(upgrade_home)

    # numeric package_format 1 is equivalent to "1"; missing edition is accepted"
    body = _submit_ok(
        client, admin_headers, _make_zip(package_format=1, include_edition=False)
    )
    assert body["package"]["edition"] is None
    assert body["status"] == "queued"


def test_offline_upgrade_accepts_release_edition_package(client, upgrade_home, admin_headers):
    # T72: formal release-edition packages (NDR_EDITION=release) must be accepted.
    body = _submit_ok(client, admin_headers, _make_zip(edition="release"))
    assert body["package"]["edition"] == "release"
    assert body["status"] == "queued"


def test_offline_upgrade_entry_and_upload_limits(client, upgrade_home, admin_headers, monkeypatch):
    zip_bytes = _make_zip()
    digest = hashlib.sha256(zip_bytes).hexdigest()

    monkeypatch.setattr(offline_upgrade, "MAX_ENTRIES", 5)
    err = _assert_error(_upload(client, admin_headers, zip_bytes, sha=digest), 413, "PAYLOAD_TOO_LARGE")
    assert err["details"]["max_entries"] == 5
    _assert_no_staging(upgrade_home)
    monkeypatch.setattr(offline_upgrade, "MAX_ENTRIES", 20000)

    monkeypatch.setattr(offline_upgrade, "MAX_UNCOMPRESSED_BYTES", 10)
    err = _assert_error(_upload(client, admin_headers, zip_bytes, sha=digest), 413, "PAYLOAD_TOO_LARGE")
    assert err["details"]["max_uncompressed_bytes"] == 10
    _assert_no_staging(upgrade_home)
    monkeypatch.setattr(offline_upgrade, "MAX_UNCOMPRESSED_BYTES", 1024 * 1024 * 1024)

    monkeypatch.setattr(offline_upgrade, "MAX_ZIP_BYTES", 200)
    err = _assert_error(_upload(client, admin_headers, zip_bytes, sha=digest), 413, "PAYLOAD_TOO_LARGE")
    assert err["details"]["max_zip_bytes"] == 200
    _assert_no_staging(upgrade_home)
    monkeypatch.setattr(offline_upgrade, "MAX_ZIP_BYTES", 512 * 1024 * 1024)

    # Empty upload bytes are rejected as an empty package and cleaned up.
    err = _assert_error(
        _upload(client, admin_headers, b"", sha=hashlib.sha256(b"").hexdigest()),
        422,
        "PACKAGE_INVALID",
    )
    assert err["details"]["reason"] == "empty_zip"
    _assert_no_staging(upgrade_home)


def test_offline_upgrade_version_policy(client, upgrade_home, admin_headers, db_session):
    zip_bytes = _make_zip(version="1.2.0", build="1.0.0.20261216100000.nogit")
    digest = hashlib.sha256(zip_bytes).hexdigest()

    _write_manifest(upgrade_home, version="2.0.0", build="1.0.0.20261217000000.nogit")
    err = _assert_error(_upload(client, admin_headers, zip_bytes, sha=digest), 422, "VERSION_TOO_OLD")
    assert err["details"]["reason"] == "version_downgrade"
    assert err["details"]["current_version"] == "2.0.0"
    assert err["details"]["target_version"] == "1.2.0"
    _assert_no_staging(upgrade_home)

    _write_manifest(upgrade_home, version="1.2.0", build="1.0.0.20261217000000.nogit")
    err = _assert_error(_upload(client, admin_headers, zip_bytes, sha=digest), 422, "VERSION_TOO_OLD")
    assert err["details"]["reason"] == "build_downgrade"
    _assert_no_staging(upgrade_home)
    failed = [a for a in _audits(db_session, offline_upgrade.AUDIT_SUBMIT_ACTION) if a.outcome == "failed"]
    assert len(failed) == 2
    downgrade = [a for a in failed if a.detail.get("reason") == "VERSION_TOO_OLD"][0]
    assert downgrade.detail["sha256"] == digest
    assert downgrade.detail["filename"] == "sulan-ndr-1.2.0.zip"
    assert downgrade.detail["target_version"] == "1.2.0"
    assert downgrade.detail["target_build"] == "1.0.0.20261216100000.nogit"
    assert JOB_ID_RE.match(downgrade.detail["job_id"])

    # same version + same build is allowed
    _write_manifest(upgrade_home, version="1.2.0", build="1.0.0.20261216100000.nogit")
    body = _submit_ok(client, admin_headers, zip_bytes, sha=digest)
    _mark_terminal(upgrade_home, body["job_id"])

    # same version + newer build is allowed
    _write_manifest(upgrade_home, version="1.2.0", build="1.0.0.20261215000000.nogit")
    body = _submit_ok(client, admin_headers, zip_bytes, sha=digest)
    assert body["status"] == "queued"


def test_offline_upgrade_safe_filename(client, upgrade_home, admin_headers, db_session):
    zip_bytes = _make_zip()
    digest = hashlib.sha256(zip_bytes).hexdigest()
    resp = _upload(
        client, admin_headers, zip_bytes, sha=digest, filename="../../evil name.zip"
    )
    assert resp.status_code == 202, resp.text
    body = resp.json()
    job_id = body["job_id"]
    safe_name = body["package"]["filename"]
    assert safe_name == f"upgrade-{job_id[-12:]}.zip"
    assert SAFE_NAME_RE.match(safe_name) and "/" not in safe_name and ".." not in safe_name
    job = json.loads((upgrade_home / "upgrade" / "jobs" / f"{job_id}.json").read_text(encoding="utf-8"))
    assert job["filename"] == safe_name
    staged = upgrade_home / "upgrade" / "files" / job_id / safe_name
    assert staged.is_file() and staged.read_bytes() == zip_bytes
    assert not (upgrade_home / "upgrade" / "files" / job_id / "evil name.zip").exists()
    detail = client.get(f"{API}/system/upgrade/offline/jobs/{job_id}", headers=admin_headers).json()
    assert detail["filename"] == safe_name
    audit = _audits(db_session, offline_upgrade.AUDIT_SUBMIT_ACTION)[0]
    assert audit.detail["filename"] == safe_name


# ---------------------------------------------------------------------------
# Job detail merge / logs / list pagination
# ---------------------------------------------------------------------------
def test_offline_upgrade_job_detail_merges_status_and_redacts_logs(
    client, upgrade_home, admin_headers
):
    zip_bytes = _make_zip()
    body = _submit_ok(client, admin_headers, zip_bytes)
    job_id = body["job_id"]

    _write_status(
        upgrade_home,
        job_id,
        status="upgrading",
        stage="upgrading",
        progress=20,
        message="upgrading",
        updated_at="2026-12-16T00:00:02Z",
        log_tail=["step 1"],
    )
    detail = client.get(f"{API}/system/upgrade/offline/jobs/{job_id}", headers=admin_headers).json()
    assert detail["status"] == "upgrading" and detail["stage"] == "upgrading"
    assert detail["progress"] == 20
    assert detail["active"] is True and detail["terminal"] is False
    assert detail["log_tail"] == ["step 1"]

    lines = [f"L{i:02d} " + ("x" * 80) for i in range(56)] + [
        "Authorization: Bearer topsecret-token-123",
        "password=supersecretpw",
        "https://alice:urlsecret@example.com/x",
        "X-API-Key: apikey-secret-999",
        "line\nwith\r\nbreak",
    ]
    _write_status(
        upgrade_home,
        job_id,
        status="succeeded",
        stage="complete",
        progress=100,
        message="done",
        updated_at="2026-12-16T00:00:05Z",
        finished_at="2026-12-16T00:00:05Z",
        backup_name="backup-20261216",
        exit_code=0,
        log_tail=lines,
    )
    detail = client.get(f"{API}/system/upgrade/offline/jobs/{job_id}", headers=admin_headers).json()
    assert detail["status"] == "succeeded" and detail["stage"] == "complete"
    assert detail["progress"] == 100 and detail["active"] is False and detail["terminal"] is True
    assert detail["backup_name"] == "backup-20261216" and detail["exit_code"] == 0
    assert detail["finished_at"] == "2026-12-16T00:00:05Z"
    assert detail["error"] is None
    tail = detail["log_tail"]
    assert len(tail) == 50
    assert tail[0].startswith("L11 ")
    joined = "\n".join(tail)
    for secret in ("topsecret-token-123", "supersecretpw", "urlsecret", "apikey-secret-999"):
        assert secret not in joined
    assert "[REDACTED]" in joined
    assert all("\n" not in line and "\r" not in line for line in tail)

    # byte cap on an oversized log tail
    _write_status(
        upgrade_home,
        job_id,
        status="succeeded",
        stage="complete",
        progress=100,
        message="done",
        updated_at="2026-12-16T00:00:05Z",
        finished_at="2026-12-16T00:00:05Z",
        log_tail=["Z" * 20000],
    )
    detail = client.get(f"{API}/system/upgrade/offline/jobs/{job_id}", headers=admin_headers).json()
    tail = detail["log_tail"]
    assert len(tail) == 1
    assert len(tail[0].encode("utf-8")) <= offline_upgrade.MAX_LOG_TAIL_BYTES
    assert set(tail[0]) == {"Z"}

    # failed/rolled_back statuses are terminal and error strings are redacted
    _write_status(
        upgrade_home,
        job_id,
        status="rolled_back",
        stage="failed",
        progress=100,
        message="rollback complete",
        error="upgrade failed password=leaksecret",
        updated_at="2026-12-16T00:00:06Z",
        finished_at="2026-12-16T00:00:06Z",
        exit_code=1,
        backup_name="backup-1",
        log_tail=[],
    )
    detail = client.get(f"{API}/system/upgrade/offline/jobs/{job_id}", headers=admin_headers).json()
    assert detail["status"] == "rolled_back" and detail["terminal"] is True and detail["active"] is False
    assert "leaksecret" not in detail["error"] and "[REDACTED]" in detail["error"]
    assert detail["exit_code"] == 1 and detail["backup_name"] == "backup-1"

    # list summary omits log_tail for terminal jobs too
    listing = client.get(f"{API}/system/upgrade/offline/jobs", headers=admin_headers).json()
    assert "log_tail" not in listing["items"][0]


def test_offline_upgrade_jobs_pagination_and_order(client, upgrade_home, admin_headers):
    zip_bytes = _make_zip()
    first = _submit_ok(client, admin_headers, zip_bytes)["job_id"]
    _mark_terminal(upgrade_home, first)
    second = _submit_ok(client, admin_headers, zip_bytes)["job_id"]
    assert first != second

    for job_id, ts in ((first, "2026-12-16T00:00:00Z"), (second, "2026-12-16T00:00:01Z")):
        path = upgrade_home / "upgrade" / "jobs" / f"{job_id}.json"
        job = json.loads(path.read_text(encoding="utf-8"))
        job["requested_at"] = ts
        path.write_text(json.dumps(job, ensure_ascii=False), encoding="utf-8")

    page1 = client.get(
        f"{API}/system/upgrade/offline/jobs?page=1&page_size=1", headers=admin_headers
    ).json()
    assert page1["total"] == 2 and page1["page"] == 1 and page1["page_size"] == 1 and page1["pages"] == 2
    assert len(page1["items"]) == 1 and page1["items"][0]["job_id"] == second
    assert "log_tail" not in page1["items"][0]
    page2 = client.get(
        f"{API}/system/upgrade/offline/jobs?page=2&page_size=1", headers=admin_headers
    ).json()
    assert len(page2["items"]) == 1 and page2["items"][0]["job_id"] == first
    assert page2["items"][0]["status"] == "succeeded" and page2["items"][0]["terminal"] is True


# ---------------------------------------------------------------------------
# Observer / audit exactly-once
# ---------------------------------------------------------------------------
def test_offline_upgrade_observer_writes_terminal_audits_exactly_once(
    client, upgrade_home, admin_headers, db_session
):
    zip_bytes = _make_zip()
    digest = hashlib.sha256(zip_bytes).hexdigest()
    job_a = _submit_ok(client, admin_headers, zip_bytes)["job_id"]
    assert offline_upgrade.observer_tick() == 0
    assert _audits(db_session, offline_upgrade.AUDIT_COMPLETED_ACTION) == []
    assert _audits(db_session, offline_upgrade.AUDIT_FAILED_ACTION) == []

    _write_status(
        upgrade_home,
        job_a,
        status="succeeded",
        stage="complete",
        progress=100,
        message="done",
        updated_at="2026-12-16T00:00:05Z",
        finished_at="2026-12-16T00:00:05Z",
        backup_name="backup-a",
        exit_code=0,
        log_tail=["ok"],
    )
    assert offline_upgrade.observe_once() == 1
    assert offline_upgrade.observe_once() == 0
    assert offline_upgrade.observer_tick() == 0
    marker = upgrade_home / "upgrade" / "jobs" / f".audited-{job_a}"
    assert marker.is_file()
    marker_payload = json.loads(marker.read_text(encoding="utf-8"))
    assert marker_payload["job_id"] == job_a and marker_payload["status"] == "succeeded"
    completed = _audits(db_session, offline_upgrade.AUDIT_COMPLETED_ACTION)
    assert len(completed) == 1
    row = completed[0]
    assert row.actor_type == "system" and row.user_id is None
    assert row.resource_type == "offline_upgrade_job" and row.resource_id == job_a
    assert row.outcome == "success" and row.status_code == 200
    d = row.detail
    assert d["job_id"] == job_a and d["filename"] == "sulan-ndr-1.2.0.zip"
    assert d["sha256"] == digest
    assert d["target_version"] == "1.2.0" and d["target_build"] == "1.0.0.20261216100000.nogit"
    assert d["status"] == "succeeded" and d["outcome"] == "success"
    assert d["current_version"] == "1.0.0" and d["current_build"] == "1.0.0.20261215000000.nogit"
    assert d["backup_name"] == "backup-a" and d["exit_code"] == 0
    assert d["finished_at"] == "2026-12-16T00:00:05Z"

    # failed job (with secret in error) is audited once with redaction
    job_b = _submit_ok(client, admin_headers, zip_bytes)["job_id"]
    _write_status(
        upgrade_home,
        job_b,
        status="failed",
        stage="failed",
        progress=100,
        message="failed",
        error="boom password=leaksecret",
        updated_at="2026-12-16T00:00:06Z",
        finished_at="2026-12-16T00:00:06Z",
        exit_code=7,
        log_tail=["Authorization: Bearer topsecret"],
    )
    assert offline_upgrade.observe_once() == 1
    assert offline_upgrade.observe_once() == 0
    failed = _audits(db_session, offline_upgrade.AUDIT_FAILED_ACTION)
    assert len(failed) == 1
    frow = failed[0]
    assert frow.actor_type == "system" and frow.resource_id == job_b
    assert frow.outcome == "failure" and frow.status_code == 500
    fd = frow.detail
    assert fd["job_id"] == job_b and fd["status"] == "failed" and fd["outcome"] == "failed"
    assert fd["exit_code"] == 7
    assert "leaksecret" not in json.dumps(fd, ensure_ascii=False)
    assert "[REDACTED]" in fd["error"]
    assert json.loads(
        (upgrade_home / "upgrade" / "jobs" / f".audited-{job_b}").read_text(encoding="utf-8")
    )["status"] == "failed"

    # rolled_back also maps to the failed/completed-failure audit action, once
    job_c = _submit_ok(client, admin_headers, zip_bytes)["job_id"]
    _write_status(
        upgrade_home,
        job_c,
        status="rolled_back",
        stage="failed",
        progress=100,
        message="rolled back",
        error=None,
        updated_at="2026-12-16T00:00:07Z",
        finished_at="2026-12-16T00:00:07Z",
        exit_code=1,
        log_tail=[],
    )
    assert offline_upgrade.observe_once() == 1
    assert offline_upgrade.observe_once() == 0
    failed = _audits(db_session, offline_upgrade.AUDIT_FAILED_ACTION)
    assert len(failed) == 2
    assert failed[1].resource_id == job_c and failed[1].detail["status"] == "rolled_back"
    assert failed[1].outcome == "failure"


def test_offline_upgrade_observer_retries_after_audit_failure(
    client, upgrade_home, admin_headers, db_session, monkeypatch
):
    zip_bytes = _make_zip()
    job_id = _submit_ok(client, admin_headers, zip_bytes)["job_id"]
    _write_status(
        upgrade_home,
        job_id,
        status="failed",
        stage="failed",
        progress=100,
        message="failed",
        error="failed",
        updated_at="2026-12-16T00:00:06Z",
        finished_at="2026-12-16T00:00:06Z",
        exit_code=1,
        log_tail=[],
    )
    marker = upgrade_home / "upgrade" / "jobs" / f".audited-{job_id}"
    original = offline_upgrade.write_audit

    def _boom(*args, **kwargs):
        raise RuntimeError("audit store unavailable")

    monkeypatch.setattr(offline_upgrade, "write_audit", _boom)
    assert offline_upgrade.observe_once() == 0
    assert not marker.exists()
    assert _audits(db_session, offline_upgrade.AUDIT_FAILED_ACTION) == []

    monkeypatch.setattr(offline_upgrade, "write_audit", original)
    assert offline_upgrade.observe_once() == 1
    assert marker.is_file()
    assert offline_upgrade.observe_once() == 0
    assert len(_audits(db_session, offline_upgrade.AUDIT_FAILED_ACTION)) == 1


def test_offline_upgrade_observer_registered_with_scheduler(client):
    assert scheduler.has_job(offline_upgrade.OBSERVER_JOB_NAME)
    job = scheduler.get_job(offline_upgrade.OBSERVER_JOB_NAME)
    assert job is not None
    assert job.interval_seconds == offline_upgrade.OBSERVER_INTERVAL_SECONDS
    assert callable(job.func)


def test_offline_upgrade_helper_and_wheel_validators():
    assert offline_upgrade.validate_wheel_name("demo-1.0-py3-none-any.whl", "x86_64")
    assert offline_upgrade.validate_wheel_name("demo-1.0-cp311-cp311-manylinux_2_17_x86_64.whl", "x86_64")
    assert not offline_upgrade.validate_wheel_name("demo-1.0-cp311-cp311-win_amd64.whl", "x86_64")
    assert not offline_upgrade.validate_wheel_name("demo-1.0-cp311-cp311-macosx_11_0_arm64.whl", "aarch64")
    assert offline_upgrade.sanitize_filename("ok-name_1.2.3.zip", "upg-20261216-000000-abcdefabcdef") == "ok-name_1.2.3.zip"
    assert offline_upgrade.sanitize_filename("bad name.zip", "upg-20261216-000000-abcdefabcdef") == "upgrade-abcdefabcdef.zip"
    assert offline_upgrade.sanitize_filename(None, "upg-20261216-000000-abcdefabcdef") == "upgrade-abcdefabcdef.zip"
    assert offline_upgrade.resolve_sha_text("A" * 64, ["x.zip"]) == "a" * 64
    assert offline_upgrade.resolve_sha_text("garbage", ["x.zip"]) is None


__all__ = []
