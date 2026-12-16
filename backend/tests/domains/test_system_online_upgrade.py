"""Tests for the online auto-upgrade backend (Gitee Releases + Ed25519 + queue)."""
from __future__ import annotations

import base64
import hashlib
import io
import ipaddress
import json
import os
import re
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy import select

from app.core import outbound
from app.core.scheduler import scheduler
from app.domains.system import offline_upgrade, online_upgrade
from app.models.auth import AuditLog
from app.models.system import ConfirmationToken

API = "/api/v1"
STATUS_URL = f"{API}/system/upgrade/online/status"
CHECK_URL = f"{API}/system/upgrade/online/check"
UPGRADE_URL = f"{API}/system/upgrade/online/upgrade"
INFO_URL = f"{API}/system/info"
SOURCE = "https://updates.example.com/releases/latest"
FILES = "https://updates.example.com/files/"
JOB_ID_RE = re.compile(r"^upg-[0-9]{8}-[0-9]{6}-[0-9a-f]{12}$")
BUILD = "1.2.0.20261216100000.nogit"
OLD_BUILD = "1.0.0.20261215000000.nogit"


# ---------------------------------------------------------------------------
# Fixtures / helpers
# ---------------------------------------------------------------------------
def _write_manifest(home: Path, **overrides) -> None:
    home.mkdir(parents=True, exist_ok=True)
    manifest = {
        "product": "Sulan NDR",
        "installed": True,
        "version": "1.0.0",
        "build": OLD_BUILD,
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
def online_home(client, tmp_path, monkeypatch):
    home = tmp_path / "install"
    _write_manifest(home)
    _create_layout(home)
    real_home = Path(os.path.realpath(str(home)))
    monkeypatch.setattr(offline_upgrade, "install_home", lambda: real_home)
    monkeypatch.setattr(offline_upgrade, "_is_linux", lambda: True)
    monkeypatch.setattr(offline_upgrade, "_systemd_path_active", lambda: True)
    monkeypatch.setattr(offline_upgrade, "_normalize_arch", lambda: "x86_64")
    scheduler.unregister(offline_upgrade.OBSERVER_JOB_NAME)

    key = Ed25519PrivateKey.generate()
    raw_pub = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    pub_path = tmp_path / "trusted_release_key.pub"
    pub_path.write_text(base64.b64encode(raw_pub).decode("ascii") + "\n", encoding="utf-8")
    monkeypatch.setattr(online_upgrade, "TRUSTED_KEY_PATH", pub_path)
    monkeypatch.setattr(
        outbound,
        "_resolve_host",
        lambda host, port: [ipaddress.ip_address("93.184.216.34")],
    )
    monkeypatch.delenv(online_upgrade.ENV_SOURCE_URL, raising=False)
    online_upgrade.reset_cache()
    yield {
        "home": real_home,
        "path": home,
        "key": key,
        "pub_path": pub_path,
        "raw_pub": raw_pub,
        "fingerprint": hashlib.sha256(raw_pub).hexdigest(),
    }
    online_upgrade.reset_cache()


def _make_zip(
    *,
    version: str = "1.2.0",
    build: str = BUILD,
    arch: str = "x86_64",
    edition: str = "release",
    product: str = "Sulan NDR",
    wheelhouse_arches="x86_64",
    top: str = "sulan-ndr-1.2.0",
) -> bytes:
    release = {
        "product": product,
        "package_format": "1",
        "license": "MPL-2.0",
        "version": version,
        "build": build,
        "arch": arch,
        "edition": edition,
        "wheelhouse_arches": wheelhouse_arches,
    }
    files = {
        "VERSION": (version + "\n").encode("utf-8"),
        "RELEASE.json": json.dumps(release).encode("utf-8"),
        "LICENSE": b"MPL-2.0\n",
        "install.sh": b"#!/bin/sh\n",
        "backend/app/main.py": b"# main\n",
        "frontend/dist/index.html": b"<html></html>\n",
        "deploy/wheelhouse/x86_64/sulan_ndr_demo-1.0-py3-none-any.whl": b"wheel-bytes",
    }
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
    return buf.getvalue()


class _FakeResponse:
    def __init__(self, body: bytes = b"", *, status: int = 200, headers: dict | None = None):
        self._body = bytes(body)
        self._pos = 0
        self.status = status
        self.headers = dict(headers or {})
        self.closed = False

    def read(self, n: int = -1) -> bytes:
        if n is None or n < 0:
            n = len(self._body) - self._pos
        chunk = self._body[self._pos : self._pos + n]
        self._pos += len(chunk)
        return chunk

    def close(self) -> None:
        self.closed = True


class _ReadFailResponse(_FakeResponse):
    def __init__(self, body: bytes = b"", **kwargs):
        super().__init__(body, **kwargs)
        self._reads = 0

    def read(self, n: int = -1) -> bytes:
        self._reads += 1
        if self._reads == 1:
            limit = 16 if (n is None or n < 0) else min(16, n)
            chunk = self._body[:limit]
            self._pos = len(chunk)
            return chunk
        raise OSError("simulated read failure")


def _route(body=b"", *, status: int = 200, headers: dict | None = None, read_fail: bool = False):
    if isinstance(body, (dict, list)):
        raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
    elif isinstance(body, str):
        raw = body.encode("utf-8")
    else:
        raw = bytes(body)

    def factory():
        cls = _ReadFailResponse if read_fail else _FakeResponse
        return cls(raw, status=status, headers=headers)

    return factory


def _redirect(location: str | None, status: int = 302):
    headers = {"Location": location} if location is not None else {}
    return _route(b"", status=status, headers=headers)


def _install_http(monkeypatch, routes: dict):
    calls: list[str] = []

    def fake_open(url: str, timeout: float):
        calls.append(url)
        factory = routes.get(url)
        if factory is None:
            raise online_upgrade._FetchFailure(
                "update_source_unreachable", "更新源返回 HTTP 404", status_code=404
            )
        return factory()

    monkeypatch.setattr(online_upgrade, "_open_once", fake_open)
    return calls


def _bundle(
    key,
    *,
    version: str = "1.2.0",
    build: str = BUILD,
    arch: str = "x86_64",
    product: str = "Sulan NDR",
    zip_version: str | None = None,
    zip_build: str | None = None,
    zip_arch: str | None = None,
    zip_edition: str = "release",
    zip_bytes: bytes | None = None,
    filename: str | None = None,
    manifest_overrides: dict | None = None,
    manifest_raw: bytes | None = None,
    sig_bytes: bytes | None = None,
    sign_key=None,
    include_sig_asset: bool = True,
    include_manifest_asset: bool = True,
    include_zip_asset: bool = True,
    served_zip: bytes | None = None,
    zip_response=None,
    release_patch: dict | None = None,
    extra_assets: list | None = None,
    asset_urls: dict | None = None,
    base: str = FILES,
    source: str = SOURCE,
) -> dict:
    if zip_bytes is None:
        zip_bytes = _make_zip(
            version=zip_version or version,
            build=zip_build or build,
            arch=zip_arch or arch,
            edition=zip_edition,
        )
    name = filename or f"sulan-ndr-{version}-{arch}.zip"
    digest = hashlib.sha256(zip_bytes).hexdigest()
    manifest = {
        "schema": 1,
        "product": product,
        "version": version,
        "build": build,
        "edition": "release",
        "assets": [
            {"name": name, "arch": arch, "sha256": digest, "size": len(zip_bytes)}
        ],
    }
    if manifest_overrides:
        manifest.update(manifest_overrides)
    if manifest_raw is None:
        raw = json.dumps(manifest, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    else:
        raw = manifest_raw
    signer = sign_key or key
    sig = signer.sign(raw) if sig_bytes is None else sig_bytes
    urls = {
        "manifest": base + "update-manifest.json",
        "sig": base + "update-manifest.json.sig",
        "zip": base + name,
    }
    if asset_urls:
        urls.update(asset_urls)
    assets = []
    if include_manifest_asset:
        assets.append(
            {"name": online_upgrade.MANIFEST_ASSET_NAME, "browser_download_url": urls["manifest"]}
        )
    if include_sig_asset:
        assets.append(
            {"name": online_upgrade.SIGNATURE_ASSET_NAME, "browser_download_url": urls["sig"]}
        )
    if include_zip_asset:
        assets.append({"name": name, "browser_download_url": urls["zip"]})
    if extra_assets:
        assets.extend(extra_assets)
    release = {"tag_name": "v" + version, "name": "Sulan NDR " + version, "assets": assets}
    if release_patch:
        release.update(release_patch)
    routes = {source: _route(release)}
    if include_manifest_asset:
        routes[urls["manifest"]] = _route(raw)
    if include_sig_asset:
        routes[urls["sig"]] = _route(sig)
    if include_zip_asset:
        if zip_response is not None:
            routes[urls["zip"]] = zip_response
        elif served_zip is not None:
            routes[urls["zip"]] = _route(served_zip)
        else:
            routes[urls["zip"]] = _route(zip_bytes)
    try:
        manifest_obj = json.loads(raw.decode("utf-8"))
    except Exception:
        manifest_obj = None
    return {
        "routes": routes,
        "zip": zip_bytes,
        "sha256": digest,
        "filename": name,
        "version": version,
        "build": build,
        "arch": arch,
        "manifest": manifest_obj,
        "manifest_raw": raw,
        "signature": sig,
        "source": source,
        "manifest_url": urls["manifest"],
        "sig_url": urls["sig"],
        "zip_url": urls["zip"],
        "release": release,
    }


def _activate(monkeypatch, bundle: dict, extra_routes: dict | None = None):
    routes = dict(bundle["routes"])
    if extra_routes:
        routes.update(extra_routes)
    calls = _install_http(monkeypatch, routes)
    monkeypatch.setenv(online_upgrade.ENV_SOURCE_URL, bundle["source"])
    return calls


def _issue(client, headers, action=None, target=None):
    resp = client.post(
        f"{API}/system/confirmations",
        headers=headers,
        json={
            "action": action or online_upgrade.CONFIRM_ACTION,
            "target": target or online_upgrade.CONFIRM_TARGET,
        },
    )
    assert resp.status_code == 201, resp.text
    return resp.json()


def _check(client, headers):
    return client.post(CHECK_URL, headers=headers)


def _upgrade_request(client, headers, token=None, *, issue: bool = True):
    h = dict(headers)
    if token is None and issue:
        token = _issue(client, headers)["token"]
    if token is not None:
        h["X-Confirm-Token"] = token
    return client.post(UPGRADE_URL, headers=h)


def _status(client, headers):
    return client.get(STATUS_URL, headers=headers)


def _assert_error(resp, status: int, code: str):
    assert resp.status_code == status, resp.text
    err = resp.json()["error"]
    assert err["code"] == code, err
    return err


def _assert_no_staging(home: Path) -> None:
    files = home / "upgrade" / "files"
    assert [p.name for p in files.iterdir()] == []
    assert [p.name for p in (home / "upgrade" / "queue").iterdir()] == []
    assert list((home / "upgrade" / "jobs").glob("*.json")) == []


def _audits(db, action: str):
    db.rollback()
    rows = db.scalars(
        select(AuditLog).where(AuditLog.action == action).order_by(AuditLog.id)
    ).all()
    return list(rows)


# ---------------------------------------------------------------------------
# Status / permissions / feature flag
# ---------------------------------------------------------------------------
def test_online_status_permissions_shape_and_feature(
    client, viewer_headers, admin_headers, online_home
):
    assert client.get(STATUS_URL).status_code == 401
    assert client.post(CHECK_URL).status_code == 401
    assert client.post(UPGRADE_URL).status_code == 401

    resp = _status(client, viewer_headers)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert set(body.keys()) == {
        "available", "reason", "guidance", "current", "source", "signature",
        "update_available", "latest", "last_check", "active_job", "limits", "deployment",
    }
    assert body["available"] is True
    assert body["reason"] is None and body["guidance"] is None
    assert body["current"] == {
        "version": "1.0.0",
        "build": OLD_BUILD,
        "edition": "standard",
        "arch": "x86_64",
    }
    assert body["source"] == {
        "url": online_upgrade.DEFAULT_RELEASE_API_URL,
        "default": True,
        "override": False,
        "repository": "Mr_Zhang1023/sulan-ndr",
        "host": "gitee.com",
    }
    assert body["signature"] == {
        "algorithm": "ed25519",
        "key_configured": True,
        "key_fingerprint": online_home["fingerprint"],
        "status": "unchecked",
        "message": None,
        "checked_at": None,
    }
    assert body["update_available"] is False
    assert body["latest"] is None
    assert body["last_check"] is None
    assert body["active_job"] is None
    assert body["limits"] == {
        "max_zip_bytes": offline_upgrade.MAX_ZIP_BYTES,
        "max_manifest_bytes": online_upgrade.MAX_MANIFEST_BYTES,
        "max_assets": 8,
        "max_redirects": 3,
    }
    assert body["deployment"] == "native"

    info = client.get(INFO_URL, headers=viewer_headers)
    assert info.status_code == 200, info.text
    features = info.json()["features"]
    assert features["online_upgrade"] is True
    assert features["offline_upgrade"] is True

    assert client.post(CHECK_URL, headers=viewer_headers).status_code == 403
    assert client.post(UPGRADE_URL, headers=viewer_headers).status_code == 403
    assert client.post(CHECK_URL, headers=admin_headers).status_code == 200


def test_online_status_unavailable_reasons(
    client, viewer_headers, admin_headers, online_home, tmp_path, monkeypatch, db_session
):
    home = online_home["home"]
    key_path = online_home["pub_path"]
    calls: list[str] = []

    def forbidden_open(url, timeout):
        calls.append(url)
        raise AssertionError("network must not be called")

    monkeypatch.setattr(online_upgrade, "_open_once", forbidden_open)

    # 1) public key missing -> fail closed
    monkeypatch.setattr(online_upgrade, "TRUSTED_KEY_PATH", tmp_path / "missing.pub")
    online_upgrade.reset_cache()
    body = _status(client, viewer_headers).json()
    assert body["available"] is False
    assert body["reason"] == "public_key_unavailable"
    assert body["guidance"]
    assert body["signature"]["status"] == "unavailable"
    assert body["signature"]["key_configured"] is False
    info = client.get(INFO_URL, headers=viewer_headers).json()
    assert info["features"]["online_upgrade"] is False
    assert info["features"]["offline_upgrade"] is True
    data = _check(client, admin_headers).json()
    assert data["ok"] is False
    assert data["reason"] == "public_key_unavailable"
    assert data["update_available"] is False and data["latest"] is None
    assert data["signature"]["status"] == "unavailable"
    err = _assert_error(
        _upgrade_request(client, admin_headers), 409, "OFFLINE_UPGRADE_UNSUPPORTED"
    )
    assert err["details"]["reason"] == "public_key_unavailable"
    assert calls == []
    _assert_no_staging(home)
    last_check = _audits(db_session, online_upgrade.AUDIT_CHECK_ACTION)[-1]
    assert last_check.outcome == "failed" and last_check.status_code == 200
    assert last_check.detail["reason"] == "public_key_unavailable"
    last_submit = _audits(db_session, online_upgrade.AUDIT_SUBMIT_ACTION)[-1]
    assert last_submit.outcome == "denied" and last_submit.status_code == 409
    assert last_submit.detail["reason"] == "public_key_unavailable"

    # 2) helper missing
    monkeypatch.setattr(online_upgrade, "TRUSTED_KEY_PATH", key_path)
    helper = home / "deploy" / "offline_upgrade_helper.py"
    helper.unlink()
    online_upgrade.reset_cache()
    body = _status(client, viewer_headers).json()
    assert body["available"] is False
    assert body["reason"] == "helper_not_installed"
    assert body["signature"]["key_configured"] is True
    data = _check(client, admin_headers).json()
    assert data["ok"] is False and data["reason"] == "helper_not_installed"
    err = _assert_error(
        _upgrade_request(client, admin_headers), 409, "OFFLINE_UPGRADE_UNSUPPORTED"
    )
    assert err["details"]["reason"] == "helper_not_installed"
    assert calls == []
    _assert_no_staging(home)
    helper.write_text("# helper\n", encoding="utf-8")

    # 3) non-HTTPS env source
    monkeypatch.setenv(online_upgrade.ENV_SOURCE_URL, "http://updates.example.com/releases/latest")
    online_upgrade.reset_cache()
    body = _status(client, viewer_headers).json()
    assert body["available"] is False and body["reason"] == "invalid_url"
    resp = _check(client, admin_headers)
    err = _assert_error(resp, 422, "VALIDATION_ERROR")
    assert err["details"]["reason"] == "invalid_url"
    audit = _audits(db_session, online_upgrade.AUDIT_CHECK_ACTION)[-1]
    assert audit.outcome == "failed" and audit.status_code == 422
    assert audit.detail["reason"] == "invalid_url"
    err = _assert_error(
        _upgrade_request(client, admin_headers), 409, "OFFLINE_UPGRADE_UNSUPPORTED"
    )
    assert err["details"]["reason"] == "invalid_url"

    # 4) literal loopback/private/metadata/localhost source
    for url in (
        "https://127.0.0.1/releases/latest",
        "https://169.254.169.254/latest/meta-data/",
        "https://10.0.0.5/releases/latest",
        "https://localhost/releases/latest",
    ):
        monkeypatch.setenv(online_upgrade.ENV_SOURCE_URL, url)
        online_upgrade.reset_cache()
        body = _status(client, viewer_headers).json()
        assert body["available"] is False and body["reason"] == "ssrf_blocked", url
        resp = _check(client, admin_headers)
        err = _assert_error(resp, 422, "VALIDATION_ERROR")
        assert err["details"]["reason"] == "ssrf_blocked", url
    assert calls == []
    _assert_no_staging(home)


# ---------------------------------------------------------------------------
# Update source configuration
# ---------------------------------------------------------------------------
def test_online_default_source_and_override(
    client, viewer_headers, online_home, tmp_path, monkeypatch
):
    assert online_upgrade.DEFAULT_RELEASE_API_URL == (
        "https://gitee.com/api/v5/repos/Mr_Zhang1023/sulan-ndr/releases/latest"
    )
    body = _status(client, viewer_headers).json()
    assert body["source"] == {
        "url": online_upgrade.DEFAULT_RELEASE_API_URL,
        "default": True,
        "override": False,
        "repository": "Mr_Zhang1023/sulan-ndr",
        "host": "gitee.com",
    }
    # whitespace-only override falls back to default
    monkeypatch.setenv(online_upgrade.ENV_SOURCE_URL, "   ")
    online_upgrade.reset_cache()
    body = _status(client, viewer_headers).json()
    assert body["source"]["default"] is True and body["source"]["override"] is False
    assert body["source"]["url"] == online_upgrade.DEFAULT_RELEASE_API_URL

    # https override allowed (mirror/test only)
    monkeypatch.setenv(
        online_upgrade.ENV_SOURCE_URL, "  https://mirror.example.com/api/releases/latest  "
    )
    online_upgrade.reset_cache()
    body = _status(client, viewer_headers).json()
    assert body["source"] == {
        "url": "https://mirror.example.com/api/releases/latest",
        "default": False,
        "override": True,
        "repository": "Mr_Zhang1023/sulan-ndr",
        "host": "mirror.example.com",
    }
    assert body["available"] is True


# ---------------------------------------------------------------------------
# Public key loading / fail closed
# ---------------------------------------------------------------------------
def test_online_public_key_formats(client, viewer_headers, online_home, tmp_path, monkeypatch):
    raw = online_home["raw_pub"]
    fingerprint = online_home["fingerprint"]
    pub_pem = online_home["key"].public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")
    b64 = base64.b64encode(raw).decode("ascii")
    hex_text = raw.hex()
    variants = {
        "base64": b64 + "\n",
        "hex": hex_text + "\n",
        "pem": pub_pem,
        "base64_comments": "# sulan release signing key\n\n" + b64 + "\n",
        "hex_split_lines": hex_text[:32] + "\n" + hex_text[32:] + "\n",
    }
    for index, (label, text) in enumerate(variants.items()):
        path = tmp_path / f"key_{index}.pub"
        path.write_text(text, encoding="utf-8")
        monkeypatch.setattr(online_upgrade, "TRUSTED_KEY_PATH", path)
        online_upgrade.reset_cache()
        body = _status(client, viewer_headers).json()
        assert body["available"] is True, label
        assert body["signature"]["key_configured"] is True, label
        assert body["signature"]["key_fingerprint"] == fingerprint, label
        assert body["signature"]["status"] == "unchecked", label

    bad_variants = {
        "empty": "",
        "garbage": "!!!not-a-key!!!\n",
        "short_base64": base64.b64encode(raw[:31]).decode("ascii") + "\n",
        "too_large": "A" * 9000,
    }
    for index, (label, text) in enumerate(bad_variants.items()):
        path = tmp_path / f"bad_key_{index}.pub"
        path.write_text(text, encoding="utf-8")
        monkeypatch.setattr(online_upgrade, "TRUSTED_KEY_PATH", path)
        online_upgrade.reset_cache()
        body = _status(client, viewer_headers).json()
        assert body["available"] is False, label
        assert body["reason"] == "public_key_unavailable", label
        assert body["signature"]["status"] == "unavailable", label
        assert body["signature"]["key_configured"] is False, label
        assert body["signature"]["key_fingerprint"] is None, label


# ---------------------------------------------------------------------------
# Check flow / cache / audit
# ---------------------------------------------------------------------------
def test_online_check_success_cache_and_audit(
    client, admin_headers, viewer_headers, online_home, tmp_path, monkeypatch, db_session
):
    bundle = _bundle(online_home["key"])
    calls = _activate(monkeypatch, bundle)

    resp = _check(client, admin_headers)
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert set(data.keys()) == {
        "ok", "checked_at", "reason", "message", "current", "source",
        "signature", "update_available", "latest",
    }
    assert data["ok"] is True
    assert data["reason"] is None and data["message"] is None
    assert data["checked_at"].endswith("Z")
    assert data["current"]["version"] == "1.0.0"
    assert data["source"]["url"] == SOURCE
    assert data["source"]["default"] is False and data["source"]["override"] is True
    assert data["signature"]["algorithm"] == "ed25519"
    assert data["signature"]["status"] == "valid"
    assert data["signature"]["key_configured"] is True
    assert data["signature"]["key_fingerprint"] == online_home["fingerprint"]
    assert data["signature"]["checked_at"] == data["checked_at"]
    assert data["update_available"] is True
    latest = data["latest"]
    assert latest["version"] == "1.2.0"
    assert latest["build"] == BUILD
    assert latest["edition"] == "release"
    assert latest["product"] == "Sulan NDR"
    assert latest["tag"] == "v1.2.0"
    assert latest["asset"] == {
        "name": bundle["filename"],
        "arch": "x86_64",
        "sha256": bundle["sha256"],
        "size": len(bundle["zip"]),
    }
    assert latest["assets"] == [latest["asset"]]
    assert "_asset_url" not in json.dumps(data, ensure_ascii=False)
    # check never downloads the ZIP
    assert calls == [SOURCE, bundle["manifest_url"], bundle["sig_url"]]

    audits = _audits(db_session, online_upgrade.AUDIT_CHECK_ACTION)
    assert len(audits) == 1
    row = audits[0]
    assert row.outcome == "success" and row.status_code == 200
    assert row.resource_type == "online_upgrade" and row.resource_id is None
    assert row.detail == {
        "current_version": "1.0.0",
        "current_build": OLD_BUILD,
        "ok": True,
        "reason": None,
        "signature_status": "valid",
        "update_available": True,
        "latest_version": "1.2.0",
        "latest_build": BUILD,
        "source_default": False,
        "source_host": "updates.example.com",
    }

    # GET status uses cached check result without touching the network
    status = _status(client, viewer_headers).json()
    assert status["available"] is True
    assert status["update_available"] is True
    assert status["latest"] == data["latest"]
    assert status["last_check"] == data
    assert status["signature"]["status"] == "valid"
    assert status["signature"]["key_fingerprint"] == online_home["fingerprint"]
    assert status["source"]["host"] == "updates.example.com"
    assert len(calls) == 3

    # source override change invalidates the cache
    monkeypatch.setenv(online_upgrade.ENV_SOURCE_URL, "https://mirror.example.com/releases/latest")
    status2 = _status(client, viewer_headers).json()
    assert status2["source"]["url"] == "https://mirror.example.com/releases/latest"
    assert status2["last_check"] is None
    assert status2["latest"] is None
    assert status2["update_available"] is False
    assert status2["signature"]["status"] == "unchecked"
    assert len(calls) == 3


# ---------------------------------------------------------------------------
# Signature verification
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "case",
    ["tampered_manifest", "tampered_invalid_json", "wrong_key", "missing_sig", "bad_encoding"],
)
def test_online_check_signature_failures(
    client, admin_headers, viewer_headers, online_home, monkeypatch, db_session, case
):
    bundle = _bundle(online_home["key"])
    routes = dict(bundle["routes"])
    expected = "invalid_signature"
    if case == "tampered_manifest":
        tampered = bundle["manifest_raw"].replace(b"1.2.0", b"9.9.9")
        assert tampered != bundle["manifest_raw"]
        routes[bundle["manifest_url"]] = _route(tampered)
    elif case == "tampered_invalid_json":
        routes[bundle["manifest_url"]] = _route(b"{not-json")
    elif case == "wrong_key":
        other = Ed25519PrivateKey.generate()
        routes[bundle["sig_url"]] = _route(other.sign(bundle["manifest_raw"]))
    elif case == "missing_sig":
        release = {
            "tag_name": "v1.2.0",
            "assets": [
                {
                    "name": online_upgrade.MANIFEST_ASSET_NAME,
                    "browser_download_url": bundle["manifest_url"],
                },
                {"name": bundle["filename"], "browser_download_url": bundle["zip_url"]},
            ],
        }
        routes[bundle["source"]] = _route(release)
        routes.pop(bundle["sig_url"], None)
        expected = "signature_missing"
    elif case == "bad_encoding":
        routes[bundle["sig_url"]] = _route(b"!!!not a valid signature!!!")
        expected = "signature_format_invalid"

    calls = _install_http(monkeypatch, routes)
    monkeypatch.setenv(online_upgrade.ENV_SOURCE_URL, SOURCE)
    online_upgrade.reset_cache()

    resp = _check(client, admin_headers)
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["ok"] is False
    assert data["reason"] == expected
    assert data["signature"]["status"] == "invalid"
    assert data["update_available"] is False and data["latest"] is None
    assert bundle["zip_url"] not in calls

    audit = _audits(db_session, online_upgrade.AUDIT_CHECK_ACTION)[-1]
    assert audit.outcome == "failed" and audit.status_code == 200
    assert audit.detail["reason"] == expected
    assert audit.detail["signature_status"] == "invalid"

    status = _status(client, viewer_headers).json()
    assert status["signature"]["status"] == "invalid"
    assert status["signature"]["message"]
    assert status["update_available"] is False and status["latest"] is None

    err = _assert_error(_upgrade_request(client, admin_headers), 422, "SIGNATURE_INVALID")
    assert err["details"]["reason"] == expected
    assert bundle["zip_url"] not in calls
    _assert_no_staging(online_home["home"])
    sub_audit = _audits(db_session, online_upgrade.AUDIT_SUBMIT_ACTION)[-1]
    assert sub_audit.outcome == "failed" and sub_audit.status_code == 422
    assert sub_audit.detail["reason"] == expected


@pytest.mark.parametrize("encoding", ["raw", "raw_lf", "raw_crlf", "base64", "hex", "base64_newline"])
def test_online_signature_encodings_accepted(
    client, admin_headers, online_home, monkeypatch, encoding
):
    bundle = _bundle(online_home["key"])
    sig = online_home["key"].sign(bundle["manifest_raw"])
    if encoding == "raw":
        served = sig
    elif encoding == "raw_lf":
        served = sig + b"\n"
    elif encoding == "raw_crlf":
        served = sig + b"\r\n"
    elif encoding == "base64":
        served = base64.b64encode(sig)
    elif encoding == "hex":
        served = sig.hex().encode("ascii")
    else:
        served = b" " + base64.b64encode(sig) + b"\n"
    routes = dict(bundle["routes"])
    routes[bundle["sig_url"]] = _route(served)
    _install_http(monkeypatch, routes)
    monkeypatch.setenv(online_upgrade.ENV_SOURCE_URL, SOURCE)
    online_upgrade.reset_cache()

    data = _check(client, admin_headers).json()
    assert data["ok"] is True, encoding
    assert data["reason"] is None
    assert data["signature"]["status"] == "valid"
    assert data["update_available"] is True


# ---------------------------------------------------------------------------
# Manifest validation
# ---------------------------------------------------------------------------
MANIFEST_CASES = [
    ("product_other", {"product": "Other NDR"}, None, "manifest_product_mismatch", "PRODUCT_MISMATCH", 422),
    ("edition_standard", {"edition": "standard"}, None, "edition_not_release", "EDITION_INVALID", 422),
    ("schema_2", {"schema": 2}, None, "manifest_invalid", "PACKAGE_INVALID", 422),
    ("schema_bool", {"schema": True}, None, "manifest_invalid", "PACKAGE_INVALID", 422),
    ("version_bad", {"version": "1.2"}, None, "manifest_invalid", "PACKAGE_INVALID", 422),
    ("build_empty", {"build": ""}, None, "manifest_invalid", "PACKAGE_INVALID", 422),
    ("build_count", {"build": "1.2.0\n"}, None, "manifest_invalid", "PACKAGE_INVALID", 422),
    ("assets_empty", {"assets": []}, None, "manifest_assets_invalid", "PACKAGE_INVALID", 422),
    (
        "assets_too_many",
        {"assets": [
            {"name": f"pkg-{i}.zip", "arch": "x86_64", "sha256": "0" * 64, "size": 1}
            for i in range(9)
        ]},
        None,
        "manifest_assets_invalid",
        "PACKAGE_INVALID",
        422,
    ),
    (
        "asset_bad_name",
        {"assets": [{"name": "../evil.zip", "arch": "x86_64", "sha256": "0" * 64, "size": 10}]},
        None,
        "manifest_assets_invalid",
        "PACKAGE_INVALID",
        422,
    ),
    (
        "asset_bad_arch",
        {"assets": [{"name": "pkg.zip", "arch": "riscv64", "sha256": "0" * 64, "size": 10}]},
        None,
        "manifest_assets_invalid",
        "PACKAGE_INVALID",
        422,
    ),
    (
        "asset_upper_sha",
        {"assets": [{"name": "pkg.zip", "arch": "x86_64", "sha256": "A" * 64, "size": 10}]},
        None,
        "manifest_assets_invalid",
        "PACKAGE_INVALID",
        422,
    ),
    (
        "asset_bool_size",
        {"assets": [{"name": "pkg.zip", "arch": "x86_64", "sha256": "0" * 64, "size": True}]},
        None,
        "manifest_assets_invalid",
        "PACKAGE_INVALID",
        422,
    ),
    (
        "asset_too_large",
        {"assets": [{
            "name": "pkg.zip",
            "arch": "x86_64",
            "sha256": "0" * 64,
            "size": offline_upgrade.MAX_ZIP_BYTES + 1,
        }]},
        None,
        "asset_too_large",
        "PAYLOAD_TOO_LARGE",
        413,
    ),
    (
        "asset_duplicate_arch",
        {"assets": [
            {"name": "a.zip", "arch": "x86_64", "sha256": "0" * 64, "size": 10},
            {"name": "b.zip", "arch": "x86_64", "sha256": "0" * 64, "size": 10},
        ]},
        None,
        "manifest_assets_invalid",
        "PACKAGE_INVALID",
        422,
    ),
    (
        "asset_duplicate_name",
        {"assets": [
            {"name": "a.zip", "arch": "x86_64", "sha256": "0" * 64, "size": 10},
            {"name": "a.zip", "arch": "aarch64", "sha256": "0" * 64, "size": 10},
        ]},
        None,
        "manifest_assets_invalid",
        "PACKAGE_INVALID",
        422,
    ),
    ("duplicate_key", None, "duplicate_key", "manifest_invalid", "PACKAGE_INVALID", 422),
    ("nan_size", None, "nan_size", "manifest_invalid", "PACKAGE_INVALID", 422),
]


@pytest.mark.parametrize(
    "case_id,overrides,raw_case,expected_reason,expected_code,expected_status",
    MANIFEST_CASES,
    ids=[item[0] for item in MANIFEST_CASES],
)
def test_online_manifest_validation(
    client, admin_headers, online_home, monkeypatch, db_session,
    case_id, overrides, raw_case, expected_reason, expected_code, expected_status,
):
    bundle = _bundle(online_home["key"])
    if raw_case == "duplicate_key":
        raw = bundle["manifest_raw"].replace(b'"schema":1', b'"schema":1,"schema":1', 1)
        assert raw != bundle["manifest_raw"]
        bundle = _bundle(online_home["key"], manifest_raw=raw)
    elif raw_case == "nan_size":
        needle = ('"size":%d' % len(bundle["zip"])).encode("ascii")
        raw = bundle["manifest_raw"].replace(needle, b'"size":NaN', 1)
        assert raw != bundle["manifest_raw"]
        bundle = _bundle(online_home["key"], manifest_raw=raw)
    else:
        bundle = _bundle(online_home["key"], manifest_overrides=overrides)
    calls = _activate(monkeypatch, bundle)
    online_upgrade.reset_cache()

    resp = _check(client, admin_headers)
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["ok"] is False, case_id
    assert data["reason"] == expected_reason, case_id
    assert data["signature"]["status"] == "valid", case_id
    assert data["update_available"] is False and data["latest"] is None, case_id
    assert bundle["zip_url"] not in calls, case_id
    audit = _audits(db_session, online_upgrade.AUDIT_CHECK_ACTION)[-1]
    assert audit.outcome == "failed" and audit.detail["reason"] == expected_reason, case_id

    err = _assert_error(_upgrade_request(client, admin_headers), expected_status, expected_code)
    assert err["details"]["reason"] == expected_reason, case_id
    assert bundle["zip_url"] not in calls, case_id
    _assert_no_staging(online_home["home"])
    sub = _audits(db_session, online_upgrade.AUDIT_SUBMIT_ACTION)[-1]
    assert sub.outcome == "failed" and sub.status_code == expected_status, case_id
    assert sub.detail["reason"] == expected_reason, case_id


# ---------------------------------------------------------------------------
# Version policy / downgrade prevention
# ---------------------------------------------------------------------------
def test_online_version_policy(
    client, admin_headers, online_home, monkeypatch, db_session
):
    key = online_home["key"]
    home = online_home["home"]

    # same version, newer build -> update available
    same_ver_new_build = _bundle(key, version="1.0.0", build="1.0.0.20261216000000.nogit")
    calls = _activate(monkeypatch, same_ver_new_build)
    online_upgrade.reset_cache()
    data = _check(client, admin_headers).json()
    assert data["ok"] is True and data["update_available"] is True
    assert data["latest"]["version"] == "1.0.0"
    assert data["latest"]["build"] == "1.0.0.20261216000000.nogit"
    assert same_ver_new_build["zip_url"] not in calls

    # downgrade version
    downgrade = _bundle(key, version="0.9.0", build="0.9.0.20261216000000.nogit")
    calls = _activate(monkeypatch, downgrade)
    online_upgrade.reset_cache()
    data = _check(client, admin_headers).json()
    assert data["ok"] is True and data["update_available"] is False
    assert data["latest"]["version"] == "0.9.0"
    err = _assert_error(_upgrade_request(client, admin_headers), 422, "VERSION_TOO_OLD")
    assert err["details"]["reason"] == "version_downgrade"
    assert err["details"]["current_version"] == "1.0.0"
    assert err["details"]["target_version"] == "0.9.0"
    assert downgrade["zip_url"] not in calls
    _assert_no_staging(home)

    # same version, older build
    old_build = _bundle(key, version="1.0.0", build="1.0.0.20261214000000.nogit")
    calls = _activate(monkeypatch, old_build)
    online_upgrade.reset_cache()
    data = _check(client, admin_headers).json()
    assert data["ok"] is True and data["update_available"] is False
    err = _assert_error(_upgrade_request(client, admin_headers), 422, "VERSION_TOO_OLD")
    assert err["details"]["reason"] == "build_downgrade"
    assert old_build["zip_url"] not in calls
    _assert_no_staging(home)

    # same version + same build -> already latest
    same = _bundle(key, version="1.0.0", build=OLD_BUILD)
    calls = _activate(monkeypatch, same)
    online_upgrade.reset_cache()
    data = _check(client, admin_headers).json()
    assert data["ok"] is True and data["update_available"] is False
    err = _assert_error(_upgrade_request(client, admin_headers), 409, "CONFLICT")
    assert err["details"]["reason"] == "already_latest"
    assert same["zip_url"] not in calls
    _assert_no_staging(home)

    audits = _audits(db_session, online_upgrade.AUDIT_SUBMIT_ACTION)
    assert [a.outcome for a in audits] == ["failed", "failed", "failed"]
    assert [a.status_code for a in audits] == [422, 422, 409]
    assert [a.detail["reason"] for a in audits] == [
        "version_downgrade", "build_downgrade", "already_latest"
    ]


# ---------------------------------------------------------------------------
# Architecture selection / mismatch
# ---------------------------------------------------------------------------
def test_online_arch_selection_and_mismatch(
    client, admin_headers, online_home, monkeypatch, db_session
):
    key = online_home["key"]
    home = online_home["home"]

    # exact machine arch preferred over "all" even when "all" is listed first
    zip_x = _make_zip(arch="x86_64")
    zip_all = _make_zip(arch="all")
    assets = [
        {
            "name": "sulan-ndr-1.2.0-all.zip",
            "arch": "all",
            "sha256": hashlib.sha256(zip_all).hexdigest(),
            "size": len(zip_all),
        },
        {
            "name": "sulan-ndr-1.2.0-x86_64.zip",
            "arch": "x86_64",
            "sha256": hashlib.sha256(zip_x).hexdigest(),
            "size": len(zip_x),
        },
    ]
    b = _bundle(
        key,
        zip_bytes=zip_x,
        filename="sulan-ndr-1.2.0-x86_64.zip",
        manifest_overrides={"assets": assets},
    )
    _activate(monkeypatch, b)
    online_upgrade.reset_cache()
    data = _check(client, admin_headers).json()
    assert data["ok"] is True
    assert data["latest"]["asset"]["arch"] == "x86_64"
    assert data["latest"]["asset"]["name"] == "sulan-ndr-1.2.0-x86_64.zip"

    # fallback to "all" when no exact arch asset exists
    b_all = _bundle(key, arch="all", zip_bytes=zip_all, zip_arch="all")
    _activate(monkeypatch, b_all)
    online_upgrade.reset_cache()
    data = _check(client, admin_headers).json()
    assert data["ok"] is True
    assert data["latest"]["asset"]["arch"] == "all"
    assert data["latest"]["asset"]["name"] == "sulan-ndr-1.2.0-all.zip"

    # no asset matches the current machine arch
    zip_arm = _make_zip(arch="aarch64")
    b_arm = _bundle(
        key,
        arch="aarch64",
        zip_bytes=zip_arm,
        zip_arch="aarch64",
    )
    calls = _activate(monkeypatch, b_arm)
    online_upgrade.reset_cache()
    data = _check(client, admin_headers).json()
    assert data["ok"] is False and data["reason"] == "arch_mismatch"
    assert data["signature"]["status"] == "valid"
    err = _assert_error(_upgrade_request(client, admin_headers), 422, "ARCH_MISMATCH")
    assert err["details"]["reason"] == "arch_mismatch"
    assert err["details"]["available_arches"] == ["aarch64"]
    assert b_arm["zip_url"] not in calls
    _assert_no_staging(home)

    # unsupported machine architecture
    b_ok = _bundle(key)
    calls = _activate(monkeypatch, b_ok)
    monkeypatch.setattr(offline_upgrade, "_normalize_arch", lambda: "riscv64")
    online_upgrade.reset_cache()
    data = _check(client, admin_headers).json()
    assert data["ok"] is False and data["reason"] == "arch_unsupported"
    err = _assert_error(_upgrade_request(client, admin_headers), 422, "ARCH_MISMATCH")
    assert err["details"]["reason"] == "arch_unsupported"
    assert err["details"]["current_arch"] == "riscv64"
    assert b_ok["zip_url"] not in calls
    _assert_no_staging(home)
    monkeypatch.setattr(offline_upgrade, "_normalize_arch", lambda: "x86_64")

    # ZIP arch differs from manifest/current machine (validate_zip_package rejects)
    b_zip_arm = _bundle(key, arch="x86_64", zip_arch="aarch64")
    calls = _activate(monkeypatch, b_zip_arm)
    online_upgrade.reset_cache()
    data = _check(client, admin_headers).json()
    assert data["ok"] is True and data["update_available"] is True
    err = _assert_error(_upgrade_request(client, admin_headers), 422, "ARCH_MISMATCH")
    assert err["details"]["package_arch"] == "aarch64"
    assert err["details"]["machine"] == "x86_64"
    assert b_zip_arm["zip_url"] in calls
    _assert_no_staging(home)
    audit = _audits(db_session, online_upgrade.AUDIT_SUBMIT_ACTION)[-1]
    assert audit.outcome == "failed" and audit.status_code == 422
    assert audit.detail["reason"] == "arch_mismatch"


# ---------------------------------------------------------------------------
# Success enqueue / queue reuse / audit
# ---------------------------------------------------------------------------
def test_online_success_enqueues_job_and_audits(
    client, admin_headers, viewer_headers, online_home, monkeypatch, db_session
):
    home = online_home["home"]
    bundle = _bundle(online_home["key"])
    calls = _activate(monkeypatch, bundle)
    token = _issue(client, admin_headers)["token"]

    resp = _upgrade_request(client, admin_headers, token=token)
    assert resp.status_code == 202, resp.text
    body = resp.json()
    job_id = body["job_id"]
    assert JOB_ID_RE.match(job_id)
    assert body["status"] == "queued"
    assert body["origin"] == "online"
    assert body["package"] == {
        "filename": bundle["filename"],
        "sha256": bundle["sha256"],
        "version": "1.2.0",
        "build": BUILD,
        "arch": "x86_64",
        "edition": "release",
    }
    assert body["current"] == {
        "version": "1.0.0",
        "build": OLD_BUILD,
        "edition": "standard",
        "arch": "x86_64",
    }
    assert calls.count(bundle["zip_url"]) == 1

    job_file = home / "upgrade" / "jobs" / f"{job_id}.json"
    trigger = home / "upgrade" / "queue" / f"{job_id}.trigger"
    staged = home / "upgrade" / "files" / job_id / bundle["filename"]
    assert job_file.is_file() and trigger.is_file() and staged.is_file()
    assert staged.read_bytes() == bundle["zip"]
    assert [p.name for p in (home / "upgrade" / "files" / job_id).iterdir()] == [bundle["filename"]]
    job = json.loads(job_file.read_text(encoding="utf-8"))
    assert job["schema"] == 1 and job["job_id"] == job_id and job["origin"] == "online"
    assert job["filename"] == bundle["filename"]
    assert job["zip_sha256"] == bundle["sha256"]
    assert job["sha256_source"] is None
    assert job["requested_by"] == "t_admin"
    assert job["requested_at"].endswith("Z")
    assert job["zip_path"] == str(staged)
    assert job["current_version"] == "1.0.0" and job["current_build"] == OLD_BUILD
    assert job["target_version"] == "1.2.0" and job["target_build"] == BUILD
    assert job["target_edition"] == "release" and job["target_arch"] == "x86_64"

    audits = _audits(db_session, online_upgrade.AUDIT_SUBMIT_ACTION)
    assert len(audits) == 1
    row = audits[0]
    assert row.outcome == "success" and row.status_code == 202
    assert row.resource_type == "offline_upgrade_job" and row.resource_id == job_id
    assert row.detail == {
        "job_id": job_id,
        "filename": bundle["filename"],
        "sha256": bundle["sha256"],
        "target_version": "1.2.0",
        "target_build": BUILD,
        "origin": "online",
        "source_host": "updates.example.com",
    }
    serialized = json.dumps(row.detail, ensure_ascii=False) + json.dumps(body, ensure_ascii=False)
    assert token not in serialized

    # online status reports the active job
    status = _status(client, viewer_headers).json()
    assert status["available"] is True
    assert status["active_job"]["job_id"] == job_id
    assert status["active_job"]["status"] == "queued"
    assert status["active_job"]["terminal"] is False

    # reused offline job detail endpoint
    detail_resp = client.get(
        f"{API}/system/upgrade/offline/jobs/{job_id}", headers=admin_headers
    )
    assert detail_resp.status_code == 200, detail_resp.text
    detail = detail_resp.json()
    assert detail["job_id"] == job_id
    assert detail["status"] == "queued" and detail["stage"] == "queued"
    assert detail["progress"] == 0 and detail["active"] is True and detail["terminal"] is False
    assert detail["message"] == "等待升级助手处理"
    assert detail["error"] is None and detail["log_tail"] == []
    assert detail["filename"] == bundle["filename"]
    assert detail["zip_sha256"] == bundle["sha256"]
    assert detail["target"] == {
        "version": "1.2.0",
        "build": BUILD,
        "arch": "x86_64",
        "edition": "release",
    }
    assert detail["current"] == {"version": "1.0.0", "build": OLD_BUILD}
    assert detail["created_at"] == job["requested_at"]
    assert detail["finished_at"] is None
    assert client.get(
        f"{API}/system/upgrade/offline/jobs/{job_id}", headers=viewer_headers
    ).status_code == 403


# ---------------------------------------------------------------------------
# Confirmation token errors / single use
# ---------------------------------------------------------------------------
def test_online_confirmation_errors(
    client, admin_headers, online_home, tmp_path, monkeypatch, db_session
):
    home = online_home["home"]
    bundle = _bundle(online_home["key"])
    calls = _activate(monkeypatch, bundle)

    missing = _upgrade_request(client, admin_headers, issue=False)
    err = _assert_error(missing, 428, "CONFIRMATION_REQUIRED")
    assert err["details"]["reason"] == "missing"

    malformed = _upgrade_request(client, admin_headers, token="short", issue=False)
    err = _assert_error(malformed, 428, "CONFIRMATION_REQUIRED")
    assert err["details"]["reason"] == "invalid"

    wrong = _issue(client, admin_headers, "host.reboot", "host")
    mismatch = _upgrade_request(client, admin_headers, token=wrong["token"], issue=False)
    err = _assert_error(mismatch, 422, "CONFIRMATION_REQUIRED")
    assert err["details"]["reason"] == "mismatch"

    expired = _issue(client, admin_headers)
    row = db_session.scalar(
        select(ConfirmationToken).order_by(ConfirmationToken.id.desc()).limit(1)
    )
    assert row is not None
    row.expires_at = datetime.now(timezone.utc) - timedelta(seconds=10)
    db_session.commit()
    exp_resp = _upgrade_request(client, admin_headers, token=expired["token"], issue=False)
    err = _assert_error(exp_resp, 428, "CONFIRMATION_REQUIRED")
    assert err["details"]["reason"] == "expired"

    # single-use token is consumed even when the submit later fails
    monkeypatch.setattr(online_upgrade, "TRUSTED_KEY_PATH", tmp_path / "missing.pub")
    online_upgrade.reset_cache()
    token = _issue(client, admin_headers)["token"]
    failed = _upgrade_request(client, admin_headers, token=token, issue=False)
    err = _assert_error(failed, 409, "OFFLINE_UPGRADE_UNSUPPORTED")
    assert err["details"]["reason"] == "public_key_unavailable"
    reused = _upgrade_request(client, admin_headers, token=token, issue=False)
    err = _assert_error(reused, 428, "CONFIRMATION_REQUIRED")
    assert err["details"]["reason"] == "used"

    assert calls == []
    _assert_no_staging(home)
    audits = _audits(db_session, online_upgrade.AUDIT_SUBMIT_ACTION)
    assert [a.outcome for a in audits] == ["denied"] * 6
    assert [a.status_code for a in audits] == [428, 428, 422, 428, 409, 428]
    for index, audit in enumerate(audits):
        expected_reason = "public_key_unavailable" if index == 4 else "confirmation_rejected"
        assert audit.detail["reason"] == expected_reason
        serialized = json.dumps(audit.detail, ensure_ascii=False)
        assert token not in serialized
        assert wrong["token"] not in serialized
        assert expired["token"] not in serialized


# ---------------------------------------------------------------------------
# Download checksum / size / cleanup
# ---------------------------------------------------------------------------
def test_online_checksum_and_size_failures_cleanup(
    client, admin_headers, online_home, monkeypatch, db_session
):
    home = online_home["home"]
    bundle = _bundle(online_home["key"])
    zip_bytes = bundle["zip"]

    # SHA256 mismatch with same byte length
    mutated = bytearray(zip_bytes)
    mutated[len(mutated) // 2] ^= 0xFF
    mutated = bytes(mutated)
    routes = dict(bundle["routes"])
    routes[bundle["zip_url"]] = _route(mutated)
    _install_http(monkeypatch, routes)
    monkeypatch.setenv(online_upgrade.ENV_SOURCE_URL, SOURCE)
    err = _assert_error(_upgrade_request(client, admin_headers), 422, "CHECKSUM_MISMATCH")
    assert err["details"]["reason"] == "sha256_mismatch"
    assert err["details"]["expected"] == bundle["sha256"]
    assert err["details"]["actual"] == hashlib.sha256(mutated).hexdigest()
    _assert_no_staging(home)

    # Content-Length declares a larger ZIP than the manifest
    routes = dict(bundle["routes"])
    routes[bundle["zip_url"]] = _route(
        zip_bytes, headers={"Content-Length": str(len(zip_bytes) + 50)}
    )
    _install_http(monkeypatch, routes)
    err = _assert_error(_upgrade_request(client, admin_headers), 422, "CHECKSUM_MISMATCH")
    assert err["details"]["reason"] == "size_mismatch"
    assert err["details"]["expected_size"] == len(zip_bytes)
    assert err["details"]["declared_size"] == len(zip_bytes) + 50
    _assert_no_staging(home)

    # Truncated body (shorter than manifest size)
    routes = dict(bundle["routes"])
    routes[bundle["zip_url"]] = _route(zip_bytes[:-5])
    _install_http(monkeypatch, routes)
    err = _assert_error(_upgrade_request(client, admin_headers), 422, "CHECKSUM_MISMATCH")
    assert err["details"]["reason"] == "size_mismatch"
    assert err["details"]["expected_size"] == len(zip_bytes)
    assert err["details"]["actual_size"] == len(zip_bytes) - 5
    _assert_no_staging(home)

    # Oversized stream (longer than manifest size)
    routes = dict(bundle["routes"])
    routes[bundle["zip_url"]] = _route(zip_bytes + b"x" * 10)
    _install_http(monkeypatch, routes)
    err = _assert_error(_upgrade_request(client, admin_headers), 422, "CHECKSUM_MISMATCH")
    assert err["details"]["reason"] == "size_mismatch"
    assert err["details"]["expected_size"] == len(zip_bytes)
    assert err["details"]["actual_size"] == len(zip_bytes) + 10
    _assert_no_staging(home)

    # Read failure in the middle of the stream
    routes = dict(bundle["routes"])
    routes[bundle["zip_url"]] = lambda: _ReadFailResponse(zip_bytes)
    _install_http(monkeypatch, routes)
    err = _assert_error(_upgrade_request(client, admin_headers), 503, "SERVICE_UNAVAILABLE")
    assert err["details"]["reason"] == "update_source_unreachable"
    _assert_no_staging(home)

    audits = _audits(db_session, online_upgrade.AUDIT_SUBMIT_ACTION)
    assert [a.outcome for a in audits] == ["failed"] * 5
    assert [a.status_code for a in audits] == [422, 422, 422, 422, 503]
    assert [a.detail["reason"] for a in audits] == [
        "sha256_mismatch",
        "size_mismatch",
        "size_mismatch",
        "size_mismatch",
        "update_source_unreachable",
    ]


# ---------------------------------------------------------------------------
# Downloaded ZIP checks (manifest vs package)
# ---------------------------------------------------------------------------
def test_online_package_verification_failures(
    client, admin_headers, online_home, monkeypatch, db_session
):
    key = online_home["key"]
    home = online_home["home"]

    # manifest version/build differs from RELEASE.json inside the ZIP
    b = _bundle(
        key,
        version="1.2.0",
        build=BUILD,
        zip_version="1.2.0",
        zip_build="1.2.0.20261216000000.nogit",
    )
    calls = _activate(monkeypatch, b)
    online_upgrade.reset_cache()
    check = _check(client, admin_headers).json()
    assert check["ok"] is True and check["update_available"] is True
    err = _assert_error(_upgrade_request(client, admin_headers), 422, "PACKAGE_INVALID")
    assert err["details"]["reason"] == "manifest_mismatch"
    assert err["details"]["manifest_version"] == "1.2.0"
    assert err["details"]["manifest_build"] == BUILD
    assert err["details"]["package_version"] == "1.2.0"
    assert err["details"]["package_build"] == "1.2.0.20261216000000.nogit"
    assert b["zip_url"] in calls
    _assert_no_staging(home)

    # ZIP edition=standard while manifest/online requires release
    b = _bundle(key, zip_edition="standard")
    _activate(monkeypatch, b)
    online_upgrade.reset_cache()
    check = _check(client, admin_headers).json()
    assert check["ok"] is True and check["update_available"] is True
    err = _assert_error(_upgrade_request(client, admin_headers), 422, "EDITION_INVALID")
    assert err["details"]["reason"] == "edition_not_release"
    assert err["details"]["actual"] == "standard"
    _assert_no_staging(home)

    # manifest edition != release (signed) rejected before downloading the ZIP
    b = _bundle(key, manifest_overrides={"edition": "standard"})
    calls = _activate(monkeypatch, b)
    online_upgrade.reset_cache()
    check = _check(client, admin_headers).json()
    assert check["ok"] is False and check["reason"] == "edition_not_release"
    assert check["signature"]["status"] == "valid"
    err = _assert_error(_upgrade_request(client, admin_headers), 422, "EDITION_INVALID")
    assert err["details"]["reason"] == "edition_not_release"
    assert b["zip_url"] not in calls
    _assert_no_staging(home)

    # manifest product mismatch (signed) rejected before downloading the ZIP
    b = _bundle(key, manifest_overrides={"product": "Other NDR"})
    calls = _activate(monkeypatch, b)
    online_upgrade.reset_cache()
    check = _check(client, admin_headers).json()
    assert check["ok"] is False and check["reason"] == "manifest_product_mismatch"
    assert check["signature"]["status"] == "valid"
    err = _assert_error(_upgrade_request(client, admin_headers), 422, "PRODUCT_MISMATCH")
    assert err["details"]["reason"] == "manifest_product_mismatch"
    assert b["zip_url"] not in calls
    _assert_no_staging(home)

    # Not a ZIP package at all (manifest SHA/size match the served bytes)
    bad_bytes = b"this is definitely not a zip package"
    b = _bundle(key, zip_bytes=bad_bytes, filename="sulan-ndr-1.2.0-x86_64.zip")
    _activate(monkeypatch, b)
    online_upgrade.reset_cache()
    check = _check(client, admin_headers).json()
    assert check["ok"] is True and check["update_available"] is True
    resp = _upgrade_request(client, admin_headers)
    assert resp.status_code == 422, resp.text
    err = resp.json()["error"]
    assert err["code"] == "PACKAGE_INVALID"
    _assert_no_staging(home)

    audits = _audits(db_session, online_upgrade.AUDIT_SUBMIT_ACTION)
    assert [a.outcome for a in audits] == ["failed"] * 5
    assert [a.status_code for a in audits] == [422, 422, 422, 422, 422]
    assert [a.detail["reason"] for a in audits][:4] == [
        "manifest_mismatch", "edition_not_release", "edition_not_release", "manifest_product_mismatch"
    ]


# ---------------------------------------------------------------------------
# Active job / concurrent submit lock
# ---------------------------------------------------------------------------
def test_online_active_job_and_submit_lock(
    client, admin_headers, online_home, monkeypatch, db_session
):
    home = online_home["home"]
    bundle = _bundle(online_home["key"])
    calls = _activate(monkeypatch, bundle)
    online_upgrade.reset_cache()

    # submit in progress: non-blocking submit lock is held
    assert online_upgrade._SUBMIT_LOCK.acquire(blocking=False)
    try:
        err = _assert_error(
            _upgrade_request(client, admin_headers), 409, "UPGRADE_IN_PROGRESS"
        )
        assert err["details"]["reason"] == "online_upgrade_in_progress"
    finally:
        online_upgrade._SUBMIT_LOCK.release()
    assert calls == []
    _assert_no_staging(home)

    # after release, submission succeeds and creates an active job
    resp = _upgrade_request(client, admin_headers)
    assert resp.status_code == 202, resp.text
    job_id = resp.json()["job_id"]
    assert JOB_ID_RE.match(job_id)

    # another submission with a fresh token is rejected by the active-job check
    err = _assert_error(_upgrade_request(client, admin_headers), 409, "UPGRADE_IN_PROGRESS")
    assert err["details"]["reason"] == "upgrade_in_progress"
    assert err["details"]["active_job_id"] == job_id
    assert err["details"]["active_job"]["job_id"] == job_id
    assert err["details"]["active_job"]["status"] == "queued"
    assert [p.name for p in (home / "upgrade" / "files").iterdir()] == [job_id]
    assert [p.name for p in (home / "upgrade" / "queue").iterdir()] == [f"{job_id}.trigger"]
    assert calls.count(bundle["zip_url"]) == 1

    audits = _audits(db_session, online_upgrade.AUDIT_SUBMIT_ACTION)
    assert [a.outcome for a in audits] == ["denied", "success", "denied"]
    assert [a.status_code for a in audits] == [409, 202, 409]
    assert audits[0].detail["reason"] == "online_upgrade_in_progress"
    assert audits[2].detail["reason"] == "upgrade_in_progress"


# ---------------------------------------------------------------------------
# SSRF / outbound guard / redirect policy
# ---------------------------------------------------------------------------
def test_online_ssrf_source_validation(
    client, viewer_headers, admin_headers, online_home, monkeypatch, db_session
):
    home = online_home["home"]
    calls: list[str] = []

    def recorder(url, timeout):
        calls.append(url)
        raise online_upgrade._FetchFailure("update_source_unreachable", "unexpected fetch")

    monkeypatch.setattr(online_upgrade, "_open_once", recorder)

    for url, reason in (
        ("http://updates.example.com/releases/latest", "invalid_url"),
        ("https://127.0.0.1/releases/latest", "ssrf_blocked"),
        ("https://169.254.169.254/latest/meta-data/", "ssrf_blocked"),
        ("https://10.0.0.5/releases/latest", "ssrf_blocked"),
        ("https://localhost/releases/latest", "ssrf_blocked"),
    ):
        monkeypatch.setenv(online_upgrade.ENV_SOURCE_URL, url)
        online_upgrade.reset_cache()
        body = _status(client, viewer_headers).json()
        assert body["available"] is False and body["reason"] == reason, url
        resp = _check(client, admin_headers)
        err = _assert_error(resp, 422, "VALIDATION_ERROR")
        assert err["details"]["reason"] == reason, url
    assert calls == []
    audit = _audits(db_session, online_upgrade.AUDIT_CHECK_ACTION)[-1]
    assert audit.outcome == "failed" and audit.status_code == 422
    assert audit.detail["reason"] == "ssrf_blocked"

    # Hostname that only resolves to a private address: structurally valid at rest,
    # blocked at send time before any socket/HTTP call.
    monkeypatch.setattr(
        outbound, "_resolve_host", lambda host, port: [ipaddress.ip_address("10.0.0.5")]
    )
    monkeypatch.setenv(online_upgrade.ENV_SOURCE_URL, SOURCE)
    online_upgrade.reset_cache()
    body = _status(client, viewer_headers).json()
    assert body["available"] is True
    resp = _check(client, admin_headers)
    err = _assert_error(resp, 422, "VALIDATION_ERROR")
    assert err["details"]["reason"] == "outbound_blocked"
    assert err["details"]["field"] == "online_upgrade_url"
    assert calls == []
    audit = _audits(db_session, online_upgrade.AUDIT_CHECK_ACTION)[-1]
    assert audit.outcome == "failed" and audit.status_code == 422
    assert audit.detail["reason"] == "outbound_blocked"

    err = _assert_error(_upgrade_request(client, admin_headers), 422, "VALIDATION_ERROR")
    assert err["details"]["reason"] == "ssrf_blocked"
    assert calls == []
    _assert_no_staging(home)

    # Asset download URL from release JSON is also guarded at send time.
    monkeypatch.setattr(
        outbound, "_resolve_host", lambda host, port: [ipaddress.ip_address("93.184.216.34")]
    )
    blocked_zip_url = "https://10.0.0.5/evil.zip"
    bundle = _bundle(online_home["key"], asset_urls={"zip": blocked_zip_url})
    calls = _activate(monkeypatch, bundle)
    online_upgrade.reset_cache()
    check = _check(client, admin_headers).json()
    assert check["ok"] is True and check["update_available"] is True
    err = _assert_error(_upgrade_request(client, admin_headers), 422, "VALIDATION_ERROR")
    assert err["details"]["reason"] == "outbound_blocked"
    assert err["details"]["field"] == "online_upgrade_url"
    assert blocked_zip_url not in calls
    assert calls.count(bundle["manifest_url"]) >= 2
    _assert_no_staging(home)


def test_online_redirect_policy(
    client, admin_headers, online_home, monkeypatch, db_session
):
    home = online_home["home"]
    bundle = _bundle(online_home["key"])
    online_upgrade.reset_cache()

    # insecure redirect target (http)
    routes = {SOURCE: _redirect("http://updates.example.com/releases/real")}
    calls = _install_http(monkeypatch, routes)
    monkeypatch.setenv(online_upgrade.ENV_SOURCE_URL, SOURCE)
    data = _check(client, admin_headers).json()
    assert data["ok"] is False and data["reason"] == "redirect_insecure"
    err = _assert_error(_upgrade_request(client, admin_headers), 503, "SERVICE_UNAVAILABLE")
    assert err["details"]["reason"] == "redirect_insecure"
    assert calls == [SOURCE, SOURCE]
    _assert_no_staging(home)

    # redirect without Location
    routes = {SOURCE: _redirect(None)}
    calls = _install_http(monkeypatch, routes)
    data = _check(client, admin_headers).json()
    assert data["ok"] is False and data["reason"] == "redirect_invalid"
    err = _assert_error(_upgrade_request(client, admin_headers), 503, "SERVICE_UNAVAILABLE")
    assert err["details"]["reason"] == "redirect_invalid"
    assert calls == [SOURCE, SOURCE]
    _assert_no_staging(home)

    # more than MAX_REDIRECTS(3) redirects
    hops = [SOURCE] + [f"https://updates.example.com/r/{i}" for i in range(1, 5)]
    routes = {hops[i]: _redirect(hops[i + 1]) for i in range(4)}
    calls = _install_http(monkeypatch, routes)
    data = _check(client, admin_headers).json()
    assert data["ok"] is False and data["reason"] == "too_many_redirects"
    err = _assert_error(_upgrade_request(client, admin_headers), 503, "SERVICE_UNAVAILABLE")
    assert err["details"]["reason"] == "too_many_redirects"
    assert calls == hops[:4] + hops[:4]
    _assert_no_staging(home)

    # redirect to a private address -> outbound guard blocks the next hop
    routes = {SOURCE: _redirect("https://10.0.0.5/releases/latest")}
    calls = _install_http(monkeypatch, routes)
    resp = _check(client, admin_headers)
    err = _assert_error(resp, 422, "VALIDATION_ERROR")
    assert err["details"]["reason"] == "outbound_blocked"
    assert calls == [SOURCE]
    err = _assert_error(_upgrade_request(client, admin_headers), 422, "VALIDATION_ERROR")
    assert err["details"]["reason"] == "outbound_blocked"
    assert calls == [SOURCE, SOURCE]
    _assert_no_staging(home)

    # valid https redirect chain is followed
    real = "https://updates.example.com/releases/real"
    routes = dict(bundle["routes"])
    routes[SOURCE] = _redirect(real)
    routes[real] = _route(bundle["release"])
    calls = _install_http(monkeypatch, routes)
    data = _check(client, admin_headers).json()
    assert data["ok"] is True and data["update_available"] is True
    assert calls == [SOURCE, real, bundle["manifest_url"], bundle["sig_url"]]


# ---------------------------------------------------------------------------
# Fetch failures / missing assets
# ---------------------------------------------------------------------------
def test_online_fetch_failures(
    client, admin_headers, online_home, monkeypatch, db_session
):
    home = online_home["home"]
    key = online_home["key"]
    bundle = _bundle(key)
    online_upgrade.reset_cache()

    # invalid release JSON
    calls = _install_http(monkeypatch, {SOURCE: _route(b"not json")})
    monkeypatch.setenv(online_upgrade.ENV_SOURCE_URL, SOURCE)
    data = _check(client, admin_headers).json()
    assert data["ok"] is False and data["reason"] == "release_api_invalid"
    err = _assert_error(_upgrade_request(client, admin_headers), 503, "SERVICE_UNAVAILABLE")
    assert err["details"]["reason"] == "release_api_invalid"
    _assert_no_staging(home)

    # release JSON without asset list
    calls = _install_http(monkeypatch, {SOURCE: _route({"tag_name": "v1.2.0"})})
    data = _check(client, admin_headers).json()
    assert data["ok"] is False and data["reason"] == "release_api_invalid"
    err = _assert_error(_upgrade_request(client, admin_headers), 503, "SERVICE_UNAVAILABLE")
    assert err["details"]["reason"] == "release_api_invalid"
    _assert_no_staging(home)

    # release API HTTP 500
    calls = _install_http(monkeypatch, {SOURCE: _route(b"error", status=500)})
    data = _check(client, admin_headers).json()
    assert data["ok"] is False and data["reason"] == "update_source_unreachable"
    err = _assert_error(_upgrade_request(client, admin_headers), 503, "SERVICE_UNAVAILABLE")
    assert err["details"]["reason"] == "update_source_unreachable"
    assert calls == [SOURCE, SOURCE]
    _assert_no_staging(home)

    # read failure while fetching the release API
    calls = _install_http(monkeypatch, {SOURCE: lambda: _ReadFailResponse(b"partial")})
    data = _check(client, admin_headers).json()
    assert data["ok"] is False and data["reason"] == "update_source_unreachable"
    err = _assert_error(_upgrade_request(client, admin_headers), 503, "SERVICE_UNAVAILABLE")
    assert err["details"]["reason"] == "update_source_unreachable"
    _assert_no_staging(home)

    # missing update-manifest.json asset in release
    no_manifest = _bundle(key, include_manifest_asset=False)
    calls = _activate(monkeypatch, no_manifest)
    online_upgrade.reset_cache()
    data = _check(client, admin_headers).json()
    assert data["ok"] is False and data["reason"] == "manifest_asset_missing"
    err = _assert_error(_upgrade_request(client, admin_headers), 503, "SERVICE_UNAVAILABLE")
    assert err["details"]["reason"] == "manifest_asset_missing"
    _assert_no_staging(home)

    # release lacks the ZIP asset named by the signed manifest
    no_zip = _bundle(key, include_zip_asset=False)
    calls = _activate(monkeypatch, no_zip)
    online_upgrade.reset_cache()
    data = _check(client, admin_headers).json()
    assert data["ok"] is False and data["reason"] == "release_asset_missing"
    assert data["signature"]["status"] == "valid"
    err = _assert_error(_upgrade_request(client, admin_headers), 503, "SERVICE_UNAVAILABLE")
    assert err["details"]["reason"] == "release_asset_missing"
    assert err["details"]["asset"] == bundle["filename"]
    _assert_no_staging(home)


# ---------------------------------------------------------------------------
# Size limits / download timeout
# ---------------------------------------------------------------------------
def test_online_size_limits_and_download_timeout(
    client, admin_headers, online_home, monkeypatch, db_session
):
    home = online_home["home"]
    bundle = _bundle(online_home["key"])
    online_upgrade.reset_cache()

    # release API oversized (declared Content-Length)
    routes = {
        SOURCE: _route(
            bundle["release"],
            headers={"Content-Length": str(online_upgrade.MAX_RELEASE_API_BYTES + 1)},
        )
    }
    _install_http(monkeypatch, routes)
    monkeypatch.setenv(online_upgrade.ENV_SOURCE_URL, SOURCE)
    data = _check(client, admin_headers).json()
    assert data["ok"] is False and data["reason"] == "release_response_too_large"
    err = _assert_error(_upgrade_request(client, admin_headers), 503, "SERVICE_UNAVAILABLE")
    assert err["details"]["reason"] == "release_response_too_large"
    _assert_no_staging(home)

    # manifest oversized (declared Content-Length)
    routes = dict(bundle["routes"])
    routes[bundle["manifest_url"]] = _route(
        bundle["manifest_raw"],
        headers={"Content-Length": str(online_upgrade.MAX_MANIFEST_BYTES + 1)},
    )
    _install_http(monkeypatch, routes)
    data = _check(client, admin_headers).json()
    assert data["ok"] is False and data["reason"] == "manifest_too_large"
    err = _assert_error(_upgrade_request(client, admin_headers), 503, "SERVICE_UNAVAILABLE")
    assert err["details"]["reason"] == "manifest_too_large"
    _assert_no_staging(home)

    # manifest oversized (streamed body, no Content-Length)
    oversized_manifest = bundle["manifest_raw"] + b" " * online_upgrade.MAX_MANIFEST_BYTES
    routes = dict(bundle["routes"])
    routes[bundle["manifest_url"]] = _route(oversized_manifest)
    _install_http(monkeypatch, routes)
    data = _check(client, admin_headers).json()
    assert data["ok"] is False and data["reason"] == "manifest_too_large"
    err = _assert_error(_upgrade_request(client, admin_headers), 503, "SERVICE_UNAVAILABLE")
    assert err["details"]["reason"] == "manifest_too_large"
    _assert_no_staging(home)

    # signature oversized (declared Content-Length)
    routes = dict(bundle["routes"])
    routes[bundle["sig_url"]] = _route(
        bundle["signature"],
        headers={"Content-Length": str(online_upgrade.MAX_SIGNATURE_BYTES + 1)},
    )
    _install_http(monkeypatch, routes)
    data = _check(client, admin_headers).json()
    assert data["ok"] is False and data["reason"] == "signature_too_large"
    err = _assert_error(_upgrade_request(client, admin_headers), 503, "SERVICE_UNAVAILABLE")
    assert err["details"]["reason"] == "signature_too_large"
    _assert_no_staging(home)

    # download deadline exceeded after manifest/signature succeeded
    _install_http(monkeypatch, dict(bundle["routes"]))
    monkeypatch.setattr(online_upgrade, "DOWNLOAD_DEADLINE_SECONDS", -1.0)
    err = _assert_error(_upgrade_request(client, admin_headers), 503, "SERVICE_UNAVAILABLE")
    assert err["details"]["reason"] == "download_timeout"
    monkeypatch.setattr(online_upgrade, "DOWNLOAD_DEADLINE_SECONDS", 900.0)
    _assert_no_staging(home)

    audits = _audits(db_session, online_upgrade.AUDIT_SUBMIT_ACTION)
    assert [a.outcome for a in audits] == ["failed"] * 5
    assert [a.status_code for a in audits] == [503] * 5
    assert [a.detail["reason"] for a in audits] == [
        "release_response_too_large",
        "manifest_too_large",
        "manifest_too_large",
        "signature_too_large",
        "download_timeout",
    ]
