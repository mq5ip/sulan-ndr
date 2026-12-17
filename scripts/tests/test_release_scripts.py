# -*- coding: utf-8 -*-
"""离线自测 release_manifest.py / publish_release.py（不联网、不创建发布、不写入真实私钥）。"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

SCRIPTS_DIR = Path(__file__).resolve().parents[1]
SRC_DIR = SCRIPTS_DIR.parent
BACKEND_DIR = SRC_DIR / "backend"
sys.path.insert(0, str(SCRIPTS_DIR))
sys.path.insert(0, str(BACKEND_DIR))

import publish_release as pub  # noqa: E402
import release_manifest as rm  # noqa: E402

VERSION = "1.0.0"
BUILD = "1.0.0.20261216033959.nogit"
BUILD_TIME = "2026-12-16T03:39:59Z"


def _write_zip(path: Path, root: str, info: dict) -> None:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(f"{root}/RELEASE.json", json.dumps(info))
        zf.writestr(f"{root}/VERSION", info.get("version", VERSION))


def make_release_dir(tmp_path: Path, *, overrides: dict | None = None, extra_files: dict | None = None) -> Path:
    dirp = tmp_path / "releases"
    dirp.mkdir(parents=True, exist_ok=True)
    overrides = overrides or {}
    specs = rm.expected_zip_specs(VERSION)
    sums = []
    for spec in specs:
        name = spec["name"]
        info = {
            "product": spec["product"],
            "version": VERSION,
            "build": BUILD,
            "build_time": BUILD_TIME,
            "arch": spec["arch"],
            "edition": "release",
            "license": "MPL-2.0",
        }
        info.update(overrides.get(name, {}))
        _write_zip(dirp / name, name[:-4], info)
        digest = hashlib.sha256((dirp / name).read_bytes()).hexdigest()
        sums.append(f"{digest} *{name}")
    for name, content in (extra_files or {}).items():
        (dirp / name).write_bytes(content)
    (dirp / rm.SUMS_NAME).write_text("\n".join(sums) + "\n", encoding="utf-8")
    return dirp


def _env_clean() -> dict[str, str]:
    env = os.environ.copy()
    for name in ("NDR_RELEASE_SIGNING_KEY", "GITEE_TOKEN", "GITEE_TOKEN_FILE", "GITHUB_TOKEN", "GH_TOKEN", "GITHUB_TOKEN_FILE"):
        env.pop(name, None)
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONUTF8"] = "1"
    return env


def _run_cli(script: str, *args: str, env: dict | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(SCRIPTS_DIR / script), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env if env is not None else _env_clean(),
        cwd=str(SCRIPTS_DIR),
        timeout=60,
    )


def _sign_release(dirp: Path) -> tuple[Ed25519PrivateKey, Path]:
    raw, _, _ = rm.build_manifest_bytes(dirp)
    key = Ed25519PrivateKey.generate()
    sig = rm.sign_manifest_bytes(raw, key)
    (dirp / rm.MANIFEST_NAME).write_bytes(raw)
    (dirp / rm.SIGNATURE_NAME).write_bytes(sig)
    pub_path = dirp.parent / "trusted_release_key.pub"
    raw_pub = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    pub_path.write_text(raw_pub.hex() + "\n", encoding="utf-8")
    return key, pub_path


def test_manifest_matches_backend_contract(tmp_path):
    dirp = make_release_dir(tmp_path)
    raw, manifest, meta = rm.build_manifest_bytes(dirp)
    assert manifest["schema"] == 1
    assert manifest["product"] == "Sulan NDR"
    assert manifest["version"] == VERSION
    assert manifest["build"] == BUILD
    assert manifest["edition"] == "release"
    assert manifest["published_at"] == BUILD_TIME
    assert [item["arch"] for item in manifest["assets"]] == ["x86_64", "aarch64", "all"]
    assert not any("sulan-probe" in item["name"] for item in manifest["assets"])
    assert len(meta["zips"]) == 5
    assert len(manifest["assets"]) == 3
    for item in manifest["assets"]:
        assert item["sha256"] == hashlib.sha256((dirp / item["name"]).read_bytes()).hexdigest()
        assert item["size"] == (dirp / item["name"]).stat().st_size
    from app.domains.system import online_upgrade

    validated = online_upgrade._validate_manifest(raw)
    assert validated["assets"] == manifest["assets"]
    assert validated["product"] == manifest["product"]
    assert validated["version"] == manifest["version"]
    assert validated["build"] == manifest["build"]
    assert validated["edition"] == "release"


def test_manifest_is_deterministic(tmp_path):
    dirp = make_release_dir(tmp_path)
    raw1, _, _ = rm.build_manifest_bytes(dirp)
    raw2, _, _ = rm.build_manifest_bytes(dirp)
    assert raw1 == raw2
    assert raw1.endswith(b"\n")
    assert hashlib.sha256(raw1).hexdigest() == hashlib.sha256(raw2).hexdigest()


def test_manifest_rejects_checksum_and_missing_or_extra_zip(tmp_path):
    dirp = make_release_dir(tmp_path)
    sums_path = dirp / rm.SUMS_NAME
    original = sums_path.read_text(encoding="utf-8")
    first = original.splitlines()[0]
    digest, name = first.split(" *", 1)
    sums_path.write_text(original.replace(digest, "0" * 64, 1), encoding="utf-8")
    with pytest.raises(rm.ManifestError, match="SHA-256"):
        rm.build_manifest_bytes(dirp)
    sums_path.write_text(original, encoding="utf-8")
    probe = dirp / f"sulan-probe-{VERSION}-linux-x86_64.zip"
    probe_bytes = probe.read_bytes()
    probe.unlink()
    with pytest.raises(rm.ManifestError, match="不一致"):
        rm.build_manifest_bytes(dirp)
    probe.write_bytes(probe_bytes)
    extra = dirp / "extra.zip"
    _write_zip(extra, "extra", {"product": "Sulan NDR", "version": VERSION, "build": BUILD, "build_time": BUILD_TIME, "arch": "x86_64", "edition": "release", "license": "MPL-2.0"})
    with pytest.raises(rm.ManifestError, match="不一致"):
        rm.build_manifest_bytes(dirp)


def test_manifest_rejects_duplicate_sums_line(tmp_path):
    dirp = make_release_dir(tmp_path)
    sums_path = dirp / rm.SUMS_NAME
    text = sums_path.read_text(encoding="utf-8")
    sums_path.write_text(text + text.splitlines()[0] + "\n", encoding="utf-8")
    with pytest.raises(rm.ManifestError, match="重复"):
        rm.build_manifest_bytes(dirp)


@pytest.mark.parametrize(
    "override,match",
    [
        ({"build": "1.0.0.19990101000000.deadbee"}, "build 不一致"),
        ({"edition": "demo"}, "edition"),
        ({"arch": "aarch64"}, "arch 与文件名不一致"),
        ({"product": "Sulan NDR Probe"}, "product"),
        ({"version": "1.0.1"}, "版本不一致"),
        ({"license": "Apache-2.0"}, "license"),
    ],
)
def test_manifest_rejects_inconsistent_release_metadata(tmp_path, override, match):
    target = f"sulan-ndr-{VERSION}-linux-x86_64.zip"
    dirp = make_release_dir(tmp_path, overrides={target: override})
    with pytest.raises(rm.ManifestError, match=match):
        rm.build_manifest_bytes(dirp)


def test_sign_verify_tamper_and_formats(tmp_path):
    dirp = make_release_dir(tmp_path)
    raw, _, _ = rm.build_manifest_bytes(dirp)
    key = Ed25519PrivateKey.generate()
    sig = rm.sign_manifest_bytes(raw, key)
    assert len(sig) == 64
    pub = key.public_key()
    rm.verify_manifest_bytes(raw, sig, pub)
    raw_pub = pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    fingerprint = hashlib.sha256(raw_pub).hexdigest()
    pem = pub.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    for variant in (sig + b"\n", sig + b"\r\n", base64.b64encode(sig), sig.hex().encode("ascii") + b"\n"):
        rm.verify_manifest_bytes(raw, variant, pub)
    for content in (raw_pub.hex().encode("ascii") + b"\n", base64.b64encode(raw_pub) + b"\n", pem, b"# comment\n" + raw_pub.hex().encode("ascii") + b"\n"):
        loaded, fp = rm.parse_public_key(content)
        assert fp == fingerprint
        rm.verify_manifest_bytes(raw, sig, loaded)
    tampered_manifest = raw.replace(b'"version":"1.0.0"', b'"version":"1.0.1"')
    assert tampered_manifest != raw
    with pytest.raises(rm.ManifestError, match="签名校验失败"):
        rm.verify_manifest_bytes(tampered_manifest, sig, pub)
    tampered_sig = bytes([sig[0] ^ 0x01]) + sig[1:]
    with pytest.raises(rm.ManifestError, match="签名校验失败"):
        rm.verify_manifest_bytes(raw, tampered_sig, pub)
    with pytest.raises(rm.ManifestError, match="签名校验失败"):
        rm.verify_manifest_bytes(raw, sig, Ed25519PrivateKey.generate().public_key())


def test_cli_unsigned_build_then_sign_without_key_fails_and_writes_no_sig(tmp_path):
    dirp = make_release_dir(tmp_path)
    result = _run_cli("release_manifest.py", "--dir", str(dirp))
    assert result.returncode == 0, result.stderr
    assert (dirp / rm.MANIFEST_NAME).is_file()
    assert not (dirp / rm.SIGNATURE_NAME).exists()
    assert "未指定 --sign" in result.stdout
    result = _run_cli("release_manifest.py", "--dir", str(dirp), "--sign")
    assert result.returncode != 0
    assert "NDR_RELEASE_SIGNING_KEY" in result.stderr
    assert not (dirp / rm.SIGNATURE_NAME).exists()
    assert "PRIVATE KEY" not in result.stdout + result.stderr


def test_cli_verify_and_fingerprint(tmp_path):
    dirp = make_release_dir(tmp_path)
    _, pub_path = _sign_release(dirp)
    result = _run_cli("release_manifest.py", "--verify", "--dir", str(dirp), "--public-key", str(pub_path))
    assert result.returncode == 0, result.stderr
    assert "验签通过" in result.stdout
    fingerprint = hashlib.sha256(bytes.fromhex(pub_path.read_text(encoding="utf-8").strip())).hexdigest()
    result = _run_cli("release_manifest.py", "--fingerprint", "--public-key", str(pub_path))
    assert result.returncode == 0, result.stderr
    assert fingerprint in result.stdout
    manifest_path = dirp / rm.MANIFEST_NAME
    manifest_path.write_bytes(manifest_path.read_bytes().replace(b'"version":"1.0.0"', b'"version":"1.0.1"'))
    result = _run_cli("release_manifest.py", "--verify", "--dir", str(dirp), "--public-key", str(pub_path))
    assert result.returncode != 0
    assert "签名校验失败" in result.stderr


def test_publish_dry_run_does_not_call_network_or_fabricate_upload(tmp_path, monkeypatch, capsys):
    dirp = make_release_dir(tmp_path)
    _, pub_path = _sign_release(dirp)
    monkeypatch.setattr(pub, "_http_request", lambda *a, **k: (_ for _ in ()).throw(AssertionError("network must not be called in dry-run")))
    for name in ("GITEE_TOKEN", "GITEE_TOKEN_FILE", "GITHUB_TOKEN", "GH_TOKEN", "GITHUB_TOKEN_FILE"):
        monkeypatch.delenv(name, raising=False)
    rc = pub.main(["--dry-run", "--provider", "all", "--dir", str(dirp), "--public-key", str(pub_path)])
    out = capsys.readouterr().out
    assert rc == 0
    assert "[DRY-RUN]" in out
    assert "待上传资产（8 个" in out
    assert "未发送任何网络请求" in out
    assert "未上传任何文件" in out
    assert "已上传" not in out
    assert "发布完成" not in out
    assert "资产对账计划" in out
    assert "冲突" in out and "缺失" in out and "已有" in out
    assert "- gitee: 未设置" in out
    assert "- github: 未设置" in out


def test_publish_dry_run_requires_valid_signature_and_assets(tmp_path, monkeypatch, capsys):
    dirp = make_release_dir(tmp_path)
    _, pub_path = _sign_release(dirp)
    monkeypatch.setattr(pub, "_http_request", lambda *a, **k: (_ for _ in ()).throw(AssertionError("network must not be called")))
    manifest_path = dirp / rm.MANIFEST_NAME
    original = manifest_path.read_bytes()
    manifest_path.write_bytes(original.replace(b'"version":"1.0.0"', b'"version":"1.0.1"'))
    rc = pub.main(["--dry-run", "--dir", str(dirp), "--public-key", str(pub_path)])
    assert rc != 0
    assert "验签失败" in capsys.readouterr().err
    manifest_path.write_bytes(original)
    rc = pub.main(["--dry-run", "--dir", str(dirp), "--public-key", str(pub_path), "--tag", "v2.0.0"])
    assert rc != 0
    assert "不一致" in capsys.readouterr().err
    zip_path = dirp / f"sulan-ndr-{VERSION}-linux-x86_64.zip"
    zip_original = zip_path.read_bytes()
    zip_path.write_bytes(zip_original + b"x")
    rc = pub.main(["--dry-run", "--dir", str(dirp), "--public-key", str(pub_path)])
    assert rc != 0
    assert "SHA-256" in capsys.readouterr().err
    zip_path.write_bytes(zip_original)
    rc = pub.main(["--dry-run", "--dir", str(dirp), "--public-key", str(tmp_path / "missing.pub")])
    assert rc != 0
    assert "受信公钥" in capsys.readouterr().err


@pytest.mark.parametrize("provider,missing_name", [("gitee", "GITEE_TOKEN"), ("github", "GITHUB_TOKEN")])
def test_publish_non_dry_run_without_token_fails_before_network(tmp_path, monkeypatch, capsys, provider, missing_name):
    dirp = make_release_dir(tmp_path)
    _, pub_path = _sign_release(dirp)
    monkeypatch.setattr(pub, "_http_request", lambda *a, **k: (_ for _ in ()).throw(AssertionError("network must not be called")))
    for name in ("GITEE_TOKEN", "GITEE_TOKEN_FILE", "GITHUB_TOKEN", "GH_TOKEN", "GITHUB_TOKEN_FILE"):
        monkeypatch.delenv(name, raising=False)
    rc = pub.main(["--provider", provider, "--dir", str(dirp), "--public-key", str(pub_path)])
    assert rc != 0
    assert missing_name in capsys.readouterr().err


def test_publish_all_with_fake_http_uploads_assets_and_never_prints_tokens(tmp_path, monkeypatch, capsys):
    dirp = make_release_dir(tmp_path)
    _, pub_path = _sign_release(dirp)
    gitee_token = "GITEE_SECRET_TEST_TOKEN_123"
    github_token = "GITHUB_SECRET_TEST_TOKEN_456"
    monkeypatch.setenv("GITEE_TOKEN", gitee_token)
    monkeypatch.setenv("GITHUB_TOKEN", github_token)
    calls = []
    uploaded = {"gitee": [], "github": []}

    def fake_http(method, url, *, headers=None, body=None, timeout=60.0):
        headers = headers or {}
        calls.append((method, url))
        if "gitee.com/api/v5" in url:
            assert f"access_token={gitee_token}" in url
            if "/releases/tags/" in url:
                return 404, b"{}", {}
            if url.split("?", 1)[0].endswith("/tags"):
                return 201, b"{}", {}
            if url.split("?", 1)[0].endswith("/releases"):
                return 201, json.dumps({"id": 101}).encode(), {}
            if "/attach_files" in url:
                import re as _re

                match = _re.search(rb'filename="([^"]+)"', body or b"")
                assert match, "multipart body missing filename"
                uploaded["gitee"].append(match.group(1).decode())
                return 201, json.dumps({"browser_download_url": "https://gitee.com/files/x"}).encode(), {}
        if "api.github.com" in url:
            assert headers.get("Authorization") == f"Bearer {github_token}"
            if "/releases/tags/" in url:
                return 404, b"{}", {}
            if url.endswith("/releases"):
                return 201, json.dumps({"id": 202, "html_url": "https://github.com/example/releases/tag/v1.0.0"}).encode(), {}
        if "uploads.github.com" in url:
            assert headers.get("Authorization") == f"Bearer {github_token}"
            from urllib.parse import parse_qs, urlparse

            name = parse_qs(urlparse(url).query)["name"][0]
            uploaded["github"].append(name)
            assert body is not None and len(body) > 0
            return 201, json.dumps({"browser_download_url": "https://github.com/files/x"}).encode(), {}
        raise AssertionError(f"unexpected request: {method} {url}")

    monkeypatch.setattr(pub, "_http_request", fake_http)
    rc = pub.main(["--provider", "all", "--dir", str(dirp), "--public-key", str(pub_path)])
    captured = capsys.readouterr()
    assert rc == 0, captured.err
    expected = [
        f"sulan-ndr-{VERSION}-linux-x86_64.zip",
        f"sulan-ndr-{VERSION}-linux-aarch64.zip",
        f"sulan-ndr-{VERSION}-offline-all.zip",
        f"sulan-probe-{VERSION}-linux-x86_64.zip",
        f"sulan-probe-{VERSION}-linux-aarch64.zip",
        "SHA256SUMS",
        "update-manifest.json",
        "update-manifest.json.sig",
    ]
    assert uploaded["gitee"] == expected
    assert uploaded["github"] == expected
    assert "发布完成" in captured.out
    assert gitee_token not in captured.out + captured.err
    assert github_token not in captured.out + captured.err
    assert "SECRET_TEST_TOKEN" not in captured.out + captured.err


def test_scrub_hides_tokens():
    text = "POST https://x?access_token=SECRET123&a=1 Authorization: Bearer SECRET123"
    scrubbed = pub._scrub(text, "SECRET123")
    assert "SECRET123" not in scrubbed


def _gitee_ctx() -> dict:
    return {"tag": "v1.0.0", "version": VERSION, "files": []}


def _fake_gitee_check(check_status: int, check_body: bytes, tag_status: int = 201, tag_body: bytes = b"{}"):
    calls = []

    def fake(method, path, token, **kwargs):
        calls.append((method, path))
        if "/releases/tags/" in path:
            return check_status, check_body
        if path.endswith("/tags"):
            return tag_status, tag_body
        if path.endswith("/releases"):
            return 201, b'{"id": 101}'
        raise AssertionError(f"unexpected gitee call {method} {path}")

    return fake, calls


@pytest.mark.parametrize(
    "check_body",
    [b"null", b"", b"{}", b"[]", b"not-json", b'{"id": null}', b'{"id": ""}', b'{"id": true}', b'{"id": []}'],
)
def test_publish_gitee_200_without_valid_id_treated_as_not_found(monkeypatch, check_body):
    fake, calls = _fake_gitee_check(200, check_body)
    monkeypatch.setattr(pub, "_gitee_call", fake)
    url = pub.publish_gitee(_gitee_ctx(), "unit-test-token-gitee", "owner/repo", "notes")
    assert url == "https://gitee.com/owner/repo/releases/tag/v1.0.0"
    assert calls == [
        ("GET", "/repos/owner/repo/releases/tags/v1.0.0"),
        ("POST", "/repos/owner/repo/tags"),
        ("POST", "/repos/owner/repo/releases"),
    ]


@pytest.mark.parametrize("check_body", [b'{"id": 101}', b'{"id": 0}', b'{"id": "rel-1"}'])
def test_publish_gitee_200_with_valid_id_reconciles_existing_release(monkeypatch, check_body):
    calls = []
    release_id = json.loads(check_body)["id"]

    def fake(method, path, token, **kwargs):
        calls.append((method, path))
        if "/releases/tags/" in path:
            return 200, check_body
        if path == f"/repos/owner/repo/releases/{release_id}":
            return 200, b'{"assets": []}'
        raise AssertionError(f"unexpected gitee call {method} {path}")

    monkeypatch.setattr(pub, "_gitee_call", fake)
    assert pub.publish_gitee(_gitee_ctx(), "unit-test-token-gitee", "owner/repo", "notes") == "https://gitee.com/owner/repo/releases/tag/v1.0.0"
    assert calls == [
        ("GET", "/repos/owner/repo/releases/tags/v1.0.0"),
        ("GET", f"/repos/owner/repo/releases/{release_id}"),
    ]


def test_publish_gitee_404_continues_and_other_status_fails(monkeypatch):
    fake, calls = _fake_gitee_check(404, b"{}")
    monkeypatch.setattr(pub, "_gitee_call", fake)
    assert pub.publish_gitee(_gitee_ctx(), "unit-test-token-gitee", "owner/repo", "notes").endswith("/releases/tag/v1.0.0")
    assert [c[0] for c in calls] == ["GET", "POST", "POST"]

    for status in (500, 403, 401):
        fake, calls = _fake_gitee_check(status, b'{"message": "error"}')
        monkeypatch.setattr(pub, "_gitee_call", fake)
        with pytest.raises(pub.PublishError):
            pub.publish_gitee(_gitee_ctx(), "unit-test-token-gitee", "owner/repo", "notes")
        assert calls == [("GET", "/repos/owner/repo/releases/tags/v1.0.0")]


def _ctx_with_files(tmp_path, specs):
    files = []
    for name, size in specs:
        path = tmp_path / name
        path.write_bytes(b"x" * size)
        files.append({"name": name, "path": path, "size": size, "content_type": "application/zip"})
    return {"tag": "v1.0.0", "version": VERSION, "files": files}


def test_plan_reconcile_classifies_matched_missing_conflict_and_extras(tmp_path):
    ctx = _ctx_with_files(tmp_path, [("a.zip", 3), ("b.zip", 4)])
    plan = pub.plan_reconcile("gitee", ctx["files"], [{"name": "a.zip", "size": 3}, {"name": "extra.bin", "size": 9}])
    assert [item["name"] for item in plan["matched"]] == ["a.zip"]
    assert [item["name"] for item in plan["missing"]] == ["b.zip"]
    assert plan["extras"] == ["extra.bin"]
    with pytest.raises(pub.PublishError, match="大小不一致"):
        pub.plan_reconcile("gitee", ctx["files"], [{"name": "a.zip", "size": 5}])
    for bad_assets in (None, {}, [{"name": "a.zip"}], [{"name": "a.zip", "size": True}], [{"name": "", "size": 1}], [{"name": "a.zip", "size": 3}, {"name": "a.zip", "size": 3}]):
        with pytest.raises(pub.PublishError):
            pub.plan_reconcile("github", ctx["files"], bad_assets)


def test_plan_reconcile_ignores_gitee_auto_source_archives(tmp_path):
    ctx = _ctx_with_files(tmp_path, [("a.zip", 3)])
    plan = pub.plan_reconcile(
        "gitee",
        ctx["files"],
        [
            {"name": "v1.0.6.zip"},
            {"name": "v1.0.6.tar.gz"},
            {"name": "a.zip", "size": 3},
        ],
    )
    assert [item["name"] for item in plan["matched"]] == ["a.zip"]
    assert plan["missing"] == []
    assert plan["extras"] == []


def test_publish_gitee_partial_reconciles_and_uploads_only_missing(tmp_path, monkeypatch, capsys):
    ctx = _ctx_with_files(tmp_path, [("a.zip", 3), ("b.zip", 4)])
    calls = []
    uploaded = []

    def fake(method, path, token, **kwargs):
        calls.append((method, path))
        if "/releases/tags/" in path:
            return 200, b'{"id": 101, "html_url": "https://gitee.com/owner/repo/releases/tag/v1.0.0"}'
        if path == "/repos/owner/repo/releases/101":
            return 200, json.dumps({"assets": [{"name": "a.zip", "size": 3}, {"name": "extra.bin", "size": 9}]}).encode()
        if path == "/repos/owner/repo/releases/101/attach_files":
            uploaded.append(kwargs["body"])
            return 201, b'{"browser_download_url": "https://gitee.com/files/b.zip"}'
        raise AssertionError(f"unexpected gitee call {method} {path}")

    monkeypatch.setattr(pub, "_gitee_call", fake)
    url = pub.publish_gitee(ctx, "unit-test-token-gitee", "owner/repo", "notes")
    out = capsys.readouterr().out
    assert url == "https://gitee.com/owner/repo/releases/tag/v1.0.0"
    assert len(uploaded) == 1 and b'filename="b.zip"' in uploaded[0]
    assert calls == [
        ("GET", "/repos/owner/repo/releases/tags/v1.0.0"),
        ("GET", "/repos/owner/repo/releases/101"),
        ("POST", "/repos/owner/repo/releases/101/attach_files"),
    ]
    assert "跳过 a.zip" in out and "额外资产" in out and "已上传 b.zip" in out


def test_publish_gitee_conflict_fails_closed_without_upload(tmp_path, monkeypatch):
    ctx = _ctx_with_files(tmp_path, [("a.zip", 4)])
    calls = []

    def fake(method, path, token, **kwargs):
        calls.append((method, path))
        if "/releases/tags/" in path:
            return 200, b'{"id": 101}'
        if path == "/repos/owner/repo/releases/101":
            return 200, b'{"assets": [{"name": "a.zip", "size": 5}]}'
        raise AssertionError(f"unexpected gitee call {method} {path}")

    monkeypatch.setattr(pub, "_gitee_call", fake)
    with pytest.raises(pub.PublishError, match="大小不一致"):
        pub.publish_gitee(ctx, "unit-test-token-gitee", "owner/repo", "notes")
    assert calls == [
        ("GET", "/repos/owner/repo/releases/tags/v1.0.0"),
        ("GET", "/repos/owner/repo/releases/101"),
    ]


@pytest.mark.parametrize("detail", [b"null", b"{}", b'{"assets": null}', b'{"assets": "x"}', b"not-json"])
def test_publish_gitee_existing_release_bad_assets_fails_closed(tmp_path, monkeypatch, detail):
    ctx = _ctx_with_files(tmp_path, [("a.zip", 4)])

    def fake(method, path, token, **kwargs):
        if "/releases/tags/" in path:
            return 200, b'{"id": 101}'
        if path == "/repos/owner/repo/releases/101":
            return 200, detail
        raise AssertionError(f"unexpected gitee call {method} {path}")

    monkeypatch.setattr(pub, "_gitee_call", fake)
    with pytest.raises(pub.PublishError):
        pub.publish_gitee(ctx, "unit-test-token-gitee", "owner/repo", "notes")


def test_publish_gitee_tag_without_release_creates_and_uploads_all(tmp_path, monkeypatch):
    ctx = _ctx_with_files(tmp_path, [("a.zip", 3)])
    calls = []
    uploaded = []

    def fake(method, path, token, **kwargs):
        calls.append((method, path))
        if "/releases/tags/" in path:
            return 404, b"{}"
        if path.endswith("/tags"):
            return 400, '{"messages":["同名标签已存在"]}'.encode("utf-8")
        if path.endswith("/releases"):
            assert kwargs["payload"]["target_commitish"] == "main"
            return 201, b'{"id": 303}'
        if path == "/repos/owner/repo/releases/303/attach_files":
            uploaded.append(kwargs["body"])
            return 201, b'{"browser_download_url": "https://gitee.com/files/a.zip"}'
        raise AssertionError(f"unexpected gitee call {method} {path}")

    monkeypatch.setattr(pub, "_gitee_call", fake)
    assert pub.publish_gitee(ctx, "unit-test-token-gitee", "owner/repo", "notes").endswith("/releases/tag/v1.0.0")
    assert len(uploaded) == 1 and b'filename="a.zip"' in uploaded[0]
    assert [c[1] for c in calls] == [
        "/repos/owner/repo/releases/tags/v1.0.0",
        "/repos/owner/repo/tags",
        "/repos/owner/repo/releases",
        "/repos/owner/repo/releases/303/attach_files",
    ]


def _fake_github_reconcile(tmp_path, remote_assets, uploads):
    calls = []

    def fake(method, url, token, **kwargs):
        calls.append((method, url))
        if "/releases/tags/" in url:
            return 200, b'{"id": 7, "html_url": "https://github.com/owner/repo/releases/tag/v1.0.0"}'
        if url == "/repos/owner/repo/releases/7/assets?per_page=100":
            return 200, json.dumps(remote_assets).encode()
        if url.startswith("https://uploads.github.com/repos/owner/repo/releases/7/assets?"):
            from urllib.parse import parse_qs, urlparse

            name = parse_qs(urlparse(url).query)["name"][0]
            uploads.append(name)
            return 201, json.dumps({"browser_download_url": f"https://github.com/files/{name}"}).encode()
        raise AssertionError(f"unexpected github call {method} {url}")

    return fake, calls


def test_publish_github_partial_complete_and_conflict(tmp_path, monkeypatch):
    ctx = _ctx_with_files(tmp_path, [("a.zip", 3), ("b.zip", 4)])
    uploads = []
    fake, calls = _fake_github_reconcile(tmp_path, [{"name": "a.zip", "size": 3}], uploads)
    monkeypatch.setattr(pub, "_github_call", fake)
    url = pub.publish_github(ctx, "unit-test-token-github", "owner/repo", "notes")
    assert url == "https://github.com/owner/repo/releases/tag/v1.0.0"
    assert uploads == ["b.zip"]
    assert [c[1] for c in calls] == [
        "/repos/owner/repo/releases/tags/v1.0.0",
        "/repos/owner/repo/releases/7/assets?per_page=100",
        "https://uploads.github.com/repos/owner/repo/releases/7/assets?name=b.zip",
    ]

    uploads.clear()
    fake, calls = _fake_github_reconcile(tmp_path, [{"name": "a.zip", "size": 3}, {"name": "b.zip", "size": 4}], uploads)
    monkeypatch.setattr(pub, "_github_call", fake)
    assert pub.publish_github(ctx, "unit-test-token-github", "owner/repo", "notes") == "https://github.com/owner/repo/releases/tag/v1.0.0"
    assert uploads == []
    assert len(calls) == 2

    uploads.clear()
    fake, calls = _fake_github_reconcile(tmp_path, [{"name": "a.zip", "size": 99}], uploads)
    monkeypatch.setattr(pub, "_github_call", fake)
    with pytest.raises(pub.PublishError, match="大小不一致"):
        pub.publish_github(ctx, "unit-test-token-github", "owner/repo", "notes")
    assert uploads == []


def test_publish_github_existing_assets_query_failure_and_malformed_fail_closed(tmp_path, monkeypatch):
    ctx = _ctx_with_files(tmp_path, [("a.zip", 3)])
    for response in ((500, b'{"message": "err"}'), (200, b'{"assets": []}'), (200, b"null")):
        def fake(method, url, token, _resp=response, **kwargs):
            if "/releases/tags/" in url:
                return 200, b'{"id": 7}'
            return _resp

        monkeypatch.setattr(pub, "_github_call", fake)
        with pytest.raises(pub.PublishError):
            pub.publish_github(ctx, "unit-test-token-github", "owner/repo", "notes")



def test_publish_gitee_tag_and_release_payloads(monkeypatch):
    calls = []

    def fake(method, path, token, **kwargs):
        calls.append((method, path, kwargs))
        if "/releases/tags/" in path:
            return 404, b"{}"
        if path.endswith("/tags"):
            return 201, b"{}"
        if path.endswith("/releases"):
            return 201, b'{"id": 101}'
        raise AssertionError(f"unexpected gitee call {method} {path}")

    monkeypatch.setattr(pub, "_gitee_call", fake)
    assert pub.publish_gitee(_gitee_ctx(), "unit-test-token-gitee", "owner/repo", "notes").endswith("/releases/tag/v1.0.0")
    assert [c[0] for c in calls] == ["GET", "POST", "POST"]
    tag_kwargs = calls[1][2]
    assert calls[1][1].endswith("/tags")
    assert tag_kwargs["payload"] == {"refs": "main", "tag_name": "v1.0.0", "tag_message": "Release v1.0.0"}
    assert "ref" not in tag_kwargs["payload"]
    assert "message" not in tag_kwargs["payload"]
    release_kwargs = calls[2][2]
    assert calls[2][1].endswith("/releases")
    assert release_kwargs["payload"] == {
        "tag_name": "v1.0.0",
        "target_commitish": "main",
        "name": f"Sulan NDR {VERSION}",
        "body": "notes",
        "prerelease": False,
    }


@pytest.mark.parametrize(
    ("tag_status", "tag_body"),
    [
        (400, '{"messages":["同名标签已存在"]}'.encode("utf-8")),
        (400, b'{"messages":["tag_name has already been taken"]}'),
        (400, '{"messages":["标签已存在"]}'.encode("utf-8")),
        (400, b'{"message":"tag_name has been taken"}'),
        (409, b'{"message":"Tag already exists"}'),
        (422, b'{"messages":["already_exists"]}'),
        (400, b'{"error":"tag_exist"}'),
    ],
)
def test_publish_gitee_existing_tag_is_tolerated(monkeypatch, tag_status, tag_body):
    fake, calls = _fake_gitee_check(404, b"{}", tag_status=tag_status, tag_body=tag_body)
    monkeypatch.setattr(pub, "_gitee_call", fake)
    assert pub.publish_gitee(_gitee_ctx(), "unit-test-token-gitee", "owner/repo", "notes").endswith("/releases/tag/v1.0.0")
    assert [c[0] for c in calls] == ["GET", "POST", "POST"]


@pytest.mark.parametrize(
    "tag_body",
    [
        b'{"messages":["refs is missing"]}',
        b'{"message":"tag_name is invalid"}',
        b'{"messages":["Insufficient permissions"]}',
    ],
)
def test_publish_gitee_tag_failure_not_treated_as_existing(monkeypatch, tag_body):
    fake, calls = _fake_gitee_check(404, b"{}", tag_status=400, tag_body=tag_body)
    monkeypatch.setattr(pub, "_gitee_call", fake)
    with pytest.raises(pub.PublishError, match="创建标签"):
        pub.publish_gitee(_gitee_ctx(), "unit-test-token-gitee", "owner/repo", "notes")
    assert [c[0] for c in calls] == ["GET", "POST"]


def test_publish_gitee_200_null_main_creates_release_and_uploads_all_assets(tmp_path, monkeypatch, capsys):
    dirp = make_release_dir(tmp_path)
    _, pub_path = _sign_release(dirp)
    monkeypatch.delenv("GITEE_TOKEN_FILE", raising=False)
    monkeypatch.setenv("GITEE_TOKEN", "unit-test-token-gitee")
    uploaded = []
    sequence = []
    tag_payloads = []
    release_payloads = []

    def fake_http(method, url, *, headers=None, body=None, timeout=60.0):
        path = url.split("?", 1)[0]
        sequence.append((method, path))
        if "/releases/tags/" in path:
            return 200, b"null", {}
        if path.endswith("/tags"):
            tag_payloads.append(json.loads(body.decode("utf-8")))
            return 201, b"{}", {}
        if path.endswith("/releases"):
            release_payloads.append(json.loads(body.decode("utf-8")))
            return 201, b'{"id": 303}', {}
        if "/attach_files" in path:
            import re as _re

            part = _re.search(rb'Content-Disposition: form-data; name="file"; filename="([^"]+)"', body or b"")
            assert part, "multipart body missing file field/filename"
            assert b"Content-Type: application/octet-stream" in (body or b"")
            uploaded.append(part.group(1).decode())
            return 201, json.dumps({"browser_download_url": "https://gitee.com/files/x"}).encode(), {}
        raise AssertionError(f"unexpected request: {method} {url}")

    monkeypatch.setattr(pub, "_http_request", fake_http)
    rc = pub.main(["--provider", "gitee", "--dir", str(dirp), "--public-key", str(pub_path)])
    captured = capsys.readouterr()
    assert rc == 0, captured.err
    assert sequence[0] == ("GET", "https://gitee.com/api/v5/repos/mq5ip/sulan-ndr/releases/tags/v1.0.0")
    assert sequence[1][0] == "POST" and sequence[1][1].endswith("/tags")
    assert sequence[2] == ("POST", "https://gitee.com/api/v5/repos/mq5ip/sulan-ndr/releases")
    assert tag_payloads == [{"refs": "main", "tag_name": "v1.0.0", "tag_message": "Release v1.0.0"}]
    assert release_payloads[0]["tag_name"] == "v1.0.0"
    assert release_payloads[0]["target_commitish"] == "main"
    assert release_payloads[0]["name"] == f"Sulan NDR {VERSION}"
    assert isinstance(release_payloads[0]["body"], str) and release_payloads[0]["body"].strip()
    assert release_payloads[0]["prerelease"] is False
    assert len(uploaded) == 8
    assert "update-manifest.json.sig" in uploaded
    assert "发布完成" in captured.out
    assert "已存在" not in captured.err


def test_publish_gitee_existing_release_retry_does_not_reupload_assets(tmp_path, monkeypatch):
    asset = tmp_path / "sulan-ndr-1.0.0-linux-x86_64.zip"
    asset.write_bytes(b"zip")
    ctx = {
        "tag": "v1.0.0",
        "version": VERSION,
        "files": [{"name": asset.name, "path": asset, "size": 3, "content_type": "application/zip"}],
    }
    calls = []

    def fake(method, path, token, **kwargs):
        calls.append((method, path))
        if "/releases/tags/" in path:
            return 200, b'{"id": 101}'
        if path == "/repos/owner/repo/releases/101":
            return 200, json.dumps({"assets": [{"name": asset.name, "size": 3}]}).encode()
        raise AssertionError(f"unexpected gitee call {method} {path}")

    monkeypatch.setattr(pub, "_gitee_call", fake)
    assert pub.publish_gitee(ctx, "unit-test-token-gitee", "owner/repo", "notes") == "https://gitee.com/owner/repo/releases/tag/v1.0.0"
    assert calls == [
        ("GET", "/repos/owner/repo/releases/tags/v1.0.0"),
        ("GET", "/repos/owner/repo/releases/101"),
    ]


def test_publish_gitee_release_create_failure_stops_before_upload(tmp_path, monkeypatch):
    asset = tmp_path / "sulan-ndr-1.0.0-linux-x86_64.zip"
    asset.write_bytes(b"zip")
    ctx = {
        "tag": "v1.0.0",
        "version": VERSION,
        "files": [{"name": asset.name, "path": asset, "size": 3, "content_type": "application/zip"}],
    }
    calls = []

    def fake(method, path, token, **kwargs):
        calls.append((method, path))
        if "/releases/tags/" in path:
            return 404, b"{}"
        if path.endswith("/tags"):
            return 201, b"{}"
        if path.endswith("/releases"):
            return 400, b'{"messages":["target_commitish is missing"]}'
        raise AssertionError(f"unexpected gitee call {method} {path}")

    monkeypatch.setattr(pub, "_gitee_call", fake)
    with pytest.raises(pub.PublishError, match="创建 Release"):
        pub.publish_gitee(ctx, "unit-test-token-gitee", "owner/repo", "notes")
    assert calls == [
        ("GET", "/repos/owner/repo/releases/tags/v1.0.0"),
        ("POST", "/repos/owner/repo/tags"),
        ("POST", "/repos/owner/repo/releases"),
    ]


def _github_ctx() -> dict:
    return {"tag": "v1.0.0", "version": VERSION, "files": []}


def test_publish_github_existing_release_reconciles_and_body_without_id_fails_closed(monkeypatch):
    calls = []

    def fake_existing(method, url, token, **kwargs):
        calls.append((method, url))
        if "/releases/tags/" in url:
            return 200, b'{"id": 7}'
        if url == "/repos/owner/repo/releases/7/assets?per_page=100":
            return 200, b"[]"
        raise AssertionError(f"unexpected github call {method} {url}")

    monkeypatch.setattr(pub, "_github_call", fake_existing)
    assert pub.publish_github(_github_ctx(), "unit-test-token-github", "owner/repo", "notes") == "https://github.com/owner/repo/releases/tag/v1.0.0"
    assert calls == [
        ("GET", "/repos/owner/repo/releases/tags/v1.0.0"),
        ("GET", "/repos/owner/repo/releases/7/assets?per_page=100"),
    ]

    for body in (b"null", b"{}", b"", b"not-json"):
        calls.clear()
        monkeypatch.setattr(pub, "_github_call", lambda method, url, token, _body=body, **kw: (calls.append((method, url)) or (200, _body)))
        with pytest.raises(pub.PublishError, match="缺少有效 id"):
            pub.publish_github(_github_ctx(), "unit-test-token-github", "owner/repo", "notes")
        assert calls == [("GET", "/repos/owner/repo/releases/tags/v1.0.0")]
