#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""构建/签名/校验「溯澜 NDR」在线升级发布清单。

契约（与 src/backend/app/domains/system/online_upgrade.py 对齐）：
- 清单文件名 update-manifest.json，分离签名 update-manifest.json.sig；
- schema=1, product='Sulan NDR', version, build, edition='release', assets；
- assets 仅包含可由在线升级选择的 NDR 升级包（x86_64 / aarch64 / all 各一个），
  探针 ZIP（sulan-probe-*）随 Release 上传但不进入在线升级清单；
- Ed25519 签名覆盖 update-manifest.json 的精确字节，.sig 为 64 字节原始签名。

私钥只通过环境变量 NDR_RELEASE_SIGNING_KEY 指向的本机文件读取（需 0600 权限，
不加密 PKCS#8 PEM Ed25519），不读取/打印/写入仓库，除非显式执行签名。
"""
from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import os
import re
import stat
import sys
import tempfile
import zipfile
from pathlib import Path
from typing import Any

PRODUCT = "Sulan NDR"
PROBE_PRODUCT = "Sulan NDR Probe"
MANIFEST_NAME = "update-manifest.json"
SIGNATURE_NAME = "update-manifest.json.sig"
SUMS_NAME = "SHA256SUMS"
SCHEMA = 1
LICENSE = "MPL-2.0"
KEY_ENV_DEFAULT = "NDR_RELEASE_SIGNING_KEY"
MAX_MANIFEST_BYTES = 128 * 1024
MAX_SIGNATURE_BYTES = 4096
MAX_PUBLIC_KEY_BYTES = 8192
MAX_PRIVATE_KEY_BYTES = 16 * 1024
MAX_ZIP_BYTES = 512 * 1024 * 1024

VERSION_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+([.+-][A-Za-z0-9._+-]+)?$")
FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.zip$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
HEX128_RE = re.compile(r"^[0-9a-fA-F]{128}$")
SUMS_LINE_RE = re.compile(r"^([0-9a-fA-F]{64}) [ *]([^/\\]+)$")
ALL_ARCHES = ("all", "x86_64", "aarch64")

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_RELEASES_DIR = REPO_ROOT / "releases"
DEFAULT_PUBLIC_KEY = REPO_ROOT / "src" / "backend" / "app" / "domains" / "system" / "trusted_release_key.pub"


class ManifestError(Exception):
    """清单/签名校验失败（消息中不得包含私钥或 token 内容）。"""


def expected_zip_specs(version: str) -> list[dict[str, str]]:
    """官方 Release 的五个 ZIP 规范（顺序固定）。"""
    return [
        {"name": f"sulan-ndr-{version}-linux-x86_64.zip", "product": PRODUCT, "arch": "x86_64", "kind": "ndr"},
        {"name": f"sulan-ndr-{version}-linux-aarch64.zip", "product": PRODUCT, "arch": "aarch64", "kind": "ndr"},
        {"name": f"sulan-ndr-{version}-offline-all.zip", "product": PRODUCT, "arch": "all", "kind": "ndr"},
        {"name": f"sulan-probe-{version}-linux-x86_64.zip", "product": PROBE_PRODUCT, "arch": "x86_64", "kind": "probe"},
        {"name": f"sulan-probe-{version}-linux-aarch64.zip", "product": PROBE_PRODUCT, "arch": "aarch64", "kind": "probe"},
    ]


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def parse_sha256sums(raw: bytes) -> dict[str, str]:
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise ManifestError("SHA256SUMS 不是合法 UTF-8 文本") from None
    result: dict[str, str] = {}
    for lineno, line in enumerate(text.splitlines(), start=1):
        line = line.rstrip("\r")
        if not line.strip():
            continue
        match = SUMS_LINE_RE.match(line)
        if not match:
            raise ManifestError(f"SHA256SUMS 第 {lineno} 行格式非法")
        digest, name = match.group(1).lower(), match.group(2)
        if name in result:
            raise ManifestError(f"SHA256SUMS 存在重复条目: {name}")
        result[name] = digest
    if not result:
        raise ManifestError("SHA256SUMS 为空")
    return result


def read_release_info(zip_path: Path) -> dict[str, Any]:
    """只读取 ZIP 顶层目录中的 RELEASE.json，不整包解压。"""
    try:
        with zipfile.ZipFile(zip_path) as zf:
            entries = [
                item for item in zf.infolist()
                if item.filename.count("/") == 1 and item.filename.endswith("/RELEASE.json")
            ]
            if len(entries) != 1:
                raise ManifestError(f"{zip_path.name} 缺少唯一的 RELEASE.json")
            if entries[0].file_size > 64 * 1024:
                raise ManifestError(f"{zip_path.name} 的 RELEASE.json 超过大小上限")
            raw = zf.read(entries[0])
    except ManifestError:
        raise
    except (OSError, zipfile.BadZipFile, KeyError):
        raise ManifestError(f"无法读取 {zip_path.name} 的 RELEASE.json") from None
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ManifestError(f"{zip_path.name} 的 RELEASE.json 不是合法 JSON") from None
    if not isinstance(data, dict):
        raise ManifestError(f"{zip_path.name} 的 RELEASE.json 格式非法")
    return data


def _zip_files(release_dir: Path, sums: dict[str, str]) -> list[str]:
    try:
        entries = list(release_dir.iterdir())
    except OSError:
        raise ManifestError("无法列出发布目录") from None
    zips = sorted(item.name for item in entries if item.is_file() and item.name.endswith(".zip"))
    if not zips:
        raise ManifestError(f"发布目录中没有 ZIP 包: {release_dir}")
    for name in zips:
        if (release_dir / name).is_symlink():
            raise ManifestError(f"拒绝符号链接 ZIP 包: {name}")
    listed = set(sums)
    actual = set(zips)
    if actual != listed:
        missing = sorted(listed - actual)
        extra = sorted(actual - listed)
        detail = []
        if missing:
            detail.append("SHA256SUMS 列出但缺失: " + ", ".join(missing))
        if extra:
            detail.append("未在 SHA256SUMS 中: " + ", ".join(extra))
        raise ManifestError("发布目录 ZIP 与 SHA256SUMS 不一致（" + "；".join(detail) + "）")
    return zips


def collect_release_assets(release_dir: Path | str, version: str | None = None) -> dict[str, Any]:
    """校验 5 个 ZIP、SHA256SUMS 与各包 RELEASE.json 一致，返回清单所需数据。"""
    dirp = Path(release_dir)
    if not dirp.is_dir():
        raise ManifestError(f"发布目录不存在: {dirp}")
    sums_path = dirp / SUMS_NAME
    if sums_path.is_symlink() or not sums_path.is_file():
        raise ManifestError(f"缺少 {SUMS_NAME}")
    try:
        sums_raw = sums_path.read_bytes()
    except OSError:
        raise ManifestError(f"无法读取 {SUMS_NAME}") from None
    sums = parse_sha256sums(sums_raw)
    zips = _zip_files(dirp, sums)

    infos: dict[str, dict[str, Any]] = {}
    detected_version = version
    for name in zips:
        info = read_release_info(dirp / name)
        info_version = info.get("version")
        if not isinstance(info_version, str) or not VERSION_RE.match(info_version):
            raise ManifestError(f"{name} 的 RELEASE.json version 非法")
        if detected_version is None:
            detected_version = info_version
        elif info_version != detected_version:
            raise ManifestError(f"发布包版本不一致: {name} 为 {info_version}，期望 {detected_version}")
        infos[name] = info
    if not isinstance(detected_version, str):
        raise ManifestError("无法确定发布版本号")

    specs = expected_zip_specs(detected_version)
    expected_names = {spec["name"] for spec in specs}
    if set(zips) != expected_names:
        missing = sorted(expected_names - set(zips))
        extra = sorted(set(zips) - expected_names)
        detail = []
        if missing:
            detail.append("缺少: " + ", ".join(missing))
        if extra:
            detail.append("多出: " + ", ".join(extra))
        raise ManifestError(f"版本 {detected_version} 的五个发布 ZIP 不完整（" + "；".join(detail) + "）")

    hashes: dict[str, str] = {}
    sizes: dict[str, int] = {}
    expected_build: str | None = None
    expected_build_time: str | None = None
    manifest_assets: list[dict[str, Any]] = []
    for spec in specs:
        name = spec["name"]
        path = dirp / name
        try:
            size = path.stat().st_size
        except OSError:
            raise ManifestError(f"无法读取 {name}") from None
        if size <= 0 or size > MAX_ZIP_BYTES:
            raise ManifestError(f"{name} 大小非法（{size} 字节）")
        actual_sha = sha256_file(path)
        if sums.get(name) != actual_sha:
            raise ManifestError(f"{name} 的 SHA-256 与 SHA256SUMS 不一致")
        info = infos[name]
        if info.get("product") != spec["product"]:
            raise ManifestError(f"{name} 的 RELEASE.json product 非法")
        if info.get("version") != detected_version:
            raise ManifestError(f"{name} 的 RELEASE.json version 与文件名不一致")
        if info.get("arch") != spec["arch"]:
            raise ManifestError(f"{name} 的 RELEASE.json arch 与文件名不一致")
        if info.get("edition") != "release":
            raise ManifestError(f"{name} 的 RELEASE.json edition 必须为 release")
        if info.get("license") != LICENSE:
            raise ManifestError(f"{name} 的 RELEASE.json license 必须为 {LICENSE}")
        build = info.get("build")
        if not isinstance(build, str) or not build or len(build) > 128 or any(ord(ch) < 32 for ch in build):
            raise ManifestError(f"{name} 的 RELEASE.json build 非法")
        build_time = info.get("build_time")
        if not isinstance(build_time, str) or not build_time or len(build_time) > 64:
            raise ManifestError(f"{name} 的 RELEASE.json build_time 非法")
        if expected_build is None:
            expected_build = build
        elif build != expected_build:
            raise ManifestError(f"发布包 build 不一致: {name}")
        if expected_build_time is None:
            expected_build_time = build_time
        elif build_time != expected_build_time:
            raise ManifestError(f"发布包 build_time 不一致: {name}")
        hashes[name] = actual_sha
        sizes[name] = size
        if spec["kind"] == "ndr":
            manifest_assets.append({
                "name": name,
                "arch": spec["arch"],
                "sha256": actual_sha,
                "size": size,
            })

    assert expected_build is not None and expected_build_time is not None
    return {
        "version": detected_version,
        "build": expected_build,
        "build_time": expected_build_time,
        "zips": [spec["name"] for spec in specs],
        "specs": specs,
        "assets": manifest_assets,
        "sha256": hashes,
        "sizes": sizes,
        "release_dir": dirp,
    }


def validate_manifest_obj(manifest: dict[str, Any]) -> None:
    """与后端 _validate_manifest 一致的本地预检（额外字段允许忽略）。"""
    if type(manifest.get("schema")) is not int or manifest.get("schema") != SCHEMA:
        raise ManifestError("清单 schema 必须为整数 1")
    if manifest.get("product") != PRODUCT:
        raise ManifestError(f"清单 product 必须为 {PRODUCT}")
    version = manifest.get("version")
    if not isinstance(version, str) or not VERSION_RE.match(version):
        raise ManifestError("清单 version 非法")
    build = manifest.get("build")
    if not isinstance(build, str) or not build or len(build) > 128 or any(ord(ch) < 32 for ch in build):
        raise ManifestError("清单 build 非法")
    if manifest.get("edition") != "release":
        raise ManifestError("清单 edition 必须为 release")
    assets = manifest.get("assets")
    if not isinstance(assets, list) or not (1 <= len(assets) <= 8):
        raise ManifestError("清单 assets 数量非法")
    seen_arches: set[str] = set()
    seen_names: set[str] = set()
    for item in assets:
        if not isinstance(item, dict):
            raise ManifestError("清单资产条目非法")
        name = item.get("name")
        arch = item.get("arch")
        sha256 = item.get("sha256")
        size = item.get("size")
        if not isinstance(name, str) or not FILENAME_RE.match(name):
            raise ManifestError("清单资产文件名非法")
        if not isinstance(arch, str) or arch not in ALL_ARCHES:
            raise ManifestError("清单资产 arch 非法")
        if not isinstance(sha256, str) or not HEX64_RE.match(sha256):
            raise ManifestError("清单资产 sha256 必须为 64 位小写 hex")
        if type(size) is not int or size <= 0 or size > MAX_ZIP_BYTES:
            raise ManifestError("清单资产 size 非法")
        if arch in seen_arches or name in seen_names:
            raise ManifestError("清单资产 arch/名称重复")
        seen_arches.add(arch)
        seen_names.add(name)


def build_manifest_bytes(release_dir: Path | str, version: str | None = None) -> tuple[bytes, dict[str, Any], dict[str, Any]]:
    meta = collect_release_assets(release_dir, version=version)
    manifest: dict[str, Any] = {
        "schema": SCHEMA,
        "product": PRODUCT,
        "version": meta["version"],
        "build": meta["build"],
        "edition": "release",
        "published_at": meta["build_time"],
        "assets": meta["assets"],
    }
    validate_manifest_obj(manifest)
    raw = (json.dumps(manifest, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
    if len(raw) > MAX_MANIFEST_BYTES:
        raise ManifestError("发布清单超过 128 KiB 上限")
    return raw, manifest, meta


def read_signing_key(path: Path | str) -> Any:
    p = Path(path)
    if p.is_symlink():
        raise ManifestError("签名私钥文件不能是符号链接")
    if not p.is_file():
        raise ManifestError("签名私钥文件不存在或不可读")
    try:
        st = p.stat()
    except OSError:
        raise ManifestError("无法读取签名私钥文件") from None
    if os.name == "posix" and (stat.S_IMODE(st.st_mode) & 0o077):
        raise ManifestError("签名私钥文件权限过宽，请设置为 0600（chmod 600）")
    if st.st_size <= 0 or st.st_size > MAX_PRIVATE_KEY_BYTES:
        raise ManifestError("签名私钥文件大小非法")
    try:
        data = p.read_bytes()
    except OSError:
        raise ManifestError("无法读取签名私钥文件") from None
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    except Exception:
        raise ManifestError("缺少 cryptography 依赖，无法读取签名私钥") from None
    try:
        key = serialization.load_pem_private_key(data, password=None)
    except Exception:
        raise ManifestError("签名私钥格式不可用：需要未加密的 Ed25519 PEM 私钥") from None
    if not isinstance(key, Ed25519PrivateKey):
        raise ManifestError("签名私钥类型错误：需要 Ed25519 私钥")
    return key


def read_signing_key_from_env(key_env: str = KEY_ENV_DEFAULT) -> Any:
    value = os.environ.get(key_env, "").strip()
    if not value:
        raise ManifestError(f"未设置环境变量 {key_env}（应指向本机受限的 Ed25519 私钥文件）")
    return read_signing_key(Path(value))


def sign_manifest_bytes(manifest_raw: bytes, private_key: Any) -> bytes:
    try:
        sig = private_key.sign(manifest_raw)
    except Exception:
        raise ManifestError("Ed25519 签名失败") from None
    if not isinstance(sig, bytes) or len(sig) != 64:
        raise ManifestError("Ed25519 签名结果长度非法")
    return sig


def public_key_fingerprint(public_key: Any) -> str:
    from cryptography.hazmat.primitives import serialization
    raw = public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return hashlib.sha256(raw).hexdigest()


def parse_public_key(raw: bytes) -> tuple[Any, str]:
    if len(raw) > MAX_PUBLIC_KEY_BYTES:
        raise ManifestError("受信公钥文件超过大小上限")
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except Exception:
        raise ManifestError("缺少 cryptography 依赖，无法读取受信公钥") from None
    try:
        stripped = raw.strip()
        if stripped.startswith(b"-----BEGIN"):
            loaded = serialization.load_pem_public_key(stripped)
            if not isinstance(loaded, Ed25519PublicKey):
                raise ManifestError("受信公钥格式无效")
            key = loaded
        else:
            parts: list[str] = []
            for line in raw.decode("ascii").splitlines():
                piece = line.strip()
                if not piece or piece.startswith("#"):
                    continue
                parts.append(piece)
            if not parts:
                raise ManifestError("受信公钥格式无效")
            text = "".join(parts)
            key_bytes: bytes | None = None
            if len(text) == 64:
                try:
                    key_bytes = bytes.fromhex(text)
                except ValueError:
                    key_bytes = None
            if key_bytes is None:
                key_bytes = base64.b64decode(text, validate=True)
            if len(key_bytes) != 32:
                raise ManifestError("受信公钥格式无效")
            key = Ed25519PublicKey.from_public_bytes(key_bytes)
    except ManifestError:
        raise
    except Exception:
        raise ManifestError("受信公钥格式无效（支持 PEM / 64 位 hex / 32 字节 base64）") from None
    return key, public_key_fingerprint(key)


def load_public_key_file(path: Path | str) -> tuple[Any, str]:
    p = Path(path)
    if p.is_symlink() or not p.is_file():
        raise ManifestError(f"受信公钥文件不存在或不可读: {path}")
    try:
        raw = p.read_bytes()
    except OSError:
        raise ManifestError(f"无法读取受信公钥文件: {path}") from None
    return parse_public_key(raw)


def decode_signature(raw: bytes) -> bytes:
    if len(raw) == 64:
        return raw
    if len(raw) == 65 and raw.endswith(b"\n"):
        return raw[:64]
    if len(raw) == 66 and raw.endswith(b"\r\n"):
        return raw[:64]
    try:
        text = raw.decode("ascii").strip()
    except UnicodeDecodeError:
        raise ManifestError("签名文件格式无效") from None
    compact = "".join(text.split())
    if not compact:
        raise ManifestError("签名文件为空")
    if HEX128_RE.match(compact):
        try:
            return bytes.fromhex(compact)
        except ValueError:
            raise ManifestError("签名文件格式无效") from None
    try:
        decoded = base64.b64decode(compact, validate=True)
    except (binascii.Error, ValueError):
        raise ManifestError("签名文件格式无效") from None
    if len(decoded) != 64:
        raise ManifestError("签名文件格式无效")
    return decoded


def verify_manifest_bytes(manifest_raw: bytes, sig_raw: bytes, public_key: Any) -> None:
    if len(manifest_raw) > MAX_MANIFEST_BYTES:
        raise ManifestError("发布清单超过 128 KiB 上限")
    if len(sig_raw) > MAX_SIGNATURE_BYTES:
        raise ManifestError("签名文件超过 4 KiB 上限")
    try:
        from cryptography.exceptions import InvalidSignature
    except Exception:
        raise ManifestError("缺少 cryptography 依赖，无法验签") from None
    sig = decode_signature(sig_raw)
    try:
        public_key.verify(sig, manifest_raw)
    except InvalidSignature:
        raise ManifestError("发布清单签名校验失败") from None
    except Exception:
        raise ManifestError("发布清单签名校验失败") from None


def verify_manifest_files(manifest_path: Path | str, sig_path: Path | str, public_key_path: Path | str) -> str:
    mp, sp = Path(manifest_path), Path(sig_path)
    key, fingerprint = load_public_key_file(public_key_path)
    if mp.is_symlink() or not mp.is_file():
        raise ManifestError("发布清单不存在")
    if sp.is_symlink() or not sp.is_file():
        raise ManifestError("发布清单签名文件不存在")
    try:
        manifest_raw = mp.read_bytes()
        sig_raw = sp.read_bytes()
    except OSError:
        raise ManifestError("无法读取发布清单或签名文件") from None
    verify_manifest_bytes(manifest_raw, sig_raw, key)
    return fingerprint


def _atomic_write(path: Path, data: bytes, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".release-tmp-", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, path)
        try:
            os.chmod(path, mode)
        except OSError:
            pass
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def write_outputs(release_dir: Path | str, *, sign: bool, key_env: str, version: str | None) -> dict[str, Any]:
    dirp = Path(release_dir)
    manifest_raw, manifest, meta = build_manifest_bytes(dirp, version=version)
    sig_raw: bytes | None = None
    key_fingerprint: str | None = None
    if sign:
        private_key = read_signing_key_from_env(key_env)
        sig_raw = sign_manifest_bytes(manifest_raw, private_key)
        verify_manifest_bytes(manifest_raw, sig_raw, private_key.public_key())
        key_fingerprint = public_key_fingerprint(private_key.public_key())
    _atomic_write(dirp / MANIFEST_NAME, manifest_raw)
    if sig_raw is not None:
        _atomic_write(dirp / SIGNATURE_NAME, sig_raw)
    return {
        "manifest": manifest,
        "meta": meta,
        "manifest_sha256": hashlib.sha256(manifest_raw).hexdigest(),
        "signed": sig_raw is not None,
        "fingerprint": key_fingerprint,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="构建/签名/校验溯澜 NDR 在线升级发布清单",
        epilog="私钥仅从 NDR_RELEASE_SIGNING_KEY 指向的受限文件读取；本脚本不会打印或写入私钥。",
    )
    parser.add_argument("--dir", default=str(DEFAULT_RELEASES_DIR), help="发布产物目录（默认仓库根 releases/）")
    parser.add_argument("--version", default=None, help="期望版本号（默认由发布包 RELEASE.json 推导）")
    parser.add_argument("--sign", action="store_true", help="生成 update-manifest.json.sig（需设置 --key-env 指向私钥）")
    parser.add_argument("--key-env", default=KEY_ENV_DEFAULT, help=f"私钥文件路径环境变量名（默认 {KEY_ENV_DEFAULT}）")
    parser.add_argument("--verify", action="store_true", help="校验现有清单与分离签名（不写文件）")
    parser.add_argument("--fingerprint", action="store_true", help="输出受信公钥 SHA-256 指纹（不写文件）")
    parser.add_argument("--public-key", default=str(DEFAULT_PUBLIC_KEY), help="受信公钥文件路径（verify/fingerprint 用）")
    args = parser.parse_args(argv)

    try:
        if args.verify and args.fingerprint:
            raise ManifestError("--verify 与 --fingerprint 不能同时使用")
        if (args.verify or args.fingerprint) and args.sign:
            raise ManifestError("--verify/--fingerprint 不能与 --sign 同时使用")
        if args.fingerprint:
            _, fingerprint = load_public_key_file(args.public_key)
            print(f"公钥算法: Ed25519")
            print(f"公钥指纹 (SHA-256): {fingerprint}")
            return 0
        dirp = Path(args.dir)
        if args.verify:
            fingerprint = verify_manifest_files(dirp / MANIFEST_NAME, dirp / SIGNATURE_NAME, args.public_key)
            print(f"验签通过: {dirp / MANIFEST_NAME}")
            print(f"公钥指纹 (SHA-256): {fingerprint}")
            return 0
        result = write_outputs(dirp, sign=args.sign, key_env=args.key_env, version=args.version)
        manifest = result["manifest"]
        meta = result["meta"]
        print(f"版本: {manifest['version']}  构建: {manifest['build']}  渠道: {manifest['edition']}")
        print(f"发布时间: {manifest['published_at']}")
        print(f"清单资产 ({len(manifest['assets'])}):")
        for asset in manifest["assets"]:
            print(f"  - {asset['name']}  arch={asset['arch']}  size={asset['size']}  sha256={asset['sha256']}")
        print(f"其余随 Release 上传但不进入在线升级清单的 ZIP: {', '.join(n for n in meta['zips'] if n not in {a['name'] for a in manifest['assets']})}")
        print(f"已写入: {dirp / MANIFEST_NAME}")
        print(f"清单 SHA-256: {result['manifest_sha256']}")
        if result["signed"]:
            print(f"已写入签名: {dirp / SIGNATURE_NAME}（Ed25519，覆盖清单精确字节）")
            print(f"公钥指纹 (SHA-256): {result['fingerprint']}")
        else:
            print("警告: 未指定 --sign，仅生成未签名清单；该清单不可用于发布，发布前必须重新执行 --sign。")
        return 0
    except ManifestError as exc:
        print(f"错误: {exc}", file=sys.stderr)
        return 1
    except OSError:
        print("错误: 读写发布产物失败", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
