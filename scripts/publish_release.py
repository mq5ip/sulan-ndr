#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""将已签名发布产物上传到 Gitee Releases（主源）与 GitHub Releases（镜像）。

发布资产：3 个 ZIP（sulan-ndr x86_64、sulan-ndr offline-all、sulan-probe x86_64）、SHA256SUMS、
update-manifest.json、update-manifest.json.sig（共 6 个，仅 x86_64 架构）。

凭据只从环境变量或受限文件读取（不在 argv、URL 或日志中输出）：
- Gitee：GITEE_TOKEN 或 GITEE_TOKEN_FILE
- GitHub：GITHUB_TOKEN / GH_TOKEN 或 GITHUB_TOKEN_FILE

支持 --dry-run：只做本地清单/签名/校验并打印计划，不发起任何网络请求。
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import ssl
import stat
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import release_manifest as rm

GITEE_API = "https://gitee.com/api/v5"
GITHUB_API = "https://api.github.com"
GITHUB_UPLOADS = "https://uploads.github.com"
DEFAULT_GITEE_REPO = "mq5ip/sulan-ndr"
DEFAULT_GITHUB_REPO = "mq5ip/sulan-ndr"
REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_PUBLIC_KEY = REPO_ROOT / "src" / "backend" / "app" / "domains" / "system" / "trusted_release_key.pub"
TAG_RE = re.compile(r"^v[0-9][0-9A-Za-z._+-]{0,63}$")
USER_AGENT = "SulanNDR-ReleasePublisher/1.0"
MAX_NOTES_BYTES = 64 * 1024


class PublishError(Exception):
    """发布失败（消息不包含 token 或私钥）。"""


def _scrub(text: str, secret: str | None = None) -> str:
    if secret:
        text = text.replace(secret, "***")
    text = re.sub(r"(access_token=)[^&\s\"']+", r"\1***", text)
    text = re.sub(r"(Authorization\s*:\s*\S+\s+)\S+", r"\1***", text, flags=re.I)
    return text


def _http_request(method: str, url: str, *, headers: dict[str, str] | None = None, body: bytes | None = None, timeout: float = 60.0) -> tuple[int, bytes, dict[str, str]]:
    """单次 HTTPS 请求；异常信息绝不包含 URL（Gitee 请求 URL 携带 access_token）。"""
    request = urllib.request.Request(url, data=body, headers=headers or {}, method=method)
    context = ssl.create_default_context()
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=context))
    try:
        with opener.open(request, timeout=timeout) as resp:
            status = int(getattr(resp, "status", 0) or resp.getcode())
            payload = resp.read(2 * 1024 * 1024)
            return status, payload, dict(resp.headers.items())
    except urllib.error.HTTPError as exc:
        try:
            payload = exc.read(64 * 1024)
        except Exception:
            payload = b""
        return int(exc.code), payload, dict(exc.headers.items()) if exc.headers is not None else {}
    except (urllib.error.URLError, TimeoutError, OSError):
        raise PublishError("网络请求失败（地址与凭据已隐藏），请检查网络与更新源可达性") from None


def _api_error(provider: str, action: str, status: int, body: bytes, secret: str) -> PublishError:
    snippet = _scrub(body[:1024].decode("utf-8", "replace").strip(), secret)
    if len(snippet) > 300:
        snippet = snippet[:300] + "..."
    return PublishError(f"{provider} {action}失败（HTTP {status}）: {snippet or '无响应内容'}")


def _loads_strict(raw: bytes) -> Any:
    def reject_constant(value: str) -> Any:
        raise ValueError("invalid JSON constant")

    def no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        obj: dict[str, Any] = {}
        for key, value in pairs:
            if key in obj:
                raise ValueError("duplicate JSON key")
            obj[key] = value
        return obj

    return json.loads(raw.decode("utf-8"), object_pairs_hook=no_duplicates, parse_constant=reject_constant)


def _content_type(name: str) -> str:
    if name.endswith(".zip"):
        return "application/zip"
    if name.endswith(".json"):
        return "application/json"
    if name == rm.SUMS_NAME:
        return "text/plain; charset=utf-8"
    return "application/octet-stream"


def verify_release_dir(release_dir: Path | str, public_key_path: Path | str, tag: str | None = None) -> dict[str, Any]:
    dirp = Path(release_dir)
    if not dirp.is_dir():
        raise PublishError(f"发布目录不存在: {dirp}")
    manifest_path = dirp / rm.MANIFEST_NAME
    sig_path = dirp / rm.SIGNATURE_NAME
    if manifest_path.is_symlink() or not manifest_path.is_file():
        raise PublishError("缺少 update-manifest.json（请先执行 release_manifest.py --sign）")
    if sig_path.is_symlink() or not sig_path.is_file():
        raise PublishError("缺少 update-manifest.json.sig（请先执行 release_manifest.py --sign）")
    try:
        fingerprint = rm.verify_manifest_files(manifest_path, sig_path, public_key_path)
    except rm.ManifestError as exc:
        raise PublishError(f"发布清单验签失败: {exc}") from None
    try:
        manifest_raw = manifest_path.read_bytes()
        manifest = _loads_strict(manifest_raw)
    except (OSError, UnicodeDecodeError, ValueError):
        raise PublishError("发布清单不是合法严格 JSON") from None
    if not isinstance(manifest, dict):
        raise PublishError("发布清单格式非法")
    manifest_version = manifest.get("version") if isinstance(manifest.get("version"), str) else None
    try:
        _, expected_manifest, meta = rm.build_manifest_bytes(dirp, version=manifest_version)
    except rm.ManifestError as exc:
        raise PublishError(f"发布产物校验失败: {exc}") from None
    for key in ("schema", "product", "version", "build", "edition", "assets"):
        if manifest.get(key) != expected_manifest.get(key):
            raise PublishError(f"已签名清单的 {key} 与发布包不一致")
    version = expected_manifest["version"]
    tag_value = tag or f"v{version}"
    if not TAG_RE.match(tag_value):
        raise PublishError("发布标签格式非法（需形如 v1.0.0）")
    if tag_value != f"v{version}":
        raise PublishError(f"发布标签 {tag_value} 与清单版本 v{version} 不一致")
    files: list[dict[str, Any]] = []
    for name in list(meta["zips"]) + [rm.SUMS_NAME, rm.MANIFEST_NAME, rm.SIGNATURE_NAME]:
        path = dirp / name
        if path.is_symlink() or not path.is_file():
            raise PublishError(f"缺少发布文件: {name}")
        try:
            size = path.stat().st_size
        except OSError:
            raise PublishError(f"无法读取发布文件: {name}") from None
        files.append({"name": name, "path": path, "size": size, "content_type": _content_type(name)})
    if len(files) != 6:
        raise PublishError("发布资产数量异常（应为 3 个 ZIP + SHA256SUMS + 清单 + 签名）")
    published_at = manifest.get("published_at")
    if not isinstance(published_at, str) or not published_at:
        published_at = meta["build_time"]
    return {
        "release_dir": dirp,
        "manifest": manifest,
        "manifest_sha256": hashlib.sha256(manifest_raw).hexdigest(),
        "meta": meta,
        "tag": tag_value,
        "version": version,
        "build": expected_manifest["build"],
        "published_at": published_at,
        "fingerprint": fingerprint,
        "files": files,
    }


def build_notes(ctx: dict[str, Any], notes_file: str | None) -> str:
    if notes_file:
        path = Path(notes_file)
        try:
            raw = path.read_bytes()
        except OSError:
            raise PublishError("无法读取 --notes-file 指定的发布说明文件") from None
        if len(raw) > MAX_NOTES_BYTES:
            raise PublishError("发布说明文件超过 64 KiB 上限")
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            raise PublishError("发布说明文件不是合法 UTF-8") from None
        if not text.strip():
            raise PublishError("发布说明文件为空")
        return text
    lines = [
        f"# 溯澜 NDR {ctx['version']}",
        "",
        f"- 版本：{ctx['version']}",
        f"- 构建：{ctx['build']}",
        "- 渠道：release（正式版）",
        f"- 构建时间：{ctx['published_at']}",
        "- 许可：MPL-2.0",
        "",
        "## 发布资产",
    ]
    for item in ctx["files"]:
        lines.append(f"- `{item['name']}`（{item['size']} 字节）")
    lines += [
        "",
        "## 校验与升级说明",
        "- 发布包完整性：`sha256sum -c SHA256SUMS`。",
        "- 在线升级清单：`update-manifest.json` 与 `update-manifest.json.sig`（Ed25519 签名覆盖清单精确字节）；仅 `sulan-ndr-*` 两个升级包（x86_64 与 offline-all，均仅含 x86_64 载荷）属于在线升级清单资产，`sulan-probe-*` 为独立探针安装包。",
        "- 在线升级默认从 Gitee Releases 获取最新正式版，需管理员确认并通过受信公钥校验清单签名后才下载升级。",
    ]
    return "\n".join(lines) + "\n"


def _read_secret_file(path_value: str, provider: str) -> str:
    path = Path(path_value).expanduser()
    if path.is_symlink():
        raise PublishError(f"{provider} 令牌文件不能是符号链接")
    if not path.is_file():
        raise PublishError(f"{provider} 令牌文件不存在")
    try:
        st = path.stat()
    except OSError:
        raise PublishError(f"无法读取 {provider} 令牌文件") from None
    if os.name == "posix" and (stat.S_IMODE(st.st_mode) & 0o077):
        raise PublishError(f"{provider} 令牌文件权限过宽，请设置为 0600（chmod 600）")
    try:
        token = path.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeDecodeError):
        raise PublishError(f"无法读取 {provider} 令牌文件") from None
    if not token:
        raise PublishError(f"{provider} 令牌文件为空")
    return token


def token_env_spec(provider: str) -> tuple[list[str], str]:
    if provider == "gitee":
        return ["GITEE_TOKEN"], "GITEE_TOKEN_FILE"
    return ["GITHUB_TOKEN", "GH_TOKEN"], "GITHUB_TOKEN_FILE"


def load_token(provider: str) -> str:
    env_names, file_env = token_env_spec(provider)
    for name in env_names:
        value = os.environ.get(name, "").strip()
        if value:
            return value
    file_value = os.environ.get(file_env, "").strip()
    if file_value:
        return _read_secret_file(file_value, provider)
    joined = " / ".join(env_names)
    raise PublishError(f"缺少 {provider} 发布令牌：请设置环境变量 {joined} 或 {file_env}（不要写入仓库、命令行或日志）")


def token_status(provider: str) -> str:
    env_names, file_env = token_env_spec(provider)
    for name in env_names:
        if os.environ.get(name, "").strip():
            return f"已设置（{name}）"
    if os.environ.get(file_env, "").strip():
        return f"已设置（{file_env} 文件，dry-run 不读取）"
    return "未设置"


def _gitee_call(method: str, path: str, token: str, *, payload: dict[str, Any] | None = None, body: bytes | None = None, headers: dict[str, str] | None = None, timeout: float = 60.0) -> tuple[int, bytes]:
    query = urllib.parse.urlencode({"access_token": token})
    url = f"{GITEE_API}{path}?{query}"
    hdrs = {"Accept": "application/json", "User-Agent": USER_AGENT}
    data = body
    if payload is not None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        hdrs["Content-Type"] = "application/json"
    elif headers:
        hdrs.update(headers)
    status, resp_body, _ = _http_request(method, url, headers=hdrs, body=data, timeout=timeout)
    return status, resp_body


def _github_call(method: str, url_or_path: str, token: str, *, payload: dict[str, Any] | None = None, body: bytes | None = None, headers: dict[str, str] | None = None, timeout: float = 60.0) -> tuple[int, bytes]:
    url = url_or_path if url_or_path.startswith("https://") else GITHUB_API + url_or_path
    hdrs = {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {token}",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": USER_AGENT,
    }
    data = body
    if payload is not None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        hdrs["Content-Type"] = "application/json"
    elif headers:
        hdrs.update(headers)
    status, resp_body, _ = _http_request(method, url, headers=hdrs, body=data, timeout=timeout)
    return status, resp_body


def _multipart_body(filename: str, content: bytes) -> tuple[str, bytes]:
    boundary = "----sulan-ndr-" + os.urandom(16).hex()
    head = (
        f"--{boundary}\r\n"
        f"Content-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\n"
        "Content-Type: application/octet-stream\r\n\r\n"
    ).encode("utf-8")
    tail = f"\r\n--{boundary}--\r\n".encode("ascii")
    return boundary, head + content + tail


def _parse_json(raw: bytes) -> Any:
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None


def _valid_release_id(value: Any) -> bool:
    """Release id must be a non-bool int or a non-empty string."""
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return value >= 0
    if isinstance(value, str):
        return bool(value.strip())
    return False


def _release_from_body(body: bytes) -> dict[str, Any] | None:
    """Return the parsed release dict only when it carries a valid id."""
    data = _parse_json(body)
    if isinstance(data, dict) and _valid_release_id(data.get("id")):
        return data
    return None


def _remote_asset_map(provider: str, assets: Any) -> dict[str, int]:
    """Validate remote asset list and return name -> size."""
    if not isinstance(assets, list):
        raise PublishError(f"{provider} 远端资产列表格式异常（不是数组），拒绝继续")
    mapping: dict[str, int] = {}
    for asset in assets:
        if not isinstance(asset, dict):
            raise PublishError(f"{provider} 远端资产列表存在非法条目，拒绝继续")
        name = asset.get("name")
        size = asset.get("size")
        if not isinstance(name, str) or not name.strip():
            raise PublishError(f"{provider} 远端资产缺少有效名称，拒绝继续")
        # Gitee 会为新 Release 自动生成 vX.Y.Z.zip / vX.Y.Z.tar.gz 源码归档，
        # 其资产条目没有 size 字段，也不是本发布流程的产物；对账时忽略，
        # 避免把平台自动资产误判为同名冲突而阻塞产品资产上传。
        if provider == "gitee" and re.fullmatch(r"v[0-9]+[.][0-9]+[.][0-9]+[.](?:zip|tar[.]gz)", name):
            continue
        if isinstance(size, bool) or not isinstance(size, int) or size < 0:
            raise PublishError(f"{provider} 远端资产 {name} 缺少有效大小，拒绝继续")
        if name in mapping:
            raise PublishError(f"{provider} 远端存在重复资产名 {name}，拒绝继续")
        mapping[name] = size
    return mapping


def plan_reconcile(provider: str, files: list[dict[str, Any]], remote_assets: Any) -> dict[str, Any]:
    """Compare local release files with remote assets.

    Matching name + size is skipped; missing entries are uploaded; a same-name
    asset with a different size is a hard conflict (never overwrite/delete).
    Extra remote assets outside the local manifest are left untouched.
    """
    remote = _remote_asset_map(provider, remote_assets)
    local_names = {item["name"] for item in files}
    matched: list[dict[str, Any]] = []
    missing: list[dict[str, Any]] = []
    conflicts: list[str] = []
    for item in files:
        name = item["name"]
        if name not in remote:
            missing.append(item)
            continue
        if remote[name] == item["size"]:
            matched.append(item)
        else:
            conflicts.append(f"{name}（远端 {remote[name]} 字节，本地 {item['size']} 字节）")
    extras = [name for name in remote if name not in local_names]
    if conflicts:
        raise PublishError(
            f"{provider} 已有同名资产但大小不一致，拒绝覆盖或删除: " + "；".join(conflicts)
        )
    return {"missing": missing, "matched": matched, "extras": extras}


def _print_reconcile_plan(provider: str, plan: dict[str, Any]) -> None:
    print(
        f"[{provider}] 资产对账：已存在且大小一致 {len(plan['matched'])} 个，"
        f"缺失 {len(plan['missing'])} 个，远端额外保留 {len(plan['extras'])} 个"
    )
    for item in plan["matched"]:
        print(f"[{provider}] 已存在且大小一致，跳过 {item['name']}（{item['size']} 字节）")
    for item in plan["missing"]:
        print(f"[{provider}] 缺失待补传 {item['name']}（{item['size']} 字节）")
    for name in plan["extras"]:
        print(f"[{provider}] 远端存在额外资产，保留不删除: {name}")


def publish_gitee(ctx: dict[str, Any], token: str, repo: str, notes: str) -> str:
    tag = ctx["tag"]
    base = f"/repos/{repo}"
    quoted_tag = urllib.parse.quote(tag, safe="")
    status, body = _gitee_call("GET", f"{base}/releases/tags/{quoted_tag}", token)
    existing: dict[str, Any] | None = None
    if status == 200:
        existing = _release_from_body(body)
        # Gitee returns HTTP 200 with body `null` when the release does not exist;
        # only a dict carrying a valid id counts as an existing release.
    elif status != 404:
        raise _api_error("gitee", "检查 Release", status, body, token)

    if existing is not None:
        release = existing
        release_id = release["id"]
        print(f"[gitee] Release {tag} 已存在（id={release_id}），不覆盖、不删除，按资产清单对账续传")
        status, detail_body = _gitee_call("GET", f"{base}/releases/{release_id}", token)
        if status != 200:
            raise _api_error("gitee", "查询已有 Release 资产", status, detail_body, token)
        detail = _parse_json(detail_body)
        if not isinstance(detail, dict) or not isinstance(detail.get("assets"), list):
            raise PublishError("Gitee 已有 Release 详情缺少 assets 列表，无法对账，拒绝继续")
        plan = plan_reconcile("gitee", ctx["files"], detail["assets"])
        _print_reconcile_plan("gitee", plan)
        items_to_upload = plan["missing"]
    else:
        # Gitee API v5 create-tag fields: refs (required), tag_name, tag_message.
        status, body = _gitee_call(
            "POST",
            f"{base}/tags",
            token,
            payload={"refs": "main", "tag_name": tag, "tag_message": f"Release {tag}"},
        )
        if status not in (200, 201):
            text = _scrub(body[:500].decode("utf-8", "replace").lower(), token)
            # A duplicate tag can surface as 400/409/422 with varied wording; only
            # tolerate responses that clearly describe an already-existing tag.
            existing_markers = (
                "already exist",
                "already_exists",
                "already been taken",
                "has been taken",
                "tag_exist",
                "已存在",
                "已经存在",
                "同名标签",
                "标签同名",
                "标签名称重复",
                "标签名重复",
                "标签重复",
            )
            if not (status in (400, 409, 422) and any(marker in text for marker in existing_markers)):
                raise _api_error("gitee", "创建标签", status, body, token)

        # Gitee API v5 create-release requires target_commitish; the live API
        # rejects the request with "target_commitish is missing" even though
        # older docs described it as optional. Keep the branch name explicit.
        status, body = _gitee_call(
            "POST",
            f"{base}/releases",
            token,
            payload={
                "tag_name": tag,
                "target_commitish": "main",
                "name": f"Sulan NDR {ctx['version']}",
                "body": notes,
                "prerelease": False,
            },
        )
        if status not in (200, 201):
            raise _api_error("gitee", "创建 Release", status, body, token)
        release = _parse_json(body)
        if not isinstance(release, dict) or not _valid_release_id(release.get("id")):
            raise PublishError("gitee 创建 Release 响应缺少 id")
        release_id = release["id"]
        plan = plan_reconcile("gitee", ctx["files"], [])
        items_to_upload = plan["missing"]

    for item in items_to_upload:
        try:
            content = item["path"].read_bytes()
        except OSError:
            raise PublishError(f"无法读取发布文件: {item['name']}") from None
        # Gitee attach_files expects multipart/form-data with the part named
        # "file" and returns AttachFile carrying browser_download_url.
        boundary, multipart = _multipart_body(item["name"], content)
        status, body = _gitee_call(
            "POST",
            f"{base}/releases/{release_id}/attach_files",
            token,
            body=multipart,
            headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
            timeout=600.0,
        )
        if status not in (200, 201):
            raise _api_error("gitee", f"上传 {item['name']}", status, body, token)
        result = _parse_json(body)
        if not isinstance(result, dict) or not result.get("browser_download_url"):
            raise PublishError(f"gitee 上传 {item['name']} 响应异常：缺少下载地址")
        print(f"[gitee] 已上传 {item['name']}（{item['size']} 字节）")
    html_url = release.get("html_url")
    return html_url if isinstance(html_url, str) and html_url else f"https://gitee.com/{repo}/releases/tag/{tag}"


def publish_github(ctx: dict[str, Any], token: str, repo: str, notes: str) -> str:
    tag = ctx["tag"]
    quoted_tag = urllib.parse.quote(tag, safe="")
    status, body = _github_call("GET", f"/repos/{repo}/releases/tags/{quoted_tag}", token)
    existing: dict[str, Any] | None = None
    if status == 200:
        existing = _release_from_body(body)
        if existing is None:
            raise PublishError(f"GitHub 检查 Release 返回 200 但响应缺少有效 id，拒绝继续以免覆盖已有 Release（{tag}）")
    elif status != 404:
        raise _api_error("github", "检查 Release", status, body, token)

    if existing is not None:
        release = existing
        release_id = release["id"]
        html_url = release.get("html_url") if isinstance(release.get("html_url"), str) and release.get("html_url") else f"https://github.com/{repo}/releases/tag/{tag}"
        print(f"[github] Release {tag} 已存在（id={release_id}），不覆盖、不删除，按资产清单对账续传")
        status, assets_body = _github_call(
            "GET", f"/repos/{repo}/releases/{release_id}/assets?per_page=100", token
        )
        if status != 200:
            raise _api_error("github", "查询已有 Release 资产", status, assets_body, token)
        assets = _parse_json(assets_body)
        if not isinstance(assets, list):
            raise PublishError("GitHub 已有 Release 资产列表响应异常，无法对账，拒绝继续")
        plan = plan_reconcile("github", ctx["files"], assets)
        _print_reconcile_plan("github", plan)
        items_to_upload = plan["missing"]
    else:
        status, body = _github_call(
            "POST",
            f"/repos/{repo}/releases",
            token,
            payload={
                "tag_name": tag,
                "target_commitish": "main",
                "name": f"Sulan NDR {ctx['version']}",
                "body": notes,
                "draft": False,
                "prerelease": False,
            },
        )
        if status not in (200, 201):
            raise _api_error("github", "创建 Release", status, body, token)
        release = _parse_json(body)
        if not isinstance(release, dict) or not _valid_release_id(release.get("id")):
            raise PublishError("github 创建 Release 响应缺少 id")
        release_id = release["id"]
        html_url = release.get("html_url") if isinstance(release.get("html_url"), str) and release.get("html_url") else f"https://github.com/{repo}/releases/tag/{tag}"
        plan = plan_reconcile("github", ctx["files"], [])
        items_to_upload = plan["missing"]

    for item in items_to_upload:
        try:
            content = item["path"].read_bytes()
        except OSError:
            raise PublishError(f"无法读取发布文件: {item['name']}") from None
        upload_url = (
            f"{GITHUB_UPLOADS}/repos/{repo}/releases/{release_id}/assets?"
            + urllib.parse.urlencode({"name": item["name"]})
        )
        status, body = _github_call(
            "POST",
            upload_url,
            token,
            body=content,
            headers={"Content-Type": item["content_type"]},
            timeout=600.0,
        )
        if status not in (200, 201):
            raise _api_error("github", f"上传 {item['name']}", status, body, token)
        result = _parse_json(body)
        if not isinstance(result, dict) or not result.get("browser_download_url"):
            raise PublishError(f"github 上传 {item['name']} 响应异常：缺少下载地址")
        print(f"[github] 已上传 {item['name']}（{item['size']} 字节）")
    return html_url


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="将已签名的溯澜 NDR 发布产物上传到 Gitee Releases 与 GitHub Releases",
        epilog="凭据仅从环境变量或受限文件读取；--dry-run 不发起任何网络请求。",
    )
    parser.add_argument("--provider", choices=["gitee", "github", "all"], default="all", help="发布目标（默认 all：Gitee 主源 + GitHub 镜像）")
    parser.add_argument("--tag", default=None, help="发布标签（默认 v<清单 version>，必须与清单版本一致）")
    parser.add_argument("--dir", default=str(rm.DEFAULT_RELEASES_DIR), help="发布产物目录（默认仓库根 releases/）")
    parser.add_argument("--public-key", default=str(DEFAULT_PUBLIC_KEY), help="受信公钥文件路径")
    parser.add_argument("--notes-file", default=None, help="自定义 Release 说明（UTF-8，≤64 KiB）")
    parser.add_argument("--gitee-repo", default=DEFAULT_GITEE_REPO, help="Gitee 仓库 owner/name")
    parser.add_argument("--github-repo", default=DEFAULT_GITHUB_REPO, help="GitHub 仓库 owner/name")
    parser.add_argument("--dry-run", action="store_true", help="只做本地校验并打印发布计划，不联网、不创建 Release、不上传")
    args = parser.parse_args(argv)
    providers = ["gitee", "github"] if args.provider == "all" else [args.provider]
    try:
        ctx = verify_release_dir(args.dir, args.public_key, tag=args.tag)
        notes = build_notes(ctx, args.notes_file)
        repos = {"gitee": args.gitee_repo, "github": args.github_repo}
        total = sum(item["size"] for item in ctx["files"])
        print(f"版本 {ctx['version']}  构建 {ctx['build']}  渠道 release  标签 {ctx['tag']}")
        print(f"发布目录: {ctx['release_dir']}")
        print(f"签名校验: 通过（公钥指纹 {ctx['fingerprint']}）")
        print(f"待上传资产（{len(ctx['files'])} 个，共 {total} 字节）:")
        for item in ctx["files"]:
            print(f"  - {item['name']}  {item['size']} 字节  {item['content_type']}")
        for provider in providers:
            if provider == "gitee":
                print(f"Gitee 发布目标: https://gitee.com/{repos[provider]}/releases/tag/{ctx['tag']}")
            else:
                print(f"GitHub 发布目标: https://github.com/{repos[provider]}/releases/tag/{ctx['tag']}")
        if args.dry_run:
            print("[DRY-RUN] 资产对账计划（不联网、不查询远端已有资产）：")
            print("  - 已有：正式发布时按名称+大小核对，一致则跳过已有资产")
            print("  - 缺失：仅补传远端缺失的资产")
            print("  - 冲突：远端同名资产大小不一致时 fail-closed 失败，不覆盖、不删除")
            print("[DRY-RUN] 凭据状态（不读取、不显示内容）:")
            for provider in providers:
                print(f"  - {provider}: {token_status(provider)}")
            print("[DRY-RUN] 未发送任何网络请求；未创建标签/Release；未上传任何文件；未发布任何内容。")
            return 0
        tokens = {provider: load_token(provider) for provider in providers}
        for provider in providers:
            if provider == "gitee":
                url = publish_gitee(ctx, tokens[provider], repos[provider], notes)
            else:
                url = publish_github(ctx, tokens[provider], repos[provider], notes)
            print(f"[{provider}] 发布完成: {url}")
        return 0
    except PublishError as exc:
        print(f"错误: {_scrub(str(exc))}", file=sys.stderr)
        return 1
    except rm.ManifestError as exc:
        print(f"错误: {_scrub(str(exc))}", file=sys.stderr)
        return 1
    except OSError:
        print("错误: 读取发布文件失败", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
