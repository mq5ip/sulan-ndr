"""Online automatic upgrade backend (t2).

Complements the offline full-machine upgrade module: checks Gitee Releases
(default) for a signed release manifest, verifies the detached Ed25519
signature over the exact manifest bytes, streams the release ZIP while
verifying its manifest SHA-256/size, validates it with the existing offline
ZIP validator and enqueues it through the existing offline helper queue.

No database tables are added. See docs/API.md and docs/modules/system.md.
"""
from __future__ import annotations

import base64
import binascii
import copy
import hashlib
import json
import logging
import os
import re
import shutil
import ssl
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlsplit

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_pem_public_key
from sqlalchemy.orm import Session

from app.core import outbound
from app.core.audit import write_audit
from app.core.confirm import require_confirm_token
from app.core.errors import AppError
from . import offline_upgrade

logger = logging.getLogger("ndr.online_upgrade")

# --- contract constants ---
DEFAULT_RELEASE_API_URL = "https://gitee.com/api/v5/repos/mq5ip/sulan-ndr/releases/latest"
GITEE_REPOSITORY = "mq5ip/sulan-ndr"
ENV_SOURCE_URL = "NDR_ONLINE_UPGRADE_URL"
MANIFEST_ASSET_NAME = "update-manifest.json"
SIGNATURE_ASSET_NAME = "update-manifest.json.sig"
TRUSTED_KEY_PATH = Path(__file__).with_name("trusted_release_key.pub")
MANIFEST_SCHEMA = 1
MAX_RELEASE_API_BYTES = 512 * 1024
MAX_MANIFEST_BYTES = offline_upgrade.MAX_MANIFEST_BYTES
MAX_SIGNATURE_BYTES = 4096
MAX_PUBLIC_KEY_BYTES = 8192
MAX_ASSETS = 8
MAX_REDIRECTS = 3
HTTP_TIMEOUT_SECONDS = 20.0
DOWNLOAD_DEADLINE_SECONDS = 900.0
_READ_CHUNK = 64 * 1024
_USER_AGENT = "SulanNDR-OnlineUpgrade/1.0"
_REDIRECT_CODES = (301, 302, 303, 307, 308)
_HEX128_RE = re.compile(r"^[0-9a-fA-F]{128}$")

CONFIRM_ACTION = "system.online_upgrade"
CONFIRM_TARGET = "system"
AUDIT_CHECK_ACTION = "system.online_upgrade.check"
AUDIT_SUBMIT_ACTION = "system.online_upgrade.submit"
AUDIT_RESOURCE_TYPE_CHECK = "online_upgrade"
AUDIT_RESOURCE_TYPE_JOB = "offline_upgrade_job"
AUTO_CHECK_JOB_NAME = "online_upgrade_auto_check"
ENV_AUTO_CHECK = "NDR_ONLINE_UPGRADE_AUTO_CHECK"
ENV_AUTO_CHECK_INTERVAL = "NDR_ONLINE_UPGRADE_CHECK_INTERVAL_SECONDS"
AUTO_CHECK_DEFAULT_INTERVAL_SECONDS = 21600
AUTO_CHECK_MIN_INTERVAL_SECONDS = 300
AUTO_CHECK_MAX_INTERVAL_SECONDS = 7 * 86400
AUTO_CHECK_DEFAULT_INITIAL_DELAY_SECONDS = 20

_CACHE_LIMIT = 16
_CACHE: dict[str, dict[str, Any]] = {}
_CACHE_LOCK = threading.Lock()
_SUBMIT_LOCK = threading.Lock()


# ---------------------------------------------------------------------------
# HTTP fetch layer (test-injectable via _open_once)
# ---------------------------------------------------------------------------
class _FetchFailure(Exception):
    def __init__(self, reason: str, message: str, status_code: int | None = None, details: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.reason = reason
        self.message = message
        self.status_code = status_code
        self.details = details or {}


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _default_open(url: str, timeout: float) -> Any:
    context = ssl.create_default_context()
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPSHandler(context=context),
        _NoRedirectHandler(),
    )
    request = urllib.request.Request(
        url,
        headers={"User-Agent": _USER_AGENT, "Accept": "application/json, application/octet-stream;q=0.9, */*;q=0.5"},
        method="GET",
    )
    return opener.open(request, timeout=timeout)


def _open_once(url: str, timeout: float) -> Any:
    """Perform one HTTPS GET without following redirects. Tests replace this."""
    try:
        return _default_open(url, timeout)
    except urllib.error.HTTPError as exc:
        code = int(getattr(exc, "code", 0) or 0)
        if code in _REDIRECT_CODES:
            return exc
        try:
            exc.close()
        except Exception:
            pass
        raise _FetchFailure("update_source_unreachable", f"更新源返回 HTTP {code}", status_code=code) from None
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise _FetchFailure("update_source_unreachable", "无法连接更新源") from exc


def _close_quietly(resp: Any) -> None:
    if resp is None:
        return
    try:
        resp.close()
    except Exception:
        pass


def _http_status(resp: Any) -> int:
    status = getattr(resp, "status", None)
    if status is None:
        status = getattr(resp, "code", None)
    if status is None:
        getcode = getattr(resp, "getcode", None)
        if callable(getcode):
            try:
                status = getcode()
            except Exception:
                status = None
    try:
        return int(status)
    except (TypeError, ValueError):
        return 0


def _header(headers: Any, name: str) -> str | None:
    if headers is None:
        return None
    value: Any = None
    try:
        value = headers.get(name)
    except Exception:
        value = None
    if value is None:
        target = name.lower()
        try:
            for key, item in headers.items():
                if str(key).lower() == target:
                    value = item
                    break
        except Exception:
            value = None
    if isinstance(value, (list, tuple)):
        value = value[0] if value else None
    if value is None:
        return None
    return str(value)


def _open_checked(url: str, *, timeout: float) -> tuple[Any, str]:
    """Validate each hop (HTTPS + outbound SSRF guard) and follow at most MAX_REDIRECTS."""
    current = url
    for hop in range(MAX_REDIRECTS + 1):
        try:
            outbound.check_outbound_url(
                current,
                allow_local=False,
                allow_private=False,
                field="online_upgrade_url",
                require_https=True,
            )
        except AppError as exc:
            raise _FetchFailure("outbound_blocked", getattr(exc, "message", "更新源地址被出站策略拒绝")) from None
        try:
            resp = _open_once(current, timeout)
        except _FetchFailure:
            raise
        except Exception as exc:
            raise _FetchFailure("update_source_unreachable", "无法连接更新源") from exc
        status = _http_status(resp)
        if status in _REDIRECT_CODES:
            location = _header(getattr(resp, "headers", None), "Location")
            _close_quietly(resp)
            if hop >= MAX_REDIRECTS:
                raise _FetchFailure("too_many_redirects", "更新源重定向次数过多")
            if not location:
                raise _FetchFailure("redirect_invalid", "更新源返回了缺少 Location 的重定向")
            try:
                next_url = urljoin(current, location.strip())
            except ValueError:
                raise _FetchFailure("redirect_invalid", "更新源重定向地址非法") from None
            if (urlsplit(next_url).scheme or "").lower() != "https":
                raise _FetchFailure("redirect_insecure", "更新源重定向必须使用 https")
            current = next_url
            continue
        if status < 200 or status >= 300:
            _close_quietly(resp)
            raise _FetchFailure("update_source_unreachable", f"更新源返回 HTTP {status}", status_code=status)
        return resp, current
    raise _FetchFailure("too_many_redirects", "更新源重定向次数过多")


def _read_limited(
    resp: Any,
    max_bytes: int,
    deadline: float,
    *,
    too_large_reason: str,
    too_large_message: str,
) -> bytes:
    length = _header(getattr(resp, "headers", None), "Content-Length")
    if length is not None:
        try:
            declared = int(length.strip())
        except ValueError:
            declared = None
        if declared is not None and declared > max_bytes:
            raise _FetchFailure(too_large_reason, too_large_message)
    chunks: list[bytes] = []
    total = 0
    while True:
        if time.monotonic() > deadline:
            raise _FetchFailure("download_timeout", "读取更新源响应超时")
        try:
            chunk = resp.read(_READ_CHUNK)
        except _FetchFailure:
            raise
        except Exception as exc:
            raise _FetchFailure("update_source_unreachable", "读取更新源响应失败") from exc
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise _FetchFailure(too_large_reason, too_large_message)
        chunks.append(chunk)
    return b"".join(chunks)


def _fetch_small(url: str, *, max_bytes: int, too_large_reason: str, too_large_message: str) -> bytes:
    resp, _final_url = _open_checked(url, timeout=HTTP_TIMEOUT_SECONDS)
    try:
        return _read_limited(
            resp,
            max_bytes,
            time.monotonic() + HTTP_TIMEOUT_SECONDS,
            too_large_reason=too_large_reason,
            too_large_message=too_large_message,
        )
    finally:
        _close_quietly(resp)


def _download_asset(
    url: str,
    dest: Path,
    *,
    expected_size: int,
    expected_sha256: str,
    deadline: float,
) -> None:
    resp, _final_url = _open_checked(url, timeout=HTTP_TIMEOUT_SECONDS)
    hasher = hashlib.sha256()
    total = 0
    fd: int | None = None
    try:
        length = _header(getattr(resp, "headers", None), "Content-Length")
        if length is not None:
            try:
                declared = int(length.strip())
            except ValueError:
                declared = None
            if declared is not None and declared > expected_size:
                raise _FetchFailure(
                    "size_mismatch",
                    f"升级包大小与发布清单不一致（清单声明 {expected_size} 字节，响应声明 {declared} 字节）",
                    details={"expected_size": expected_size, "declared_size": declared},
                )
        fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o640)
        with os.fdopen(fd, "wb") as handle:
            fd = None
            while True:
                if time.monotonic() > deadline:
                    raise _FetchFailure("download_timeout", "下载升级包超时")
                try:
                    chunk = resp.read(_READ_CHUNK)
                except _FetchFailure:
                    raise
                except Exception as exc:
                    raise _FetchFailure("update_source_unreachable", "读取升级包失败") from exc
                if not chunk:
                    break
                total += len(chunk)
                if total > expected_size:
                    raise _FetchFailure(
                        "size_mismatch",
                        f"升级包大小与发布清单不一致（清单声明 {expected_size} 字节，实际超过该大小）",
                        details={"expected_size": expected_size, "actual_size": total},
                    )
                hasher.update(chunk)
                handle.write(chunk)
            handle.flush()
            os.fsync(handle.fileno())
    except Exception:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            dest.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    finally:
        _close_quietly(resp)
    if total != expected_size:
        try:
            dest.unlink(missing_ok=True)
        except OSError:
            pass
        raise _FetchFailure(
            "size_mismatch",
            f"升级包大小与发布清单不一致（清单声明 {expected_size} 字节，实际 {total} 字节）",
            details={"expected_size": expected_size, "actual_size": total},
        )
    actual = hasher.hexdigest()
    if actual != expected_sha256:
        try:
            dest.unlink(missing_ok=True)
        except OSError:
            pass
        raise _FetchFailure(
            "sha256_mismatch",
            "升级包 SHA-256 与发布清单不一致",
            details={"expected": expected_sha256, "actual": actual},
        )


def _fetch_error_to_app(exc: _FetchFailure) -> AppError:
    if exc.reason in ("size_mismatch", "sha256_mismatch"):
        details = {"reason": exc.reason}
        details.update(exc.details)
        return AppError(422, "CHECKSUM_MISMATCH", exc.message, details=details)
    if exc.reason == "outbound_blocked":
        return AppError(
            422,
            "VALIDATION_ERROR",
            exc.message,
            details={"reason": "outbound_blocked", "field": "online_upgrade_url"},
        )
    return AppError(503, "SERVICE_UNAVAILABLE", exc.message, details={"reason": exc.reason})


# ---------------------------------------------------------------------------
# Source / public key / manifest / signature
# ---------------------------------------------------------------------------
def _source_info() -> dict[str, Any]:
    raw = os.environ.get(ENV_SOURCE_URL)
    override = raw.strip() if isinstance(raw, str) else ""
    is_override = bool(override)
    url = override if is_override else DEFAULT_RELEASE_API_URL
    info: dict[str, Any] = {
        "url": url if len(url) <= 2048 else url[:2048],
        "default": not is_override,
        "override": is_override,
        "repository": GITEE_REPOSITORY,
        "host": None,
        "valid": False,
        "reason": None,
        "message": None,
        "error": None,
    }
    try:
        hostname = urlsplit(url).hostname
    except ValueError:
        hostname = None
    info["host"] = (hostname or "").lower() or None
    try:
        clean = outbound.validate_outbound_url(
            url,
            allow_local=False,
            allow_private=False,
            field="online_upgrade_url",
            max_length=2048,
            resolve=False,
            require_https=True,
        )
        info["url"] = clean
        info["valid"] = True
    except AppError as exc:
        details = exc.details if isinstance(exc.details, dict) else {}
        info["reason"] = details.get("reason") or "invalid_url"
        info["message"] = exc.message
        info["error"] = exc
    return info


def _public_source(source: dict[str, Any]) -> dict[str, Any]:
    url = source.get("url")
    return {
        "url": str(url)[:2048] if isinstance(url, str) else None,
        "default": bool(source.get("default")),
        "override": bool(source.get("override")),
        "repository": source.get("repository"),
        "host": source.get("host"),
    }


def _load_public_key() -> tuple[Ed25519PublicKey | None, str | None, str | None]:
    path = Path(TRUSTED_KEY_PATH)
    try:
        if path.is_symlink():
            return None, None, "public_key_invalid"
        if not path.is_file():
            return None, None, "public_key_missing"
        if path.stat().st_size > MAX_PUBLIC_KEY_BYTES:
            return None, None, "public_key_invalid"
        raw = path.read_bytes()
    except OSError:
        return None, None, "public_key_unreadable"
    key: Ed25519PublicKey | None = None
    try:
        stripped = raw.strip()
        if stripped.startswith(b"-----BEGIN"):
            loaded = load_pem_public_key(stripped)
            if not isinstance(loaded, Ed25519PublicKey):
                return None, None, "public_key_invalid"
            key = loaded
        else:
            parts: list[str] = []
            for line in raw.decode("ascii").splitlines():
                piece = line.strip()
                if not piece or piece.startswith("#"):
                    continue
                parts.append(piece)
            if not parts:
                return None, None, "public_key_invalid"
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
                return None, None, "public_key_invalid"
            key = Ed25519PublicKey.from_public_bytes(key_bytes)
    except Exception:
        return None, None, "public_key_invalid"
    if key is None:
        return None, None, "public_key_invalid"
    fingerprint = hashlib.sha256(key.public_bytes(Encoding.Raw, PublicFormat.Raw)).hexdigest()
    return key, fingerprint, None


def _decode_signature(raw: bytes) -> bytes:
    if len(raw) == 64:
        return raw
    if len(raw) == 65 and raw.endswith(b"\n"):
        return raw[:64]
    if len(raw) == 66 and raw.endswith(b"\r\n"):
        return raw[:64]
    try:
        text = raw.decode("ascii").strip()
    except UnicodeDecodeError:
        raise AppError(422, "SIGNATURE_INVALID", "发布清单签名文件格式无效", details={"reason": "signature_format_invalid"}) from None
    compact = "".join(text.split())
    if not compact:
        raise AppError(422, "SIGNATURE_INVALID", "发布清单签名文件为空", details={"reason": "signature_format_invalid"})
    if _HEX128_RE.match(compact):
        try:
            return bytes.fromhex(compact)
        except ValueError:
            raise AppError(422, "SIGNATURE_INVALID", "发布清单签名文件格式无效", details={"reason": "signature_format_invalid"}) from None
    try:
        decoded = base64.b64decode(compact, validate=True)
    except (binascii.Error, ValueError):
        raise AppError(422, "SIGNATURE_INVALID", "发布清单签名文件格式无效", details={"reason": "signature_format_invalid"}) from None
    if len(decoded) != 64:
        raise AppError(422, "SIGNATURE_INVALID", "发布清单签名文件格式无效", details={"reason": "signature_format_invalid"})
    return decoded


def _verify_signature(key: Ed25519PublicKey, sig_raw: bytes, manifest_raw: bytes) -> None:
    sig = _decode_signature(sig_raw)
    try:
        key.verify(sig, manifest_raw)
    except InvalidSignature:
        raise AppError(422, "SIGNATURE_INVALID", "发布清单签名校验失败", details={"reason": "invalid_signature"}) from None
    except Exception:
        raise AppError(422, "SIGNATURE_INVALID", "发布清单签名校验失败", details={"reason": "invalid_signature"}) from None


def _reject_constant(value: str) -> Any:
    raise ValueError("invalid JSON constant")


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key")
        obj[key] = value
    return obj


def _loads_strict(raw: bytes) -> Any:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("not utf-8") from None
    return json.loads(text, object_pairs_hook=_no_duplicate_keys, parse_constant=_reject_constant)


def _manifest_invalid(message: str, reason: str = "manifest_invalid") -> AppError:
    return AppError(422, "PACKAGE_INVALID", message, details={"reason": reason})


def _validate_manifest(raw: bytes) -> dict[str, Any]:
    try:
        manifest = _loads_strict(raw)
    except (ValueError, json.JSONDecodeError):
        raise _manifest_invalid("发布清单不是合法 JSON") from None
    if not isinstance(manifest, dict):
        raise _manifest_invalid("发布清单格式非法")
    schema = manifest.get("schema")
    if type(schema) is not int or schema != MANIFEST_SCHEMA:
        raise _manifest_invalid("发布清单 schema 不受支持")
    product = manifest.get("product")
    if product != offline_upgrade.PRODUCT:
        raise AppError(
            422,
            "PRODUCT_MISMATCH",
            "发布清单产品名不匹配",
            details={"reason": "manifest_product_mismatch", "expected": offline_upgrade.PRODUCT},
        )
    version = manifest.get("version")
    if not isinstance(version, str) or not offline_upgrade.VERSION_RE.match(version):
        raise _manifest_invalid("发布清单 version 非法")
    build = manifest.get("build")
    if not isinstance(build, str) or not build or len(build) > 128 or any(ord(ch) < 32 for ch in build):
        raise _manifest_invalid("发布清单 build 非法")
    edition = manifest.get("edition")
    if edition != "release":
        raise AppError(
            422,
            "EDITION_INVALID",
            "发布清单 edition 必须为 release",
            details={"reason": "edition_not_release", "actual": edition if isinstance(edition, str) else None},
        )
    assets = manifest.get("assets")
    if not isinstance(assets, list) or not (1 <= len(assets) <= MAX_ASSETS):
        raise _manifest_invalid("发布清单 assets 非法", "manifest_assets_invalid")
    seen_arches: set[str] = set()
    seen_names: set[str] = set()
    normalized: list[dict[str, Any]] = []
    for item in assets:
        if not isinstance(item, dict):
            raise _manifest_invalid("发布清单资产条目非法", "manifest_assets_invalid")
        name = item.get("name")
        arch = item.get("arch")
        sha256 = item.get("sha256")
        size = item.get("size")
        if not isinstance(name, str) or not offline_upgrade.FILENAME_RE.match(name):
            raise _manifest_invalid("发布清单资产文件名非法", "manifest_assets_invalid")
        if not isinstance(arch, str) or arch not in offline_upgrade.ALL_ARCHES:
            raise _manifest_invalid("发布清单资产架构非法", "manifest_assets_invalid")
        if not isinstance(sha256, str) or not offline_upgrade.HEX64_RE.match(sha256):
            raise _manifest_invalid("发布清单资产摘要非法", "manifest_assets_invalid")
        if type(size) is not int or size <= 0:
            raise _manifest_invalid("发布清单资产大小非法", "manifest_assets_invalid")
        if size > offline_upgrade.MAX_ZIP_BYTES:
            raise AppError(
                413,
                "PAYLOAD_TOO_LARGE",
                "发布清单声明的升级包超过大小上限",
                details={
                    "reason": "asset_too_large",
                    "asset": name,
                    "size": size,
                    "max_zip_bytes": offline_upgrade.MAX_ZIP_BYTES,
                },
            )
        if arch in seen_arches or name in seen_names:
            raise _manifest_invalid("发布清单资产重复", "manifest_assets_invalid")
        seen_arches.add(arch)
        seen_names.add(name)
        normalized.append({"name": name, "arch": arch, "sha256": sha256, "size": size})
    return {
        "schema": MANIFEST_SCHEMA,
        "product": product,
        "version": version,
        "build": build,
        "edition": "release",
        "assets": normalized,
    }


def _is_newer(latest: dict[str, Any], current: dict[str, Any]) -> bool:
    target_version = str(latest.get("version") or "")
    target_build = str(latest.get("build") or "")
    current_version = str(current.get("version") or "")
    current_build = str(current.get("build") or "")
    target_tuple = offline_upgrade._version_tuple(target_version)
    current_tuple = offline_upgrade._version_tuple(current_version)
    if target_tuple is None or current_tuple is None:
        return False
    if target_tuple != current_tuple:
        return target_tuple > current_tuple
    return offline_upgrade._build_sort_key(target_build) > offline_upgrade._build_sort_key(current_build)


def _select_asset_arch(machine: str, assets: list[dict[str, Any]]) -> dict[str, Any] | None:
    arches = {item["arch"] for item in assets}
    if machine in arches:
        selected_arch = machine
    elif "all" in arches:
        selected_arch = "all"
    else:
        return None
    for item in assets:
        if item["arch"] == selected_arch:
            return item
    return None


def _pick_asset_url(item: dict[str, Any]) -> str | None:
    for key in ("browser_download_url", "download_url", "url"):
        value = item.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


# ---------------------------------------------------------------------------
# Check + cache + status
# ---------------------------------------------------------------------------
def _cache_key(home: Path) -> str:
    return str(home)


def _get_cached(home: Path) -> dict[str, Any] | None:
    with _CACHE_LOCK:
        entry = _CACHE.get(_cache_key(home))
        return copy.deepcopy(entry) if entry is not None else None


def _store_cache(home: Path, entry: dict[str, Any]) -> None:
    with _CACHE_LOCK:
        key = _cache_key(home)
        _CACHE[key] = copy.deepcopy(entry)
        while len(_CACHE) > _CACHE_LIMIT:
            oldest = next(iter(_CACHE))
            _CACHE.pop(oldest, None)


def reset_cache() -> None:
    """Clear the in-memory check cache (used by tests)."""
    with _CACHE_LOCK:
        _CACHE.clear()


def _public_check(entry: dict[str, Any]) -> dict[str, Any]:
    data = copy.deepcopy(entry)
    for key in list(data.keys()):
        if key.startswith("_"):
            data.pop(key, None)
    return data


def _perform_check(home: Path, current: dict[str, Any], source: dict[str, Any] | None = None) -> dict[str, Any]:
    checked_at = offline_upgrade._utcnow()
    if source is None:
        source = _source_info()
    key, fingerprint, _key_error = _load_public_key()
    signature: dict[str, Any] = {
        "algorithm": "ed25519",
        "key_configured": key is not None,
        "key_fingerprint": fingerprint,
        "status": "unchecked",
        "message": None,
        "checked_at": None,
    }
    result: dict[str, Any] = {
        "ok": False,
        "checked_at": checked_at,
        "reason": None,
        "message": None,
        "current": current,
        "source": _public_source(source),
        "signature": signature,
        "update_available": False,
        "latest": None,
        "_error": None,
        "_asset_url": None,
        "_source_url": source.get("url"),
    }

    def fail(reason: str, message: str, error: AppError | None = None, signature_status: str | None = None) -> dict[str, Any]:
        result["ok"] = False
        result["reason"] = reason
        result["message"] = message
        result["update_available"] = False
        result["latest"] = None
        if error is not None:
            result["_error"] = error
        if signature_status is not None:
            signature["status"] = signature_status
            signature["message"] = message
            signature["checked_at"] = checked_at
        return result

    def sig_invalid(message: str, reason: str = "invalid_signature") -> dict[str, Any]:
        return fail(
            reason,
            message,
            AppError(422, "SIGNATURE_INVALID", message, details={"reason": reason}),
            signature_status="invalid",
        )

    capability = offline_upgrade.get_status()
    if not capability.get("supported"):
        reason = capability.get("reason") or "unsupported"
        message = capability.get("guidance") or "当前环境不支持系统内在线升级"
        return fail(
            reason,
            message,
            AppError(
                409,
                "OFFLINE_UPGRADE_UNSUPPORTED",
                "当前环境不支持系统内在线升级",
                details={"reason": reason, "guidance": capability.get("guidance")},
            ),
        )
    if key is None:
        message = "内置受信发布公钥不可用，无法校验发布清单签名"
        return fail(
            "public_key_unavailable",
            message,
            AppError(503, "SERVICE_UNAVAILABLE", message, details={"reason": "public_key_unavailable"}),
            signature_status="unavailable",
        )
    if not source.get("valid"):
        error = source.get("error")
        return fail(
            source.get("reason") or "invalid_url",
            source.get("message") or "更新源地址非法",
            error if isinstance(error, AppError) else None,
        )
    try:
        release_raw = _fetch_small(
            source["url"],
            max_bytes=MAX_RELEASE_API_BYTES,
            too_large_reason="release_response_too_large",
            too_large_message="Gitee Releases 响应超过大小上限",
        )
        try:
            release = _loads_strict(release_raw)
        except (ValueError, json.JSONDecodeError):
            raise AppError(503, "SERVICE_UNAVAILABLE", "Gitee Releases 响应不是合法 JSON", details={"reason": "release_api_invalid"}) from None
        if not isinstance(release, dict):
            raise AppError(503, "SERVICE_UNAVAILABLE", "Gitee Releases 响应格式非法", details={"reason": "release_api_invalid"})
        release_assets = release.get("assets")
        if not isinstance(release_assets, list):
            raise AppError(503, "SERVICE_UNAVAILABLE", "Gitee Releases 响应缺少资产列表", details={"reason": "release_api_invalid"})
        asset_map: dict[str, dict[str, Any]] = {}
        for item in release_assets:
            if not isinstance(item, dict):
                continue
            name = item.get("name")
            if not isinstance(name, str) or not name or name in asset_map:
                continue
            asset_map[name] = {"name": name, "url": _pick_asset_url(item)}
        manifest_asset = asset_map.get(MANIFEST_ASSET_NAME)
        if not manifest_asset or not manifest_asset.get("url"):
            raise AppError(503, "SERVICE_UNAVAILABLE", "发布中缺少 update-manifest.json 资产", details={"reason": "manifest_asset_missing"})
        signature_asset = asset_map.get(SIGNATURE_ASSET_NAME)
        if not signature_asset or not signature_asset.get("url"):
            return sig_invalid("发布缺少分离签名文件 update-manifest.json.sig，已拒绝该清单", "signature_missing")
        manifest_raw = _fetch_small(
            manifest_asset["url"],
            max_bytes=MAX_MANIFEST_BYTES,
            too_large_reason="manifest_too_large",
            too_large_message="发布清单超过大小上限",
        )
        sig_raw = _fetch_small(
            signature_asset["url"],
            max_bytes=MAX_SIGNATURE_BYTES,
            too_large_reason="signature_too_large",
            too_large_message="发布清单签名文件超过大小上限",
        )
        _verify_signature(key, sig_raw, manifest_raw)
        signature["status"] = "valid"
        signature["message"] = None
        signature["checked_at"] = checked_at
        manifest = _validate_manifest(manifest_raw)
        machine = offline_upgrade._normalize_arch()
        if machine not in offline_upgrade.SUPPORTED_ARCHES:
            raise AppError(
                422,
                "ARCH_MISMATCH",
                "当前主机架构不受在线升级包支持",
                details={"reason": "arch_unsupported", "current_arch": machine},
            )
        selected = _select_asset_arch(machine, manifest["assets"])
        if selected is None:
            raise AppError(
                422,
                "ARCH_MISMATCH",
                f"发布清单中没有适用于当前架构 {machine} 的升级包",
                details={
                    "reason": "arch_mismatch",
                    "current_arch": machine,
                    "available_arches": [item["arch"] for item in manifest["assets"]],
                },
            )
        selected_name = selected["name"]
        release_asset = asset_map.get(selected_name)
        if not release_asset or not release_asset.get("url"):
            raise AppError(
                503,
                "SERVICE_UNAVAILABLE",
                f"发布中缺少升级包资产 {selected_name}",
                details={"reason": "release_asset_missing", "asset": selected_name},
            )
        tag = release.get("tag_name")
        latest = {
            "version": manifest["version"],
            "build": manifest["build"],
            "edition": manifest["edition"],
            "product": manifest["product"],
            "tag": tag[:128] if isinstance(tag, str) and tag else None,
            "assets": [dict(item) for item in manifest["assets"]],
            "asset": dict(selected),
        }
        result["latest"] = latest
        result["_asset_url"] = release_asset["url"]
        result["update_available"] = _is_newer(latest, current)
        result["ok"] = True
        result["reason"] = None
        result["message"] = None
        return result
    except _FetchFailure as exc:
        error = _fetch_error_to_app(exc)
        return fail(exc.reason, exc.message, error)
    except AppError as exc:
        if exc.code == "SIGNATURE_INVALID":
            signature["status"] = "invalid"
            signature["message"] = exc.message
            signature["checked_at"] = checked_at
        details = exc.details if isinstance(exc.details, dict) else {}
        reason = details.get("reason") or exc.code.lower()
        return fail(reason, exc.message, exc)
    except Exception:
        logger.exception("online upgrade check failed unexpectedly")
        message = "检查更新时发生内部错误"
        return fail("internal_error", message, AppError(500, "INTERNAL_ERROR", message))


def _check_audit_detail(result: dict[str, Any], source: dict[str, Any]) -> dict[str, Any]:
    latest = result.get("latest") if isinstance(result.get("latest"), dict) else {}
    signature = result.get("signature") if isinstance(result.get("signature"), dict) else {}
    current = result.get("current") if isinstance(result.get("current"), dict) else {}
    return {
        "current_version": current.get("version"),
        "current_build": current.get("build"),
        "ok": bool(result.get("ok")),
        "reason": result.get("reason"),
        "signature_status": signature.get("status"),
        "update_available": bool(result.get("update_available")),
        "latest_version": latest.get("version"),
        "latest_build": latest.get("build"),
        "source_default": bool(source.get("default")),
        "source_host": source.get("host"),
    }


def _audit(
    db: Session,
    request: Any,
    user: Any,
    action: str,
    resource_type: str,
    resource_id: str | None,
    outcome: str,
    status_code: int,
    detail: dict[str, Any],
) -> None:
    try:
        write_audit(
            db,
            request=request,
            user=user,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            outcome=outcome,
            status_code=status_code,
            detail=dict(detail),
        )
        db.commit()
    except Exception:
        logger.exception("failed to write online upgrade audit")
        try:
            db.rollback()
        except Exception:
            pass


def auto_check_enabled() -> bool:
    raw = os.environ.get(ENV_AUTO_CHECK)
    if raw is None:
        return True
    return raw.strip().lower() not in ("0", "false", "off", "no", "disabled")


def auto_check_interval_seconds() -> int:
    raw = os.environ.get(ENV_AUTO_CHECK_INTERVAL)
    if raw is None or not str(raw).strip():
        return AUTO_CHECK_DEFAULT_INTERVAL_SECONDS
    try:
        value = int(float(str(raw).strip()))
    except (TypeError, ValueError):
        return AUTO_CHECK_DEFAULT_INTERVAL_SECONDS
    return max(AUTO_CHECK_MIN_INTERVAL_SECONDS, min(AUTO_CHECK_MAX_INTERVAL_SECONDS, value))


def auto_check_initial_delay_seconds() -> int:
    raw = os.environ.get("NDR_ONLINE_UPGRADE_CHECK_INITIAL_DELAY_SECONDS")
    if raw is None or not str(raw).strip():
        return AUTO_CHECK_DEFAULT_INITIAL_DELAY_SECONDS
    try:
        value = int(float(str(raw).strip()))
    except (TypeError, ValueError):
        return AUTO_CHECK_DEFAULT_INITIAL_DELAY_SECONDS
    return max(1, min(AUTO_CHECK_MAX_INTERVAL_SECONDS, value))


def auto_check_tick() -> dict[str, Any]:
    """Periodic background check so the UI can prompt when a new version exists.

    Never raises (the scheduler records exceptions but a transient network
    failure must not crash the job), never downloads or installs anything, and
    keeps the last successful snapshot when this check fails so a temporary
    network outage does not hide a known update.
    """
    if not auto_check_enabled():
        return {"skipped": True, "reason": "disabled"}
    try:
        home = offline_upgrade.install_home()
        current = offline_upgrade._current_info(offline_upgrade._manifest(home))
        source = _source_info()
        result = _perform_check(home, current, source=source)
        result["_source_url"] = source.get("url")
        if not result.get("ok"):
            logger.info("online upgrade auto check failed: %s", result.get("reason"))
            return _public_check(result)
        cached = {k: v for k, v in result.items() if k not in ("_error", "_asset_url")}
        _store_cache(home, cached)
        if result.get("update_available") and isinstance(result.get("latest"), dict):
            logger.info("online upgrade auto check: new version %s available", result["latest"].get("version"))
        return _public_check(result)
    except Exception:  # noqa: BLE001 - background job must never raise
        logger.warning("online upgrade auto check failed unexpectedly", exc_info=True)
        return {"ok": False, "reason": "auto_check_failed"}


def get_status() -> dict[str, Any]:
    home = offline_upgrade.install_home()
    offline_status = offline_upgrade.get_status()
    current = offline_status.get("current") or {"version": "", "build": "", "edition": None, "arch": None}
    source = _source_info()
    key, fingerprint, _key_error = _load_public_key()
    reason: str | None = None
    guidance: str | None = None
    if not offline_status.get("supported"):
        reason = offline_status.get("reason") or "unsupported"
        guidance = offline_status.get("guidance")
    elif not source.get("valid"):
        reason = source.get("reason") or "invalid_url"
        guidance = source.get("message")
    elif key is None:
        reason = "public_key_unavailable"
        guidance = "内置受信发布公钥不可用，无法校验发布清单签名"
    available = reason is None
    cache = _get_cached(home)
    if cache is not None and cache.get("_source_url") != source.get("url"):
        cache = None
    cached_signature = cache.get("signature") if cache and isinstance(cache.get("signature"), dict) else None
    latest = cache.get("latest") if cache and cache.get("ok") and isinstance(cache.get("latest"), dict) else None
    update_available = bool(available and latest and _is_newer(latest, current))
    if key is None:
        signature = {
            "algorithm": "ed25519",
            "key_configured": False,
            "key_fingerprint": fingerprint,
            "status": "unavailable",
            "message": "内置受信发布公钥不可用，无法校验发布清单签名",
            "checked_at": None,
        }
    elif cached_signature is not None:
        signature = dict(cached_signature)
        signature["key_configured"] = True
        signature["key_fingerprint"] = fingerprint
    else:
        signature = {
            "algorithm": "ed25519",
            "key_configured": True,
            "key_fingerprint": fingerprint,
            "status": "unchecked",
            "message": None,
            "checked_at": None,
        }
    return {
        "available": available,
        "reason": reason,
        "guidance": guidance,
        "current": current,
        "source": _public_source(source),
        "signature": signature,
        "update_available": update_available,
        "latest": copy.deepcopy(latest) if latest else None,
        "last_check": _public_check(cache) if cache else None,
        "active_job": offline_status.get("active_job"),
        "limits": {
            "max_zip_bytes": offline_upgrade.MAX_ZIP_BYTES,
            "max_manifest_bytes": MAX_MANIFEST_BYTES,
            "max_assets": MAX_ASSETS,
            "max_redirects": MAX_REDIRECTS,
        },
        "deployment": offline_status.get("deployment"),
    }


def check_update(db: Session, request: Any, user: Any) -> dict[str, Any]:
    home = offline_upgrade.install_home()
    current = offline_upgrade._current_info(offline_upgrade._manifest(home))
    source = _source_info()
    result = _perform_check(home, current, source=source)
    result["_source_url"] = source.get("url")
    detail = _check_audit_detail(result, source)
    error = result.get("_error")
    if isinstance(error, AppError) and error.code == "VALIDATION_ERROR":
        _audit(
            db, request, user, AUDIT_CHECK_ACTION, AUDIT_RESOURCE_TYPE_CHECK, None,
            "failed", error.status_code, detail,
        )
        raise error
    cached = {k: v for k, v in result.items() if k not in ("_error", "_asset_url")}
    _store_cache(home, cached)
    ok = bool(result.get("ok"))
    _audit(
        db, request, user, AUDIT_CHECK_ACTION, AUDIT_RESOURCE_TYPE_CHECK, None,
        "success" if ok else "failed", 200, detail,
    )
    return _public_check(result)


# ---------------------------------------------------------------------------
# Submit workflow
# ---------------------------------------------------------------------------
def _active_conflict(active: list[dict[str, Any]]) -> AppError:
    summary = offline_upgrade._summary(active[0])
    return AppError(
        409,
        "UPGRADE_IN_PROGRESS",
        "已有升级作业正在执行，请等待完成后再提交",
        details={
            "reason": "upgrade_in_progress",
            "active_job_id": summary.get("job_id"),
            "active_job": summary,
        },
    )


def _error_reason(exc: AppError) -> str:
    details = exc.details
    if isinstance(details, dict):
        reason = details.get("reason")
        if isinstance(reason, str) and reason:
            return reason
    return (exc.code or "error").lower()


def submit_upgrade(db: Session, request: Any, user: Any) -> dict[str, Any]:
    home = offline_upgrade.install_home()
    current = offline_upgrade._current_info(offline_upgrade._manifest(home))
    source = _source_info()
    ctx: dict[str, Any] = {
        "job_id": None,
        "filename": None,
        "sha256": None,
        "target_version": None,
        "target_build": None,
        "origin": "online",
        "source_host": source.get("host"),
    }
    job_dir: Path | None = None
    job_dir_created = False
    job_file_written = False
    enqueued = False
    trigger_path: Path | None = None
    lock_acquired = False
    job_id: str | None = None

    def audit(outcome: str, status_code: int, reason: str | None = None) -> None:
        detail = dict(ctx)
        if reason:
            detail["reason"] = reason
        _audit(
            db, request, user, AUDIT_SUBMIT_ACTION, AUDIT_RESOURCE_TYPE_JOB,
            job_id, outcome, status_code, detail,
        )

    try:
        try:
            require_confirm_token(db, request, CONFIRM_ACTION, CONFIRM_TARGET, user)
        except AppError as exc:
            audit("denied", exc.status_code, "confirmation_rejected")
            raise
        except Exception as exc:
            logger.exception("online upgrade confirmation check failed")
            audit("denied", 428, "confirmation_rejected")
            raise AppError(428, "CONFIRMATION_REQUIRED", "该操作需要二次确认", details={"reason": "missing"}) from exc
        status = get_status()
        if not status.get("available"):
            reason = status.get("reason") or "unsupported"
            guidance = status.get("guidance")
            audit("denied", 409, reason)
            raise AppError(
                409,
                "OFFLINE_UPGRADE_UNSUPPORTED",
                "当前环境不支持系统内在线升级",
                details={"reason": reason, "guidance": guidance},
            )
        active = offline_upgrade._active_jobs(home)
        if active:
            audit("denied", 409, "upgrade_in_progress")
            raise _active_conflict(active)
        if not _SUBMIT_LOCK.acquire(blocking=False):
            audit("denied", 409, "online_upgrade_in_progress")
            raise AppError(
                409,
                "UPGRADE_IN_PROGRESS",
                "已有在线升级作业正在提交，请等待完成后再试",
                details={"reason": "online_upgrade_in_progress"},
            )
        lock_acquired = True
        try:
            outbound.check_outbound_url(
                source["url"],
                allow_local=False,
                allow_private=False,
                field="online_upgrade_url",
                require_https=True,
            )
            checked = _perform_check(home, current, source=source)
            if not checked.get("ok"):
                failure = checked.get("_error")
                if not isinstance(failure, AppError):
                    failure = AppError(
                        503,
                        "SERVICE_UNAVAILABLE",
                        checked.get("message") or "检查更新失败",
                        details={"reason": checked.get("reason") or "update_source_unreachable"},
                    )
                raise failure
            latest = checked.get("latest") if isinstance(checked.get("latest"), dict) else {}
            asset = latest.get("asset") if isinstance(latest.get("asset"), dict) else {}
            asset_name = asset.get("name")
            asset_sha = asset.get("sha256")
            asset_size = asset.get("size")
            asset_arch = asset.get("arch")
            latest_version = latest.get("version")
            latest_build = latest.get("build")
            ctx["filename"] = asset_name
            ctx["sha256"] = asset_sha
            ctx["target_version"] = latest_version
            ctx["target_build"] = latest_build
            if not checked.get("update_available"):
                offline_upgrade._check_version_policy(
                    {"version": latest_version, "build": latest_build}, current
                )
                raise AppError(
                    409,
                    "CONFLICT",
                    "当前已是最新版本，无需升级",
                    details={
                        "reason": "already_latest",
                        "current_version": current.get("version"),
                        "current_build": current.get("build"),
                        "latest_version": latest_version,
                        "latest_build": latest_build,
                    },
                )
            asset_url = checked.get("_asset_url")
            if not isinstance(asset_url, str) or not asset_url:
                raise AppError(503, "SERVICE_UNAVAILABLE", "发布中缺少升级包下载地址", details={"reason": "release_asset_missing"})
            if not isinstance(asset_name, str) or not isinstance(asset_sha, str) or type(asset_size) is not int or asset_size <= 0:
                raise AppError(422, "PACKAGE_INVALID", "发布清单资产信息非法", details={"reason": "manifest_assets_invalid"})
            offline_upgrade._ensure_layout(home)
            files_dir = offline_upgrade._upgrade_dir(home) / "files"
            if files_dir.is_symlink() or not offline_upgrade._is_dir_nofollow(files_dir):
                raise AppError(409, "OFFLINE_UPGRADE_UNSUPPORTED", "升级暂存目录不可用", details={"reason": "layout_invalid"})
            job_id = offline_upgrade._new_job_id(home)
            ctx["job_id"] = job_id
            job_dir = files_dir / job_id
            try:
                os.mkdir(job_dir, 0o750)
            except FileExistsError:
                raise AppError(409, "UPGRADE_IN_PROGRESS", "升级作业目录已存在，请重试", details={"reason": "job_dir_exists"}) from None
            except OSError:
                raise AppError(
                    409,
                    "OFFLINE_UPGRADE_UNSUPPORTED",
                    "升级暂存目录不可用",
                    details={"reason": "layout_invalid", "guidance": "请检查安装目录权限与磁盘空间。"},
                ) from None
            job_dir_created = True
            safe_name = offline_upgrade.sanitize_filename(asset_name, job_id)
            if safe_name != asset_name:
                raise AppError(422, "PACKAGE_INVALID", "发布清单中的升级包文件名无效", details={"reason": "manifest_assets_invalid"})
            tmp_path = job_dir / ("." + job_id + ".download.part")
            zip_path = job_dir / safe_name
            deadline = time.monotonic() + DOWNLOAD_DEADLINE_SECONDS
            try:
                _download_asset(
                    asset_url,
                    tmp_path,
                    expected_size=asset_size,
                    expected_sha256=asset_sha,
                    deadline=deadline,
                )
            except _FetchFailure as exc:
                raise _fetch_error_to_app(exc) from None
            if not offline_upgrade._is_regular_nofollow(tmp_path):
                raise AppError(422, "CHECKSUM_MISMATCH", "下载的升级包不完整", details={"reason": "download_incomplete"})
            try:
                os.chmod(tmp_path, 0o640)
            except OSError:
                pass
            os.replace(tmp_path, zip_path)
            pkg = offline_upgrade.validate_zip_package(zip_path, {})
            if pkg.get("edition") != "release":
                raise AppError(
                    422,
                    "EDITION_INVALID",
                    "在线升级仅接受 edition=release 的发布包",
                    details={"reason": "edition_not_release", "actual": pkg.get("edition")},
                )
            if pkg.get("version") != latest_version or pkg.get("build") != latest_build:
                raise AppError(
                    422,
                    "PACKAGE_INVALID",
                    "升级包版本与发布清单不一致",
                    details={
                        "reason": "manifest_mismatch",
                        "manifest_version": latest_version,
                        "manifest_build": latest_build,
                        "package_version": pkg.get("version"),
                        "package_build": pkg.get("build"),
                    },
                )
            if asset_arch != "all" and pkg.get("arch") not in ("all", asset_arch):
                raise AppError(
                    422,
                    "ARCH_MISMATCH",
                    "升级包架构与发布清单不一致",
                    details={"reason": "arch_mismatch", "manifest_arch": asset_arch, "package_arch": pkg.get("arch")},
                )
            offline_upgrade._check_version_policy(pkg, current)
            job = {
                "schema": offline_upgrade.SCHEMA,
                "job_id": job_id,
                "filename": safe_name,
                "zip_path": str(zip_path),
                "zip_sha256": asset_sha,
                "sha256_source": None,
                "origin": "online",
                "requested_by": getattr(user, "username", None),
                "requested_at": offline_upgrade._utcnow(),
                "current_version": current.get("version"),
                "current_build": current.get("build"),
                "target_version": pkg.get("version"),
                "target_build": pkg.get("build"),
                "target_edition": pkg.get("edition"),
                "target_arch": pkg.get("arch"),
            }
            trigger_path = offline_upgrade._upgrade_dir(home) / "queue" / (job_id + ".trigger")
            with offline_upgrade._JOB_LOCK:
                current_active = offline_upgrade._active_jobs(home)
                if current_active:
                    raise _active_conflict(current_active)
                offline_upgrade._write_job_and_trigger(home, job, zip_path)
                job_file_written = True
                enqueued = True
            audit("success", 202)
            return {
                "job_id": job_id,
                "status": offline_upgrade.QUEUED_STATUS,
                "origin": "online",
                "package": {
                    "filename": safe_name,
                    "sha256": asset_sha,
                    "version": pkg.get("version"),
                    "build": pkg.get("build"),
                    "arch": pkg.get("arch"),
                    "edition": pkg.get("edition"),
                },
                "current": current,
            }
        except AppError as exc:
            audit("failed", exc.status_code, _error_reason(exc))
            raise
        except Exception as exc:
            logger.exception("online upgrade submit failed unexpectedly")
            audit("failed", 500, "internal_error")
            raise AppError(500, "INTERNAL_ERROR", "在线升级作业提交失败", details=None) from exc
    finally:
        if lock_acquired:
            try:
                _SUBMIT_LOCK.release()
            except RuntimeError:
                pass
        if not enqueued:
            if job_dir_created and job_dir is not None:
                shutil.rmtree(job_dir, ignore_errors=True)
            if job_file_written and job_id is not None:
                try:
                    offline_upgrade._job_path(home, job_id).unlink(missing_ok=True)
                except OSError:
                    pass
                if trigger_path is not None:
                    try:
                        trigger_path.unlink(missing_ok=True)
                    except OSError:
                        pass


__all__ = [
    "AUDIT_CHECK_ACTION",
    "AUDIT_RESOURCE_TYPE_CHECK",
    "AUDIT_RESOURCE_TYPE_JOB",
    "AUDIT_SUBMIT_ACTION",
    "CONFIRM_ACTION",
    "CONFIRM_TARGET",
    "DEFAULT_RELEASE_API_URL",
    "ENV_SOURCE_URL",
    "GITEE_REPOSITORY",
    "MANIFEST_ASSET_NAME",
    "SIGNATURE_ASSET_NAME",
    "TRUSTED_KEY_PATH",
    "AUTO_CHECK_JOB_NAME",
    "auto_check_enabled",
    "auto_check_initial_delay_seconds",
    "auto_check_interval_seconds",
    "auto_check_tick",
    "check_update",
    "get_status",
    "reset_cache",
    "submit_upgrade",
]
