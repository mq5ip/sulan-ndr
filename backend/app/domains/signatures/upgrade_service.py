"""Automatic / manual signature upgrade service.

Upgrade flow: check -> download manifest or package -> verify SHA256 ->
import (inactive) -> activate. Any failure keeps the currently active package
and rolls back packages already applied by the same job.
"""
from __future__ import annotations

import base64
import hashlib
import json
import logging
import ssl
import threading
import time
from datetime import timedelta, timezone
import urllib.error
import urllib.request
from app.core.config import settings
from urllib.parse import urljoin

from sqlalchemy import select

from app.core import (
    AppError,
    ConflictError,
    NotFoundError,
    SessionLocal,
    ValidationAppError,
    get_setting,
    to_iso,
    utcnow,
)
from app.models.signature import SignaturePackage, UpgradeHistory, UpgradeSource
from .package_service import (
    activate_package,
    active_package,
    apply_package_rules,
    builtin_status,
    ensure_builtin_packages,
    import_package_bytes,
    load_package_file,
    set_version_setting,
)
from .validation import KINDS, PACKAGE_FORMAT, validate_package_payload
from . import adapters

logger = logging.getLogger("ndr.signatures.upgrade")


def _package_max_bytes(db) -> int:
    try:
        max_mb = int(get_setting(db, "upgrade.max_package_mb", 50) or 50)
    except Exception:  # noqa: BLE001
        max_mb = 50
    return max(1, max_mb) * 1024 * 1024



def _err_text(exc: BaseException) -> str:
    msg = getattr(exc, "message", None)
    if isinstance(msg, str) and msg:
        return msg
    return str(exc)


# ---------------------------------------------------------------------------
# HTTP helpers (stdlib urllib only)
# ---------------------------------------------------------------------------
class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Never follow redirects from an upgrade source (T30 F-02)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _upgrade_allow_local() -> bool:
    """demo mode or upgrade.allow_http is an explicit insecure opt-in for local mirrors."""
    try:
        if bool(settings.demo_mode):
            return True
        from app.core.db import SessionLocal
        from app.core.settings_service import get_setting

        db = SessionLocal()
        try:
            return bool(get_setting(db, "upgrade.allow_http", False))
        finally:
            db.close()
    except Exception:
        return False


def _build_opener(source: UpgradeSource | None):
    handlers = [_NoRedirectHandler()]
    if source is not None and getattr(source, "proxy", None):
        proxy = source.proxy
        handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    ctx = ssl.create_default_context()
    if source is not None and getattr(source, "verify_tls", True) is False:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    handlers.append(urllib.request.HTTPSHandler(context=ctx))
    return urllib.request.build_opener(*handlers)


def _auth_headers(source: UpgradeSource | None) -> dict[str, str]:
    if source is None:
        return {}
    token = getattr(source, "auth_token", None)
    auth_type = (getattr(source, "auth_type", None) or "none").lower()
    if not token or auth_type == "none":
        return {}
    if auth_type == "bearer":
        return {"Authorization": "Bearer " + token}
    if auth_type == "basic":
        raw = token if ":" in token else token + ":"
        return {"Authorization": "Basic " + base64.b64encode(raw.encode("utf-8")).decode("ascii")}
    if auth_type == "header":
        return {"X-Auth-Token": token}
    return {}


def _http_get(url: str, source: UpgradeSource | None, *, timeout: float = 15.0, max_bytes: int | None = None) -> tuple[int, bytes]:
    from app.core.outbound import check_outbound_url

    allow_local = _upgrade_allow_local()
    try:
        check_outbound_url(url, allow_local=allow_local, allow_private=allow_local, field="url")
    except Exception as exc:  # noqa: BLE001
        raise RuntimeError("升级源地址被 SSRF 防护拒绝: " + str(exc))
    opener = _build_opener(source)
    headers = {"User-Agent": "Sulan-NDR-Updater/1.0", "Accept": "application/json, */*"}
    headers.update(_auth_headers(source))
    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with opener.open(req, timeout=timeout) as resp:
            status = getattr(resp, "status", None) or resp.getcode() or 200
            if max_bytes:
                data = resp.read(max_bytes + 1)
                if len(data) > max_bytes:
                    raise RuntimeError("下载内容超过大小限制（上限 " + str(max_bytes) + " 字节）")
            else:
                data = resp.read()
            return int(status), data
    except urllib.error.HTTPError as exc:
        try:
            data = exc.read(4096)
        except Exception:  # noqa: BLE001
            data = b""
        return int(exc.code), data
    except (urllib.error.URLError, OSError) as exc:
        reason = getattr(exc, "reason", exc)
        raise RuntimeError("网络请求失败: " + str(reason))


def _classify_feed_body(body: bytes) -> tuple[bool, str]:
    """Check that a 2xx response is actually a signature package or an upgrade manifest."""
    try:
        doc = json.loads(body.decode("utf-8-sig"))
    except Exception as exc:  # noqa: BLE001
        return False, "返回内容不是合法 JSON: " + str(exc)
    if isinstance(doc, dict):
        if doc.get("format") == PACKAGE_FORMAT and isinstance(doc.get("rules"), list):
            return True, (
                "返回特征包（kind=" + str(doc.get("kind")) + "，version=" + str(doc.get("version"))
                + "，rules=" + str(len(doc.get("rules") or [])) + "）"
            )
        packages = doc.get("packages")
        if isinstance(packages, list):
            return True, "返回升级清单（packages=" + str(len(packages)) + "）"
    return False, "返回内容既不是特征包也不是升级清单"


def _probe_adapter_source(db, source: UpgradeSource, adapter) -> dict:
    """Probe a builtin adapter source: download the real feed, convert and validate it."""
    urls = [source.url]
    if source.mirror_url:
        urls.append(source.mirror_url)
    started = time.perf_counter()
    ok = False
    http_status: int | None = None
    message = ""
    version = None
    rules_count = 0
    sha256 = None
    summary = None
    sample = None
    max_bytes = _package_max_bytes(db)
    for url in urls:
        try:
            status, body = _http_get(url, source, timeout=60.0, max_bytes=max_bytes)
            http_status = status
            if not (200 <= status < 300):
                message = "升级源返回 HTTP " + str(status)
                continue
            try:
                converted = adapter.convert(body)
            except Exception as exc:  # noqa: BLE001
                message = "升级源内容转换失败: " + _err_text(exc)
                continue
            if converted.kind != adapter.kind:
                message = "升级源内容类型不匹配（期望 " + adapter.kind + "，实际 " + str(converted.kind) + "）"
                continue
            if not converted.rules:
                message = "升级源转换后没有可用规则"
                continue
            sha = hashlib.sha256(converted.raw).hexdigest()
            ok = True
            version = converted.version
            rules_count = converted.rules_count
            sha256 = sha
            summary = converted.summary
            sample = converted.sample(0)
            message = (
                "升级源探测成功（HTTP " + str(status) + "）：" + adapter.label + " 转换得到 "
                + str(rules_count) + " 条 " + converted.kind + " 规则，版本 " + str(version)
                + "，特征包 SHA256 " + sha[:16] + "…"
            )
            break
        except Exception as exc:  # noqa: BLE001
            message = _err_text(exc)
    latency_ms = int((time.perf_counter() - started) * 1000)
    checked_at = utcnow()
    source.last_checked_at = checked_at
    source.last_status = "ok" if ok else "failed"
    source.last_error = None if ok else message[:1000]
    meta = adapters.source_meta(source)
    return {
        "ok": ok,
        "status": "ok" if ok else "failed",
        "http_status": http_status,
        "latency_ms": latency_ms,
        "message": message,
        "kind": source.kind,
        "checked_at": to_iso(checked_at),
        "adapter": adapter.name,
        "rules_count": rules_count,
        "version": version,
        "sha256": sha256,
        "summary": summary,
        "sample": sample,
        "is_builtin": bool(meta.get("is_builtin")),
    }


def probe_source(db, source: UpgradeSource) -> dict:
    """Check whether an upgrade source serves a valid package or manifest. Never raises for network errors."""
    adapter = adapters.resolve_adapter(source)
    if adapter is not None:
        return _probe_adapter_source(db, source, adapter)
    urls = [source.url]
    if source.mirror_url:
        urls.append(source.mirror_url)
    started = time.perf_counter()
    ok = False
    http_status: int | None = None
    message = ""
    for url in urls:
        try:
            status, body = _http_get(url, source, timeout=10.0, max_bytes=2 * 1024 * 1024)
            http_status = status
            if not (200 <= status < 300):
                message = "升级源返回 HTTP " + str(status)
                continue
            content_ok, content_message = _classify_feed_body(body)
            if content_ok:
                ok = True
                message = "升级源可访问（HTTP " + str(status) + "）：" + content_message
                break
            message = "升级源可访问（HTTP " + str(status) + "），但" + content_message
        except Exception as exc:  # noqa: BLE001
            message = _err_text(exc)
    latency_ms = int((time.perf_counter() - started) * 1000)
    checked_at = utcnow()
    source.last_checked_at = checked_at
    source.last_status = "ok" if ok else "failed"
    source.last_error = None if ok else message[:1000]
    return {
        "ok": ok,
        "status": "ok" if ok else "failed",
        "http_status": http_status,
        "latency_ms": latency_ms,
        "message": message,
        "kind": source.kind,
        "checked_at": to_iso(checked_at),
    }


# ---------------------------------------------------------------------------
# builtin upgrade source seeding
# ---------------------------------------------------------------------------
def seed_builtin_sources(db, *, force: bool = False) -> dict:
    """Idempotently pre-seed the real public upgrade sources (skipped in test env unless forced)."""
    env = str(getattr(settings, "ndr_env", "production") or "production").strip().lower()
    if env == "test" and not force:
        return {"seeded": 0, "existing": 0, "skipped": True, "reason": "test_env", "sources": []}
    try:
        interval = int(get_setting(db, "upgrade.interval_minutes", 360) or 360)
    except Exception:  # noqa: BLE001
        interval = 360
    interval = max(60, min(10080, interval))
    seeded: list[dict] = []
    existing: list[int] = []
    for spec in adapters.builtin_specs():
        url = spec.get("url")
        if not url:
            continue
        found = db.scalar(select(UpgradeSource).where(UpgradeSource.url == url).limit(1))
        if found is not None:
            existing.append(int(found.id))
            continue
        base_name = str(spec.get("name") or spec.get("display_name") or spec.get("key") or "builtin-source")
        name = base_name[:128]
        if db.scalar(select(UpgradeSource.id).where(UpgradeSource.name == name)) is not None:
            suffix = " (" + str(spec.get("key") or "builtin") + ")"
            name = base_name[: max(1, 128 - len(suffix))] + suffix
            n = 2
            while db.scalar(select(UpgradeSource.id).where(UpgradeSource.name == name)) is not None:
                suffix2 = " (" + str(spec.get("key") or "builtin") + " " + str(n) + ")"
                name = base_name[: max(1, 128 - len(suffix2))] + suffix2
                n += 1
        src = UpgradeSource(
            name=name,
            kind=spec.get("kind") or "all",
            url=url,
            mirror_url=None,
            enabled=True,
            auto_update=True,
            interval_minutes=interval,
            auth_type="none",
            auth_token=None,
            proxy=None,
            verify_tls=True,
        )
        db.add(src)
        db.flush()
        seeded.append({"id": src.id, "name": src.name, "key": spec.get("key"), "url": url, "kind": src.kind})
    if seeded:
        db.commit()
    return {"seeded": len(seeded), "existing": len(existing), "skipped": False, "reason": None, "sources": seeded}


# ---------------------------------------------------------------------------
# start jobs
# ---------------------------------------------------------------------------
def _allowed_for_requested(kind: str) -> list[str]:
    return list(KINDS) if kind == "all" else [kind]


def start_upgrade(
    db,
    *,
    kind: str = "all",
    source_id: int | None = None,
    actor: str | None = None,
    auto: bool = False,
) -> UpgradeHistory:
    kind = (kind or "all").strip().lower()
    if kind not in (*KINDS, "all"):
        raise ValidationAppError("kind 必须是 ips/av/app/all 之一", details=[{"field": "kind", "message": "kind 必须是 ips/av/app/all 之一"}])
    source: UpgradeSource | None = None
    if source_id is not None:
        source = db.get(UpgradeSource, int(source_id))
        if source is None:
            raise NotFoundError("升级源不存在", details={"source_id": source_id})
        if source.kind in KINDS:
            kind = source.kind
    else:
        candidates = db.scalars(select(UpgradeSource).where(UpgradeSource.enabled == True)).all()  # noqa: E712
        if kind in KINDS:
            candidates = [s for s in candidates if s.kind in (kind, "all")]
        if not candidates:
            raise ValidationAppError(
                "未配置可用的升级源，请先配置自定义或镜像 URL 后再触发升级",
                details=[{"field": "source_id", "message": "未配置可用的升级源（enabled=true 的 UpgradeSource 数量为 0）", "reason": "no_upgrade_source"}],
            )
    running = db.scalar(
        select(UpgradeHistory.id).where(UpgradeHistory.status.in_(("pending", "running"))).limit(1)
    )
    if running is not None:
        raise ConflictError(
            "已有升级任务正在运行",
            details={"reason": "upgrade_in_progress", "history_id": int(running)},
        )
    hist = UpgradeHistory(
        source_id=source.id if source is not None else None,
        kind=kind,
        action="download",
        status="running",
        message="升级任务已启动",
        detail={"auto": bool(auto)},
        triggered_by=actor,
        started_at=utcnow(),
    )
    db.add(hist)
    db.commit()
    db.refresh(hist)
    thread = threading.Thread(target=_run_upgrade_job, args=(hist.id,), name="signature-upgrade-" + str(hist.id), daemon=True)
    thread.start()
    return hist


# ---------------------------------------------------------------------------
# worker
# ---------------------------------------------------------------------------
def _fetch_adapter_entries(db, source: UpgradeSource, allowed: list[str], max_bytes: int, steps: list[dict], adapter) -> list[dict]:
    """Download and convert a real feed via its adapter; returns a package entry ready for activation."""
    urls = [source.url]
    if source.mirror_url:
        urls.append(source.mirror_url)
    last_error = "无可用 URL"
    for url in urls:
        try:
            status, body = _http_get(url, source, timeout=60.0, max_bytes=max_bytes)
            if status < 200 or status >= 300:
                last_error = "HTTP " + str(status) + " (" + url + ")"
                continue
            try:
                converted = adapter.convert(body)
            except Exception as exc:  # noqa: BLE001
                last_error = "升级源内容转换失败: " + _err_text(exc)
                continue
            if converted.kind not in allowed:
                last_error = "升级源返回的特征类型 " + str(converted.kind) + " 与请求类型不匹配"
                continue
            steps.append({
                "step": "convert",
                "adapter": adapter.name,
                "url": url,
                "kind": converted.kind,
                "version": converted.version,
                "rules_count": converted.rules_count,
                "feed_bytes": len(body),
                "package_bytes": len(converted.raw),
                "summary": converted.summary,
            })
            return [{
                "kind": converted.kind,
                "version": converted.version,
                "raw": converted.raw,
                "expected_sha": None,
                "url": url,
                "adapter": adapter.name,
                "summary": converted.summary,
            }]
        except Exception as exc:  # noqa: BLE001
            last_error = _err_text(exc)
            continue
    raise RuntimeError("下载失败: " + last_error)


def _fetch_entries(db, source: UpgradeSource, allowed: list[str], max_bytes: int) -> list[dict]:
    urls = [source.url]
    if source.mirror_url:
        urls.append(source.mirror_url)
    last_error = "无可用 URL"
    for url in urls:
        try:
            status, body = _http_get(url, source, max_bytes=max_bytes)
            if status < 200 or status >= 300:
                last_error = "HTTP " + str(status) + " (" + url + ")"
                continue
            try:
                doc = json.loads(body.decode("utf-8-sig"))
            except Exception as exc:  # noqa: BLE001
                raise RuntimeError("升级源返回内容不是合法 JSON: " + str(exc))
            if not isinstance(doc, dict):
                raise RuntimeError("升级源返回内容格式不正确")
            if doc.get("format") == PACKAGE_FORMAT and isinstance(doc.get("rules"), list):
                return [{"kind": doc.get("kind"), "version": doc.get("version"), "raw": body, "expected_sha": None, "url": url}]
            packages = doc.get("packages")
            if isinstance(packages, list):
                entries: list[dict] = []
                for item in packages:
                    if not isinstance(item, dict):
                        continue
                    item_kind = item.get("kind")
                    if item_kind and item_kind not in allowed:
                        continue
                    item_url = item.get("url") or item.get("download_url")
                    if not item_url:
                        continue
                    item_url = urljoin(url, str(item_url))
                    expected_sha = item.get("sha256") or item.get("checksum_sha256")
                    if expected_sha is not None and not isinstance(expected_sha, str):
                        raise RuntimeError("升级清单 sha256 字段格式不正确")
                    st, data = _http_get(item_url, source, max_bytes=max_bytes)
                    if st < 200 or st >= 300:
                        raise RuntimeError("下载升级包失败: HTTP " + str(st) + " (" + item_url + ")")
                    entries.append({"kind": item_kind, "version": item.get("version"), "raw": data, "expected_sha": expected_sha, "url": item_url})
                if not entries:
                    raise RuntimeError("升级清单中没有适用于当前 kind 的特征包")
                return entries
            raise RuntimeError("升级源返回内容既不是特征包也不是升级清单")
        except RuntimeError as exc:
            last_error = str(exc)
            continue
    raise RuntimeError("下载失败: " + last_error)


def _apply_source(db, source: UpgradeSource, allowed: list[str], max_bytes: int, actor: str | None, applied: list[dict], steps: list[dict]) -> int:
    adapter = adapters.resolve_adapter(source)
    if adapter is not None:
        entries = _fetch_adapter_entries(db, source, allowed, max_bytes, steps, adapter)
    else:
        entries = _fetch_entries(db, source, allowed, max_bytes)
    applied_here = 0
    for entry in entries:
        raw = entry["raw"]
        url = entry.get("url")
        expected_sha = entry.get("expected_sha")
        actual_sha = hashlib.sha256(raw).hexdigest()
        steps.append({"step": "download", "url": url, "bytes": len(raw), "sha256": actual_sha})
        if expected_sha and expected_sha.lower() != actual_sha:
            raise RuntimeError("升级包 SHA256 校验失败（清单期望 " + expected_sha.lower() + "，实际 " + actual_sha + "）")
        try:
            payload = json.loads(raw.decode("utf-8-sig"))
        except Exception as exc:  # noqa: BLE001
            raise RuntimeError("下载内容不是合法 JSON: " + str(exc))
        info = validate_package_payload(payload)
        kind = info["kind"]
        version = info["version"]
        if kind not in allowed:
            steps.append({"step": "skip", "kind": kind, "version": version, "reason": "kind_not_requested"})
            continue
        active = active_package(db, kind)
        if active is not None and active.version == version and active.checksum_sha256 == actual_sha:
            steps.append({"step": "skip", "kind": kind, "version": version, "reason": "already_current", "package_id": active.id})
            continue
        old_pkg_id = active.id if active is not None else None
        old_version = active.version if active is not None else None
        pkg, _info = import_package_bytes(db, raw, kind=kind, source="upgrade", imported_by=None)
        result = activate_package(db, pkg, actor_label=actor, record_history=False)
        db.commit()
        applied.append(
            {
                "kind": kind,
                "new_package_id": pkg.id,
                "new_version": pkg.version,
                "new_sha256": pkg.checksum_sha256,
                "old_package_id": old_pkg_id,
                "old_version": old_version,
            }
        )
        steps.append({"step": "activate", "kind": kind, "version": version, "package_id": pkg.id, "sha256": actual_sha, "rules": result["counts"]})
        applied_here += 1
    return applied_here


def _rollback_applied(db, applied: list[dict]) -> list[dict]:
    results: list[dict] = []
    for item in reversed(applied):
        try:
            new_pkg = db.get(SignaturePackage, item.get("new_package_id"))
            old_pkg = db.get(SignaturePackage, item["old_package_id"]) if item.get("old_package_id") else None
            if new_pkg is None:
                continue
            if old_pkg is not None and old_pkg.status != "corrupt":
                try:
                    _raw, info = load_package_file(db, old_pkg)
                    apply_package_rules(db, old_pkg, info["rules"])
                    old_pkg.status = "active"
                    old_pkg.activated_at = utcnow()
                    set_version_setting(db, old_pkg.kind, old_pkg.version)
                    if new_pkg.status == "active":
                        new_pkg.status = "rolled_back"
                    else:
                        new_pkg.status = "inactive"
                    db.commit()
                    results.append(
                        {
                            "kind": old_pkg.kind,
                            "status": "restored",
                            "restored_package_id": old_pkg.id,
                            "restored_version": old_pkg.version,
                            "rolled_back_package_id": new_pkg.id,
                        }
                    )
                except Exception as exc:  # noqa: BLE001
                    db.rollback()
                    logger.exception("failed to restore previous package during upgrade rollback")
                    results.append({"kind": item.get("kind"), "status": "failed", "error": _err_text(exc)})
            else:
                if new_pkg.status == "active":
                    new_pkg.status = "inactive"
                    db.commit()
                    results.append({"kind": new_pkg.kind, "status": "deactivated", "package_id": new_pkg.id})
        except Exception as exc:  # noqa: BLE001
            db.rollback()
            logger.exception("failed to roll back applied upgrade package")
            results.append({"kind": item.get("kind"), "status": "failed", "error": _err_text(exc)})
    # make sure every kind still has an active library (fall back to builtin)
    kinds = []
    for item in applied:
        if item.get("kind") and item["kind"] not in kinds:
            kinds.append(item["kind"])
    for kind in kinds:
        try:
            if kind in KINDS and active_package(db, kind) is None:
                ensure_builtin_packages(db)
        except Exception:  # noqa: BLE001
            db.rollback()
            logger.exception("failed to restore builtin %s library after upgrade failure", kind)
    return results


def _run_upgrade_job(history_id: int) -> None:
    db = SessionLocal()
    applied: list[dict] = []
    steps: list[dict] = []
    errors: list[str] = []
    source_results: list[dict] = []
    try:
        hist = db.get(UpgradeHistory, history_id)
        if hist is None:
            return
        requested_kind = hist.kind or "all"
        actor = hist.triggered_by
        if hist.source_id:
            source = db.get(UpgradeSource, hist.source_id)
            sources = [source] if source is not None else []
        else:
            sources = list(db.scalars(select(UpgradeSource).where(UpgradeSource.enabled == True).order_by(UpgradeSource.id)).all())  # noqa: E712
            if requested_kind in KINDS:
                sources = [s for s in sources if s.kind in (requested_kind, "all")]
        if not sources:
            errors.append("未配置可用的升级源，请先配置自定义或镜像 URL 后再触发升级")
        try:
            max_mb = int(get_setting(db, "upgrade.max_package_mb", 50) or 50)
        except Exception:  # noqa: BLE001
            max_mb = 50
        max_bytes = max(1, max_mb) * 1024 * 1024
        for source in sources:
            source_id = source.id
            s_kind = source.kind if source.kind in KINDS else requested_kind
            allowed = _allowed_for_requested(s_kind)
            src_ok = True
            try:
                _apply_source(db, source, allowed, max_bytes, actor, applied, steps)
            except Exception as exc:  # noqa: BLE001
                db.rollback()
                src_ok = False
                errors.append("升级源 " + str(source_id) + ": " + _err_text(exc))
                logger.warning("upgrade from source %s failed: %s", source_id, _err_text(exc))
            hist = db.get(UpgradeHistory, history_id)
            source = db.get(UpgradeSource, source_id)
            if source is not None:
                source.last_checked_at = utcnow()
                source.last_status = "ok" if src_ok else "failed"
                source.last_error = None if src_ok else errors[-1][:1000]
                source_results.append({"source_id": source.id, "name": source.name, "ok": src_ok})
                db.commit()
        hist = db.get(UpgradeHistory, history_id)
        if hist is None:
            return
        if errors:
            rolled_back = _rollback_applied(db, applied)
            hist = db.get(UpgradeHistory, history_id)
            hist.status = "failed"
            hist.message = "; ".join(errors)[:2000]
            hist.finished_at = utcnow()
            if applied:
                hist.from_version = applied[0].get("old_version")
                hist.to_version = applied[-1].get("new_version")
                hist.package_id = applied[-1].get("new_package_id")
                hist.checksum = applied[-1].get("new_sha256")
            hist.detail = {"steps": steps, "errors": errors, "applied": applied, "rolled_back": rolled_back, "sources": source_results}
            db.commit()
        else:
            hist.status = "success"
            hist.finished_at = utcnow()
            if applied:
                hist.from_version = applied[0].get("old_version")
                hist.to_version = applied[-1].get("new_version")
                hist.package_id = applied[-1].get("new_package_id")
                hist.checksum = applied[-1].get("new_sha256")
                hist.message = "升级成功"
            else:
                hist.message = "特征库已是最新版本"
            hist.detail = {"steps": steps, "errors": [], "applied": applied, "sources": source_results}
            db.commit()
    except Exception as exc:  # noqa: BLE001
        logger.exception("upgrade job %s crashed", history_id)
        try:
            db.rollback()
            hist = db.get(UpgradeHistory, history_id)
            if hist is not None:
                hist.status = "failed"
                hist.message = _err_text(exc)[:2000]
                hist.finished_at = utcnow()
            db.commit()
        except Exception:  # noqa: BLE001
            db.rollback()
    finally:
        db.close()


# ---------------------------------------------------------------------------
# automatic periodic upgrades
# ---------------------------------------------------------------------------
_NO_SOURCE_MESSAGE = "未配置可用的升级源，请先配置自定义或镜像 URL 后再触发升级"


def _as_utc(value):
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def get_auto_settings(db) -> dict:
    try:
        auto_enabled = bool(get_setting(db, "upgrade.auto_enabled", True))
    except Exception:  # noqa: BLE001
        auto_enabled = True
    try:
        default_interval = int(get_setting(db, "upgrade.interval_minutes", 360) or 360)
    except Exception:  # noqa: BLE001
        default_interval = 360
    if default_interval < 1:
        default_interval = 360
    return {"auto_enabled": auto_enabled, "interval_minutes": default_interval}


def compute_schedule(db, *, now=None) -> dict:
    """Deterministic view of automatic upgrade scheduling for status/summary/tick."""
    now_dt = _as_utc(now) or utcnow()
    auto = get_auto_settings(db)
    auto_enabled = auto["auto_enabled"]
    default_interval = auto["interval_minutes"]
    all_sources = list(db.scalars(select(UpgradeSource).order_by(UpgradeSource.id)).all())
    running_row = db.scalar(
        select(UpgradeHistory)
        .where(UpgradeHistory.status.in_(("pending", "running")))
        .order_by(UpgradeHistory.id.desc())
        .limit(1)
    )
    running = None
    if running_row is not None:
        running = {
            "history_id": running_row.id,
            "status": running_row.status,
            "kind": running_row.kind,
            "source_id": running_row.source_id,
            "started_at": to_iso(running_row.started_at),
        }
    last_hist = db.scalar(
        select(UpgradeHistory)
        .where(UpgradeHistory.status.in_(("success", "failed", "rolled_back")))
        .order_by(UpgradeHistory.started_at.desc(), UpgradeHistory.id.desc())
        .limit(1)
    )
    last_check = None
    if last_hist is not None:
        last_check = {
            "history_id": last_hist.id,
            "status": last_hist.status,
            "action": last_hist.action,
            "kind": last_hist.kind,
            "source_id": last_hist.source_id,
            "from_version": last_hist.from_version,
            "to_version": last_hist.to_version,
            "message": last_hist.message,
            "started_at": to_iso(last_hist.started_at),
            "finished_at": to_iso(last_hist.finished_at),
        }
    entries: list[dict] = []
    eligible: list[dict] = []
    next_check_dt = None
    next_check_source_id = None
    latest_probe = None
    latest_probe_dt = None
    for src in all_sources:
        interval = int(src.interval_minutes or default_interval)
        last = _as_utc(src.last_checked_at or src.created_at)
        next_due = (last + timedelta(seconds=interval * 60)) if last is not None else now_dt
        planned = next_due if next_due >= now_dt else now_dt
        due_now = bool(src.enabled and src.auto_update and auto_enabled and next_due <= now_dt)
        meta = adapters.source_meta(src)
        entry = {
            "source_id": src.id,
            "name": src.name,
            "kind": src.kind,
            "enabled": bool(src.enabled),
            "auto_update": bool(src.auto_update),
            "interval_minutes": interval,
            "last_checked_at": to_iso(src.last_checked_at),
            "last_status": src.last_status,
            "last_error": src.last_error,
            "next_check": to_iso(planned),
            "due": due_now,
        }
        entry.update(meta)
        entries.append(entry)
        if src.enabled and src.auto_update and auto_enabled:
            if next_check_dt is None or planned < next_check_dt:
                next_check_dt = planned
                next_check_source_id = src.id
            if next_due <= now_dt:
                eligible.append(entry)
        checked = _as_utc(src.last_checked_at)
        if checked is not None and (latest_probe_dt is None or checked > latest_probe_dt):
            latest_probe_dt = checked
            latest_probe = {
                "source_id": src.id,
                "name": src.name,
                "last_checked_at": to_iso(checked),
                "last_status": src.last_status,
                "last_error": src.last_error,
            }
    enabled_source_count = sum(1 for s in all_sources if s.enabled)
    auto_source_count = sum(1 for s in all_sources if s.enabled and s.auto_update)
    builtin_source_count = sum(1 for s in all_sources if adapters.source_meta(s).get("is_builtin"))
    custom_source_count = len(all_sources) - builtin_source_count
    return {
        "now": to_iso(now_dt),
        "auto_enabled": auto_enabled,
        "interval_minutes": default_interval,
        "source_count": len(all_sources),
        "enabled_source_count": enabled_source_count,
        "auto_source_count": auto_source_count,
        "builtin_source_count": builtin_source_count,
        "custom_source_count": custom_source_count,
        "next_check": to_iso(next_check_dt),
        "next_check_source_id": next_check_source_id,
        "last_check": last_check,
        "last_source_check": latest_probe,
        "running_upgrade": running,
        "sources": entries,
        "eligible": eligible,
    }


def upgrade_summary(db, *, now=None) -> dict:
    schedule = compute_schedule(db, now=now)
    if schedule["running_upgrade"] is not None:
        can_upgrade = False
        status = "running"
        reason = "upgrade_in_progress"
        message = "已有升级任务正在运行"
    elif schedule["enabled_source_count"] == 0:
        can_upgrade = False
        status = "no_sources"
        reason = "no_upgrade_source"
        message = _NO_SOURCE_MESSAGE
    else:
        can_upgrade = True
        status = "ready"
        reason = None
        message = "已配置可用的升级源，可以触发升级"
    builtin = {}
    for kind in KINDS:
        try:
            builtin[kind] = builtin_status(db, kind)
        except Exception as exc:  # noqa: BLE001
            logger.exception("failed to compute builtin status for %s", kind)
            builtin[kind] = {"kind": kind, "source": "builtin", "active": False, "status": "unavailable", "available": False, "error": _err_text(exc)}
    return {
        "ok": can_upgrade,
        "status": status,
        "can_upgrade": can_upgrade,
        "reason": reason,
        "message": message,
        "auto_enabled": schedule["auto_enabled"],
        "interval_minutes": schedule["interval_minutes"],
        "next_check": schedule["next_check"],
        "next_check_source_id": schedule["next_check_source_id"],
        "last_check": schedule["last_check"],
        "last_source_check": schedule["last_source_check"],
        "running_upgrade": schedule["running_upgrade"],
        "source_count": schedule["source_count"],
        "enabled_source_count": schedule["enabled_source_count"],
        "auto_source_count": schedule["auto_source_count"],
        "builtin_source_count": schedule["builtin_source_count"],
        "custom_source_count": schedule["custom_source_count"],
        "sources": schedule["sources"],
        "builtin": builtin,
    }


def check_sources(db, *, source_id: int | None = None) -> dict:
    """Probe configured sources (one or all) and summarize without pretending success."""
    if source_id is not None:
        src = db.get(UpgradeSource, int(source_id))
        if src is None:
            raise NotFoundError("升级源不存在", details={"source_id": source_id})
        targets = [src]
    else:
        targets = list(db.scalars(select(UpgradeSource).order_by(UpgradeSource.id)).all())
    checked_at = utcnow()
    if not targets:
        return {
            "ok": False,
            "status": "no_sources",
            "reason": "no_upgrade_source",
            "message": _NO_SOURCE_MESSAGE,
            "source_count": 0,
            "checked_at": to_iso(checked_at),
            "sources": [],
        }
    results: list[dict] = []
    any_ok = False
    for src in targets:
        probe = probe_source(db, src)
        if probe["ok"]:
            any_ok = True
        item = dict(probe)
        item.update({"source_id": src.id, "name": src.name, "enabled": bool(src.enabled)})
        item.update(adapters.source_meta(src))
        results.append(item)
    failed = sum(1 for r in results if not r["ok"])
    if failed == 0:
        ok = True
        status = "ok"
        message = "已检查 " + str(len(results)) + " 个升级源，全部可访问"
    elif any_ok:
        ok = False
        status = "partial"
        message = "已检查 " + str(len(results)) + " 个升级源，" + str(failed) + " 个不可访问"
    else:
        ok = False
        status = "failed"
        message = "已检查 " + str(len(results)) + " 个升级源，全部不可访问"
    return {
        "ok": ok,
        "status": status,
        "reason": None if ok else ("partial_failure" if any_ok else "all_sources_failed"),
        "message": message,
        "source_count": len(results),
        "checked_at": to_iso(checked_at),
        "sources": results,
    }


ET_CONVERTER_VERSION_KEY = "signature.et_converter_version"
ET_CONVERTER_VERSION = "2"


def _parse_json_attr(value):
    if isinstance(value, dict):
        return value
    if isinstance(value, str):
        try:
            parsed = json.loads(value)
        except Exception:  # noqa: BLE001
            return None
        return parsed if isinstance(parsed, dict) else None
    return None


def _needs_et_reconvert(db) -> bool:
    """Whether the active IPS package was produced by the pre-v2.0.18 ET adapter.

    v2.0.18 preserves Suricata sticky buffers (`match.buffers`) so rules like
    http.user_agent content:"agent" no longer match the combined HTTP header
    block on every request.  Existing hosts keep the old active package until a
    re-download; this detects that state so one immediate auto-upgrade refresh
    can replace it.
    """
    from app.core.settings_service import get_setting

    try:
        current = str(get_setting(db, ET_CONVERTER_VERSION_KEY, "1") or "1")
    except Exception:  # noqa: BLE001
        current = "1"
    if current == ET_CONVERTER_VERSION:
        return False
    active = active_package(db, "ips")
    if active is None:
        return False
    manifest = active.manifest if isinstance(active.manifest, dict) else {}
    rules = manifest.get("rules") if isinstance(manifest.get("rules"), list) else []
    for rule in rules[:400]:
        if not isinstance(rule, dict):
            continue
        sid = str(rule.get("sid") or "")
        if not sid.startswith("et"):
            continue
        match = _parse_json_attr(rule.get("match")) or {}
        if not match.get("buffers"):
            return True
    return False


def migrate_et_converter_state(db) -> dict:
    """One-time post-upgrade action: force an ET refresh when old rules lack buffers."""
    from app.core.settings_service import get_setting  # noqa: F401
    from app.models.system import SystemSetting

    try:
        current = str(get_setting(db, ET_CONVERTER_VERSION_KEY, "1") or "1")
    except Exception:  # noqa: BLE001
        current = "1"
    if current == ET_CONVERTER_VERSION:
        return {"changed": False, "forced_sources": []}
    forced: list[int] = []
    if _needs_et_reconvert(db):
        for src in db.scalars(select(UpgradeSource).where(UpgradeSource.enabled == True)).all():  # noqa: E712
            adapter = adapters.resolve_adapter(src)
            if adapter is None or adapter.name != "et_open":
                continue
            src.last_checked_at = None
            src.last_status = None
            src.last_error = None
            forced.append(int(src.id))
            logger.info("et converter upgrade: source %s marked due for immediate re-convert", src.id)
    row = db.scalar(select(SystemSetting).where(SystemSetting.key == ET_CONVERTER_VERSION_KEY))
    if row is None:
        row = SystemSetting(
            key=ET_CONVERTER_VERSION_KEY,
            value=ET_CONVERTER_VERSION,
            category="signature",
            description="ET Open 转换器版本（内部状态，用于升级后自动刷新旧转换规则）",
            is_secret=False,
            updated_by=None,
            updated_at=utcnow(),
        )
        db.add(row)
    else:
        row.value = ET_CONVERTER_VERSION
        row.updated_at = utcnow()
    db.commit()
    return {"changed": True, "forced_sources": forced}


def recover_stale_upgrade_jobs(db, *, max_age_seconds: int = 1800, now=None) -> list[int]:
    """Mark pending/running upgrade history rows whose worker is gone as failed.

    Upgrade jobs run in a daemon thread inside the API process.  A service
    restart (for example the host upgrade itself) kills that thread but leaves
    the row in ``running`` forever, which blocks ``start_upgrade`` and every
    automatic tick with ``upgrade_in_progress``.  At startup no worker can be
    alive, so the caller passes ``max_age_seconds=0``; the periodic tick uses a
    generous age threshold so an unusually slow real download is not cut off.
    """
    now_dt = _as_utc(now) or utcnow()
    rows = list(
        db.scalars(
            select(UpgradeHistory).where(UpgradeHistory.status.in_(("pending", "running")))
        ).all()
    )
    recovered: list[int] = []
    for row in rows:
        started = _as_utc(row.started_at) or _as_utc(row.created_at)
        age = (now_dt - started).total_seconds() if started is not None else float("inf")
        if age < max_age_seconds:
            continue
        row.status = "failed"
        row.finished_at = now_dt
        row.message = "升级任务因服务重启或线程中断而终止，已自动复位"
        detail = dict(row.detail or {})
        detail["recovered_stale"] = True
        detail["recovered_at"] = now_dt.isoformat()
        row.detail = detail
        recovered.append(int(row.id))
    if recovered:
        db.commit()
        logger.warning("recovered stale signature upgrade history rows: %s", recovered)
    return recovered


def auto_upgrade_tick(now=None) -> None:
    db = SessionLocal()
    try:
        try:
            recover_stale_upgrade_jobs(db, max_age_seconds=1800, now=now)
            schedule = compute_schedule(db, now=now)
        except Exception as exc:  # noqa: BLE001
            logger.exception("auto upgrade schedule computation failed: %s", _err_text(exc))
            db.rollback()
            return
        if not schedule["auto_enabled"]:
            return
        if schedule["running_upgrade"] is not None:
            return
        for entry in schedule["eligible"][:1]:
            src = db.get(UpgradeSource, entry["source_id"])
            if src is None:
                continue
            try:
                start_upgrade(db, kind=src.kind or "all", source_id=src.id, actor="system:auto", auto=True)
            except ConflictError:
                break
            except Exception:  # noqa: BLE001
                logger.exception("automatic upgrade start failed for source %s", src.id)
    except Exception:  # noqa: BLE001
        logger.exception("auto upgrade tick failed")
        db.rollback()
    finally:
        db.close()
