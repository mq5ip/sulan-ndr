"""Signature package lifecycle: builtin import, offline import, activation, rollback."""
from __future__ import annotations

import hashlib
import json
import logging
import re
from pathlib import Path
from typing import Any

from sqlalchemy import select

from app.core import ConflictError, publish_after_commit, settings, to_iso, utcnow
from app.core.errors import AppError, NotFoundError, ValidationAppError
from app.models.signature import (
    AppSignature,
    AvSignature,
    IdsRule,
    SignaturePackage,
    UpgradeHistory,
    UpgradeSource,
)
from app.models.system import SystemSetting
from .validation import (
    APP_SIGNATURE_FIELDS,
    AV_SIGNATURE_FIELDS,
    IDS_RULE_FIELDS,
    KINDS,
    validate_package_payload,
)

logger = logging.getLogger("ndr.signatures")

PACKAGE_DIR = Path(__file__).resolve().parent / "data"

_IDS_CONTENT_FIELDS = IDS_RULE_FIELDS
_AV_CONTENT_FIELDS = AV_SIGNATURE_FIELDS
_APP_CONTENT_FIELDS = APP_SIGNATURE_FIELDS
_VERSION_SETTING_KEYS = {
    "ips": "signature.ids_version",
    "av": "signature.av_version",
    "app": "signature.app_version",
}


# ---------------------------------------------------------------------------
# paths / files
# ---------------------------------------------------------------------------
def _data_dir() -> Path:
    return Path(settings.data_dir)


def _upgrade_dir() -> Path:
    path = _data_dir() / "upgrade"
    path.mkdir(parents=True, exist_ok=True)
    return path


def resolve_package_path(pkg: SignaturePackage) -> Path | None:
    if not pkg.file_path:
        return None
    p = Path(pkg.file_path)
    return p if p.is_absolute() else _data_dir() / p


def package_file_exists(pkg: SignaturePackage) -> bool:
    path = resolve_package_path(pkg)
    return bool(path and path.is_file())


def write_package_file(kind: str, version: str, sha256: str, raw: bytes) -> str:
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", version or "unknown")[:40]
    filename = f"{kind}-{safe}-{sha256[:12]}.json"
    path = _upgrade_dir() / filename
    path.write_bytes(raw)
    return "upgrade/" + filename


def builtin_package_bytes(kind: str) -> bytes:
    if kind not in KINDS:
        raise ValueError("unknown signature kind: " + str(kind))
    path = PACKAGE_DIR / (kind + "_builtin.json")
    if not path.is_file():
        raise FileNotFoundError("builtin signature library not found: " + str(path))
    return path.read_bytes()


def read_package_bytes(pkg: SignaturePackage) -> bytes:
    path = resolve_package_path(pkg)
    if path is None or not path.is_file():
        raise AppError(409, "FILE_UNAVAILABLE", "特征包文件不存在或不可读", details={"package_id": pkg.id})
    return path.read_bytes()


def load_package_file(db, pkg: SignaturePackage) -> tuple[bytes, dict]:
    """Validate the on-disk package against its recorded SHA256.

    On failure the package is marked corrupt (committed) and a 422
    SIGNATURE_INVALID AppError is raised. Returns (raw_bytes, info).
    """
    path = resolve_package_path(pkg)
    if path is None or not path.is_file():
        pkg.status = "corrupt"
        db.commit()
        raise AppError(422, "SIGNATURE_INVALID", "特征包文件缺失或不可读", details=[{"field": "file_path", "message": "特征包文件不存在"}])
    raw = path.read_bytes()
    actual = hashlib.sha256(raw).hexdigest()
    if pkg.checksum_sha256 and actual != pkg.checksum_sha256:
        pkg.status = "corrupt"
        db.commit()
        raise AppError(
            422,
            "SIGNATURE_INVALID",
            "特征包文件校验失败",
            details=[{"field": "checksum_sha256", "message": "文件 SHA256 与记录不一致", "expected": pkg.checksum_sha256, "actual": actual}],
        )
    try:
        payload = json.loads(raw.decode("utf-8-sig"))
    except Exception as exc:  # noqa: BLE001
        pkg.status = "corrupt"
        db.commit()
        raise AppError(422, "SIGNATURE_INVALID", "特征包内容不是合法的 JSON: " + str(exc))
    try:
        # Bundled builtin libraries keep their shipped regexes (validated against the
        # recorded checksum above); every other package is subject to the ReDoS guard.
        info = validate_package_payload(payload, allow_unsafe_regex=(pkg.source == "builtin"))
    except AppError as exc:
        pkg.status = "corrupt"
        db.commit()
        msg = "特征包内部 rules 校验和不匹配" if exc.code == "CHECKSUM_MISMATCH" else exc.message
        raise AppError(422, "SIGNATURE_INVALID", msg, details=exc.details)
    if info["kind"] != pkg.kind or info["version"] != pkg.version:
        pkg.status = "corrupt"
        db.commit()
        raise AppError(422, "SIGNATURE_INVALID", "特征包内容与包记录不一致（kind/version 不匹配）")
    return raw, info


# ---------------------------------------------------------------------------
# queries
# ---------------------------------------------------------------------------
def active_package(db, kind: str) -> SignaturePackage | None:
    return db.scalar(
        select(SignaturePackage)
        .where(SignaturePackage.kind == kind, SignaturePackage.status == "active")
        .order_by(SignaturePackage.activated_at.desc(), SignaturePackage.id.desc())
        .limit(1)
    )


def get_version_setting(db, kind: str) -> str:
    key = _VERSION_SETTING_KEYS.get(kind, "signature.av_version")
    row = db.scalar(select(SystemSetting).where(SystemSetting.key == key))
    if row is None:
        return "0.0.0"
    return str(row.value) if row.value is not None else "0.0.0"


def set_version_setting(db, kind: str, version: str) -> None:
    key = _VERSION_SETTING_KEYS.get(kind, "signature.av_version")
    row = db.scalar(select(SystemSetting).where(SystemSetting.key == key))
    if row is None:
        row = SystemSetting(
            key=key,
            value=version,
            category="signature",
            description="当前激活的特征库版本",
            is_secret=False,
            updated_by=None,
        )
        row.updated_at = utcnow()
        db.add(row)
    else:
        row.value = version
        row.updated_at = utcnow()


def package_to_dict(pkg: SignaturePackage, *, include_manifest: bool = False) -> dict:
    data: dict[str, Any] = {
        "id": pkg.id,
        "kind": pkg.kind,
        "version": pkg.version,
        "checksum_sha256": pkg.checksum_sha256,
        "source": pkg.source,
        "rule_count": pkg.rule_count,
        "status": pkg.status,
        "notes": pkg.notes,
        "imported_by": pkg.imported_by,
        "activated_at": to_iso(pkg.activated_at),
        "created_at": to_iso(pkg.created_at),
        "file_available": package_file_exists(pkg),
    }
    if include_manifest:
        data["manifest"] = pkg.manifest or {}
    return data


async def read_upload_bytes(upload, max_bytes: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = await upload.read(1024 * 256)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise AppError(413, "PAYLOAD_TOO_LARGE", "特征包文件超过大小限制", details={"max_bytes": max_bytes})
        chunks.append(chunk)
    return b"".join(chunks)


# ---------------------------------------------------------------------------
# applying rules
# ---------------------------------------------------------------------------
def _pkg_source(pkg: SignaturePackage) -> str:
    return pkg.source or "builtin"


def apply_package_rules(db, pkg: SignaturePackage, rules: list[dict]) -> dict:
    """Upsert package rules into ids_rules / av_signatures / app_signatures.

    Builtin (package-managed) rules are created/updated; package rules absent
    from the new package are disabled (not deleted). Custom rules are never
    overwritten or disabled.
    """
    counts = {"created": 0, "updated": 0, "disabled": 0}
    source = _pkg_source(pkg)
    if pkg.kind == "ips":
        existing = {r.sid: r for r in db.scalars(select(IdsRule)).all()}
        seen: set[str] = set()
        for rd in rules:
            sid = rd["sid"]
            seen.add(sid)
            obj = existing.get(sid)
            if obj is not None and not obj.is_builtin:
                continue
            created = obj is None
            if created:
                obj = IdsRule(sid=sid, is_builtin=True, source=source, version=1)
                db.add(obj)
                existing[sid] = obj
                counts["created"] += 1
            else:
                counts["updated"] += 1
            for field in _IDS_CONTENT_FIELDS:
                if field in rd:
                    setattr(obj, field, rd[field])
            obj.is_builtin = True
            obj.source = source
            if created:
                obj.version = 1
            else:
                obj.version = max(int(obj.version or 1), 1)
        for sid, obj in existing.items():
            if obj.is_builtin and sid not in seen and obj.enabled:
                obj.enabled = False
                counts["disabled"] += 1
    elif pkg.kind == "av":
        existing_av = {r.signature_id: r for r in db.scalars(select(AvSignature)).all()}
        seen_av: set[str] = set()
        for rd in rules:
            sid = rd["signature_id"]
            seen_av.add(sid)
            obj = existing_av.get(sid)
            if obj is not None and not obj.is_builtin:
                continue
            created = obj is None
            if created:
                obj = AvSignature(signature_id=sid, is_builtin=True, source=source, version=1)
                db.add(obj)
                existing_av[sid] = obj
                counts["created"] += 1
            else:
                counts["updated"] += 1
            for field in _AV_CONTENT_FIELDS:
                if field in rd:
                    setattr(obj, field, rd[field])
            obj.is_builtin = True
            obj.source = source
            if created:
                obj.version = 1
            else:
                obj.version = max(int(obj.version or 1), 1)
        for sid, obj in existing_av.items():
            if obj.is_builtin and sid not in seen_av and obj.enabled:
                obj.enabled = False
                counts["disabled"] += 1
    else:
        existing_app = {r.app_id: r for r in db.scalars(select(AppSignature)).all()}
        seen_app: set[str] = set()
        for rd in rules:
            aid = rd["app_id"]
            seen_app.add(aid)
            obj = existing_app.get(aid)
            if obj is not None and not obj.is_builtin:
                continue
            created = obj is None
            if created:
                obj = AppSignature(app_id=aid, is_builtin=True, source=source, version=1)
                db.add(obj)
                existing_app[aid] = obj
                counts["created"] += 1
            else:
                counts["updated"] += 1
            for field in _APP_CONTENT_FIELDS:
                if field in rd:
                    setattr(obj, field, rd[field])
            obj.is_builtin = True
            obj.source = source
            if created:
                obj.version = 1
            else:
                obj.version = max(int(obj.version or 1), 1)
        for aid, obj in existing_app.items():
            if obj.is_builtin and aid not in seen_app and obj.enabled:
                obj.enabled = False
                counts["disabled"] += 1
    db.flush()
    return counts


# ---------------------------------------------------------------------------
# import / activate / rollback / delete
# ---------------------------------------------------------------------------
def import_package_bytes(
    db,
    raw: bytes,
    *,
    kind: str | None = None,
    source: str = "offline_import",
    imported_by: int | None = None,
) -> tuple[SignaturePackage, dict]:
    try:
        payload = json.loads(raw.decode("utf-8-sig"))
    except Exception as exc:  # noqa: BLE001
        raise AppError(422, "SIGNATURE_INVALID", "特征包内容不是合法的 JSON: " + str(exc))
    info = validate_package_payload(payload, expected_kind=kind)
    active = active_package(db, info["kind"])
    if active is not None and active.version == info["version"]:
        # Same version label with identical rule content is a true duplicate.
        # A different checksum means the converter output changed (e.g. a
        # buffer-precision fix); allow the import so activation can replace it.
        from .validation import canonical_rules_checksum

        fresh_checksum = canonical_rules_checksum(info["rules"])
        active_checksum = None
        try:
            if isinstance(active.manifest, dict):
                active_checksum = canonical_rules_checksum(active.manifest.get("rules") or [])
        except Exception:  # noqa: BLE001
            active_checksum = None
        if active_checksum is None or active_checksum == fresh_checksum:
            raise ConflictError(
                "同版本特征包已处于激活状态",
                details={"reason": "version_active", "kind": info["kind"], "version": info["version"], "package_id": active.id},
            )
    sha = hashlib.sha256(raw).hexdigest()
    rel = write_package_file(info["kind"], info["version"], sha, raw)
    pkg = SignaturePackage(
        kind=info["kind"],
        version=info["version"],
        checksum_sha256=sha,
        source=source,
        file_path=rel,
        rule_count=len(info["rules"]),
        status="inactive",
        manifest=payload,
        notes=payload.get("description"),
        imported_by=imported_by,
        activated_at=None,
    )
    db.add(pkg)
    db.flush()
    return pkg, info


def activate_package(
    db,
    pkg: SignaturePackage,
    *,
    actor_id: int | None = None,
    actor_label: str | None = None,
    record_history: bool = True,
) -> dict:
    if pkg.status == "active":
        raise ConflictError("特征包已处于激活状态", details={"reason": "already_active", "package_id": pkg.id})
    if pkg.status != "inactive":
        raise ConflictError("仅 inactive 状态的特征包可以激活", details={"reason": "invalid_status", "status": pkg.status})
    old_active = active_package(db, pkg.kind)
    old_version = old_active.version if old_active else None
    old_package_id = old_active.id if old_active else None
    raw, info = load_package_file(db, pkg)
    counts = apply_package_rules(db, pkg, info["rules"])
    for old in db.scalars(
        select(SignaturePackage).where(
            SignaturePackage.kind == pkg.kind,
            SignaturePackage.status == "active",
            SignaturePackage.id != pkg.id,
        )
    ).all():
        old.status = "inactive"
    pkg.status = "active"
    pkg.activated_at = utcnow()
    pkg.rule_count = len(info["rules"])
    set_version_setting(db, pkg.kind, pkg.version)
    hist: UpgradeHistory | None = None
    if record_history:
        hist = UpgradeHistory(
            kind=pkg.kind,
            action="activate",
            status="success",
            from_version=old_version,
            to_version=pkg.version,
            package_id=pkg.id,
            checksum=pkg.checksum_sha256,
            message="激活特征包 " + pkg.kind + " v" + pkg.version,
            detail={"rules": counts, "source": pkg.source, "previous_package_id": old_package_id},
            triggered_by=actor_label,
            started_at=utcnow(),
            finished_at=utcnow(),
        )
        db.add(hist)
    publish_after_commit(db, "signature.updated", {"kind": pkg.kind, "version": pkg.version, "package_id": pkg.id})
    return {
        "package": pkg,
        "info": info,
        "counts": counts,
        "old_version": old_version,
        "previous_package_id": old_package_id,
        "history": hist,
    }


def rollback_package(
    db,
    pkg: SignaturePackage,
    *,
    actor_label: str | None = None,
    record_history: bool = True,
) -> dict:
    if pkg.status != "active":
        raise ConflictError("仅当前激活的特征包可以回滚", details={"reason": "not_active", "status": pkg.status})
    candidates = db.scalars(
        select(SignaturePackage)
        .where(
            SignaturePackage.kind == pkg.kind,
            SignaturePackage.id != pkg.id,
            SignaturePackage.activated_at.is_not(None),
            SignaturePackage.status.in_(("inactive", "rolled_back")),
        )
        .order_by(SignaturePackage.activated_at.desc(), SignaturePackage.id.desc())
    ).all()
    target = candidates[0] if candidates else None
    if target is None:
        raise ConflictError("没有可回滚的特征包", details={"reason": "no_rollback_target", "kind": pkg.kind})
    raw, info = load_package_file(db, target)
    counts = apply_package_rules(db, target, info["rules"])
    rolled_back_id = pkg.id
    pkg.status = "rolled_back"
    target.status = "active"
    target.activated_at = utcnow()
    target.rule_count = len(info["rules"])
    set_version_setting(db, target.kind, target.version)
    hist: UpgradeHistory | None = None
    if record_history:
        hist = UpgradeHistory(
            kind=target.kind,
            action="rollback",
            status="success",
            from_version=pkg.version,
            to_version=target.version,
            package_id=rolled_back_id,
            checksum=target.checksum_sha256,
            message="从 " + pkg.version + " 回滚到 " + target.version,
            detail={"rolled_back_package_id": rolled_back_id, "new_package_id": target.id, "rules": counts},
            triggered_by=actor_label,
            started_at=utcnow(),
            finished_at=utcnow(),
        )
        db.add(hist)
    publish_after_commit(db, "signature.updated", {"kind": target.kind, "version": target.version, "package_id": target.id})
    return {"package": target, "rolled_back": pkg, "info": info, "counts": counts, "history": hist}


def delete_package(db, pkg: SignaturePackage) -> None:
    if pkg.status == "active":
        raise ConflictError("激活中的特征包不能删除", details={"reason": "package_active", "package_id": pkg.id})
    referenced = db.scalar(
        select(UpgradeHistory.id)
        .where(UpgradeHistory.package_id == pkg.id, UpgradeHistory.action == "rollback")
        .limit(1)
    )
    if referenced is not None:
        raise ConflictError("特征包被回滚历史引用，不能删除", details={"reason": "referenced_by_history", "package_id": pkg.id})
    path = resolve_package_path(pkg)
    if path is not None and path.is_file():
        try:
            path.unlink()
        except OSError:
            logger.warning("failed to remove package file %s", path)
    db.delete(pkg)


# ---------------------------------------------------------------------------
# builtin library bootstrap
# ---------------------------------------------------------------------------
_BUILTIN_META_CACHE: dict[str, tuple[int, int, dict]] = {}


def builtin_library_path(kind: str) -> Path:
    return PACKAGE_DIR / (kind + "_builtin.json")


def load_builtin_metadata(kind: str) -> dict:
    """Return metadata for the bundled library; cached by file mtime/size."""
    path = builtin_library_path(kind)
    try:
        st = path.stat()
    except OSError:
        return {
            "available": False,
            "version": None,
            "rule_count": 0,
            "checksum_sha256": None,
            "description": None,
            "error": "内置特征库文件不存在",
        }
    cached = _BUILTIN_META_CACHE.get(kind)
    if cached is not None and cached[0] == st.st_mtime_ns and cached[1] == st.st_size:
        return dict(cached[2])
    raw = path.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    meta: dict[str, Any] = {
        "available": False,
        "version": None,
        "rule_count": 0,
        "checksum_sha256": sha,
        "description": None,
        "error": None,
    }
    try:
        payload = json.loads(raw.decode("utf-8-sig"))
        info = validate_package_payload(payload, expected_kind=kind, allow_unsafe_regex=True)
        meta.update(
            {
                "available": True,
                "version": info["version"],
                "rule_count": len(info["rules"]),
                "description": info.get("description"),
            }
        )
    except Exception as exc:  # noqa: BLE001
        meta["error"] = getattr(exc, "message", None) or str(exc)
    _BUILTIN_META_CACHE[kind] = (st.st_mtime_ns, st.st_size, dict(meta))
    return meta


def builtin_status(db, kind: str) -> dict:
    """Describe the bundled library for kind and whether it is currently active."""
    meta = load_builtin_metadata(kind)
    active = active_package(db, kind)
    sha = meta.get("checksum_sha256")
    version = meta.get("version")
    pkg = None
    if version and sha:
        pkg = db.scalar(
            select(SignaturePackage)
            .where(
                SignaturePackage.kind == kind,
                SignaturePackage.version == version,
                SignaturePackage.checksum_sha256 == sha,
                SignaturePackage.source == "builtin",
            )
            .order_by(SignaturePackage.id.desc())
            .limit(1)
        )
    builtin_active = bool(
        active is not None
        and active.source == "builtin"
        and sha
        and active.checksum_sha256 == sha
        and active.version == version
    )
    if pkg is None and builtin_active and active is not None:
        pkg = active
    if not meta.get("available"):
        state = "unavailable"
    elif active is None:
        state = "missing"
    elif builtin_active:
        state = "active"
    else:
        state = "superseded"
    return {
        "kind": kind,
        "source": "builtin",
        "version": version,
        "rule_count": meta.get("rule_count", 0),
        "checksum_sha256": sha,
        "checksum": sha,
        "active": builtin_active,
        "status": state,
        "available": bool(meta.get("available")),
        "installed": pkg is not None,
        "package_id": pkg.id if pkg is not None else None,
        "active_version": active.version if active is not None else None,
        "active_source": active.source if active is not None else None,
        "active_package_id": active.id if active is not None else None,
        "description": meta.get("description"),
        "error": meta.get("error"),
    }


def _find_reusable_builtin_package(db, kind: str, version: str, sha: str) -> SignaturePackage | None:
    pkg = db.scalar(
        select(SignaturePackage)
        .where(
            SignaturePackage.kind == kind,
            SignaturePackage.version == version,
            SignaturePackage.checksum_sha256 == sha,
        )
        .order_by(SignaturePackage.id.desc())
        .limit(1)
    )
    if pkg is not None and pkg.status != "corrupt":
        path = resolve_package_path(pkg)
        if path is not None and path.is_file():
            try:
                if hashlib.sha256(path.read_bytes()).hexdigest() == sha:
                    return pkg
            except OSError:
                return None
    return None


def _prepare_builtin_package(db, kind: str) -> tuple[SignaturePackage, bytes, dict, dict, str]:
    raw = builtin_package_bytes(kind)
    payload = json.loads(raw.decode("utf-8-sig"))
    info = validate_package_payload(payload, expected_kind=kind, allow_unsafe_regex=True)
    sha = hashlib.sha256(raw).hexdigest()
    version = info["version"]
    pkg = _find_reusable_builtin_package(db, kind, version, sha)
    if pkg is not None:
        pkg.status = "inactive"
        pkg.manifest = payload
        pkg.rule_count = len(info["rules"])
        pkg.source = "builtin"
        db.flush()
    else:
        rel = write_package_file(kind, version, sha, raw)
        pkg = SignaturePackage(
            kind=kind,
            version=version,
            checksum_sha256=sha,
            source="builtin",
            file_path=rel,
            rule_count=len(info["rules"]),
            status="inactive",
            manifest=payload,
            notes=payload.get("description"),
            activated_at=None,
        )
        db.add(pkg)
        db.flush()
    return pkg, raw, payload, info, sha


def restore_builtin_package(db, kind: str, *, actor_label: str | None = None) -> dict:
    """Re-create (if needed) and re-activate the bundled library for kind.

    Works after an upgrade replaced the builtin package or after the inactive
    builtin package record/file was deleted. Idempotent when already active.
    """
    if kind not in KINDS:
        raise ValidationAppError(
            "kind 必须是 ips、av 或 app 之一",
            details=[{"field": "kind", "message": "kind 必须是 ips、av 或 app 之一"}],
        )
    active = active_package(db, kind)
    meta = load_builtin_metadata(kind)
    if (
        active is not None
        and active.source == "builtin"
        and meta.get("available")
        and meta.get("version") == active.version
        and meta.get("checksum_sha256") == active.checksum_sha256
    ):
        return {
            "package": active,
            "already_active": True,
            "counts": None,
            "history": None,
            "old_version": None,
            "previous_package_id": None,
        }
    try:
        pkg, _raw, _payload, info, sha = _prepare_builtin_package(db, kind)
    except AppError:
        raise
    except Exception as exc:  # noqa: BLE001
        raise AppError(409, "BUILTIN_UNAVAILABLE", "内置特征库不可用，无法恢复: " + str(exc))
    result = activate_package(db, pkg, actor_label=actor_label, record_history=True)
    return {
        "package": result["package"],
        "already_active": False,
        "counts": result["counts"],
        "history": result["history"],
        "old_version": result["old_version"],
        "previous_package_id": result["previous_package_id"],
        "sha256": sha,
        "rule_count": len(info["rules"]),
    }


def ensure_builtin_packages(db) -> None:
    """Install and activate the builtin IPS/AV/App libraries when no active package."""
    for kind in KINDS:
        try:
            if active_package(db, kind) is not None:
                continue
            pkg, _raw, _payload, info, _sha = _prepare_builtin_package(db, kind)
            activate_package(db, pkg, record_history=False)
            db.commit()
            logger.info("installed builtin %s signature library v%s (%d rules)", kind, pkg.version, len(info["rules"]))
        except Exception:  # noqa: BLE001
            logger.exception("failed to install builtin %s signature library", kind)
            db.rollback()
