"""Managed HTTPS server certificate validation and persistence.

The deployment keeps uvicorn SSL options (NDR_TLS_CERT / NDR_TLS_KEY). This
module validates a replacement bundle, stores it with restrictive permissions,
keeps one previous pair for rollback, and reports whether the process startup
snapshot differs from disk. It deliberately does not hot-swap an SSLContext.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, ed448, rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtendedKeyUsageOID

from app.core.config import settings
from app.core.errors import AppError, ValidationAppError

MAX_CERT_BYTES = 256 * 1024
MAX_KEY_BYTES = 64 * 1024
MAX_PFX_BYTES = 512 * 1024
MAX_PASSWORD_CHARS = 1024
MAX_CHAIN = 16
_ANY_EKU = x509.ObjectIdentifier("2.5.29.37.0")
_CERT_RE = re.compile(
    rb"-----BEGIN CERTIFICATE-----\s+.*?-----END CERTIFICATE-----", re.DOTALL
)
_KEY_RE = re.compile(
    rb"-----BEGIN ([A-Z0-9 ]*PRIVATE KEY)-----\s+.*?-----END \1-----", re.DOTALL
)
_BACKUP_DIRNAME = "https_certificate_backup"
_STATE_FILENAME = "state.json"
_LOCK = threading.RLock()
_RUNTIME_FINGERPRINT: str | None = None
_RUNTIME_SNAPSHOT_TAKEN = False


@dataclass(frozen=True)
class ValidatedBundle:
    cert_pem: bytes
    key_pem: bytes
    metadata: dict[str, Any]


def _key_blocks(raw: bytes) -> list[bytes]:
    return [match.group(0) for match in _KEY_RE.finditer(raw)]


def _invalid(field: str, reason: str, message: str) -> None:
    raise ValidationAppError(
        "证书或私钥校验失败",
        [{"field": field, "reason": reason, "message": message}],
    )


def _utc(dt: datetime) -> datetime:
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _key_type_and_bits(public_key: Any) -> tuple[str, int]:
    if isinstance(public_key, rsa.RSAPublicKey):
        return "RSA", public_key.key_size
    if isinstance(public_key, ec.EllipticCurvePublicKey):
        return "EC", public_key.curve.key_size
    if isinstance(public_key, ed25519.Ed25519PublicKey):
        return "Ed25519", 256
    if isinstance(public_key, ed448.Ed448PublicKey):
        return "Ed448", 456
    _invalid("private_key", "unsupported_key_type", "仅支持 RSA、ECDSA、Ed25519、Ed448 私钥")
    raise AssertionError("unreachable")  # pragma: no cover


def _cert_metadata(
    leaf: x509.Certificate, chain: list[x509.Certificate], now: datetime
) -> dict[str, Any]:
    warnings: list[dict[str, str]] = []

    def warn(code: str, message: str) -> None:
        warnings.append({"code": code, "message": message})

    not_before = _utc(leaf.not_valid_before_utc)
    not_after = _utc(leaf.not_valid_after_utc)
    if not_before > now:
        _invalid("certificate", "certificate_not_yet_valid", "证书尚未生效")
    if not_after < now:
        _invalid("certificate", "certificate_expired", "证书已过期")
    seconds_left = (not_after - now).total_seconds()
    days_remaining = max(0, int(seconds_left // 86400))
    if seconds_left <= 30 * 86400:
        warn("expires_soon", "证书将在 30 天内到期，请提前更换")

    public_key = leaf.public_key()
    key_type, key_bits = _key_type_and_bits(public_key)
    if key_type == "RSA" and key_bits < 2048:
        _invalid("private_key", "weak_key", "RSA 密钥长度不得小于 2048 位")
    if key_type == "EC" and key_bits < 224:
        _invalid("private_key", "weak_key", "EC 曲线强度不足")

    hash_alg = leaf.signature_hash_algorithm
    hash_name = hash_alg.name if hash_alg is not None else None
    if hash_name and hash_name.lower() in {"md5", "sha1"}:
        _invalid("certificate", "weak_signature_hash", "证书签名摘要算法过弱")

    try:
        usages = leaf.extensions.get_extension_for_oid(x509.ExtensionOID.KEY_USAGE).value
        if not (usages.digital_signature or usages.key_encipherment):
            _invalid("certificate", "invalid_key_usage", "证书 KeyUsage 不包含数字签名或密钥加密")
    except x509.ExtensionNotFound:
        pass

    try:
        eku = leaf.extensions.get_extension_for_oid(x509.ExtensionOID.EXTENDED_KEY_USAGE).value
        if ExtendedKeyUsageOID.SERVER_AUTH not in eku and _ANY_EKU not in eku:
            _invalid("certificate", "invalid_extended_key_usage", "证书扩展密钥用途不包含 serverAuth")
    except x509.ExtensionNotFound:
        warn("missing_extended_key_usage", "证书没有扩展密钥用途（EKU），请确认服务端用途")

    sans: list[str] = []
    try:
        san_ext = leaf.extensions.get_extension_for_oid(x509.ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
        for name in san_ext:
            if isinstance(name, x509.DNSName):
                sans.append(name.value)
            elif isinstance(name, x509.IPAddress):
                sans.append(str(name.value))
            elif isinstance(name, x509.UniformResourceIdentifier):
                sans.append(name.value)
        if not sans:
            warn("empty_subject_alt_name", "证书 SAN 中没有可用的 DNS/IP 名称")
    except x509.ExtensionNotFound:
        warn("missing_subject_alt_name", "证书没有 SAN，现代客户端可能拒绝连接")

    is_ca = False
    try:
        is_ca = bool(
            leaf.extensions.get_extension_for_oid(x509.ExtensionOID.BASIC_CONSTRAINTS).value.ca
        )
    except x509.ExtensionNotFound:
        pass
    if is_ca:
        warn("leaf_is_ca", "叶证书带有 CA 基本约束，建议改用非 CA 的服务端证书")

    is_self_signed = False
    if leaf.subject == leaf.issuer:
        try:
            leaf.verify_directly_issued_by(leaf)
            is_self_signed = True
        except (ValueError, TypeError, InvalidSignature):
            _invalid("certificate", "invalid_certificate_signature", "自签证书签名无法用自身公钥验证")
    if is_self_signed:
        warn("self_signed_certificate", "证书为自签证书；客户端需已信任该证书或签发 CA")
    if chain and chain[-1].subject != chain[-1].issuer:
        warn("chain_root_missing", "证书链未包含根证书；仅验证已提供证书的签发连续性")
    warn("trust_store_not_checked", "已校验签名链连续性，未连接系统信任库，也未执行吊销/主机名检查")

    return {
        "valid": True,
        "fingerprint_sha256": leaf.fingerprint(hashes.SHA256()).hex(),
        "serial_number": format(leaf.serial_number, "X"),
        "subject": leaf.subject.rfc4514_string(),
        "issuer": leaf.issuer.rfc4514_string(),
        "sans": sans,
        "not_before": not_before.isoformat(),
        "not_after": not_after.isoformat(),
        "days_remaining": days_remaining,
        "is_self_signed": is_self_signed,
        "is_expired": False,
        "is_ca": is_ca,
        "chain_length": len(chain),
        "signature_algorithm": hash_name.upper() if hash_name else "EdDSA",
        "key_type": key_type,
        "key_bits": key_bits,
        "warnings": warnings,
    }


def _validate_chain(leaf: x509.Certificate, chain: list[x509.Certificate], now: datetime) -> list[x509.Certificate]:
    if not chain:
        chain = [leaf]
    if chain[0] != leaf:
        _invalid("certificate", "leaf_not_first", "证书链必须以叶证书开头")
    if len(chain) > MAX_CHAIN:
        _invalid("certificate", "chain_too_long", "证书链长度超过上限")
    for index in range(len(chain) - 1):
        try:
            chain[index].verify_directly_issued_by(chain[index + 1])
        except (ValueError, TypeError, InvalidSignature):
            _invalid("certificate", "certificate_chain_invalid", f"证书链第 {index + 1} 级签发者或签名不匹配")
    for index, cert in enumerate(chain[1:], start=1):
        cert_not_before = _utc(cert.not_valid_before_utc)
        cert_not_after = _utc(cert.not_valid_after_utc)
        if cert_not_before > now:
            _invalid("certificate", "chain_certificate_not_yet_valid", f"证书链第 {index + 1} 个证书尚未生效")
        if cert_not_after < now:
            _invalid("certificate", "chain_certificate_expired", f"证书链第 {index + 1} 个证书已过期")
        try:
            ca = cert.extensions.get_extension_for_oid(x509.ExtensionOID.BASIC_CONSTRAINTS).value.ca
        except x509.ExtensionNotFound:
            ca = False
        if not ca:
            _invalid("certificate", "chain_certificate_not_ca", f"证书链第 {index + 1} 个证书不是 CA")
        try:
            key_usage = cert.extensions.get_extension_for_oid(x509.ExtensionOID.KEY_USAGE).value
            cert_sign = key_usage.key_cert_sign
        except x509.ExtensionNotFound:
            cert_sign = True
        if not cert_sign:
            _invalid("certificate", "invalid_ca_key_usage", f"证书链第 {index + 1} 个 CA 未允许签发证书")
        hash_alg = cert.signature_hash_algorithm
        if hash_alg is not None and hash_alg.name.lower() in {"md5", "sha1"}:
            _invalid("certificate", "weak_signature_hash", f"证书链第 {index + 1} 个证书签名摘要算法过弱")
    if len(chain) > 1 and chain[-1].subject == chain[-1].issuer:
        try:
            chain[-1].verify_directly_issued_by(chain[-1])
        except (ValueError, TypeError, InvalidSignature):
            _invalid("certificate", "certificate_chain_invalid", "证书链根的自身签名无效")
    return chain


def _parse_pem_certificates(cert_bytes: bytes) -> list[x509.Certificate]:
    blocks = _CERT_RE.findall(cert_bytes)
    if not blocks:
        _invalid("certificate", "invalid_certificate_format", "证书内容不是有效的 PEM 证书或 PFX/P12")
    certs: list[x509.Certificate] = []
    for block in blocks:
        try:
            certs.append(x509.load_pem_x509_certificate(block))
        except (ValueError, TypeError, UnsupportedAlgorithm):
            _invalid("certificate", "invalid_certificate_pem", "PEM 证书块无法解析")
    return certs


def _load_private_key(raw: bytes, password: str | None, field: str) -> Any:
    block = _KEY_RE.search(raw)
    if not block:
        _invalid(field, "invalid_private_key_format", "私钥内容不是有效的 PEM 私钥")
    pw = password.encode("utf-8") if password is not None else None
    try:
        return serialization.load_pem_private_key(block.group(0), password=pw)
    except TypeError:
        if password is None:
            _invalid(field, "missing_private_key_password", "加密私钥需要口令")
        _invalid(field, "unexpected_private_key_password", "私钥未加密，不需要口令")
    except (ValueError, UnsupportedAlgorithm):
        reason = "invalid_private_key_password" if password is not None else "invalid_private_key"
        _invalid(field, reason, "私钥无法解析，口令错误或密钥格式不受支持")
    raise AssertionError("unreachable")  # pragma: no cover


def _finish_bundle(
    key: Any,
    leaf: x509.Certificate,
    chain: list[x509.Certificate],
    *,
    mode: str,
    now: datetime | None = None,
) -> ValidatedBundle:
    effective_now = _utc(now) if now is not None else datetime.now(timezone.utc)
    _validate_chain(leaf, chain, effective_now)
    try:
        private_public = key.public_key()
    except (ValueError, TypeError, UnsupportedAlgorithm):
        _invalid("private_key", "invalid_private_key", "无法读取私钥公钥部分")
    cert_public = leaf.public_key()
    fmt = serialization.PublicFormat.SubjectPublicKeyInfo
    enc = serialization.Encoding.DER
    if cert_public.public_bytes(enc, fmt) != private_public.public_bytes(enc, fmt):
        _invalid("private_key", "key_certificate_mismatch", "私钥与证书公钥不匹配")
    metadata = _cert_metadata(leaf, chain, effective_now)
    metadata["mode"] = mode
    try:
        key_pem = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        cert_pem = b"".join(
            cert.public_bytes(serialization.Encoding.PEM) for cert in chain
        )
    except (ValueError, TypeError, UnsupportedAlgorithm):
        _invalid("private_key", "bundle_serialize_failed", "无法规范化证书或私钥格式")
    return ValidatedBundle(cert_pem=cert_pem, key_pem=key_pem, metadata=metadata)


def _load_pfx(data: bytes, password: str | None, *, now: datetime | None = None) -> ValidatedBundle:
    pw = password.encode("utf-8") if password else None
    try:
        key, leaf, extras = pkcs12.load_key_and_certificates(data, pw)
    except (ValueError, TypeError, UnsupportedAlgorithm):
        _invalid("certificate", "invalid_pfx_or_password", "PFX/P12 无法解析，口令错误或内容损坏")
    if key is None or leaf is None:
        _invalid("certificate", "pfx_missing_key_or_certificate", "PFX/P12 必须同时包含私钥和叶证书")
    extras = list(extras or [])
    chain = [leaf]
    remaining = extras[:]
    while remaining:
        current = chain[-1]
        found = None
        for candidate in remaining:
            if candidate.subject == current.issuer:
                try:
                    current.verify_directly_issued_by(candidate)
                    found = candidate
                    break
                except (ValueError, TypeError, InvalidSignature):
                    continue
        if found is None:
            break
        chain.append(found)
        remaining.remove(found)
    if remaining:
        _invalid("certificate", "pfx_unused_certificates", "PFX/P12 包含无法接入签发链的额外证书")
    return _finish_bundle(key, leaf, chain, mode="pfx", now=now)


def validate_material(
    certificate: bytes,
    private_key: bytes | None = None,
    password: str | None = None,
    *,
    now: datetime | None = None,
) -> ValidatedBundle:
    """Validate untrusted uploaded material. Raises ValidationAppError with no raw secrets."""
    if not certificate:
        _invalid("certificate", "empty_certificate", "证书内容为空")
    if len(certificate) > MAX_PFX_BYTES:
        raise AppError(413, "PAYLOAD_TOO_LARGE", "上传内容超过大小限制", {"field": "certificate", "max_bytes": MAX_PFX_BYTES})
    if password is not None and len(password) > MAX_PASSWORD_CHARS:
        _invalid("password", "password_too_long", "口令长度超过限制")
    is_pem_cert = _CERT_RE.search(certificate) is not None
    if not is_pem_cert:
        if certificate.lstrip().startswith(b"-----BEGIN"):
            _invalid("certificate", "invalid_certificate_format", "证书内容不是有效的 PEM 证书")
        if private_key is not None:
            if certificate[:1] == b"\x30":
                _invalid("private_key", "unexpected_private_key_with_pfx", "使用 PFX/P12 时不要在私钥字段重复上传")
            _invalid("certificate", "invalid_certificate_format", "证书内容不是有效的 PEM 证书或 PFX/P12")
        return _load_pfx(certificate, password, now=now)
    if len(certificate) > MAX_CERT_BYTES:
        raise AppError(413, "PAYLOAD_TOO_LARGE", "上传内容超过大小限制", {"field": "certificate", "max_bytes": MAX_CERT_BYTES})
    certs = _parse_pem_certificates(certificate)
    if len(certs) > MAX_CHAIN:
        _invalid("certificate", "chain_too_long", "证书链长度超过上限")
    embedded_keys = _key_blocks(certificate)
    if private_key is not None:
        if len(private_key) > MAX_KEY_BYTES:
            raise AppError(413, "PAYLOAD_TOO_LARGE", "上传内容超过大小限制", {"field": "private_key", "max_bytes": MAX_KEY_BYTES})
        if embedded_keys:
            _invalid("private_key", "duplicate_private_key", "证书包和私钥字段同时包含私钥")
        if len(_key_blocks(private_key)) != 1:
            _invalid("private_key", "missing_or_multiple_private_keys", "必须提供且只能提供一个 PEM 私钥")
        key_raw = private_key
    elif embedded_keys:
        if len(embedded_keys) != 1:
            _invalid("private_key", "multiple_private_keys", "证书包中只能包含一个私钥")
        key_raw = embedded_keys[0]
        if len(key_raw) > MAX_KEY_BYTES:
            raise AppError(413, "PAYLOAD_TOO_LARGE", "上传内容超过大小限制", {"field": "private_key", "max_bytes": MAX_KEY_BYTES})
    else:
        _invalid("private_key", "missing_private_key", "缺少私钥（请单独上传或使用同时含私钥的 PEM/PFX）")
    key = _load_private_key(key_raw, password, "private_key")
    return _finish_bundle(key, certs[0], certs, mode="pem", now=now)


# ---------------------------------------------------------------------------
# Filesystem helpers and process startup snapshot
# ---------------------------------------------------------------------------
def _read_optional(path: Path) -> bytes | None:
    try:
        return path.read_bytes()
    except FileNotFoundError:
        return None
    except OSError:
        raise AppError(500, "HTTPS_CERTIFICATE_STORAGE_ERROR", "无法读取当前 HTTPS 证书文件")


def _atomic_write(path: Path, data: bytes, mode: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix="." + path.name + ".", suffix=".tmp", dir=str(path.parent))
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
        try:
            os.chmod(path, mode)
        except OSError:
            pass
    finally:
        try:
            tmp.unlink()
        except OSError:
            pass


def _restore_pair(cert_path: Path, key_path: Path, old_cert: bytes | None, old_key: bytes | None) -> None:
    for path, old in ((cert_path, old_cert), (key_path, old_key)):
        try:
            if old is None:
                try:
                    path.unlink()
                except FileNotFoundError:
                    pass
            else:
                _atomic_write(path, old, 0o600 if path == key_path else 0o644)
        except OSError:
            pass


def _write_pair(bundle: ValidatedBundle) -> None:
    cert_path = Path(settings.tls_cert)
    key_path = Path(settings.tls_key)
    if cert_path.resolve() == key_path.resolve():
        raise AppError(500, "HTTPS_CERTIFICATE_CONFIG_INVALID", "NDR_TLS_CERT 与 NDR_TLS_KEY 不能指向同一文件")
    old_cert = _read_optional(cert_path)
    old_key = _read_optional(key_path)
    try:
        _atomic_write(cert_path, bundle.cert_pem, 0o644)
        _atomic_write(key_path, bundle.key_pem, 0o600)
    except OSError:
        _restore_pair(cert_path, key_path, old_cert, old_key)
        raise AppError(500, "HTTPS_CERTIFICATE_STORAGE_ERROR", "写入 HTTPS 证书失败，已尝试恢复原文件")


def _backup_dir() -> Path:
    return Path(settings.data_dir) / _BACKUP_DIRNAME


def _backup_paths() -> tuple[Path, Path, Path]:
    base = _backup_dir()
    return base / "server.crt", base / "server.key", base / _STATE_FILENAME


def _clear_backup_locked() -> None:
    for path in _backup_paths():
        try:
            path.unlink()
        except FileNotFoundError:
            pass


def _backup_available_locked() -> bool:
    cert, key, state = _backup_paths()
    return cert.is_file() and key.is_file() and state.is_file()


def _save_backup_locked(bundle: ValidatedBundle) -> None:
    base = _backup_dir()
    base.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(base, 0o700)
    except OSError:
        pass
    cert, key, state = _backup_paths()
    _atomic_write(cert, bundle.cert_pem, 0o644)
    _atomic_write(key, bundle.key_pem, 0o600)
    payload = {
        "version": 1,
        "saved_at": datetime.now(timezone.utc).isoformat(),
        "metadata": bundle.metadata,
    }
    _atomic_write(state, json.dumps(payload, ensure_ascii=False).encode("utf-8"), 0o600)


def _read_active_bundle_locked() -> ValidatedBundle:
    cert_path = Path(settings.tls_cert)
    key_path = Path(settings.tls_key)
    cert_raw = _read_optional(cert_path)
    key_raw = _read_optional(key_path)
    if cert_raw is None and key_raw is None:
        raise FileNotFoundError("certificate files are not configured")
    if cert_raw is None or key_raw is None:
        _invalid("certificate", "incomplete_active_pair", "当前 HTTPS 证书与私钥文件不成对")
    return validate_material(cert_raw, key_raw)


def _disk_fingerprint() -> str | None:
    try:
        data = Path(settings.tls_cert).read_bytes()
    except OSError:
        return None
    return _sha256(data)


def record_runtime_snapshot() -> str | None:
    """Record a startup fingerprint used only for pending-restart reporting."""
    global _RUNTIME_FINGERPRINT, _RUNTIME_SNAPSHOT_TAKEN
    fingerprint = _disk_fingerprint()
    with _LOCK:
        _RUNTIME_FINGERPRINT = fingerprint
        _RUNTIME_SNAPSHOT_TAKEN = True
    return fingerprint


def on_startup(app: Any = None) -> None:
    record_runtime_snapshot()


def _restart_required_locked() -> bool:
    current = _disk_fingerprint()
    if not _RUNTIME_SNAPSHOT_TAKEN:
        return current is not None
    return current != _RUNTIME_FINGERPRINT


def _safe_error(exc: ValidationAppError) -> dict[str, Any]:
    details = exc.details if isinstance(exc.details, list) else []
    return {"code": exc.code, "message": exc.message, "details": details}


def _backup_state_locked() -> dict[str, Any] | None:
    if not _backup_available_locked():
        return None
    _, _, state_path = _backup_paths()
    try:
        payload = json.loads(state_path.read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        return None
    metadata = payload.get("metadata") if isinstance(payload, dict) else None
    return metadata if isinstance(metadata, dict) else None


RESTART_NOTE = (
    "导入、校验和回滚不会热加载 TLS 证书。请使用服务重启接口或 ndrctl restart "
    "重启 API；重启会短暂中断现有连接。restart_required 仅比较进程启动快照与磁盘证书指纹。"
)


def get_status() -> dict[str, Any]:
    with _LOCK:
        active: dict[str, Any] | None = None
        error: dict[str, Any] | None = None
        status = "ok"
        try:
            bundle = _read_active_bundle_locked()
            active = bundle.metadata
        except FileNotFoundError:
            status = "missing"
        except ValidationAppError as exc:
            status = "invalid"
            error = _safe_error(exc)
            cert_path = Path(settings.tls_cert)
            key_path = Path(settings.tls_key)
            if not cert_path.exists() or not key_path.exists():
                status = "incomplete"
        except AppError as exc:
            status = "invalid"
            error = {"code": exc.code, "message": exc.message, "details": exc.details}
        return {
            "active": active,
            "status": status,
            "error": error,
            "backup_available": _backup_available_locked(),
            "backup": _backup_state_locked(),
            "restart_required": _restart_required_locked(),
            "runtime_snapshot_taken": _RUNTIME_SNAPSHOT_TAKEN,
            "restart_note": RESTART_NOTE,
        }


def import_bundle(certificate: bytes, private_key: bytes | None = None, password: str | None = None) -> dict[str, Any]:
    bundle = validate_material(certificate, private_key, password)
    with _LOCK:
        try:
            old_bundle = _read_active_bundle_locked()
        except (FileNotFoundError, ValidationAppError, AppError):
            old_bundle = None
        if old_bundle is not None:
            try:
                _save_backup_locked(old_bundle)
            except OSError:
                raise AppError(500, "HTTPS_CERTIFICATE_BACKUP_FAILED", "保存旧 HTTPS 证书备份失败，未修改活动证书")
        _write_pair(bundle)
        return {
            "valid": True,
            "mode": bundle.metadata["mode"],
            "metadata": bundle.metadata,
            "warnings": bundle.metadata["warnings"],
            "restart_required": _restart_required_locked(),
            "backup_available": _backup_available_locked(),
            "restart_note": RESTART_NOTE,
        }


def rollback() -> dict[str, Any]:
    with _LOCK:
        if not _backup_available_locked():
            raise AppError(409, "HTTPS_CERTIFICATE_NO_BACKUP", "没有可回滚的 HTTPS 证书备份")
        cert_path, key_path, _ = _backup_paths()
        cert_raw = _read_optional(cert_path)
        key_raw = _read_optional(key_path)
        if cert_raw is None or key_raw is None:
            raise AppError(409, "HTTPS_CERTIFICATE_NO_BACKUP", "没有可回滚的 HTTPS 证书备份")
        try:
            restored = validate_material(cert_raw, key_raw)
        except (ValidationAppError, AppError):
            raise AppError(409, "HTTPS_CERTIFICATE_BACKUP_INVALID", "备份证书校验失败，无法回滚")
        old_cert = _read_optional(Path(settings.tls_cert))
        old_key = _read_optional(Path(settings.tls_key))
        current_bundle: ValidatedBundle | None = None
        try:
            current_bundle = _read_active_bundle_locked()
        except (FileNotFoundError, ValidationAppError, AppError):
            current_bundle = None
        _write_pair(restored)
        try:
            if current_bundle is not None:
                _save_backup_locked(current_bundle)
            else:
                _clear_backup_locked()
        except OSError:
            _restore_pair(Path(settings.tls_cert), Path(settings.tls_key), old_cert, old_key)
            raise AppError(500, "HTTPS_CERTIFICATE_BACKUP_FAILED", "更新回滚点失败，已恢复回滚前活动证书")
        return {
            "valid": True,
            "rolled_back": True,
            "mode": restored.metadata["mode"],
            "metadata": restored.metadata,
            "warnings": restored.metadata["warnings"],
            "restart_required": _restart_required_locked(),
            "backup_available": _backup_available_locked(),
            "restart_note": RESTART_NOTE,
        }
