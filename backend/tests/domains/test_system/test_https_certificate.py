"""HTTPS server certificate: validation, permission, atomic import and rollback."""
from __future__ import annotations

import os
import stat
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from sqlalchemy import select

from app.core.errors import ValidationAppError
from app.domains.system import https_certificate as hc
from app.models.auth import AuditLog

BASE = "/api/v1/system/https-certificate"
PASSWORD = "T10-pfx-pass-only-in-test"


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _key(kind: str = "rsa", bits: int = 2048):
    if kind == "ec":
        return ec.generate_private_key(ec.SECP256R1())
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)


def _key_pem(key, password: str | None = None) -> bytes:
    encryption = (
        serialization.BestAvailableEncryption(password.encode())
        if password is not None
        else serialization.NoEncryption()
    )
    return key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, encryption
    )


def _cert(
    key,
    cn: str = "localhost",
    *,
    issuer_cert: x509.Certificate | None = None,
    issuer_key=None,
    is_ca: bool = False,
    not_before_days: int = -1,
    not_after_days: int = 365,
    eku: tuple | None = (ExtendedKeyUsageOID.SERVER_AUTH,),
    san: tuple[str, ...] | None = ("localhost", "127.0.0.1"),
    key_usage=None,
    hash_algorithm=hashes.SHA256(),
):
    now = _now()
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name(cn))
        .issuer_name(issuer_cert.subject if issuer_cert is not None else _name(cn))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now + timedelta(days=not_before_days))
        .not_valid_after(now + timedelta(days=not_after_days))
        .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True)
    )
    if key_usage is None:
        if is_ca:
            key_usage = x509.KeyUsage(
                digital_signature=True, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=True,
                crl_sign=True, encipher_only=False, decipher_only=False,
            )
        else:
            key_usage = x509.KeyUsage(
                digital_signature=True, content_commitment=False, key_encipherment=True,
                data_encipherment=False, key_agreement=False, key_cert_sign=False,
                crl_sign=False, encipher_only=False, decipher_only=False,
            )
    builder = builder.add_extension(key_usage, critical=True)
    if eku is not None:
        builder = builder.add_extension(x509.ExtendedKeyUsage(list(eku)), critical=False)
    if san is not None:
        builder = builder.add_extension(x509.SubjectAlternativeName(x509.DNSName(s) if not s.replace(".", "").isdigit() else x509.IPAddress(__import__("ipaddress").ip_address(s)) for s in san), critical=False)
    signer = issuer_key if issuer_key is not None else key
    return builder.sign(signer, hash_algorithm)


def _leaf_bundle(cn: str = "localhost", kind: str = "rsa", bits: int = 2048) -> dict:
    ca_key = _key("ec")
    ca = _cert(ca_key, "T10 Test Root", is_ca=True, san=None, eku=None, not_after_days=3650)
    leaf_key = _key(kind, bits)
    leaf = _cert(leaf_key, cn, issuer_cert=ca, issuer_key=ca_key)
    return {
        "leaf": leaf,
        "cert_pem": leaf.public_bytes(serialization.Encoding.PEM) + ca.public_bytes(serialization.Encoding.PEM),
        "key_pem": _key_pem(leaf_key),
        "key": leaf_key,
        "ca": ca,
    }


def _self_signed(**kwargs) -> dict:
    key = kwargs.pop("key", None) or _key(kwargs.pop("kind", "rsa"), kwargs.pop("bits", 2048))
    cert = _cert(key, **kwargs)
    return {
        "leaf": cert,
        "cert_pem": cert.public_bytes(serialization.Encoding.PEM),
        "key_pem": _key_pem(key),
        "key": key,
    }


def _upload(bundle: dict, *, key: bytes | None = None) -> dict:
    return {
        "certificate": ("server.crt", bundle["cert_pem"], "application/x-pem-file"),
        "private_key": ("server.key", bundle["key_pem"] if key is None else key, "application/x-pem-file"),
    }


@pytest.fixture
def cert_env(tmp_path, monkeypatch):
    cert = tmp_path / "certs" / "server.crt"
    key = tmp_path / "certs" / "server.key"
    data = tmp_path / "data"
    saved = (hc._RUNTIME_FINGERPRINT, hc._RUNTIME_SNAPSHOT_TAKEN)
    # Other suites may call reload_settings(), which replaces this module's
    # settings object. Patch the live reference used by the certificate code.
    monkeypatch.setattr(hc.settings, "tls_cert", cert)
    monkeypatch.setattr(hc.settings, "tls_key", key)
    monkeypatch.setattr(hc.settings, "data_dir", data)
    hc.record_runtime_snapshot()
    try:
        yield SimpleNamespace(cert=cert, key=key, data=data, backup=data / hc._BACKUP_DIRNAME)
    finally:
        hc._RUNTIME_FINGERPRINT, hc._RUNTIME_SNAPSHOT_TAKEN = saved


@pytest.fixture
def web(cert_env, client, admin_headers, viewer_headers, analyst_headers):
    return SimpleNamespace(
        env=cert_env, client=client, admin=admin_headers, viewer=viewer_headers, analyst=analyst_headers
    )


def test_validate_pem_chain_metadata_and_no_write_or_key_echo(web):
    bundle = _leaf_bundle()
    response = web.client.post(BASE + "/validate", headers=web.admin, files=_upload(bundle))
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["valid"] is True and body["mode"] == "pem"
    meta = body["metadata"]
    assert meta["chain_length"] == 2 and meta["key_type"] == "RSA" and meta["key_bits"] == 2048
    assert set(meta["sans"]) == {"localhost", "127.0.0.1"}
    assert meta["is_self_signed"] is False and meta["is_expired"] is False
    codes = {item["code"] for item in meta["warnings"]}
    assert "trust_store_not_checked" in codes
    assert not web.env.cert.exists() and not web.env.key.exists()
    assert "PRIVATE KEY" not in response.text and "BEGIN CERTIFICATE" not in response.text
    # Valid public-key/private-key match still refuses an unrelated private key.
    other_key = _key_pem(_key("ec"))
    rejected = web.client.post(BASE + "/validate", headers=web.admin, files=_upload(bundle, key=other_key))
    assert rejected.status_code == 422
    assert rejected.json()["error"]["details"][0]["reason"] == "key_certificate_mismatch"
    assert "PRIVATE KEY" not in rejected.text


def test_self_signed_leaf_is_accepted_with_warnings(web):
    bundle = _self_signed()
    response = web.client.post(BASE + "/validate", headers=web.admin, files=_upload(bundle))
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["metadata"]["is_self_signed"] is True
    assert body["metadata"]["chain_length"] == 1
    codes = {item["code"] for item in body["warnings"]}
    assert "self_signed_certificate" in codes and "trust_store_not_checked" in codes
    assert "PRIVATE KEY" not in response.text


def test_api_permissions_and_missing_backup(web):
    bundle = _leaf_bundle()
    assert web.client.get(BASE).status_code == 401
    states = web.client.get(BASE, headers=web.viewer)
    assert states.status_code == 200
    assert states.json()["status"] == "missing" and states.json()["active"] is None
    assert web.client.post(BASE + "/validate", headers=web.viewer, files=_upload(bundle)).status_code == 403
    assert web.client.post(BASE + "/validate", headers=web.analyst, files=_upload(bundle)).status_code == 403
    assert web.client.post(BASE + "/import", headers=web.viewer, files=_upload(bundle)).status_code == 403
    assert web.client.post(BASE + "/rollback", headers=web.analyst).status_code == 403
    no_backup = web.client.post(BASE + "/rollback", headers=web.admin)
    assert no_backup.status_code == 409
    assert no_backup.json()["error"]["code"] == "HTTPS_CERTIFICATE_NO_BACKUP"


@pytest.mark.parametrize(
    "variant,reason",
    [
        ("expired", "certificate_expired"),
        ("future", "certificate_not_yet_valid"),
        ("client_eku", "invalid_extended_key_usage"),
        ("weak", "weak_key"),
    ],
)
def test_validation_rejects_expiry_purpose_and_weak_material(web, variant, reason):
    if variant == "expired":
        bundle = _self_signed(not_before_days=-30, not_after_days=-1)
    elif variant == "future":
        bundle = _self_signed(not_before_days=5, not_after_days=100)
    elif variant == "client_eku":
        bundle = _self_signed(eku=(ExtendedKeyUsageOID.CLIENT_AUTH,))
    else:
        bundle = _self_signed(bits=1024)
    response = web.client.post(BASE + "/validate", headers=web.admin, files=_upload(bundle))
    assert response.status_code == 422, response.text
    assert response.json()["error"]["details"][0]["reason"] == reason
    assert "PRIVATE KEY" not in response.text


def _three_level_chain(intermediate_kwargs: dict | None = None) -> dict:
    root_key = _key("ec")
    root = _cert(root_key, "T10 Test Root", is_ca=True, san=None, eku=None, not_after_days=3650)
    intermediate_key = _key("ec")
    intermediate_options = {"is_ca": True, "san": None, "eku": None}
    intermediate_options.update(intermediate_kwargs or {})
    intermediate = _cert(
        intermediate_key, "T10 Test Intermediate", issuer_cert=root, issuer_key=root_key,
        **intermediate_options,
    )
    leaf_key = _key("ec")
    leaf = _cert(leaf_key, "chain.local", issuer_cert=intermediate, issuer_key=intermediate_key)
    pem = b"".join(c.public_bytes(serialization.Encoding.PEM) for c in (leaf, intermediate, root))
    return {
        "leaf": leaf, "intermediate": intermediate, "ca": root, "cert_pem": pem,
        "key_pem": _key_pem(leaf_key), "key": leaf_key,
    }


@pytest.mark.parametrize(
    "variant,reason",
    [
        ("expired", "chain_certificate_expired"),
        ("future", "chain_certificate_not_yet_valid"),
        ("not_ca", "chain_certificate_not_ca"),
        ("bad_ku", "invalid_ca_key_usage"),
    ],
)
def test_chain_authority_material_must_be_valid_ca_and_allowed_to_sign(web, variant, reason):
    options = {}
    if variant == "expired":
        options = {"not_before_days": -30, "not_after_days": -2}
    elif variant == "future":
        options = {"not_before_days": 5, "not_after_days": 100}
    elif variant == "not_ca":
        options = {"is_ca": False}
    else:
        options = {"key_usage": x509.KeyUsage(
            digital_signature=True, content_commitment=False, key_encipherment=False,
            data_encipherment=False, key_agreement=False, key_cert_sign=False,
            crl_sign=False, encipher_only=False, decipher_only=False,
        )}
    bundle = _three_level_chain(options)
    response = web.client.post(BASE + "/validate", headers=web.admin, files=_upload(bundle))
    assert response.status_code == 422, response.text
    error = response.json()["error"]
    assert error["code"] == "VALIDATION_ERROR"
    assert error["details"][0]["reason"] == reason
    assert "PRIVATE KEY" not in response.text and "BEGIN CERTIFICATE" not in response.text


def test_pfx_chain_checks_and_injected_now_are_enforced(web):
    bundle = _three_level_chain()
    pfx = pkcs12.serialize_key_and_certificates(
        b"t10-chain", bundle["key"], bundle["leaf"], [bundle["intermediate"], bundle["ca"]],
        serialization.BestAvailableEncryption(PASSWORD.encode()),
    )
    later = _now() + timedelta(days=400)
    with pytest.raises(ValidationAppError) as caught:
        hc.validate_material(pfx, password=PASSWORD, now=later)
    assert caught.value.details[0]["reason"] == "chain_certificate_expired"
    expired_bundle = _three_level_chain({"not_before_days": -30, "not_after_days": -2})
    expired_pfx = pkcs12.serialize_key_and_certificates(
        b"t10-expired-chain", expired_bundle["key"], expired_bundle["leaf"],
        [expired_bundle["intermediate"], expired_bundle["ca"]],
        serialization.BestAvailableEncryption(PASSWORD.encode()),
    )
    response = web.client.post(
        BASE + "/validate", headers=web.admin,
        files={"certificate": ("expired.p12", expired_pfx, "application/x-pkcs12")},
        data={"password": PASSWORD},
    )
    assert response.status_code == 422, response.text
    assert response.json()["error"]["details"][0]["reason"] == "chain_certificate_expired"
    assert PASSWORD not in response.text and "PRIVATE KEY" not in response.text


def test_validation_rejects_chain_order_garbage_and_generic_errors(web):
    bundle = _leaf_bundle()
    ca_pem = bundle["ca"].public_bytes(serialization.Encoding.PEM)
    reversed_chain = ca_pem + bundle["leaf"].public_bytes(serialization.Encoding.PEM)
    wrong_order = web.client.post(
        BASE + "/validate", headers=web.admin,
        files={"certificate": ("bad.crt", reversed_chain, "application/x-pem-file"), "private_key": ("k.key", bundle["key_pem"], "application/x-pem-file")},
    )
    assert wrong_order.status_code == 422
    assert wrong_order.json()["error"]["details"][0]["reason"] == "certificate_chain_invalid"
    garbage = web.client.post(
        BASE + "/validate", headers=web.admin,
        files={"certificate": ("bad.crt", b"not-a-certificate", "application/octet-stream"), "private_key": ("k.key", bundle["key_pem"], "application/x-pem-file")},
    )
    assert garbage.status_code == 422
    assert garbage.json()["error"]["code"] == "VALIDATION_ERROR"
    assert "not-a-certificate" not in garbage.text
    missing_key = web.client.post(
        BASE + "/validate", headers=web.admin,
        files={"certificate": ("server.crt", bundle["cert_pem"], "application/x-pem-file")},
    )
    assert missing_key.status_code == 422
    assert missing_key.json()["error"]["details"][0]["reason"] == "missing_private_key"


def test_encrypted_pem_and_pfx_accept_only_correct_password_without_echo(web):
    bundle = _leaf_bundle()
    encrypted = _key_pem(bundle["key"], PASSWORD)
    assert "ENCRYPTED PRIVATE KEY" in encrypted.decode()
    no_password = web.client.post(BASE + "/validate", headers=web.admin, files=_upload(bundle, key=encrypted))
    assert no_password.status_code == 422
    assert no_password.json()["error"]["details"][0]["reason"] == "missing_private_key_password"
    wrong = web.client.post(
        BASE + "/validate", headers=web.admin, files=_upload(bundle, key=encrypted), data={"password": PASSWORD + "-wrong"},
    )
    assert wrong.status_code == 422
    assert wrong.json()["error"]["details"][0]["reason"] == "invalid_private_key_password"
    assert PASSWORD not in wrong.text and "ENCRYPTED PRIVATE KEY" not in wrong.text
    accepted = web.client.post(
        BASE + "/validate", headers=web.admin, files=_upload(bundle, key=encrypted), data={"password": PASSWORD},
    )
    assert accepted.status_code == 200, accepted.text
    assert PASSWORD not in accepted.text
    plain_with_password = web.client.post(
        BASE + "/validate", headers=web.admin, files=_upload(bundle), data={"password": PASSWORD},
    )
    assert plain_with_password.status_code == 422
    assert plain_with_password.json()["error"]["details"][0]["reason"] == "unexpected_private_key_password"
    assert PASSWORD not in plain_with_password.text
    pfx = pkcs12.serialize_key_and_certificates(
        b"t10", bundle["key"], bundle["leaf"], [bundle["ca"]],
        serialization.BestAvailableEncryption(PASSWORD.encode()),
    )
    assert "PRIVATE KEY" not in pfx.decode("latin1")
    imported = web.client.post(
        BASE + "/import", headers=web.admin,
        files={"certificate": ("server.p12", pfx, "application/x-pkcs12")}, data={"password": PASSWORD},
    )
    assert imported.status_code == 200, imported.text
    body = imported.json()
    assert body["mode"] == "pfx" and body["metadata"]["chain_length"] == 2
    assert PASSWORD not in imported.text and "PRIVATE KEY" not in imported.text
    assert "BEGIN PRIVATE KEY" in web.env.key.read_text(encoding="utf-8")
    bad_pfx = pkcs12.serialize_key_and_certificates(
        b"t10", bundle["key"], bundle["leaf"], [bundle["ca"]],
        serialization.BestAvailableEncryption(PASSWORD.encode()),
    )
    failed = web.client.post(
        BASE + "/import", headers=web.admin,
        files={"certificate": ("server.p12", bad_pfx, "application/x-pkcs12")}, data={"password": "wrong-value"},
    )
    assert failed.status_code == 422
    assert "wrong-value" not in failed.text and PASSWORD not in failed.text
    assert failed.json()["error"]["details"][0]["reason"] == "invalid_pfx_or_password"


def test_import_backup_rollback_restart_snapshot_permissions_and_audit(web, db_session):
    first = _leaf_bundle("first.local")
    fp1 = first["leaf"].fingerprint(hashes.SHA256()).hex()
    r1 = web.client.post(BASE + "/import", headers=web.admin, files=_upload(first))
    assert r1.status_code == 200, r1.text
    b1 = r1.json()
    assert b1["restart_required"] is True and b1["backup_available"] is False
    assert b1["metadata"]["fingerprint_sha256"] == fp1
    assert "PRIVATE KEY" not in r1.text
    assert web.env.cert.is_file() and web.env.key.is_file()
    if os.name != "nt":
        assert stat.S_IMODE(web.env.key.stat().st_mode) == 0o600
        assert stat.S_IMODE(web.env.cert.stat().st_mode) == 0o644
    active = web.client.get(BASE, headers=web.viewer)
    assert active.status_code == 200
    assert active.json()["status"] == "ok" and active.json()["active"]["fingerprint_sha256"] == fp1
    assert active.json()["restart_required"] is True
    assert "PRIVATE KEY" not in active.text
    hc.record_runtime_snapshot()
    assert web.client.get(BASE, headers=web.admin).json()["restart_required"] is False
    assert list(web.env.backup.glob("*")) == []

    second = _leaf_bundle("second.local", "ec")
    fp2 = second["leaf"].fingerprint(hashes.SHA256()).hex()
    r2 = web.client.post(BASE + "/import", headers=web.admin, files=_upload(second))
    assert r2.status_code == 200, r2.text
    assert r2.json()["restart_required"] is True and r2.json()["backup_available"] is True
    assert web.client.get(BASE, headers=web.admin).json()["backup"]["fingerprint_sha256"] == fp1
    if os.name != "nt":
        assert stat.S_IMODE(web.env.backup.stat().st_mode) == 0o700
        assert stat.S_IMODE((web.env.backup / "server.key").stat().st_mode) == 0o600
        assert stat.S_IMODE((web.env.backup / "server.crt").stat().st_mode) == 0o644
        assert stat.S_IMODE((web.env.backup / "state.json").stat().st_mode) == 0o600

    rb = web.client.post(BASE + "/rollback", headers=web.admin)
    assert rb.status_code == 200, rb.text
    body = rb.json()
    assert body["rolled_back"] is True and body["metadata"]["fingerprint_sha256"] == fp1
    # The startup snapshot was taken from the first certificate.
    assert body["restart_required"] is False and body["backup_available"] is True
    state = web.client.get(BASE, headers=web.admin).json()
    assert state["active"]["fingerprint_sha256"] == fp1 and state["backup"]["fingerprint_sha256"] == fp2
    assert "PRIVATE KEY" not in rb.text and "BEGIN PRIVATE KEY" not in state["active"]

    db_session.expire_all()
    imports = db_session.scalars(
        select(AuditLog).where(AuditLog.action == "system.https_certificate.import").order_by(AuditLog.id)
    ).all()
    rollbacks = db_session.scalars(
        select(AuditLog).where(AuditLog.action == "system.https_certificate.rollback").order_by(AuditLog.id)
    ).all()
    assert [row.resource_id for row in imports] == [fp1, fp2]
    assert len(rollbacks) == 1 and rollbacks[0].resource_id == fp1
    assert all(row.resource_type == "https_certificate" for row in [*imports, *rollbacks])
    for row in [*imports, *rollbacks]:
        assert "fingerprint_sha256" in row.detail and "warnings" in row.detail
        assert "PRIVATE KEY" not in str(row.detail) and "CERTIFICATE" not in str(row.detail)


def test_import_storage_failure_restores_previous_pair(web, monkeypatch):
    first = _leaf_bundle("first.local")
    fp1 = first["leaf"].fingerprint(hashes.SHA256()).hex()
    assert web.client.post(BASE + "/import", headers=web.admin, files=_upload(first)).status_code == 200
    old_cert = web.env.cert.read_bytes()
    old_key = web.env.key.read_bytes()
    original_write = hc._atomic_write

    def flaky_write(path, data, mode):
        if os.fspath(path) == os.fspath(web.env.key):
            raise OSError("simulated second-file failure")
        return original_write(path, data, mode)

    monkeypatch.setattr(hc, "_atomic_write", flaky_write)
    second = _leaf_bundle("second.local")
    failed = web.client.post(BASE + "/import", headers=web.admin, files=_upload(second))
    assert failed.status_code == 500
    assert failed.json()["error"]["code"] == "HTTPS_CERTIFICATE_STORAGE_ERROR"
    assert "simulated" not in failed.text
    assert web.env.cert.read_bytes() == old_cert and web.env.key.read_bytes() == old_key
    state = web.client.get(BASE, headers=web.admin).json()
    assert state["status"] == "ok" and state["active"]["fingerprint_sha256"] == fp1
    assert state["restart_required"] is True


def test_rejected_import_leaves_active_backup_and_audit_unchanged(web, db_session):
    first = _leaf_bundle("first.local")
    second = _leaf_bundle("second.local")
    assert web.client.post(BASE + "/import", headers=web.admin, files=_upload(first)).status_code == 200
    assert web.client.post(BASE + "/import", headers=web.admin, files=_upload(second)).status_code == 200
    active_before = (web.env.cert.read_bytes(), web.env.key.read_bytes())
    backup_before = {path.name: path.read_bytes() for path in web.env.backup.iterdir()}
    invalid = _self_signed(not_before_days=-30, not_after_days=-1)
    rejected = web.client.post(BASE + "/import", headers=web.admin, files=_upload(invalid))
    assert rejected.status_code == 422
    assert (web.env.cert.read_bytes(), web.env.key.read_bytes()) == active_before
    assert {path.name: path.read_bytes() for path in web.env.backup.iterdir()} == backup_before
    state = web.client.get(BASE, headers=web.viewer).json()
    assert state["status"] == "ok"
    assert state["active"]["fingerprint_sha256"] == second["leaf"].fingerprint(hashes.SHA256()).hex()
    assert state["backup"]["fingerprint_sha256"] == first["leaf"].fingerprint(hashes.SHA256()).hex()
    db_session.expire_all()
    imports = db_session.scalars(select(AuditLog).where(AuditLog.action == "system.https_certificate.import")).all()
    assert len(imports) == 2
    assert "PRIVATE KEY" not in rejected.text and "CERTIFICATE" not in rejected.text


def test_corrupt_backup_is_rejected_and_incomplete_active_is_reported(web):
    first = _leaf_bundle("first.local")
    second = _leaf_bundle("second.local")
    assert web.client.post(BASE + "/import", headers=web.admin, files=_upload(first)).status_code == 200
    assert web.client.post(BASE + "/import", headers=web.admin, files=_upload(second)).status_code == 200
    active_before = (web.env.cert.read_bytes(), web.env.key.read_bytes())
    (web.env.backup / "server.crt").write_bytes(b"corrupt-backup-sentinel")
    rollback = web.client.post(BASE + "/rollback", headers=web.admin)
    assert rollback.status_code == 409
    assert rollback.json()["error"]["code"] == "HTTPS_CERTIFICATE_BACKUP_INVALID"
    assert "corrupt-backup-sentinel" not in rollback.text
    assert (web.env.cert.read_bytes(), web.env.key.read_bytes()) == active_before
    web.env.key.unlink()
    state = web.client.get(BASE, headers=web.viewer)
    assert state.status_code == 200
    assert state.json()["status"] == "incomplete" and state.json()["active"] is None
    assert state.json()["error"]["details"][0]["reason"] == "incomplete_active_pair"
    assert "PRIVATE KEY" not in state.text and "corrupt-backup-sentinel" not in state.text


def test_upload_limits_and_corrupt_active_are_sanitized(web):
    too_big = web.client.post(
        BASE + "/validate", headers=web.admin,
        files={"certificate": ("huge.crt", b"x" * (hc.MAX_PFX_BYTES + 1), "application/octet-stream")},
    )
    assert too_big.status_code == 413
    assert too_big.json()["error"]["code"] == "PAYLOAD_TOO_LARGE"
    bundle = _leaf_bundle()
    too_big_key = web.client.post(
        BASE + "/validate", headers=web.admin,
        files={"certificate": ("ok.crt", bundle["cert_pem"], "application/x-pem-file"), "private_key": ("huge.key", b"k" * (hc.MAX_KEY_BYTES + 1), "application/octet-stream")},
    )
    assert too_big_key.status_code == 413
    embedded_too_big = web.client.post(
        BASE + "/validate", headers=web.admin,
        files={"certificate": (
            "embedded.crt",
            bundle["cert_pem"] + b"\n-----BEGIN PRIVATE " + b"KEY-----\n" + b"A" * (hc.MAX_KEY_BYTES + 1) + b"\n-----END PRIVATE KEY-----\n",
            "application/x-pem-file",
        )},
    )
    assert embedded_too_big.status_code == 413
    assert embedded_too_big.json()["error"]["details"]["field"] == "private_key"
    too_big_pw = web.client.post(
        BASE + "/validate", headers=web.admin, files=_upload(bundle), data={"password": "p" * (hc.MAX_PASSWORD_CHARS + 1)},
    )
    assert too_big_pw.status_code == 422
    assert too_big_pw.json()["error"]["details"][0]["reason"] == "password_too_long"
    web.env.cert.parent.mkdir(parents=True, exist_ok=True)
    web.env.cert.write_bytes(b"corrupt certificate sentinel")
    web.env.key.write_bytes(b"corrupt key sentinel")
    hc.record_runtime_snapshot()
    broken = web.client.get(BASE, headers=web.viewer)
    assert broken.status_code == 200
    assert broken.json()["status"] == "invalid" and broken.json()["active"] is None
    assert "invalid_certificate_format" in broken.text
    assert "sentinel" not in broken.text
