"""Application fingerprints: validation, builtin baseline, CRUD/import/export, package upgrades and detection."""
from __future__ import annotations

import hashlib
import json
import time
from types import SimpleNamespace

import pytest
from sqlalchemy import select

from app.core import SessionLocal, event_bus, utcnow
from app.core.errors import AppError, ValidationAppError
from app.domains.detection import app_engine, service as detection_service
from app.domains.signatures import adapters, package_service
from app.domains.signatures.validation import (
    normalize_app_signature,
    validate_package_payload,
)
from app.models.auth import AuditLog
from app.models.signature import AppSignature, UpgradeHistory
from app.models.traffic import Flow

BASE = "/api/v1/detection/app-signatures"
SIG_API = "/api/v1/signatures"


def _canon(rules):
    blob = json.dumps(rules, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def _package(version, rules, *, checksum=None, kind="app"):
    doc = {
        "format": "sulan-signature-package",
        "format_version": 1,
        "kind": kind,
        "version": version,
        "description": "test app package " + version,
        "created_at": "2026-12-17T00:00:00Z",
        "rules": rules,
        "checksum_sha256": checksum if checksum is not None else _canon(rules),
    }
    return json.dumps(doc, ensure_ascii=False).encode("utf-8")


def _rule(app_id="custom-app-1", name="Custom application", host="app.example.test", **over):
    body = {
        "app_id": app_id,
        "name": name,
        "description": "application fingerprint for tests",
        "category": "test_app",
        "protocol": "http",
        "severity": "high",
        "enabled": True,
        "confidence": 90,
        "tags": ["test"],
        "match": {"protocols": ["http"], "http_hosts": [host]},
    }
    body.update(over)
    return body


def _flow(flow_id=991001, **over):
    base = dict(
        id=flow_id,
        flow_key="app-test-flow-" + str(flow_id),
        src_ip="192.0.2.10",
        src_port=51000,
        dst_ip="192.0.2.20",
        dst_port=8080,
        protocol="TCP",
        app_protocol="HTTP",
        direction="outbound",
        http=None,
        meta={},
        alert_count=0,
        risk_score=0.0,
    )
    base.update(over)
    return SimpleNamespace(**base)


def _items(client, headers, **params):
    params.setdefault("page_size", 200)
    r = client.get(BASE, params=params, headers=headers)
    assert r.status_code == 200, r.text
    return r.json()["items"]


def _by_app_id(client, headers, app_id):
    for item in _items(client, headers, q=app_id):
        if item["app_id"] == app_id:
            return item
    return None


# ---------------------------------------------------------------------------
# validation & package validation
# ---------------------------------------------------------------------------
def test_normalize_app_signature_and_conditions():
    md5 = "0123456789abcdef0123456789abcdef"
    n = normalize_app_signature(_rule())
    assert n["name"] == "Custom application" and n["severity"] == "high"
    assert n["protocol"] == "http" and n["enabled"] is True
    assert n["match"]["protocols"] == ["http"]
    assert n["match"]["http_hosts"] == ["app.example.test"]

    n2 = normalize_app_signature(
        {
            "app_id": "Case-App_1",
            "name": "Normalized fields",
            "severity": "medium",
            "protocol": "http",
            "confidence": 77,
            "match": {
                "http_hosts": ["API.Example.COM."],
                "http_host_suffixes": ["*.Example.COM."],
                "http_user_agent_contains": ["MyClient/"],
                "http_server_contains": ["nginx"],
                "dst_ports": [443, 8443, 8443],
            },
        },
        require_app_id=True,
    )
    assert n2["app_id"] == "Case-App_1"
    assert n2["confidence"] == 77.0
    assert n2["match"]["protocols"] == ["http"]
    assert n2["match"]["http_hosts"] == ["api.example.com"]
    assert n2["match"]["http_host_suffixes"] == ["example.com"]
    assert n2["match"]["http_user_agent_contains"] == ["myclient/"]
    assert n2["match"]["http_server_contains"] == ["nginx"]
    assert n2["match"]["dst_ports"] == [443, 8443]

    # protocol "any" adopts the first explicit protocol, while JA3 is canonicalized
    n3 = normalize_app_signature(
        {
            "name": "TLS JA3 only",
            "severity": "high",
            "protocol": "any",
            "match": {"protocols": ["tls"], "tls_sni": ["VPN.Example.NET."], "tls_ja3": [md5.upper()]},
        }
    )
    assert n3["protocol"] == "tls"
    assert n3["match"]["protocols"] == ["tls"]
    assert n3["match"]["tls_sni"] == ["vpn.example.net"]
    assert n3["match"]["tls_ja3"] == [md5]

    with pytest.raises(ValidationAppError, match="端口不能单独"):
        normalize_app_signature({"name": "port only", "severity": "low", "match": {"dst_ports": [443]}})
    with pytest.raises(ValidationAppError):
        normalize_app_signature(_rule(match={"protocols": ["http"], "unknown_key": ["x"]}))
    with pytest.raises(ValidationAppError):
        normalize_app_signature(_rule(match={"tls_ja3": ["not-a-md5"]}))
    with pytest.raises(ValidationAppError):
        normalize_app_signature(_rule(severity="extreme"))
    missing_severity = _rule()
    missing_severity.pop("severity")
    with pytest.raises(ValidationAppError):
        normalize_app_signature(missing_severity)
    assert normalize_app_signature(_rule(), require_app_id=True)["app_id"] == "custom-app-1"
    no_app_id = _rule()
    no_app_id.pop("app_id")
    with pytest.raises(ValidationAppError):
        normalize_app_signature(no_app_id, require_app_id=True)


def test_validate_app_package_and_builtin_baseline():
    raw = package_service.builtin_package_bytes("app")
    payload = json.loads(raw.decode("utf-8"))
    assert payload["format"] == "sulan-signature-package" and payload["kind"] == "app"
    assert payload["version"] == "1.0.0-builtin"
    assert payload["checksum_sha256"] == _canon(payload["rules"])
    info = validate_package_payload(payload, expected_kind="app")
    assert info["kind"] == "app" and info["version"] == "1.0.0-builtin"
    assert len(info["rules"]) == 93
    ids = [r["app_id"] for r in info["rules"]]
    assert len(set(ids)) == len(ids)
    assert ids[0] == "app-0001" and ids[-1] == "app-0093"
    categories = {r["category"] for r in info["rules"]}
    protocols = {r["protocol"] for r in info["rules"]}
    assert len(categories) >= 15
    assert {"http", "tls", "dns", "ssh", "smtp", "ftp", "smb", "modbus", "mqtt"} <= protocols
    # Domain knowledge must not collapse to port-only fingerprints or a single generic protocol label.
    for rule in info["rules"]:
        assert rule["name"] and rule["description"] and rule["severity"] in ("info", "low", "medium", "high", "critical")
        assert 0 <= rule["confidence"] <= 100
        assert isinstance(rule["tags"], list)
        match = rule["match"]
        assert match and set(match) != {"dst_ports"}
        assert match.keys() & {
            "protocols", "http_hosts", "http_host_suffixes", "http_user_agent_contains",
            "http_server_contains", "tls_sni", "tls_sni_suffixes", "tls_ja3",
            "dns_domains", "dns_suffixes",
        } or match.get("protocols")
    match_keys = set().union(*[set(r["match"]) for r in info["rules"]])
    assert {"http_server_contains", "http_user_agent_contains", "tls_sni_suffixes"} <= match_keys
    assert all(r["match"].get("protocols") for r in info["rules"])
    assert "dst_ports" not in match_keys  # weak port hints are never used, let alone used alone
    # Rich match shapes beyond the builtin baseline are covered by the adapter + engine tests below.
    http_hosts_rules = [r for r in info["rules"] if r["protocol"] == "http"]
    assert all(any(k in r["match"] for k in ("http_server_contains", "http_user_agent_contains")) or r["app_id"] == "app-0001" for r in http_hosts_rules)

    # malformed packages are rejected: wrong kind, checksum mismatch, bad rule, invalid JSON bytes via service
    wrong_kind = dict(payload, kind="ips")
    with pytest.raises(AppError) as ei:
        validate_package_payload(wrong_kind)
    assert ei.value.status_code == 422
    bad_sum = dict(payload, checksum_sha256="0" * 64)
    with pytest.raises(AppError) as ei2:
        validate_package_payload(bad_sum)
    assert ei2.value.code == "CHECKSUM_MISMATCH"
    bad_rule = _rule(app_id="bad-rule", protocol="any")
    bad_rule["match"] = {"dst_ports": [443]}
    with pytest.raises(AppError) as ei3:
        validate_package_payload(json.loads(_package("1.0.1", [bad_rule]).decode("utf-8")))
    assert ei3.value.status_code == 422
    missing_id = _rule()
    missing_id.pop("app_id")
    with pytest.raises(AppError):
        validate_package_payload(json.loads(_package("1.0.2", [missing_id]).decode("utf-8")))


def test_abusech_ja3_adapter_is_deterministic_bounded_and_valid():
    md5_a = "0123456789abcdef0123456789abcdef"
    md5_b = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    body = "\n".join(
        [
            "# synthetic abuse.ch SSLBL JA3 fixture",
            md5_a + ",2021-01-01 00:00:00,2021-02-01 00:00:00,Adware",
            md5_a.upper() + ",2021-01-01 00:00:00,2021-02-01 00:00:00,Adware duplicate",
            "not-md5,2021-01-01,2021-01-01,Bad",
            md5_b + ",2021-01-01 00:00:00,2021-02-01 00:00:00,Tofsee",
        ]
    ).encode("utf-8")
    feed = adapters.convert_abusech_ja3(body)
    assert feed.kind == "app"
    doc = json.loads(feed.raw.decode("utf-8"))
    info = validate_package_payload(doc, expected_kind="app")
    assert info["kind"] == "app" and info["checksum_sha256"] == _canon(doc["rules"])
    assert len(info["rules"]) == 93 + 2
    assert feed.version == "appja3-" + info["checksum_sha256"][:16]
    summary = feed.summary
    assert summary["adapter"] == "abusech_ja3" and summary["builtin_rules"] == 93
    assert summary["valid_ja3"] == 2 and summary["selected_ja3"] == 2
    assert summary["duplicates"] == 1 and summary["invalid"] >= 1
    assert summary["truncated"] == 0 and summary["rules_count"] == 95
    by_id = {r["app_id"]: r for r in info["rules"]}
    for md5 in (md5_a, md5_b):
        r = by_id["ja3-" + md5]
        assert r["protocol"] == "tls" and r["severity"] == "high" and r["category"] == "malicious_tls"
        assert r["match"] == {"protocols": ["tls"], "tls_ja3": [md5]}
        assert "ja3" in r["tags"] and "只" not in r["match"]
    again = adapters.convert_abusech_ja3(body)
    assert again.raw == feed.raw and again.version == feed.version

    capped = adapters.convert_abusech_ja3(body, max_rules=93 + 1)
    assert capped.summary["selected_ja3"] == 1 and capped.summary["truncated"] == 1
    assert len(validate_package_payload(json.loads(capped.raw.decode("utf-8")), expected_kind="app")["rules"]) == 94
    assert json.loads(capped.raw.decode("utf-8"))["rules"][-1]["app_id"] == "ja3-" + md5_a
    with pytest.raises(ValueError):
        adapters.convert_abusech_ja3(body, max_rules=10)
    with pytest.raises(ValueError):
        adapters.convert_abusech_ja3(b"")
    with pytest.raises(ValueError):
        adapters.convert_abusech_ja3("# empty\nnot-md5,a,b,c\n".encode("utf-8"))
    assert adapters.ADAPTERS["abusech_ja3"].kind == "app"
    spec = adapters.builtin_spec_by_key("abusech_ja3_app")
    assert spec and spec["kind"] == "app" and spec["adapter"] == "abusech_ja3"
    assert spec["url"] == adapters.ABUSECH_JA3_URL


# ---------------------------------------------------------------------------
# CRUD, immutability, filters, import/export
# ---------------------------------------------------------------------------
def test_builtin_app_signatures_api_and_filters(client, viewer_headers):
    all_items = _items(client, viewer_headers, is_builtin="true", source="builtin")
    assert len(all_items) == 93
    assert all(it["is_builtin"] is True and it["source"] == "builtin" for it in all_items)
    assert all(it["app_id"].startswith("app-") for it in all_items)
    assert all(isinstance(it["match"], dict) and it["match"] for it in all_items)
    assert all(isinstance(it["tags"], list) for it in all_items)

    sample = all_items[0]
    detail = client.get(BASE + "/" + str(sample["id"]), headers=viewer_headers)
    assert detail.status_code == 200 and detail.json() == sample

    by_proto = _items(client, viewer_headers, protocol="tls")
    assert len(by_proto) >= 5 and all(it["protocol"] == "tls" for it in by_proto)
    by_cat = _items(client, viewer_headers, category=sample["category"])
    assert len(by_cat) >= 1 and all(it["category"] == sample["category"] for it in by_cat)
    by_q = _items(client, viewer_headers, q="app-0001")
    assert any(it["app_id"] == "app-0001" for it in by_q)
    filtered = _items(client, viewer_headers, severity="low", protocol="tls")
    assert len(filtered) >= 5 and all(it["severity"] == "low" and it["protocol"] == "tls" for it in filtered)
    assert client.get(BASE + "/999999", headers=viewer_headers).status_code == 404


def test_app_signature_crud_validation_and_permissions(client, db_session, analyst_headers, viewer_headers):
    payload = _rule(app_id="custom-app-test-1")
    assert client.post(BASE, json=payload, headers=viewer_headers).status_code == 403
    r = client.post(BASE, json=payload, headers=analyst_headers)
    assert r.status_code == 201, r.text
    created = r.json()
    assert created["app_id"] == "custom-app-test-1" and created["is_builtin"] is False
    assert created["source"] == "custom" and created["version"] == 1 and created["enabled"] is True
    assert created["match"] == {"protocols": ["http"], "http_hosts": ["app.example.test"]}
    assert created["tags"] == ["test"] and created["created_by"] is not None
    pk = created["id"]

    dup = client.post(BASE, json=payload, headers=analyst_headers)
    assert dup.status_code == 409, dup.text
    assert dup.json()["error"]["details"]["reason"] == "app_id_exists"

    auto = _rule()
    auto.pop("app_id")
    auto["name"] = "Auto assigned app"
    auto["match"] = {"protocols": ["http"], "http_hosts": ["auto.example.test"]}
    ra = client.post(BASE, json=auto, headers=analyst_headers)
    assert ra.status_code == 201, ra.text
    assert ra.json()["app_id"].startswith("app-") and ra.json()["is_builtin"] is False
    assert client.delete(BASE + "/" + str(ra.json()["id"]), headers=analyst_headers).status_code == 204

    # forbidden system fields and unknown fields are rejected on creation
    for bad in (
        {"is_builtin": True},
        {"source": "builtin"},
        {"version": 9},
        {"not_a_field": 1},
    ):
        rr = client.post(BASE, json={**_rule(app_id="bad-create-" + next(iter(bad))), **bad}, headers=analyst_headers)
        assert rr.status_code == 422, (bad, rr.status_code, rr.text)

    # validation errors
    for case in (
        {"protocol": "any", "match": {"dst_ports": [443]}},
        {"match": {"tls_ja3": ["zz"]}},
        {"severity": "urgent"},
        {"name": ""},
        {"confidence": 101},
    ):
        bad = _rule(app_id="bad-val-" + hashlib.md5(json.dumps(case, sort_keys=True).encode()).hexdigest()[:8])
        bad.update(case)
        rr = client.post(BASE, json=bad, headers=analyst_headers)
        assert rr.status_code == 422, (case, rr.status_code, rr.text)

    # content change bumps version
    p = client.patch(BASE + "/" + str(pk), json={"name": "Updated custom app", "match": {"protocols": ["http"], "http_hosts": ["updated.example.test"]}}, headers=analyst_headers)
    assert p.status_code == 200, p.text
    assert p.json()["name"] == "Updated custom app" and p.json()["version"] == 2
    assert p.json()["match"]["http_hosts"] == ["updated.example.test"]
    # toggling enabled/severity/confidence is operational metadata — no version bump
    p2 = client.patch(BASE + "/" + str(pk), json={"enabled": False, "severity": "critical", "confidence": 66}, headers=analyst_headers)
    assert p2.status_code == 200, p2.text
    assert p2.json()["enabled"] is False and p2.json()["severity"] == "critical" and p2.json()["confidence"] == 66.0
    assert p2.json()["version"] == 2

    for protected in ({"app_id": "other-id"}, {"is_builtin": True}, {"source": "builtin"}, {"version": 99}, {"unknown": 1}):
        rr = client.patch(BASE + "/" + str(pk), json=protected, headers=analyst_headers)
        assert rr.status_code == 422, (protected, rr.status_code, rr.text)
    assert client.patch(BASE + "/" + str(pk), json={"enabled": True}, headers=viewer_headers).status_code == 403

    # list filter finds only custom record and source custom
    found = _items(client, viewer_headers, source="custom", q="updated.example.test")
    assert any(it["id"] == pk for it in found)
    found_by_name = _items(client, viewer_headers, source="custom", q="Updated custom app")
    assert [it["id"] for it in found_by_name] == [pk]

    # builtin immutability: only enabled/severity/confidence can be toggled
    builtin = _items(client, viewer_headers, is_builtin="true")[0]
    bpk = builtin["id"]
    for field, val in (("name", "hacked"), ("description", "hacked"), ("match", {"protocols": ["http"]}), ("app_id", "app-hacked")):
        rr = client.patch(BASE + "/" + str(bpk), json={field: val}, headers=analyst_headers)
        assert rr.status_code == 409, (field, rr.status_code, rr.text)
        assert rr.json()["error"]["details"]["reason"] == "builtin_immutable"
    toggled = client.patch(BASE + "/" + str(bpk), json={"enabled": False}, headers=analyst_headers)
    assert toggled.status_code == 200 and toggled.json()["enabled"] is False
    assert toggled.json()["version"] == builtin["version"] and toggled.json()["name"] == builtin["name"]
    assert client.patch(BASE + "/" + str(bpk), json={"enabled": True}, headers=analyst_headers).json()["enabled"] is True
    assert client.delete(BASE + "/" + str(bpk), headers=analyst_headers).status_code == 409
    assert client.delete(BASE + "/" + str(bpk), headers=viewer_headers).status_code == 403
    assert client.get(BASE + "/" + str(bpk), headers=viewer_headers).status_code == 200

    # delete custom and verify the audit trail
    assert client.delete(BASE + "/" + str(pk), headers=viewer_headers).status_code == 403
    assert client.delete(BASE + "/" + str(pk), headers=analyst_headers).status_code == 204
    assert client.get(BASE + "/" + str(pk), headers=viewer_headers).status_code == 404
    assert db_session.scalar(select(AppSignature).where(AppSignature.app_id == "custom-app-test-1")) is None
    actions = set(db_session.scalars(select(AuditLog.action).where(AuditLog.resource_type == "app_signature")).all())
    assert {"detection.app_signature.create", "detection.app_signature.update", "detection.app_signature.delete"} <= actions


def test_app_signature_import_export(client, db_session, analyst_headers, viewer_headers):
    import1 = _rule(app_id="import-app-1", name="Imported app one", host="import-one.example.test")
    import2 = _rule(app_id="import-app-2", name="Imported app two", host="import-two.example.test", protocol="tls", match={"protocols": ["tls"], "tls_sni": ["import-two.example.test"]})
    bad = _rule(app_id="import-app-bad", name="Invalid imported app", protocol="any", match={"dst_ports": [8443]})
    builtin_overwrite = _rule(app_id="app-0001", name="Attempt overwrite builtin")

    assert client.post(BASE + "/import", json={"rules": [import1]}, headers=viewer_headers).status_code == 403
    dry = client.post(BASE + "/import", json={"rules": [import1, import2, bad], "dry_run": True}, headers=analyst_headers)
    assert dry.status_code == 200, dry.text
    db_ = dry.json()
    assert db_["dry_run"] is True and db_["created"] == 2 and db_["failed"] == 1
    assert db_["errors"] and db_["errors"][0]["index"] == 2
    assert _items(client, viewer_headers, q="import-app-1") == []

    real = client.post(BASE + "/import", json={"rules": [import1, import2, bad], "mode": "skip"}, headers=analyst_headers)
    assert real.status_code == 200, real.text
    rb = real.json()
    assert rb["created"] == 2 and rb["failed"] == 1
    one = _by_app_id(client, viewer_headers, "import-app-1")
    two = _by_app_id(client, viewer_headers, "import-app-2")
    assert one and two and one["is_builtin"] is False and two["is_builtin"] is False
    assert one["source"] == "custom" and one["version"] == 1
    assert two["protocol"] == "tls" and two["match"]["tls_sni"] == ["import-two.example.test"]

    again = client.post(BASE + "/import", json={"rules": [import1, import2], "mode": "skip"}, headers=analyst_headers)
    assert again.status_code == 200
    assert again.json()["skipped"] == 2 and again.json()["created"] == 0

    changed = {**import1, "name": "Imported app one v2"}
    up = client.post(BASE + "/import", json={"rules": [changed], "mode": "upsert"}, headers=analyst_headers)
    assert up.status_code == 200, up.text
    assert up.json()["updated"] == 1
    one2 = _by_app_id(client, viewer_headers, "import-app-1")
    assert one2["name"] == "Imported app one v2" and one2["version"] == 2
    assert one2["app_id"] == one["app_id"]

    builtin_attempt = client.post(BASE + "/import", json={"rules": [builtin_overwrite], "mode": "upsert"}, headers=analyst_headers)
    assert builtin_attempt.status_code == 200, builtin_attempt.text
    ba = builtin_attempt.json()
    assert ba["failed"] == 1 and ba["updated"] == 0 and ba["errors"][0]["index"] == 0
    assert "内置" in ba["errors"][0]["message"]
    builtin = _by_app_id(client, viewer_headers, "app-0001")
    assert builtin["name"] != "Attempt overwrite builtin"

    too_many = client.post(BASE + "/import", json={"rules": [_rule(app_id="x-" + str(i)) for i in range(2001)]}, headers=analyst_headers)
    assert too_many.status_code == 422, too_many.text

    exp = client.get(BASE + "/export", params={"source": "custom"}, headers=viewer_headers)
    assert exp.status_code == 200, exp.text
    ej = exp.json()
    names = {it["name"] for it in ej["items"]}
    assert "Imported app one v2" in names and "Imported app two" in names
    assert ej["total"] == len(ej["items"]) == 2
    assert all(it["source"] == "custom" and "id" in it for it in ej["items"])
    assert client.get(BASE + "/export", params={"format": "yaml"}, headers=viewer_headers).status_code == 422
    exported_one = next(it for it in ej["items"] if it["app_id"] == "import-app-1")
    # exported item can be re-imported through the package-like import shape (custom identity preserved)
    roundtrip = client.post(BASE + "/import", json={"rules": [exported_one], "mode": "skip"}, headers=analyst_headers).json()
    assert roundtrip["skipped"] == 1 and roundtrip["created"] == 0
    actions = set(db_session.scalars(select(AuditLog.action).where(AuditLog.resource_type == "app_signature")).all())
    assert "detection.app_signature.import" in actions


# ---------------------------------------------------------------------------
# offline package: activate / rollback
# ---------------------------------------------------------------------------
def test_app_package_offline_activate_rollback(client, db_session, admin_headers, analyst_headers, viewer_headers):
    original_1 = _by_app_id(client, viewer_headers, "app-0001")
    original_93 = _by_app_id(client, viewer_headers, "app-0093")
    assert original_1 and original_1["enabled"] is True and original_1["name"] == "HTTP 通用 Web 流量"
    assert original_93 and original_93["enabled"] is True

    # custom rule must survive package activate/rollback
    custom = client.post(
        BASE,
        json=_rule(app_id="custom-keep-across-package", name="Custom keep app", host="keep.example.test"),
        headers=analyst_headers,
    )
    assert custom.status_code == 201, custom.text
    custom_pk = custom.json()["id"]

    v2_rules = [
        _rule(app_id="app-0001", name="Modified generic HTTP", description="modified builtin http", host="ignored.example.test", match={"protocols": ["http"]}, severity="medium", confidence=60),
        _rule(app_id="pkg-app-new-1", name="Brand new package app", host="new-pkg-app.example.test"),
    ]
    raw = _package("2.0.0-app-test", v2_rules)
    imp = client.post(
        SIG_API + "/packages/import",
        headers=admin_headers,
        files={"file": ("app-pkg.json", raw, "application/json")},
        data={"kind": "app"},
    )
    assert imp.status_code == 201, imp.text
    pkg = imp.json()
    assert pkg["kind"] == "app" and pkg["version"] == "2.0.0-app-test" and pkg["status"] == "inactive"
    assert pkg["rule_count"] == 2 and pkg["source"] == "offline_import"
    assert pkg["manifest"]["kind"] == "app" and len(pkg["manifest"]["rules"]) == 2
    pkg_id = pkg["id"]
    # not applied before activation
    assert _by_app_id(client, viewer_headers, "pkg-app-new-1") is None

    assert client.post(SIG_API + "/packages/" + str(pkg_id) + "/activate", headers=analyst_headers).status_code == 403
    act = client.post(SIG_API + "/packages/" + str(pkg_id) + "/activate", headers=admin_headers)
    assert act.status_code == 200, act.text
    ab = act.json()
    assert ab["app_version"] == "2.0.0-app-test"
    assert ab["ids_version"] == "1.0.0-builtin" and ab["av_version"] == "1.0.0-builtin"
    db_session.expire_all()
    act_hist = db_session.scalar(
        select(UpgradeHistory).where(
            UpgradeHistory.kind == "app", UpgradeHistory.action == "activate", UpgradeHistory.to_version == "2.0.0-app-test"
        ).order_by(UpgradeHistory.id.desc())
    )
    assert act_hist is not None and act_hist.detail["rules"] == {"created": 1, "updated": 1, "disabled": 92}

    st = client.get(SIG_API + "/status", headers=viewer_headers).json()
    assert st["app"]["version"] == "2.0.0-app-test" and st["app"]["rule_count"] == 2
    assert st["app"]["package_id"] == pkg_id
    assert next(p for p in st["active_packages"] if p["kind"] == "app")["source"] == "offline_import"
    assert next(p for p in st["active_packages"] if p["kind"] == "ips")["version"] == "1.0.0-builtin"
    assert next(p for p in st["active_packages"] if p["kind"] == "av")["version"] == "1.0.0-builtin"

    changed_1 = _by_app_id(client, viewer_headers, "app-0001")
    assert changed_1["name"] == "Modified generic HTTP" and changed_1["severity"] == "medium"
    assert changed_1["is_builtin"] is True and changed_1["confidence"] == 60
    new_app = _by_app_id(client, viewer_headers, "pkg-app-new-1")
    assert new_app is not None and new_app["enabled"] is True and new_app["is_builtin"] is True
    assert new_app["source"] == "offline_import" and new_app["match"]["http_hosts"] == ["new-pkg-app.example.test"]
    gone_93 = _by_app_id(client, viewer_headers, "app-0093")
    assert gone_93 is not None and gone_93["enabled"] is False
    kept_custom = client.get(BASE + "/" + str(custom_pk), headers=viewer_headers).json()
    assert kept_custom["enabled"] is True and kept_custom["is_builtin"] is False and kept_custom["version"] == 1
    assert client.get(SIG_API + "/packages/" + str(pkg_id), headers=viewer_headers).json()["status"] == "active"

    # PATCH validation: builtin readonly content from package, enabled toggle allowed
    assert client.patch(BASE + "/" + str(new_app["id"]), json={"name": "hack"}, headers=analyst_headers).status_code == 409

    rb = client.post(SIG_API + "/packages/" + str(pkg_id) + "/rollback", headers=admin_headers)
    assert rb.status_code == 200, rb.text
    rbb = rb.json()
    assert rbb["app_version"] == "1.0.0-builtin"
    assert rbb["rolled_back_package_id"] == pkg_id
    assert rbb["package"]["kind"] == "app" and rbb["package"]["version"] == "1.0.0-builtin" and rbb["package"]["status"] == "active"
    assert rbb["ids_version"] == "1.0.0-builtin" and rbb["av_version"] == "1.0.0-builtin"
    assert client.get(SIG_API + "/packages/" + str(pkg_id), headers=viewer_headers).json()["status"] == "rolled_back"

    restored_1 = _by_app_id(client, viewer_headers, "app-0001")
    assert restored_1["name"] == "HTTP 通用 Web 流量" and restored_1["severity"] == original_1["severity"]
    restored_93 = _by_app_id(client, viewer_headers, "app-0093")
    assert restored_93["enabled"] is True
    new_after = _by_app_id(client, viewer_headers, "pkg-app-new-1")
    assert new_after is not None and new_after["enabled"] is False
    still_custom = client.get(BASE + "/" + str(custom_pk), headers=viewer_headers).json()
    assert still_custom["enabled"] is True and still_custom["is_builtin"] is False and still_custom["version"] == 1
    st2 = client.get(SIG_API + "/status", headers=viewer_headers).json()
    assert st2["app"]["version"] == "1.0.0-builtin" and st2["app"]["rule_count"] == 93

    db_session.expire_all()
    hs = list(db_session.scalars(select(UpgradeHistory).where(UpgradeHistory.kind == "app").order_by(UpgradeHistory.id.asc())).all())
    assert any(h.action == "activate" and h.status == "success" and h.to_version == "2.0.0-app-test" for h in hs)
    assert any(h.action == "rollback" and h.status == "success" and h.from_version == "2.0.0-app-test" and h.to_version == "1.0.0-builtin" for h in hs)


# ---------------------------------------------------------------------------
# matcher: pure context/rules
# ---------------------------------------------------------------------------
def test_app_engine_context_matching_and_specificity():
    md5 = "0123456789abcdef0123456789abcdef"

    ctx_http = app_engine.build_context(
        flow=SimpleNamespace(
            app_protocol="HTTP",
            dst_port=8443,
            http={"host": "API.Example.COM.:8443", "user_agent": "SignalApp/1.2 desktop", "server": "nginx-test"},
            meta={},
        )
    )
    assert "http" in ctx_http.protocols and ctx_http.dst_ports == {8443}
    assert "api.example.com" in ctx_http.http_hosts
    assert "signalapp/1.2 desktop" in ctx_http.user_agents and "nginx-test" in ctx_http.servers

    suffix_rule = SimpleNamespace(**normalize_app_signature(_rule(
        app_id="test-suffix",
        protocol="http",
        match={"protocols": ["http"], "http_host_suffixes": ["*.example.com"]},
    )))
    assert suffix_rule.match["http_host_suffixes"] == ["example.com"]
    hit = app_engine.scan_rules([suffix_rule], ctx_http)
    assert len(hit) == 1 and hit[0].app_id == "test-suffix"
    assert hit[0].evidence["protocols"] == ["http"] and hit[0].evidence["http_host_suffixes"] == ["example.com"]
    assert hit[0].score == 1
    # suffix matches only on a domain label boundary, never on look-alike suffixes
    ctx_lookalike = app_engine.build_context(flow=SimpleNamespace(app_protocol="HTTP", dst_port=8443, http={"host": "evil-example.com"}, meta={}))
    assert app_engine.scan_rules([suffix_rule], ctx_lookalike) == []
    # missing protocol also rejects (AND across condition groups)
    ctx_wrong_proto = app_engine.AppContext(protocols={"dns"}, http_hosts={"api.example.com"})
    assert app_engine.scan_rules([suffix_rule], ctx_wrong_proto) == []

    and_rule = SimpleNamespace(**normalize_app_signature(_rule(
        app_id="test-and",
        protocol="http",
        match={"protocols": ["http"], "http_host_suffixes": ["example.com"], "http_user_agent_contains": ["signalapp/"]},
    )))
    assert len(app_engine.scan_rules([and_rule], ctx_http)) == 1
    ctx_no_ua = app_engine.build_context(flow=SimpleNamespace(app_protocol="HTTP", dst_port=8443, http={"host": "api.example.com", "user_agent": "curl/8"}, meta={}))
    assert app_engine.scan_rules([and_rule], ctx_no_ua) == []
    # DNS suffix matching + lowercasing and trailing dot normalization from analyzer metadata
    dns_rule = SimpleNamespace(**normalize_app_signature(_rule(
        app_id="test-dns", protocol="dns", match={"protocols": ["dns"], "dns_suffixes": ["ddns.example"]},
    )))
    ctx_dns = app_engine.build_context(flow=SimpleNamespace(
        app_protocol="DNS", dst_port=53, http=None,
        meta={"dns": {"qnames": ["NODE-1.DDNS.EXAMPLE."], "queries": 1}},
    ))
    assert "dns" in ctx_dns.protocols and "node-1.ddns.example" in ctx_dns.dns_names
    dh = app_engine.scan_rules([dns_rule], ctx_dns)
    assert len(dh) == 1 and dh[0].evidence["dns_suffixes"] == ["ddns.example"]

    # TLS matcher works on an HTTPS flow after TLS decryption (app_protocol HTTP + meta.tls)
    tls_rule = SimpleNamespace(**normalize_app_signature(_rule(
        app_id="test-tls",
        protocol="tls",
        match={"protocols": ["tls"], "tls_sni_suffixes": ["corp.example"], "tls_ja3": [md5]},
    )))
    ctx_tls = app_engine.build_context(flow=SimpleNamespace(
        app_protocol="HTTP", dst_port=443, http={"host": "vpn.corp.example"},
        meta={"tls": {"sni": "VPN.Corp.Example.", "ja3": md5.upper()}},
    ))
    assert {"http", "tls"} <= ctx_tls.protocols and "vpn.corp.example" in ctx_tls.tls_snis and md5 in ctx_tls.ja3_fingerprints
    th = app_engine.scan_rules([tls_rule], ctx_tls)
    assert len(th) == 1 and th[0].app_id == "test-tls"
    assert set(th[0].evidence) == {"protocols", "tls_sni_suffixes", "tls_ja3"}
    ctx_bad_ja3 = app_engine.build_context(flow=SimpleNamespace(app_protocol="TLS", dst_port=443, http=None, meta={"tls": {"sni": "vpn.corp.example", "ja3": "f" * 32}}))
    assert app_engine.scan_rules([tls_rule], ctx_bad_ja3) == []

    # dst_port is an auxiliary AND condition, never sufficient by itself
    port_rule = SimpleNamespace(**normalize_app_signature(_rule(
        app_id="test-port", protocol="http",
        match={"protocols": ["http"], "http_host_suffixes": ["example.com"], "dst_ports": [8443]},
    )))
    assert len(app_engine.scan_rules([port_rule], ctx_http)) == 1
    ctx_other_port = app_engine.build_context(flow=SimpleNamespace(app_protocol="HTTP", dst_port=443, http={"host": "api.example.com"}, meta={}))
    assert app_engine.scan_rules([port_rule], ctx_other_port) == []

    # high-specificity exact host beats generic protocol-only rules; disabled and unknown-shape rules are skipped safely
    generic = SimpleNamespace(**normalize_app_signature(_rule(app_id="zz-generic", protocol="http", confidence=99, match={"protocols": ["http"]})))
    exact = SimpleNamespace(**normalize_app_signature(_rule(app_id="aa-exact", protocol="http", confidence=50, match={"protocols": ["http"], "http_hosts": ["api.example.com"]})))
    ordered = app_engine.scan_rules([generic, exact], ctx_http)
    assert [m.app_id for m in ordered] == ["aa-exact", "zz-generic"]
    assert ordered[0].score == 2 and ordered[1].score == 0
    disabled = SimpleNamespace(**{**exact.__dict__, "enabled": False})
    assert app_engine.scan_rules([disabled], ctx_http) == []
    malformed = SimpleNamespace(app_id="broken", name="broken", enabled=True, severity="low", confidence=50, match={"bogus": ["x"]})
    assert app_engine.scan_rules([malformed], ctx_http) == []


# ---------------------------------------------------------------------------
# detection service integration, engine switch and flow.created orchestration
# ---------------------------------------------------------------------------
def test_identify_apps_persists_meta_and_engine_toggle(client, db_session, analyst_headers, viewer_headers):
    host = "app-identify.example.test"
    cr = client.post(BASE, json=_rule(app_id="custom-identify-app", name="Identify me", host=host), headers=analyst_headers)
    assert cr.status_code == 201, cr.text

    flow = _flow(http={"host": host, "user_agent": "curl/8"})
    res = detection_service.identify_apps(db_session, flow=flow, dns_records=[], tls_sessions=[])
    assert res["engine"] == "app" and res["status"] == "matched"
    assert res["signature_version"] == "1.0.0-builtin"
    assert res["matched_count"] == len(res["matches"]) >= 1
    assert res["primary"]["app_id"] == "custom-identify-app"
    assert res["rules_count"] == 94
    assert "http" in res["observed"]["protocols"] and res["observed"]["dst_ports"] == [8080]
    assert flow.meta["app_identification"]["primary"]["app_id"] == "custom-identify-app"
    assert flow.meta["app_identification"]["status"] == "matched"
    assert flow.meta["app_identification"]["rules_count"] == 94
    # a builtin generic HTTP rule is also matched but ranked below the exact custom host rule
    assert any(m["app_id"] == "app-0001" for m in res["matches"])
    db_session.expire_all()
    assert "app_identification" in (flow.meta or {})

    # no matching signature → explicit no_match annotation
    ctx = _flow(flow_id=991002, app_protocol="CUSTOM-UNKNOWN", http=None, meta={})
    none = detection_service.identify_apps(db_session, flow=ctx)
    assert none["status"] == "no_match" and none["matched_count"] == 0 and none["primary"] is None
    assert ctx.meta["app_identification"]["status"] == "no_match"

    # dict flows work too
    dflow = {"app_protocol": "HTTP", "dst_port": 8080, "http": {"host": host}, "meta": {"preserve": "yes"}}
    dres = detection_service.identify_apps(db_session, flow=dflow)
    assert dres["status"] == "matched" and dflow["meta"]["preserve"] == "yes"
    assert dflow["meta"]["app_identification"]["primary"]["app_id"] == "custom-identify-app"

    # disabling the app engine is persisted via the standard engines API and stops identification
    off = client.patch("/api/v1/detection/engines/app", json={"enabled": False}, headers=analyst_headers)
    assert off.status_code == 200, off.text
    db_session.expire_all()
    disabled_flow = _flow(flow_id=991003, meta={"original": True}, http={"host": host})
    disabled = detection_service.identify_apps(db_session, flow=disabled_flow)
    assert disabled["status"] == "disabled" and disabled["matched_count"] == 0
    assert disabled_flow.meta == {"original": True}
    summary = client.get("/api/v1/detection/summary", headers=viewer_headers).json()
    assert summary["signature_version"]["app"] == "1.0.0-builtin"
    assert summary["app_signatures"]["total"] == 94 and summary["app_signatures"]["custom"] == 1
    on = client.patch("/api/v1/detection/engines/app", json={"enabled": True}, headers=viewer_headers)
    assert on.status_code == 403
    on = client.patch("/api/v1/detection/engines/app", json={"enabled": True}, headers=analyst_headers)
    assert on.status_code == 200, on.text
    db_session.expire_all()
    enabled_flow = _flow(flow_id=991004, http={"host": host})
    assert detection_service.identify_apps(db_session, flow=enabled_flow)["status"] == "matched"


def test_flow_created_event_runs_app_identification(client, db_session, analyst_headers, viewer_headers):
    host = "event-app.example.test"
    cr = client.post(BASE, json=_rule(app_id="event-custom-app", name="Event identify", host=host), headers=analyst_headers)
    assert cr.status_code == 201, cr.text

    flow = Flow(
        flow_key="app-event-flow-1",
        src_ip="192.0.2.10",
        src_port=51111,
        dst_ip="192.0.2.20",
        dst_port=8080,
        protocol="TCP",
        app_protocol="HTTP",
        direction="outbound",
        start_time=utcnow(),
        http={"host": host, "user_agent": "curl/8"},
        meta={"preserve_meta": "yes"},
    )
    db_session.add(flow)
    db_session.commit()
    db_session.refresh(flow)
    flow_id = flow.id

    event_bus.emit("flow.created", {"flow_id": flow_id})
    for _ in range(100):
        db_session.expire_all()
        row = db_session.get(Flow, flow_id)
        meta = row.meta or {}
        if "app_identification" in meta:
            break
        time.sleep(0.05)
    else:
        raise AssertionError("flow.created did not run app identification")
    ident = meta["app_identification"]
    assert ident["engine"] == "app" and ident["status"] == "matched"
    assert ident["primary"]["app_id"] == "event-custom-app"
    assert ident["signature_version"] == "1.0.0-builtin"
    assert meta["preserve_meta"] == "yes"
    assert row.http["host"] == host  # analyzer metadata is kept
    # the annotation is not an alert-producing IDS rule
    assert ident["primary"]["evidence"]["http_hosts"] == [host]


def test_identify_apps_atomic_merge_preserves_concurrently_added_metadata(client, db_session, analyst_headers):
    """A delayed app annotation must not overwrite keys merged meanwhile.

    Simulate a worker that loaded Flow.meta before probe metadata was merged,
    then runs app identification only after the other writer has committed.
    """
    host = "atomic-app.example.test"
    cr = client.post(BASE, json=_rule(app_id="atomic-custom-app", name="Atomic merge", host=host), headers=analyst_headers)
    assert cr.status_code == 201, cr.text
    flow = Flow(
        flow_key="app-atomic-merge-flow-1", src_ip="192.0.2.10", src_port=51111,
        dst_ip="192.0.2.20", dst_port=8080, protocol="TCP", app_protocol="HTTP",
        direction="outbound", start_time=utcnow(), http={"host": host, "user_agent": "curl/8"},
        meta={"probe_flag": True},
    )
    db_session.add(flow)
    db_session.commit()
    db_session.refresh(flow)
    flow_id = flow.id

    delayed = SessionLocal()
    try:
        stale_flow = delayed.get(Flow, flow_id)
        assert stale_flow.meta == {"probe_flag": True}
        # Another writer merges probe metadata after delayed loaded its snapshot.
        with SessionLocal() as merger:
            row = merger.get(Flow, flow_id)
            merged = dict(row.meta or {})
            merged["extra"] = 1
            row.meta = merged
            merger.commit()

        result = detection_service.identify_apps(delayed, flow=stale_flow, dns_records=[], tls_sessions=[])
        assert result["status"] == "matched" and result["primary"]["app_id"] == "atomic-custom-app"
        # Expired annotation reloads the DB document, including the other key.
        assert stale_flow.meta["extra"] == 1
        delayed.commit()
        delayed.expire_all()
        persisted = delayed.get(Flow, flow_id)
        assert persisted.meta["probe_flag"] is True
        assert persisted.meta["extra"] == 1
        assert persisted.meta["app_identification"]["primary"]["app_id"] == "atomic-custom-app"
    finally:
        delayed.close()

    db_session.expire_all()
    final = db_session.get(Flow, flow_id)
    assert final.meta["probe_flag"] is True and final.meta["extra"] == 1
    assert "app_identification" in final.meta
