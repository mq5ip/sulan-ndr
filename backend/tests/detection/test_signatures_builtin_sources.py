"""T68: builtin real upgrade source adapters (ET Open / URLhaus), seeding and upgrade flow tests."""
from __future__ import annotations

import hashlib
import http.server
import io
import json
import tarfile
import threading
import time
from types import SimpleNamespace

import pytest
from sqlalchemy import func, select

from app.core import update_settings
from app.domains.signatures import adapters, upgrade_service
from app.domains.signatures.adapters import ConvertedFeed
from app.domains.signatures.validation import PACKAGE_FORMAT, validate_package_payload
from app.models.auth import AuditLog
from app.models.signature import UpgradeSource

API = "/api/v1/signatures"


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
def _canon(rules):
    blob = json.dumps(rules, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def _ips_rule(sid, name="Test rule", pattern="union select", **extra):
    rule = {
        "sid": sid,
        "name": name,
        "description": "test rule",
        "category": "sqli",
        "severity": "high",
        "enabled": True,
        "action": "alert",
        "protocol": "http",
        "pattern_type": "contains",
        "pattern": pattern,
        "match": {},
        "cve": "CVE-2024-0001",
        "mitre_tactic": "initial_access",
        "mitre_technique": "T1190",
        "kill_chain_phase": "initial_access",
        "alert_type": "sqli_attempt",
        "confidence": 70,
        "tags": ["test"],
        "references": [],
    }
    rule.update(extra)
    return rule


def _av_rule(signature_id, name="Test AV rule", pattern="MALWARE-TEST-STRING-XYZ", **extra):
    rule = {
        "signature_id": signature_id,
        "name": name,
        "description": "test av rule",
        "malware_family": "TestFamily",
        "severity": "high",
        "enabled": True,
        "match_type": "string",
        "pattern": pattern,
        "pattern_encoding": "ascii",
        "case_sensitive": False,
        "alert_type": "malware",
        "confidence": 85,
        "tags": ["test"],
    }
    rule.update(extra)
    return rule


def _test_marker():
    # Build the standard hygiene test string at runtime from fragments; never store it literally.
    return (
        "X5O!P%@AP[4" + chr(92) + "PZX54(P^)7CC)7}$"
        + "EI" + "CAR-STANDARD-" + "ANTIVIRUS-" + "TEST-FILE!$H+H*"
    )


def _tar_bytes(files):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, data in files.items():
            if isinstance(data, str):
                data = data.encode("utf-8")
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mtime = 0
            info.mode = 0o644
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _allow_http(db):
    update_settings(db, [{"key": "upgrade.allow_http", "value": True}])
    db.commit()


def _allow_local_resolution(monkeypatch):
    import app.core.outbound as outbound

    original = outbound.validate_outbound_url

    def _no_dns(url, **kwargs):
        kwargs["resolve"] = False
        return original(url, **kwargs)

    monkeypatch.setattr(outbound, "validate_outbound_url", _no_dns)


class _Handler(http.server.BaseHTTPRequestHandler):
    routes = {}

    def do_GET(self):  # noqa: N802
        path = self.path.split("?")[0]
        entry = self.routes.get(path, (404, b'{"error":"not found"}', {}))
        if len(entry) == 2:
            status, body = entry
            headers = {}
        else:
            status, body, headers = entry
        self.send_response(status)
        hdrs = {"Content-Type": "application/json"}
        hdrs.update(headers or {})
        for key, value in hdrs.items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except OSError:
            pass

    def log_message(self, *args):  # noqa: D401
        return


def _start_server(routes):
    handler = type("Handler", (_Handler,), {"routes": routes})
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    return httpd, "http://127.0.0.1:" + str(httpd.server_address[1])


def _wait_history(client, headers, hid, timeout=20.0):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        r = client.get(API + "/upgrade-history/" + str(hid), headers=headers)
        assert r.status_code == 200, r.text
        last = r.json()
        if last["status"] not in ("pending", "running"):
            return last
        time.sleep(0.05)
    raise AssertionError("upgrade history did not finish: " + json.dumps(last, ensure_ascii=False))


def _fake_feed(tag, kind="ips"):
    if kind == "ips":
        sid = "999001" if tag == "v1" else "999002"
        rules = [_ips_rule(sid, name="本地适配器规则 " + tag, pattern="LOCAL-FEED-MARKER-" + tag)]
    else:
        sig_id = "uh" + hashlib.sha1(("av-" + tag).encode("utf-8")).hexdigest()[:16]
        rules = [_av_rule(sig_id, name="本地适配器 AV 规则 " + tag, pattern="LOCAL-AV-MARKER-" + tag)]
    checksum = _canon(rules)
    version = "fake-" + kind + "-" + tag + "-" + checksum[:8]
    doc = {
        "format": PACKAGE_FORMAT,
        "format_version": 1,
        "kind": kind,
        "version": version,
        "description": "local fake adapter feed " + kind + " " + tag,
        "rules": rules,
        "checksum_sha256": checksum,
    }
    raw = json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    summary = {"adapter": "fake_test", "rules_count": len(rules), "version": version, "checksum": checksum}
    return ConvertedFeed(kind=kind, version=version, rules=rules, raw=raw, summary=summary)


class _FakeAdapter:
    name = "fake_test"
    label = "合成测试适配器"

    def __init__(self, kind="ips"):
        self.kind = kind

    def convert(self, body):
        text = body.decode("utf-8", "replace").strip()
        if text == "BROKEN":
            raise ValueError("合成转换失败")
        return _fake_feed(text, kind=self.kind)


# ---------------------------------------------------------------------------
# 1. ET Open adapter: parsing, conversion, protocol / buffer mapping, determinism
# ---------------------------------------------------------------------------
def test_et_adapter_converts_synthetic_archive():
    marker = _test_marker()
    lines = [
        "# synthetic ET style feed",
        'alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"ET TEST HTTP SQLI"; flow:to_server,established; http.uri; content:"/vuln.php"; content:"UNION SELECT FROM USERS"; nocase; classtype:web-application-attack; reference:cve,2024-12345; reference:url,doc.emergingthreats.net/9000001; metadata:signature_severity Major, mitre_tactic_id TA0001, mitre_technique_id T1190; sid:9000001; rev:2;)',
        'alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"ET TEST BAD UA"; http.user_agent; content:"BadScannerAgent"; nocase; classtype:bad-unknown; priority:2; sid:9000002; rev:1;)',
        'alert dns $HOME_NET any -> any 53 (msg:"ET TEST DNS C2"; dns.query; content:"EvilDomain.Example"; nocase; classtype:domain-c2; metadata:signature_severity Minor; sid:9000003; rev:1;)',
        'alert tls $HOME_NET any -> $EXTERNAL_NET any (msg:"ET TEST TLS C2"; tls.sni; content:".BadTls.Example"; nocase; classtype:command-and-control; sid:9000004; rev:1;)',
        'alert tcp $HOME_NET any -> $EXTERNAL_NET any (msg:"ET TEST GENERIC"; content:"GenericBadToken"; classtype:attempted-admin; sid:9000005; rev:1;)',
        'alert http any any -> any any (msg:"ET TEST NOCONTENT"; flow:to_server; sid:9000006; rev:1;)',
        'alert http any any -> any any (msg:"ET TEST NEGATED"; http.uri; content:!"/allowed"; sid:9000007; rev:1;)',
        'alert http any any -> any any (msg:"ET TEST BINARY"; http.uri; content:"|00 01 02 03|"; sid:9000008; rev:1;)',
        'alert tcp any any -> any any (msg:"ET TEST LONG"; content:"' + ("A" * 600) + '"; sid:9000009; rev:1;)',
        'alert tcp any any -> any any (msg:"ET TEST MARKER"; content:"' + marker + '"; sid:9000010; rev:1;)',
        'drop tcp any any -> any any (msg:"ET TEST DROP"; content:"DropTokenHere"; sid:9000011; rev:1;)',
        'alert http any any -> any any (msg:"ET TEST DUP"; http.uri; content:"/dup"; sid:9000001; rev:1;)',
        'alert tcp any any -> any any (msg:"ET TEST NO SID"; content:"NoSidToken"; rev:1;)',
        'alert http any any -> any any (msg:"ET TEST HTTP METHOD"; http.method; content:"POST"; http.uri; content:"/api/v1/secretpath"; sid:9000012; rev:1;)',
    ]
    archive = _tar_bytes({
        "rules/emerging-test.rules": "\n".join(lines) + "\n",
        "rules/notes.txt": "not a rule file\n",
        "LICENSE": "license text\n",
    })
    feed = adapters.convert_et_open(archive)
    assert feed.kind == "ips"
    assert len(feed.rules) == 6
    by_sid = {r["sid"]: r for r in feed.rules}
    assert set(by_sid) == {"et9000001", "et9000002", "et9000003", "et9000004", "et9000005", "et9000012"}

    r1 = by_sid["et9000001"]
    assert r1["protocol"] == "http"
    assert r1["pattern"] == "UNION SELECT FROM USERS"
    assert r1["pattern_type"] == "contains"
    assert r1["match"]["case_sensitive"] is False
    assert r1["category"] == "web-application-attack"
    assert r1["severity"] == "high"
    assert r1["cve"] == "CVE-2024-12345"
    assert r1["mitre_tactic"] == "TA0001"
    assert r1["mitre_technique"] == "T1190"
    assert r1["kill_chain_phase"] == "initial_access"
    assert r1["alert_type"] == "web-application-attack"
    assert r1["confidence"] == 60.0
    assert "et-open" in r1["tags"] and "suricata" in r1["tags"]
    assert "https://doc.emergingthreats.net/9000001" in r1["references"]

    r2 = by_sid["et9000002"]
    assert r2["pattern"] == "BadScannerAgent" and r2["severity"] == "medium"
    r3 = by_sid["et9000003"]
    assert r3["protocol"] == "dns" and r3["severity"] == "medium" and r3["match"]["case_sensitive"] is False
    r4 = by_sid["et9000004"]
    assert r4["protocol"] == "tls" and r4["severity"] == "high" and r4["kill_chain_phase"] == "command_and_control"
    r5 = by_sid["et9000005"]
    assert r5["protocol"] == "generic" and r5["severity"] == "high"
    r12 = by_sid["et9000012"]
    assert r12["protocol"] == "http" and r12["pattern"] == "/api/v1/secretpath"

    summary = feed.summary
    assert summary["adapter"] == "et_open"
    assert summary["rule_files"] == 1
    assert summary["converted"] == 6 and summary["selected"] == 6 and summary["truncated"] == 0
    skipped = summary["skipped"]
    assert skipped.get("unsupported_action") == 1
    assert skipped.get("duplicate_sid") == 1
    assert skipped.get("missing_sid") == 1
    assert skipped.get("test_marker_filtered") == 1
    assert skipped.get("no_printable_content") == 4
    checksum = _canon(feed.rules)
    assert summary["checksum"] == checksum
    assert feed.version == "etopen-" + checksum[:16]
    doc = json.loads(feed.raw.decode("utf-8"))
    assert doc["format"] == PACKAGE_FORMAT and doc["kind"] == "ips" and doc["version"] == feed.version
    assert doc["checksum_sha256"] == checksum
    info = validate_package_payload(doc, expected_kind="ips")
    assert info["version"] == feed.version and len(info["rules"]) == 6
    assert not adapters.contains_test_marker(feed.raw.decode("utf-8"))

    # deterministic
    again = adapters.convert_et_open(archive)
    assert again.raw == feed.raw and again.version == feed.version
    capped = adapters.convert_et_open(archive, max_rules=2)
    assert len(capped.rules) == 2 and capped.summary["selected"] == 2 and capped.summary["truncated"] == 4
    assert capped.rules[0]["severity"] == "high"
    assert adapters.convert_et_open(archive, max_rules=2).raw == capped.raw


# ---------------------------------------------------------------------------
# 2. ET Open / URLhaus adapters: unsafe archives, size caps, empty feeds
# ---------------------------------------------------------------------------
def test_et_adapter_rejects_unsafe_and_oversized_archives(monkeypatch):
    orig_archive_bytes = adapters.ET_MAX_ARCHIVE_BYTES
    orig_uncompressed = adapters.ET_MAX_UNCOMPRESSED_BYTES
    with pytest.raises(ValueError) as ei:
        adapters.convert_et_open(b"")
    assert "为空" in str(ei.value)
    with pytest.raises(ValueError) as ei:
        adapters.convert_et_open(b"not a gzip archive")
    assert "tar.gz" in str(ei.value)

    good_line = 'alert tcp any any -> any any (msg:"ET T"); content:"TaggedRuleToken"; sid:9100001; rev:1;)'
    with pytest.raises(ValueError) as ei:
        adapters.convert_et_open(_tar_bytes({"../evil.rules": good_line}))
    assert "不安全的成员路径" in str(ei.value)
    with pytest.raises(ValueError) as ei:
        adapters.convert_et_open(_tar_bytes({"/etc/evil.rules": good_line}))
    assert "不安全的成员路径" in str(ei.value)
    with pytest.raises(ValueError) as ei:
        adapters.convert_et_open(_tar_bytes({"rules/sub/../evil.rules": good_line}))
    assert "不安全的成员路径" in str(ei.value)

    monkeypatch.setattr(adapters, "ET_MAX_MEMBERS", 2)
    with pytest.raises(ValueError) as ei:
        adapters.convert_et_open(_tar_bytes({"a.rules": "#x\n", "b.rules": "#y\n", "c.rules": "#z\n"}))
    assert "成员数量超过上限" in str(ei.value)
    monkeypatch.setattr(adapters, "ET_MAX_MEMBERS", 512)

    long_line = 'alert tcp any any -> any any (msg:"ET LONG"; content:"' + ("B" * 2000) + '"; sid:9100002; rev:1;)'
    monkeypatch.setattr(adapters, "ET_MAX_UNCOMPRESSED_BYTES", 500)
    with pytest.raises(ValueError) as ei:
        adapters.convert_et_open(_tar_bytes({"rules/a.rules": long_line}))
    assert "解压后总大小超过上限" in str(ei.value)
    monkeypatch.setattr(adapters, "ET_MAX_UNCOMPRESSED_BYTES", orig_uncompressed)

    monkeypatch.setattr(adapters, "ET_MAX_ARCHIVE_BYTES", 10)
    with pytest.raises(ValueError) as ei:
        adapters.convert_et_open(_tar_bytes({"rules/a.rules": good_line}))
    assert "压缩体积超过上限" in str(ei.value)
    monkeypatch.setattr(adapters, "ET_MAX_ARCHIVE_BYTES", orig_archive_bytes)

    # no convertible rules
    with pytest.raises(ValueError) as ei:
        adapters.convert_et_open(_tar_bytes({"rules/a.rules": "# only comments\n\n"}))
    assert "没有可转换" in str(ei.value)

    # URLhaus limits
    orig_urlhaus_bytes = adapters.URLHAUS_MAX_BYTES
    monkeypatch.setattr(adapters, "URLHAUS_MAX_BYTES", 8)
    with pytest.raises(ValueError) as ei:
        adapters.convert_urlhaus_domains(b"good.example.com\n")
    assert "超过大小上限" in str(ei.value)
    monkeypatch.setattr(adapters, "URLHAUS_MAX_BYTES", orig_urlhaus_bytes)
    with pytest.raises(ValueError) as ei:
        adapters.convert_urlhaus_domains(b"")
    assert "为空" in str(ei.value)
    with pytest.raises(ValueError) as ei:
        adapters.convert_urlhaus_domains(b"# comment\nbad_host\n")
    assert "没有合法域名" in str(ei.value)


# ---------------------------------------------------------------------------
# 3. URLhaus domains adapter: parse, de-dup, filter, cap and determinism
# ---------------------------------------------------------------------------
def test_urlhaus_adapter_parses_filters_and_caps():
    marker = _test_marker()
    body = (
        "# URLhaus synthetic test feed\n"
        "Evil-One.Example\n"
        "evil-one.example\n"
        "good.example.com\n"
        "1.2.3.4\n"
        "999.1.2.3\n"
        "not a domain\n"
        "bad_domain.test\n"
        "trailing.example.\n"
        + marker + ".example\n"
        + "sub.evil-two.example\n"
    ).encode("utf-8")
    feed = adapters.convert_urlhaus_domains(body)
    assert feed.kind == "av"
    patterns = [r["pattern"] for r in feed.rules]
    assert patterns == ["1.2.3.4", "evil-one.example", "good.example.com", "sub.evil-two.example", "trailing.example"]
    for rule in feed.rules:
        expected_id = "uh" + hashlib.sha1(rule["pattern"].encode("utf-8")).hexdigest()[:16]
        assert rule["signature_id"] == expected_id
        assert rule["name"].endswith(rule["pattern"])
        assert rule["match_type"] == "string" and rule["pattern_encoding"] == "ascii"
        assert rule["case_sensitive"] is False
        assert rule["severity"] == "high"
        assert rule["malware_family"] == "URLhaus"
        assert rule["alert_type"] == "malware"
        assert rule["confidence"] == 60.0
        assert "urlhaus" in rule["tags"]
    s = feed.summary
    assert s["adapter"] == "urlhaus_domains"
    assert s["valid_domains"] == 5 and s["selected"] == 5 and s["truncated"] == 0
    assert s["duplicates"] == 1
    assert s["invalid"] == 3
    assert s["test_marker_filtered"] == 1
    checksum = _canon(feed.rules)
    assert s["checksum"] == checksum and feed.version == "urlhaus-" + checksum[:16]
    doc = json.loads(feed.raw.decode("utf-8"))
    assert doc["format"] == PACKAGE_FORMAT and doc["kind"] == "av"
    assert validate_package_payload(doc, expected_kind="av")["version"] == feed.version
    assert not adapters.contains_test_marker(feed.raw.decode("utf-8"))
    again = adapters.convert_urlhaus_domains(body)
    assert again.raw == feed.raw and again.version == feed.version
    capped = adapters.convert_urlhaus_domains(body, max_rules=2)
    assert len(capped.rules) == 2 and capped.summary["selected"] == 2 and capped.summary["truncated"] == 3
    assert adapters.convert_urlhaus_domains(body, max_rules=2).raw == capped.raw


# ---------------------------------------------------------------------------
# 4. builtin registry + seeding (env gate, force, idempotency, name conflict)
# ---------------------------------------------------------------------------
def test_builtin_registry_and_seed_idempotent(db_session):
    specs = adapters.builtin_specs()
    assert len(specs) >= 2
    kinds = {s["kind"] for s in specs}
    assert {"ips", "av", "app"}.issubset(kinds)
    for spec in specs:
        assert spec["url"].startswith("https://")
        assert spec["adapter"] in adapters.ADAPTERS
        assert spec["enabled"] is True and spec["auto_update"] is True
        assert spec["license"] and spec["homepage"].startswith("https://")

    builtin_like = SimpleNamespace(url=adapters.ET_OPEN_URL, kind="all", name="whatever")
    meta = adapters.source_meta(builtin_like)
    assert meta["is_builtin"] is True and meta["builtin_key"] == "et_open_ips"
    assert meta["source_kind"] == "builtin" and meta["target_kind"] == "ips" and meta["adapter"] == "et_open"
    custom_like = SimpleNamespace(url="https://example.com/feed.json", kind="av", name="custom")
    meta2 = adapters.source_meta(custom_like)
    assert meta2["is_builtin"] is False and meta2["builtin_key"] is None
    assert meta2["source_kind"] == "custom" and meta2["adapter"] is None and meta2["target_kind"] == "av"

    db = db_session
    from app.core import settings

    assert settings.ndr_env == "test"
    skipped = upgrade_service.seed_builtin_sources(db)
    assert skipped["skipped"] is True and skipped["seeded"] == 0 and skipped["reason"] == "test_env"
    assert db.scalar(select(func.count()).select_from(UpgradeSource)) == 0

    # name conflict with an existing custom source
    first = specs[0]
    db.add(UpgradeSource(
        name=first["name"], kind="ips", url="https://example.com/other-feed.json",
        enabled=False, auto_update=False, interval_minutes=360, auth_type="none", verify_tls=True,
    ))
    db.commit()
    res = upgrade_service.seed_builtin_sources(db, force=True)
    assert res["skipped"] is False and res["seeded"] == len(specs) and res["existing"] == 0
    rows = db.scalars(select(UpgradeSource).order_by(UpgradeSource.id)).all()
    assert len(rows) == len(specs) + 1
    builtin_rows = [r for r in rows if r.url in {s["url"] for s in specs}]
    assert len(builtin_rows) == len(specs)
    for r in builtin_rows:
        spec = adapters.builtin_spec_by_url(r.url)
        assert spec is not None
        assert r.enabled is True and r.auto_update is True
        assert 60 <= r.interval_minutes <= 10080
        assert r.auth_type == "none" and r.auth_token is None
        assert adapters.source_meta(r)["is_builtin"] is True
        assert adapters.source_meta(r)["builtin_key"] == spec["key"]
        assert r.name != first["name"]
    assert rows[0].name == first["name"]
    assert rows[0].url == "https://example.com/other-feed.json"

    again = upgrade_service.seed_builtin_sources(db, force=True)
    assert again["seeded"] == 0 and again["existing"] == len(specs)
    assert db.scalar(select(func.count()).select_from(UpgradeSource)) == len(specs) + 1


def test_builtin_seed_in_production_env(db_session, monkeypatch):
    monkeypatch.setattr(upgrade_service.settings, "ndr_env", "production")
    res = upgrade_service.seed_builtin_sources(db_session)
    assert res["skipped"] is False and res["seeded"] == len(adapters.builtin_specs()) and res["existing"] == 0
    assert db_session.scalar(select(func.count()).select_from(UpgradeSource)) == len(adapters.builtin_specs())
    again = upgrade_service.seed_builtin_sources(db_session)
    assert again["seeded"] == 0 and again["existing"] == len(adapters.builtin_specs())


# ---------------------------------------------------------------------------
# 5. builtin source API fields, protection, reserved URLs and restore
# ---------------------------------------------------------------------------
def test_builtin_source_api_fields_protection_and_restore(client, admin_headers, analyst_headers, viewer_headers, db_session, monkeypatch):
    _allow_local_resolution(monkeypatch)
    _allow_http(db_session)

    r = client.post(API + "/upgrade-sources/builtin/restore", headers=viewer_headers)
    assert r.status_code == 403
    r = client.post(API + "/upgrade-sources/builtin/restore", headers=analyst_headers)
    assert r.status_code == 403
    r = client.post(API + "/upgrade-sources/builtin/restore", headers=admin_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["seeded"] == 3 and body["existing"] == 0 and body["skipped"] is False
    assert {s["key"] for s in body["sources"]} == {"et_open_ips", "urlhaus_domains_av", "abusech_ja3_app"}
    audit = db_session.scalar(select(AuditLog).where(AuditLog.action == "signatures.source.seed_builtin").order_by(AuditLog.id.desc()).limit(1))
    assert audit is not None and audit.outcome == "success"

    r = client.get(API + "/upgrade-sources", headers=viewer_headers, params={"page_size": 100})
    assert r.status_code == 200
    items = r.json()["items"]
    by_key = {i["builtin_key"]: i for i in items if i.get("is_builtin")}
    assert set(by_key) == {"et_open_ips", "urlhaus_domains_av", "abusech_ja3_app"}
    et = by_key["et_open_ips"]
    assert et["source_kind"] == "builtin" and et["target_kind"] == "ips" and et["adapter"] == "et_open"
    assert et["display_name"] and et["url"] == adapters.ET_OPEN_URL and et["kind"] == "ips"
    assert et["has_auth_token"] is False and "auth_token" not in et
    assert et["enabled"] is True and et["auto_update"] is True and 60 <= et["interval_minutes"] <= 10080
    av = by_key["urlhaus_domains_av"]
    assert av["adapter"] == "urlhaus_domains" and av["target_kind"] == "av" and av["kind"] == "av"
    app = by_key["abusech_ja3_app"]
    assert app["adapter"] == "abusech_ja3" and app["target_kind"] == "app" and app["kind"] == "app"
    assert app["url"] == adapters.ABUSECH_JA3_URL and app["is_builtin"] is True

    st = client.get(API + "/status", headers=viewer_headers).json()
    assert st["source_count"] == 3 and st["builtin_source_count"] == 3 and st["custom_source_count"] == 0
    assert st["auto_upgrade"]["builtin_source_count"] == 3
    status_sources = {s["builtin_key"]: s for s in st["sources"] if s.get("builtin_key")}
    assert set(status_sources) == {"et_open_ips", "urlhaus_domains_av", "abusech_ja3_app"}
    assert status_sources["et_open_ips"]["is_builtin"] is True
    assert st["builtin"]["ips"]["source"] == "builtin" and st["builtin"]["ips"]["active"] is True
    assert st["builtin"]["av"]["source"] == "builtin" and st["builtin"]["av"]["active"] is True

    r = client.delete(API + "/upgrade-sources/" + str(et["id"]), headers=admin_headers)
    assert r.status_code == 409, r.text
    err = r.json()["error"]
    assert err["details"]["reason"] == "builtin_source_immutable" and err["details"]["builtin_key"] == "et_open_ips"
    assert client.get(API + "/upgrade-sources/" + str(et["id"]), headers=viewer_headers).status_code == 200

    for payload, field in [
        ({"url": "https://evil.example/feed.json"}, "url"),
        ({"kind": "av"}, "kind"),
        ({"name": "renamed-builtin"}, "name"),
        ({"auth_token": "secret-token"}, "auth_token"),
        ({"verify_tls": False}, "verify_tls"),
        ({"mirror_url": "https://mirror.example/feed.json"}, "mirror_url"),
    ]:
        r = client.patch(API + "/upgrade-sources/" + str(et["id"]), headers=admin_headers, json=payload)
        assert r.status_code == 409, (payload, r.text)
        err = r.json()["error"]
        assert err["details"]["reason"] == "builtin_source_immutable"
        assert field in (err["details"].get("fields") or [])

    # unchanged immutable fields are tolerated and ignored; mutable fields apply
    r = client.patch(
        API + "/upgrade-sources/" + str(et["id"]), headers=admin_headers,
        json={"kind": "ips", "url": adapters.ET_OPEN_URL, "enabled": False, "auto_update": False, "interval_minutes": 90},
    )
    assert r.status_code == 200, r.text
    updated = r.json()
    assert updated["enabled"] is False and updated["auto_update"] is False and updated["interval_minutes"] == 90
    assert updated["is_builtin"] is True and updated["builtin_key"] == "et_open_ips"

    r = client.patch(API + "/upgrade-sources/" + str(et["id"]), headers=analyst_headers, json={"enabled": True})
    assert r.status_code == 403

    r = client.post(API + "/upgrade-sources/builtin/restore", headers=admin_headers)
    assert r.status_code == 200 and r.json()["seeded"] == 0 and r.json()["existing"] == 3

    # reserved builtin URLs cannot be claimed by custom sources
    r = client.post(API + "/upgrade-sources", headers=admin_headers, json={"name": "custom-reserved", "kind": "ips", "url": adapters.ET_OPEN_URL})
    assert r.status_code == 409, r.text
    assert r.json()["error"]["details"]["reason"] == "builtin_url_reserved"
    assert r.json()["error"]["details"]["field"] == "url"
    r = client.post(API + "/upgrade-sources", headers=admin_headers, json={
        "name": "custom-reserved-mirror", "kind": "av",
        "url": "http://127.0.0.1:9/custom-feed.json", "mirror_url": adapters.URLHAUS_DOMAINS_URL,
    })
    assert r.status_code == 409, r.text
    assert r.json()["error"]["details"]["reason"] == "builtin_url_reserved"
    assert r.json()["error"]["details"]["field"] == "mirror_url"

    r = client.post(API + "/upgrade-sources", headers=admin_headers, json={
        "name": "custom-ok", "kind": "ips", "url": "http://127.0.0.1:9/custom-feed.json", "interval_minutes": 60,
    })
    assert r.status_code == 201, r.text
    cid = r.json()["id"]
    assert r.json()["source_kind"] == "custom" and r.json()["is_builtin"] is False
    assert r.json()["builtin_key"] is None and r.json()["adapter"] is None
    for field in ("url", "mirror_url"):
        r = client.patch(API + "/upgrade-sources/" + str(cid), headers=admin_headers, json={field: adapters.ET_OPEN_URL})
        assert r.status_code == 409, (field, r.text)
        assert r.json()["error"]["details"]["reason"] == "builtin_url_reserved"
    r = client.patch(API + "/upgrade-sources/" + str(cid), headers=admin_headers, json={"interval_minutes": 120})
    assert r.status_code == 200 and r.json()["interval_minutes"] == 120


# ---------------------------------------------------------------------------
# 6. local adapter source: probe succeeds, upgrade activates, idempotent, update
# ---------------------------------------------------------------------------
def test_local_adapter_probe_and_upgrade_flow(client, admin_headers, viewer_headers, db_session, monkeypatch):
    _allow_local_resolution(monkeypatch)
    _allow_http(db_session)
    routes = {"/feed": (200, b"v1", {})}
    httpd, base = _start_server(routes)
    try:
        def _resolve(source):
            url = getattr(source, "url", "") or ""
            if url == base + "/feed":
                return _FakeAdapter("ips")
            return None

        monkeypatch.setattr(adapters, "resolve_adapter", _resolve)

        r = client.post(API + "/upgrade-sources", headers=admin_headers, json={
            "name": "local-feed", "kind": "ips", "url": base + "/feed", "interval_minutes": 60,
        })
        assert r.status_code == 201, r.text
        src = r.json()
        sid = src["id"]
        assert src["is_builtin"] is False and src["source_kind"] == "custom" and src["adapter"] is None

        expected = _fake_feed("v1", "ips")
        r = client.post(API + "/upgrade-sources/" + str(sid) + "/test", headers=admin_headers)
        assert r.status_code == 200, r.text
        probe = r.json()
        assert probe["ok"] is True and probe["status"] == "ok" and probe["http_status"] == 200
        assert probe["adapter"] == "fake_test" and probe["is_builtin"] is False
        assert probe["rules_count"] == 1 and probe["version"] == expected.version
        assert probe["sha256"] == hashlib.sha256(expected.raw).hexdigest()
        assert probe["sample"]["id"] == "999001" and probe["sample"]["protocol"] == "http"
        assert probe["summary"]["rules_count"] == 1
        assert "升级源探测成功" in probe["message"] and "1 条 ips 规则" in probe["message"]
        got = client.get(API + "/upgrade-sources/" + str(sid), headers=viewer_headers).json()
        assert got["last_status"] == "ok" and got["last_checked_at"] and got["last_error"] is None
        audit = db_session.scalar(select(AuditLog).where(AuditLog.action == "signatures.source.test").order_by(AuditLog.id.desc()).limit(1))
        assert audit is not None and audit.outcome == "success"

        r = client.post(API + "/upgrade/run", headers=admin_headers, json={"kind": "ips", "source_id": sid})
        assert r.status_code == 202, r.text
        hist = _wait_history(client, viewer_headers, r.json()["history_id"])
        assert hist["status"] == "success", hist
        assert hist["to_version"] == expected.version and hist["from_version"] == "1.0.0-builtin"
        assert hist["checksum"] == hashlib.sha256(expected.raw).hexdigest()
        assert hist["package_id"] is not None and hist["triggered_by"] == "t_admin"
        steps = hist["detail"]["steps"]
        assert any(s.get("step") == "convert" and s.get("adapter") == "fake_test" and s.get("version") == expected.version and s.get("rules_count") == 1 for s in steps)
        assert any(s.get("step") == "activate" for s in steps)
        audit = db_session.scalar(select(AuditLog).where(AuditLog.action == "signatures.upgrade.run").order_by(AuditLog.id.desc()).limit(1))
        assert audit is not None

        st = client.get(API + "/status", headers=viewer_headers).json()
        assert st["ids"]["version"] == expected.version
        active = [p for p in st["active_packages"] if p["kind"] == "ips"]
        assert len(active) == 1 and active[0]["version"] == expected.version and active[0]["source"] == "upgrade"

        def _rule(sid_str):
            rr = client.get("/api/v1/detection/ids-rules", headers=viewer_headers, params={"q": sid_str, "page_size": 50})
            return next((x for x in rr.json()["items"] if x["sid"] == sid_str), None)

        rule = _rule("999001")
        assert rule is not None and rule["enabled"] is True and rule["pattern"] == "LOCAL-FEED-MARKER-v1" and rule["is_builtin"] is True
        old = _rule("100002")
        assert old is not None and old["enabled"] is False

        # second run against the same deterministic feed is a successful no-op
        r = client.post(API + "/upgrade/run", headers=admin_headers, json={"kind": "ips", "source_id": sid})
        assert r.status_code == 202
        hist2 = _wait_history(client, viewer_headers, r.json()["history_id"])
        assert hist2["status"] == "success" and hist2["message"] == "特征库已是最新版本"
        assert hist2["detail"]["applied"] == []
        assert any(s.get("step") == "skip" and s.get("reason") == "already_current" for s in hist2["detail"]["steps"])
        st2 = client.get(API + "/status", headers=viewer_headers).json()
        assert [p for p in st2["active_packages"] if p["kind"] == "ips"][0]["version"] == expected.version

        # feed changes -> new package version, old builtin rule disabled, new rule enabled
        routes["/feed"] = (200, b"v2", {})
        expected2 = _fake_feed("v2", "ips")
        r = client.post(API + "/upgrade/run", headers=admin_headers, json={"kind": "ips", "source_id": sid})
        assert r.status_code == 202
        hist3 = _wait_history(client, viewer_headers, r.json()["history_id"])
        assert hist3["status"] == "success", hist3
        assert hist3["to_version"] == expected2.version and hist3["from_version"] == expected.version
        assert _rule("999002") is not None and _rule("999002")["enabled"] is True
        assert _rule("999001") is not None and _rule("999001")["enabled"] is False
    finally:
        httpd.shutdown()
        httpd.server_close()


# ---------------------------------------------------------------------------
# 7. adapter probe failures: conversion, HTTP 404, redirect, size limit, run failure
# ---------------------------------------------------------------------------
def test_adapter_probe_failures_redirect_size_and_upgrade_failure(client, admin_headers, viewer_headers, db_session, monkeypatch):
    _allow_local_resolution(monkeypatch)
    _allow_http(db_session)
    routes = {
        "/broken": (200, b"BROKEN", {}),
        "/missing": (404, b"denied", {}),
        "/redirect": (302, b"", {"Location": "/ok"}),
        "/ok": (200, b"v1", {}),
        "/big": (200, b"x" * 2000, {}),
    }
    httpd, base = _start_server(routes)
    try:
        fake_ips = _FakeAdapter("ips")

        def _resolve(source):
            url = getattr(source, "url", "") or ""
            return fake_ips if url.startswith(base) else None

        monkeypatch.setattr(adapters, "resolve_adapter", _resolve)

        def _create(name, url, mir=None):
            payload = {"name": name, "kind": "ips", "url": url, "interval_minutes": 60}
            if mir:
                payload["mirror_url"] = mir
            r = client.post(API + "/upgrade-sources", headers=admin_headers, json=payload)
            assert r.status_code == 201, r.text
            return r.json()

        src_broken = _create("broken-src", base + "/broken")
        r = client.post(API + "/upgrade-sources/" + str(src_broken["id"]) + "/test", headers=admin_headers)
        assert r.status_code == 200
        p = r.json()
        assert p["ok"] is False and p["status"] == "failed" and p["http_status"] == 200
        assert "转换失败" in p["message"] and "合成转换失败" in p["message"]
        got = client.get(API + "/upgrade-sources/" + str(src_broken["id"]), headers=viewer_headers).json()
        assert got["last_status"] == "failed" and "合成转换失败" in (got["last_error"] or "")

        src_missing = _create("missing-src", base + "/missing")
        r = client.post(API + "/upgrade-sources/" + str(src_missing["id"]) + "/test", headers=admin_headers)
        p = r.json()
        assert p["ok"] is False and p["http_status"] == 404 and "HTTP 404" in p["message"]

        src_redirect = _create("redirect-src", base + "/redirect")
        r = client.post(API + "/upgrade-sources/" + str(src_redirect["id"]) + "/test", headers=admin_headers)
        p = r.json()
        assert p["ok"] is False and p["http_status"] == 302 and "HTTP 302" in p["message"]

        src_mirror = _create("mirror-src", base + "/missing", base + "/ok")
        r = client.post(API + "/upgrade-sources/" + str(src_mirror["id"]) + "/test", headers=admin_headers)
        p = r.json()
        assert p["ok"] is True and p["http_status"] == 200 and p["rules_count"] == 1

        before = client.get(API + "/status", headers=viewer_headers).json()
        assert before["ids"]["version"] == "1.0.0-builtin"
        r = client.post(API + "/upgrade/run", headers=admin_headers, json={"kind": "ips", "source_id": src_broken["id"]})
        assert r.status_code == 202
        hist = _wait_history(client, viewer_headers, r.json()["history_id"])
        assert hist["status"] == "failed", hist
        assert "合成转换失败" in hist["message"]
        assert hist["package_id"] is None and hist["detail"]["errors"]
        after = client.get(API + "/status", headers=viewer_headers).json()
        assert after["ids"]["version"] == before["ids"]["version"]
        ip_pkgs = [x for x in after["active_packages"] if x["kind"] == "ips"]
        assert len(ip_pkgs) == 1 and ip_pkgs[0]["version"] == before["ids"]["version"]
        src_after = client.get(API + "/upgrade-sources/" + str(src_broken["id"]), headers=viewer_headers).json()
        assert src_after["last_status"] == "failed" and "合成转换失败" in (src_after["last_error"] or "")

        # response size cap
        src_big = _create("big-src", base + "/big")
        monkeypatch.setattr(upgrade_service, "_package_max_bytes", lambda db: 100)
        r = client.post(API + "/upgrade-sources/" + str(src_big["id"]) + "/test", headers=admin_headers)
        p = r.json()
        assert p["ok"] is False and "超过大小限制" in p["message"]
    finally:
        httpd.shutdown()
        httpd.server_close()


# ---------------------------------------------------------------------------
# 8. kind filtering and cross-kind rollback when one adapter source fails
# ---------------------------------------------------------------------------
def test_upgrade_kind_filtering_and_rollback_on_partial_failure(client, admin_headers, viewer_headers, db_session, monkeypatch):
    _allow_local_resolution(monkeypatch)
    _allow_http(db_session)
    routes = {"/feedips": (200, b"v1", {}), "/feedav": (200, b"av1", {}), "/bad": (200, b"BROKEN", {})}
    httpd, base = _start_server(routes)
    try:
        def _resolve(source):
            url = getattr(source, "url", "") or ""
            if url == base + "/feedav":
                return _FakeAdapter("av")
            if url in (base + "/feedips", base + "/bad"):
                return _FakeAdapter("ips")
            return None

        monkeypatch.setattr(adapters, "resolve_adapter", _resolve)

        def _create(name, kind, route):
            r = client.post(API + "/upgrade-sources", headers=admin_headers, json={
                "name": name, "kind": kind, "url": base + route, "interval_minutes": 60,
            })
            assert r.status_code == 201, r.text
            return r.json()

        src_ips = _create("kind-ips", "ips", "/feedips")
        src_av = _create("kind-av", "av", "/feedav")
        src_bad = _create("kind-bad", "ips", "/bad")

        ips_v1 = _fake_feed("v1", "ips")
        r = client.post(API + "/upgrade/run", headers=admin_headers, json={"kind": "ips"})
        assert r.status_code == 202
        h1 = _wait_history(client, viewer_headers, r.json()["history_id"])
        assert h1["status"] == "failed"  # bad source also enabled and kind ips, so the batch fails
        assert "合成转换失败" in h1["message"]
        st = client.get(API + "/status", headers=viewer_headers).json()
        assert st["ids"]["version"] == "1.0.0-builtin" and st["av"]["version"] == "1.0.0-builtin"
        # disable bad source -> ips only succeeds, AV untouched
        r = client.patch(API + "/upgrade-sources/" + str(src_bad["id"]), headers=admin_headers, json={"enabled": False})
        assert r.status_code == 200 and r.json()["enabled"] is False
        r = client.post(API + "/upgrade/run", headers=admin_headers, json={"kind": "ips"})
        assert r.status_code == 202
        h2 = _wait_history(client, viewer_headers, r.json()["history_id"])
        assert h2["status"] == "success", h2
        assert h2["to_version"] == ips_v1.version
        assert {s["source_id"] for s in h2["detail"]["sources"]} == {src_ips["id"]}
        st = client.get(API + "/status", headers=viewer_headers).json()
        assert st["ids"]["version"] == ips_v1.version and st["av"]["version"] == "1.0.0-builtin"

        av_v1 = _fake_feed("av1", "av")
        r = client.post(API + "/upgrade/run", headers=admin_headers, json={"kind": "av"})
        assert r.status_code == 202
        h3 = _wait_history(client, viewer_headers, r.json()["history_id"])
        assert h3["status"] == "success", h3
        assert h3["to_version"] == av_v1.version
        assert {s["source_id"] for s in h3["detail"]["sources"]} == {src_av["id"]}
        st = client.get(API + "/status", headers=viewer_headers).json()
        assert st["av"]["version"] == av_v1.version and st["ids"]["version"] == ips_v1.version
        av_items = client.get("/api/v1/detection/av-signatures", headers=viewer_headers, params={"q": "LOCAL-AV-MARKER", "page_size": 50}).json()["items"]
        assert any(x["pattern"] == "LOCAL-AV-MARKER-av1" and x["is_builtin"] is True for x in av_items)

        # all kind: AV applies av2, then bad ips source fails -> AV must roll back to av1
        routes["/feedav"] = (200, b"av2", {})
        av_v2 = _fake_feed("av2", "av")
        r = client.patch(API + "/upgrade-sources/" + str(src_bad["id"]), headers=admin_headers, json={"enabled": True})
        assert r.status_code == 200 and r.json()["enabled"] is True
        r = client.post(API + "/upgrade/run", headers=admin_headers, json={"kind": "all"})
        assert r.status_code == 202
        h4 = _wait_history(client, viewer_headers, r.json()["history_id"])
        assert h4["status"] == "failed", h4
        assert "合成转换失败" in h4["message"]
        rb = h4["detail"].get("rolled_back") or []
        assert any(x.get("kind") == "av" and x.get("status") == "restored" and x.get("restored_version") == av_v1.version for x in rb)
        st = client.get(API + "/status", headers=viewer_headers).json()
        assert st["av"]["version"] == av_v1.version and st["ids"]["version"] == ips_v1.version
        av_active = [x for x in st["active_packages"] if x["kind"] == "av"]
        assert len(av_active) == 1 and av_active[0]["version"] == av_v1.version
        # the newer av2 package is not active
        pkgs = client.get(API + "/packages", headers=viewer_headers, params={"kind": "av", "page_size": 100}).json()["items"]
        assert not any(p["version"] == av_v2.version and p["status"] == "active" for p in pkgs)
        assert any(p["version"] == av_v1.version and p["status"] == "active" for p in pkgs)
    finally:
        httpd.shutdown()
        httpd.server_close()


# ---------------------------------------------------------------------------
# 12. app kind: abuse.ch JA3 adapter source upgrade activates and rolls back
# ---------------------------------------------------------------------------
def test_app_adapter_upgrade_and_rollback(client, admin_headers, viewer_headers, db_session, monkeypatch):
    _allow_local_resolution(monkeypatch)
    _allow_http(db_session)
    md5 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    body = (
        "# synthetic local CSV fixture for abuse.ch JA3 conversion\n"
        + md5 + ",2021-01-01 00:00:00,2021-02-01 00:00:00,Tofsee\n"
    ).encode("utf-8")
    routes = {"/ja3.csv": (200, body, {"Content-Type": "text/csv; charset=utf-8"})}
    httpd, base = _start_server(routes)
    try:
        def _resolve(source):
            if getattr(source, "url", "") == base + "/ja3.csv":
                return adapters.ADAPTERS["abusech_ja3"]
            return None

        monkeypatch.setattr(adapters, "resolve_adapter", _resolve)
        r = client.post(API + "/upgrade-sources", headers=admin_headers, json={
            "name": "local-app-ja3", "kind": "app", "url": base + "/ja3.csv", "interval_minutes": 60,
        })
        assert r.status_code == 201, r.text
        src = r.json()
        sid = src["id"]
        assert src["kind"] == "app" and src["target_kind"] == "app" and src["adapter"] is None

        expected = adapters.convert_abusech_ja3(body)
        assert expected.kind == "app" and len(expected.rules) == 94
        probe_resp = client.post(API + "/upgrade-sources/" + str(sid) + "/test", headers=admin_headers)
        assert probe_resp.status_code == 200, probe_resp.text
        probe = probe_resp.json()
        assert probe["ok"] is True and probe["http_status"] == 200
        assert probe["adapter"] == "abusech_ja3" and probe["rules_count"] == 94
        assert probe["version"] == expected.version and probe["rules_count"] == len(expected.rules)
        assert probe["sha256"] == hashlib.sha256(expected.raw).hexdigest()
        assert probe["summary"]["selected_ja3"] == 1 and probe["summary"]["builtin_rules"] == 93

        r = client.post(API + "/upgrade/run", headers=admin_headers, json={"kind": "app", "source_id": sid})
        assert r.status_code == 202, r.text
        hist = _wait_history(client, viewer_headers, r.json()["history_id"])
        assert hist["status"] == "success", hist
        assert hist["kind"] == "app"
        assert hist["from_version"] == "1.0.0-builtin" and hist["to_version"] == expected.version
        assert hist["checksum"] == hashlib.sha256(expected.raw).hexdigest()
        steps = hist["detail"]["steps"]
        assert any(s.get("step") == "convert" and s.get("adapter") == "abusech_ja3" and s.get("rules_count") == 94 for s in steps)
        assert any(s.get("step") == "activate" for s in steps)

        st = client.get(API + "/status", headers=viewer_headers).json()
        assert st["app"]["version"] == expected.version and st["app"]["rule_count"] == 94
        active = [p for p in st["active_packages"] if p["kind"] == "app"]
        assert len(active) == 1 and active[0]["version"] == expected.version and active[0]["source"] == "upgrade"
        got = client.get("/api/v1/detection/app-signatures", headers=viewer_headers, params={"q": "ja3-" + md5}).json()
        assert got["total"] == 1
        rule = got["items"][0]
        assert rule["app_id"] == "ja3-" + md5 and rule["enabled"] is True and rule["is_builtin"] is True
        assert rule["source"] == "upgrade" and rule["severity"] == "high" and rule["protocol"] == "tls"
        assert rule["match"]["tls_ja3"] == [md5] and "abuse.ch" in rule["description"]
        builtin_generic = client.get("/api/v1/detection/app-signatures", headers=viewer_headers, params={"q": "app-0001"}).json()["items"]
        assert any(it["app_id"] == "app-0001" and it["enabled"] is True for it in builtin_generic)
        # the adapter package embeds the complete builtin baseline, so existing rules stay enabled but become upgrade-managed
        older = client.get("/api/v1/detection/app-signatures", headers=viewer_headers, params={"q": "app-0093"}).json()["items"]
        assert any(it["app_id"] == "app-0093" and it["enabled"] is True and it["source"] == "upgrade" for it in older)

        # idempotent second run: same feed is already_current and activation remains stable
        r2 = client.post(API + "/upgrade/run", headers=admin_headers, json={"kind": "app", "source_id": sid})
        assert r2.status_code == 202, r2.text
        hist2 = _wait_history(client, viewer_headers, r2.json()["history_id"])
        assert hist2["status"] == "success" and hist2["detail"]["applied"] == []
        assert any(s.get("step") == "skip" and s.get("reason") == "already_current" for s in hist2["detail"]["steps"])

        # rollback restores the builtin app baseline; downloaded JA3 rule is retained but disabled
        rollback = client.post(API + "/packages/" + str(hist["package_id"]) + "/rollback", headers=admin_headers)
        assert rollback.status_code == 200, rollback.text
        rb = rollback.json()
        assert rb["app_version"] == "1.0.0-builtin"
        st2 = client.get(API + "/status", headers=viewer_headers).json()
        assert st2["app"]["version"] == "1.0.0-builtin" and st2["app"]["rule_count"] == 93
        after = client.get("/api/v1/detection/app-signatures", headers=viewer_headers, params={"q": "ja3-" + md5}).json()["items"]
        assert len(after) == 1 and after[0]["enabled"] is False
        restored = client.get("/api/v1/detection/app-signatures", headers=viewer_headers, params={"q": "app-0001"}).json()["items"]
        assert any(it["app_id"] == "app-0001" and it["enabled"] is True for it in restored)
    finally:
        httpd.shutdown()
        httpd.server_close()
