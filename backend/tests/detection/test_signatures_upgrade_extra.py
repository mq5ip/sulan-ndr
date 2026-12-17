"""T36: builtin library bootstrap/restore, status extensions and online upgrade robustness."""
from __future__ import annotations

import hashlib
import http.server
import json
import threading
import time
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from sqlalchemy import select

from app.core import update_settings, utcnow
from app.domains.detection import service as detection_service
from app.domains.signatures import upgrade_service
from app.domains.signatures.package_service import active_package, builtin_status, ensure_builtin_packages
from app.domains.signatures.validation import PACKAGE_FORMAT
from app.models.alert import Alert
from app.models.auth import AuditLog
from app.models.signature import AvSignature, IdsRule, SignaturePackage, UpgradeHistory, UpgradeSource

API = "/api/v1/signatures"


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
def _canon(rules):
    blob = json.dumps(rules, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def _package(kind, version, rules, *, checksum=None):
    doc = {
        "format": PACKAGE_FORMAT,
        "format_version": 1,
        "kind": kind,
        "version": version,
        "description": "sulan ndr test package " + version,
        "created_at": "2026-01-01T00:00:00Z",
        "rules": rules,
        "checksum_sha256": checksum if checksum is not None else _canon(rules),
    }
    return json.dumps(doc, ensure_ascii=False).encode("utf-8")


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


def _app_rule(app_id, name="Test app rule", host="app-rule.example", **extra):
    rule = {
        "app_id": app_id,
        "name": name,
        "description": "test app rule",
        "category": "test_app",
        "protocol": "http",
        "severity": "high",
        "enabled": True,
        "confidence": 90,
        "tags": ["test"],
        "match": {"protocols": ["http"], "http_hosts": [host]},
    }
    rule.update(extra)
    return rule


def _allow_http(db):
    update_settings(db, [{"key": "upgrade.allow_http", "value": True}])
    db.commit()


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
        self.wfile.write(body)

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
        time.sleep(0.1)
    raise AssertionError("upgrade history did not finish: " + json.dumps(last, ensure_ascii=False))


def _create_source(client, headers, url, name, **extra):
    payload = {"name": name, "kind": "ips", "url": url, "interval_minutes": 60}
    payload.update(extra)
    r = client.post(API + "/upgrade-sources", headers=headers, json=payload)
    assert r.status_code == 201, r.text
    return r.json()


def _run_upgrade(client, headers, **payload):
    r = client.post(API + "/upgrade/run", headers=headers, json=payload)
    assert r.status_code == 202, r.text
    return _wait_history(client, headers, r.json()["history_id"])


def _ids_count(client, headers, **params):
    params.setdefault("page_size", "1")
    r = client.get("/api/v1/detection/ids-rules", headers=headers, params=params)
    assert r.status_code == 200, r.text
    return r.json()["total"]


def _ip_rule(sid):
    r = client.get("/api/v1/detection/ids-rules", params={"q": str(sid), "page_size": 200}, headers=headers_holder["viewer"])
    return next((x for x in r.json()["items"] if str(x["sid"]) == str(sid)), None)


headers_holder = {}


# ---------------------------------------------------------------------------
# 1. fresh DB bootstrap + status compatibility/extensions
# ---------------------------------------------------------------------------
def test_fresh_db_builtin_bootstrap_and_status_extensions(client, viewer_headers, admin_headers, db_session):
    headers_holder["viewer"] = viewer_headers
    r = client.get(API + "/status", headers=viewer_headers)
    assert r.status_code == 200, r.text
    body = r.json()

    # legacy fields remain intact
    assert body["ids"]["version"] == "1.0.0-builtin"
    assert body["ids"]["rule_count"] == 105
    assert body["av"]["version"] == "1.0.0-builtin"
    assert body["av"]["rule_count"] == 53
    assert body["app"]["version"] == "1.0.0-builtin"
    assert body["app"]["rule_count"] == 93
    assert {p["kind"] for p in body["active_packages"]} == {"ips", "av", "app"}
    for p in body["active_packages"]:
        assert p["status"] == "active"
        assert p["source"] == "builtin"
        assert "file_path" not in p
    assert body["sources"] == []

    # extended builtin descriptions
    b_ips = body["builtin"]["ips"]
    b_av = body["builtin"]["av"]
    b_app = body["builtin"]["app"]
    assert b_ips["kind"] == "ips"
    assert b_ips["source"] == "builtin"
    assert b_ips["version"] == "1.0.0-builtin"
    assert b_ips["rule_count"] == 105
    assert len(b_ips["checksum_sha256"]) == 64
    assert b_ips["checksum"] == b_ips["checksum_sha256"]
    assert b_ips["active"] is True
    assert b_ips["status"] == "active"
    assert b_ips["available"] is True
    assert b_ips["installed"] is True
    assert b_ips["package_id"] == body["ids"]["package_id"]
    assert b_ips["active_version"] == "1.0.0-builtin"
    assert b_ips["active_source"] == "builtin"
    assert b_av["kind"] == "av"
    assert b_av["rule_count"] == 53
    assert b_av["active"] is True
    assert b_av["status"] == "active"
    assert b_av["package_id"] == body["av"]["package_id"]
    assert b_av["checksum_sha256"] != b_ips["checksum_sha256"]
    assert b_app["kind"] == "app" and b_app["source"] == "builtin"
    assert b_app["version"] == "1.0.0-builtin" and b_app["rule_count"] == 93
    assert len(b_app["checksum_sha256"]) == 64
    assert b_app["active"] is True and b_app["status"] == "active"
    assert b_app["available"] is True and b_app["installed"] is True
    assert b_app["package_id"] == body["app"]["package_id"]
    assert b_app["active_version"] == "1.0.0-builtin" and b_app["active_source"] == "builtin"
    assert b_app["checksum_sha256"] not in {b_ips["checksum_sha256"], b_av["checksum_sha256"]}

    # auto upgrade scheduling fields
    assert body["auto_enabled"] is True
    assert body["interval_minutes"] == 360
    assert body["next_check"] is None
    assert body["next_check_source_id"] is None
    assert body["last_check"] is None
    assert body["running_upgrade"] is None
    assert body["source_count"] == 0
    assert body["enabled_source_count"] == 0
    assert body["auto_source_count"] == 0
    assert body["auto_upgrade"]["auto_enabled"] is True
    assert body["auto_upgrade"]["next_check"] is None
    assert body["auto_upgrade"]["sources"] == []

    # templates never ship a default URL
    templates = body["source_templates"]
    assert templates and len(templates) >= 1
    for tpl in templates:
        assert tpl["url"] is None
        assert tpl["mirror_url"] is None
        assert tpl["requires_url"] is True
        assert tpl["default_enabled"] is False

    # builtin rules were materialised and are actually usable by detection
    assert _ids_count(client, viewer_headers, is_builtin="true") == 105
    assert _ids_count(client, viewer_headers, is_builtin="true", protocol="dns") >= 1
    av_total = client.get("/api/v1/detection/av-signatures", headers=viewer_headers, params={"is_builtin": "true", "page_size": 1}).json()["total"]
    assert av_total == 53
    app_total = client.get("/api/v1/detection/app-signatures", headers=viewer_headers, params={"is_builtin": "true", "page_size": 1}).json()["total"]
    assert app_total == 93

    flow = SimpleNamespace(
        id=None,
        flow_key="t36-fresh-flow",
        src_ip="10.0.0.5",
        src_port=40000,
        dst_ip="10.0.0.9",
        dst_port=80,
        protocol="TCP",
        app_protocol="HTTP",
        direction="inbound",
        pcap_file_id=None,
        probe_id=None,
        src_asset_id=None,
        dst_asset_id=None,
        alert_count=0,
        risk_score=0,
        http={
            "request": {
                "method": "GET",
                "uri": "/search?q=1' OR '1'='1",
                "host": "example.com",
                "headers": {"User-Agent": "Mozilla/5.0"},
                "body": "",
            },
            "response": {"status_code": 200, "body": ""},
        },
        meta={},
    )
    matches, created, _updated = detection_service.run_ids(db_session, flow=flow)
    db_session.commit()
    assert created >= 1, "builtin IPS library must produce alerts on a fresh DB"
    alerts = db_session.scalars(select(Alert).where(Alert.source == "ids")).all()
    assert any(str(a.rule_sid or "").startswith("1000") for a in alerts)

    # summary endpoint (no sources -> never pretends success)
    s = client.get(API + "/upgrade/summary", headers=viewer_headers)
    assert s.status_code == 200, s.text
    summary = s.json()
    assert summary["ok"] is False
    assert summary["status"] == "no_sources"
    assert summary["can_upgrade"] is False
    assert summary["reason"] == "no_upgrade_source"
    assert "升级源" in summary["message"]
    assert summary["builtin"]["ips"]["active"] is True


def test_ensure_builtin_recreates_when_active_lost(client, viewer_headers, db_session):
    pkg = active_package(db_session, "ips")
    assert pkg is not None
    original_id = pkg.id
    pkg.status = "rolled_back"
    db_session.commit()
    meta = builtin_status(db_session, "ips")
    assert meta["active"] is False
    assert meta["status"] == "missing"
    ensure_builtin_packages(db_session)
    db_session.expire_all()
    again = active_package(db_session, "ips")
    assert again is not None
    assert again.id == original_id
    assert again.version == "1.0.0-builtin"
    meta2 = builtin_status(db_session, "ips")
    assert meta2["active"] is True
    assert meta2["status"] == "active"
    r = client.get(API + "/status", headers=viewer_headers)
    assert r.json()["ids"]["version"] == "1.0.0-builtin"
    assert r.json()["ids"]["rule_count"] == 105


# ---------------------------------------------------------------------------
# 2. no-source behaviour + strict probe
# ---------------------------------------------------------------------------
def test_no_source_check_and_run_are_explicit(client, admin_headers, analyst_headers, viewer_headers, db_session):
    r = client.post(API + "/upgrade/check", headers=admin_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["ok"] is False
    assert body["status"] == "no_sources"
    assert body["reason"] == "no_upgrade_source"
    assert body["source_count"] == 0
    assert body["sources"] == []
    assert "升级源" in body["message"]
    audit = db_session.scalars(
        select(AuditLog).where(AuditLog.action == "signatures.upgrade.check").order_by(AuditLog.id.desc())
    ).all()
    assert audit and audit[0].outcome == "failure"

    r = client.post(API + "/upgrade/run", headers=admin_headers, json={"kind": "all"})
    assert r.status_code == 422, r.text
    err = r.json()["error"]
    assert err["details"][0]["reason"] == "no_upgrade_source"
    assert "升级源" in err["message"]

    # nothing was queued
    rows = db_session.scalars(select(UpgradeHistory)).all()
    assert rows == []
    # permission: analysts/viewers cannot trigger check/run
    assert client.post(API + "/upgrade/check", headers=analyst_headers).status_code == 403
    assert client.post(API + "/upgrade/check", headers=viewer_headers).status_code == 403
    assert client.post(API + "/upgrade/run", headers=analyst_headers, json={"kind": "all"}).status_code == 403


def test_probe_source_requires_valid_feed_json(client, admin_headers, viewer_headers, db_session):
    _allow_http(db_session)
    valid_pkg = _package("ips", "3.0.1-probe", [_ips_rule(190301, pattern="probe-only-marker")])
    manifest = json.dumps({"packages": [{"kind": "ips", "version": "3.0.1-probe", "url": "/validpkg", "sha256": hashlib.sha256(valid_pkg).hexdigest()}]}).encode("utf-8")
    httpd, base = _start_server({
        "/html": (200, b"<html>hello</html>", {"Content-Type": "text/html"}),
        "/badjson": (200, b"not json at all", {}),
        "/emptyjson": (200, b"{}", {}),
        "/validpkg": (200, valid_pkg, {}),
        "/manifest": (200, manifest, {}),
    })
    try:
        src = _create_source(client, admin_headers, base + "/html", "t36-probe-src", interval_minutes=120)
        sid = src["id"]
        assert src["last_status"] is None
        assert "auth_token" not in src

        r = client.post(API + "/upgrade-sources/" + str(sid) + "/test", headers=admin_headers)
        assert r.status_code == 200, r.text
        res = r.json()
        assert res["ok"] is False and res["status"] == "failed"
        assert res["http_status"] == 200
        assert "JSON" in res["message"] or "特征包" in res["message"] or "升级清单" in res["message"]

        r = client.post(API + "/upgrade-sources/" + str(sid) + "/test", headers=viewer_headers)
        assert r.status_code == 403

        def patch_and_test(url):
            p = client.patch(API + "/upgrade-sources/" + str(sid), headers=admin_headers, json={"url": base + url})
            assert p.status_code == 200, p.text
            t = client.post(API + "/upgrade-sources/" + str(sid) + "/test", headers=admin_headers)
            assert t.status_code == 200, t.text
            return t.json()

        res = patch_and_test("/badjson")
        assert res["ok"] is False and "JSON" in res["message"]
        res = patch_and_test("/emptyjson")
        assert res["ok"] is False and ("特征包" in res["message"] or "升级清单" in res["message"])
        res = patch_and_test("/validpkg")
        assert res["ok"] is True and res["status"] == "ok"
        assert res["http_status"] == 200
        assert "特征包" in res["message"]
        res = patch_and_test("/manifest")
        assert res["ok"] is True and "升级清单" in res["message"]

        # status now exposes the source + scheduling info, keeping old fields
        st = client.get(API + "/status", headers=viewer_headers).json()
        assert st["source_count"] == 1
        assert st["enabled_source_count"] == 1
        assert st["auto_source_count"] == 1
        assert st["next_check"] is not None
        assert st["next_check_source_id"] == sid
        item = st["sources"][0]
        for key in ("id", "name", "kind", "enabled", "auto_update", "interval_minutes", "last_status", "last_checked_at"):
            assert key in item
        assert item["id"] == sid
        assert item["last_status"] == "ok"
        assert item["last_error"] is None
        assert item["next_check"] == st["next_check"]
        assert st["last_source_check"]["source_id"] == sid
        assert st["last_source_check"]["last_status"] == "ok"
        assert st["auto_upgrade"]["next_check"] == st["next_check"]
        assert st["auto_upgrade"]["source_count"] == 1

        # one-click check (all sources)
        chk = client.post(API + "/upgrade/check", headers=admin_headers)
        assert chk.status_code == 200, chk.text
        cb = chk.json()
        assert cb["ok"] is True and cb["status"] == "ok"
        assert cb["source_count"] == 1
        assert cb["sources"][0]["source_id"] == sid
        assert cb["sources"][0]["ok"] is True
        # one-click check (explicit body source_id)
        chk2 = client.post(API + "/upgrade/check", headers=admin_headers, json={"source_id": sid})
        assert chk2.status_code == 200 and chk2.json()["ok"] is True
        missing = client.post(API + "/upgrade/check", headers=admin_headers, json={"source_id": 999999})
        assert missing.status_code == 404
        audit = db_session.scalars(
            select(AuditLog).where(AuditLog.action == "signatures.upgrade.check", AuditLog.outcome == "success")
        ).all()
        assert audit
    finally:
        httpd.shutdown()
        httpd.server_close()


# ---------------------------------------------------------------------------
 # 3. kind=all upgrade (manifest with three packages), default interval from setting
# ---------------------------------------------------------------------------
def test_upgrade_kind_all_three_packages_and_default_interval(client, admin_headers, viewer_headers, db_session):
    _allow_http(db_session)
    update_settings(db_session, [{"key": "upgrade.interval_minutes", "value": 120}])
    db_session.commit()
    ips_pkg = _package("ips", "2.0.0-all", [
        _ips_rule(100001, pattern="all-ips-marker"),
        _ips_rule(190800, pattern="union select"),
    ])
    av_pkg = _package("av", "2.0.0-all", [_av_rule(290800, pattern="ALL-AV-MARKER")])
    app_pkg = _package("app", "2.0.0-all", [
        _app_rule("app-upgrade-all-290800", name="All upgrade app", host="all-app.example"),
    ])
    manifest = json.dumps({
        "format": "sulan-upgrade-manifest",
        "packages": [
            {"kind": "ips", "version": "2.0.0-all", "url": "/ips.json", "sha256": hashlib.sha256(ips_pkg).hexdigest()},
            {"kind": "av", "version": "2.0.0-all", "url": "/av.json", "sha256": hashlib.sha256(av_pkg).hexdigest()},
            {"kind": "app", "version": "2.0.0-all", "url": "/app.json", "sha256": hashlib.sha256(app_pkg).hexdigest()},
        ],
    }).encode("utf-8")
    httpd, base = _start_server({
        "/feed.json": (200, manifest, {}),
        "/ips.json": (200, ips_pkg, {}),
        "/av.json": (200, av_pkg, {}),
        "/app.json": (200, app_pkg, {}),
    })
    try:
        created_resp = client.post(API + "/upgrade-sources", headers=admin_headers, json={"name": "t36-all-src", "kind": "all", "url": base + "/feed.json"})
        assert created_resp.status_code == 201, created_resp.text
        src = created_resp.json()
        assert src["interval_minutes"] == 120  # inherited from upgrade.interval_minutes
        hist = _run_upgrade(client, admin_headers, kind="all")
        assert hist["status"] == "success", hist
        assert hist["kind"] == "all"
        assert hist["to_version"] == "2.0.0-all"
        assert hist["package_id"] is not None
        assert len(hist["detail"]["applied"]) == 3
        assert {a["kind"] for a in hist["detail"]["applied"]} == {"ips", "av", "app"}
        assert [s["step"] for s in hist["detail"]["steps"]].count("activate") == 3
        assert hist["finished_at"] is not None

        st = client.get(API + "/status", headers=viewer_headers).json()
        assert st["ids"]["version"] == "2.0.0-all"
        assert st["av"]["version"] == "2.0.0-all"
        assert st["app"]["version"] == "2.0.0-all"
        assert st["ids"]["rule_count"] == 2
        assert st["av"]["rule_count"] == 1
        assert st["app"]["rule_count"] == 1
        assert {p["kind"] for p in st["active_packages"]} == {"ips", "av", "app"}
        assert all(p["source"] == "upgrade" and p["status"] == "active" for p in st["active_packages"])
        assert st["builtin"]["ips"]["active"] is False
        assert st["builtin"]["ips"]["status"] == "superseded"
        assert st["builtin"]["ips"]["active_version"] == "2.0.0-all"
        assert st["builtin"]["ips"]["active_source"] == "upgrade"
        assert st["builtin"]["ips"]["package_id"] is not None  # builtin package still installed (inactive)
        assert st["builtin"]["av"]["active"] is False
        assert st["builtin"]["av"]["status"] == "superseded"
        assert st["builtin"]["app"]["active"] is False
        assert st["builtin"]["app"]["status"] == "superseded"
        assert st["builtin"]["app"]["active_version"] == "2.0.0-all"
        assert st["builtin"]["app"]["active_source"] == "upgrade"

        r190800 = client.get("/api/v1/detection/ids-rules", headers=viewer_headers, params={"q": "190800"}).json()["items"]
        assert any(str(x["sid"]) == "190800" and x["enabled"] for x in r190800)
        r100002 = client.get("/api/v1/detection/ids-rules", headers=viewer_headers, params={"q": "100002"}).json()["items"]
        assert any(str(x["sid"]) == "100002" and not x["enabled"] for x in r100002)
        av = client.get("/api/v1/detection/av-signatures", headers=viewer_headers, params={"q": "290800"}).json()["items"]
        assert any(str(x["signature_id"]) == "290800" and x["enabled"] for x in av)
        app_rules = client.get("/api/v1/detection/app-signatures", headers=viewer_headers, params={"q": "app-upgrade-all-290800"}).json()["items"]
        assert len(app_rules) == 1 and app_rules[0]["enabled"] is True
        assert app_rules[0]["source"] == "upgrade" and app_rules[0]["match"]["http_hosts"] == ["all-app.example"]
        old_app = client.get("/api/v1/detection/app-signatures", headers=viewer_headers, params={"q": "app-0001", "page_size": 200}).json()["items"]
        assert any(x["app_id"] == "app-0001" and x["enabled"] is False for x in old_app)
        assert any(h["action"] == "download" and h["status"] == "success" for h in client.get(API + "/upgrade-history", headers=viewer_headers).json()["items"])
    finally:
        httpd.shutdown()
        httpd.server_close()


# ---------------------------------------------------------------------------
# 4. failure paths keep active library
# ---------------------------------------------------------------------------
def test_upgrade_failures_keep_active_version(client, admin_headers, viewer_headers, db_session):
    _allow_http(db_session)
    st0 = client.get(API + "/status", headers=viewer_headers).json()
    ids_pkg0 = st0["ids"]["package_id"]
    version0 = st0["ids"]["version"]

    good_pkg = _package("ips", "4.0.0-failtest", [_ips_rule(190900, pattern="never-activated-marker")])
    good_sha = hashlib.sha256(good_pkg).hexdigest()
    bad_checksum_manifest = json.dumps({
        "packages": [{"kind": "ips", "version": "4.0.0-failtest", "url": "/good.json", "sha256": "0" * 64}]
    }).encode("utf-8")

    # structurally valid package whose rules checksum field is tampered
    inner_rules = [_ips_rule(190901, pattern="tampered-marker")]
    tampered = _package("ips", "4.0.1-tampered", inner_rules, checksum="1" * 64)

    # structurally invalid package (rule missing required pattern) with matching checksum
    bad_rules = [{"sid": 190902, "name": "bad", "severity": "high", "protocol": "http", "pattern_type": "contains"}]
    invalid_pkg = _package("ips", "4.0.2-invalid", bad_rules)

    not_feed = json.dumps({"hello": "world"}).encode("utf-8")
    oversized = b"{" + b" " * (1024 * 1024 + 64) + b"}"

    httpd, base = _start_server({
        "/badchecksum.json": (200, bad_checksum_manifest, {}),
        "/good.json": (200, good_pkg, {}),
        "/tampered.json": (200, tampered, {}),
        "/invalid.json": (200, invalid_pkg, {}),
        "/notfeed.json": (200, not_feed, {}),
        "/oversize.json": (200, oversized, {}),
    })
    try:
        src = _create_source(client, admin_headers, base + "/badchecksum.json", "t36-fail-src")
        # update_settings is validated: max_package_mb >= 1
        update_settings(db_session, [{"key": "upgrade.max_package_mb", "value": 1}])
        db_session.commit()

        h1 = _run_upgrade(client, admin_headers, kind="ips")
        assert h1["status"] == "failed"
        assert "SHA256" in h1["message"]
        assert h1["detail"]["errors"]

        client.patch(API + "/upgrade-sources/" + str(src["id"]), headers=admin_headers, json={"url": base + "/tampered.json"})
        h2 = _run_upgrade(client, admin_headers, kind="ips")
        assert h2["status"] == "failed"
        assert h2["detail"]["errors"]

        client.patch(API + "/upgrade-sources/" + str(src["id"]), headers=admin_headers, json={"url": base + "/invalid.json"})
        h3 = _run_upgrade(client, admin_headers, kind="ips")
        assert h3["status"] == "failed"
        assert h3["detail"]["errors"]

        client.patch(API + "/upgrade-sources/" + str(src["id"]), headers=admin_headers, json={"url": base + "/notfeed.json"})
        h4 = _run_upgrade(client, admin_headers, kind="ips")
        assert h4["status"] == "failed"
        assert "既不是特征包也不是升级清单" in h4["message"]

        client.patch(API + "/upgrade-sources/" + str(src["id"]), headers=admin_headers, json={"url": base + "/oversize.json"})
        h5 = _run_upgrade(client, admin_headers, kind="ips")
        assert h5["status"] == "failed"
        assert "超过大小限制" in h5["message"] and "上限" in h5["message"]

        st = client.get(API + "/status", headers=viewer_headers).json()
        assert st["ids"]["version"] == version0
        assert st["ids"]["package_id"] == ids_pkg0
        assert st["builtin"]["ips"]["active"] is True
        assert st["builtin"]["ips"]["status"] == "active"
        assert len(st["active_packages"]) == 3
        # a marker rule from failed packages must never exist
        found = client.get("/api/v1/detection/ids-rules", headers=viewer_headers, params={"q": "190900"}).json()["items"]
        assert found == []
        # failure recorded on source and history
        st_src = client.get(API + "/upgrade-sources/" + str(src["id"]), headers=viewer_headers).json()
        assert st_src["last_status"] == "failed"
        assert st_src["last_error"]
        hist_total = client.get(API + "/upgrade-history", headers=viewer_headers, params={"status": "failed"}).json()["total"]
        assert hist_total >= 5
        assert good_sha and good_pkg
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_upgrade_does_not_follow_redirects(client, admin_headers, viewer_headers, db_session):
    _allow_http(db_session)
    pkg = _package("ips", "9.9.9-redirect", [_ips_rule(190999, pattern="redirect-marker")])
    httpd, base = _start_server({
        "/redirect": (302, b"", {"Location": "/pkg.json"}),
        "/pkg.json": (200, pkg, {}),
    })
    try:
        src = _create_source(client, admin_headers, base + "/redirect", "t36-redirect-src")
        t = client.post(API + "/upgrade-sources/" + str(src["id"]) + "/test", headers=admin_headers).json()
        assert t["ok"] is False
        assert t["http_status"] == 302
        assert "302" in t["message"]
        hist = _run_upgrade(client, admin_headers, kind="ips")
        assert hist["status"] == "failed"
        st = client.get(API + "/status", headers=viewer_headers).json()
        assert st["ids"]["version"] == "1.0.0-builtin"
        assert st["builtin"]["ips"]["active"] is True
        assert client.get("/api/v1/detection/ids-rules", headers=viewer_headers, params={"q": "190999"}).json()["total"] == 0
    finally:
        httpd.shutdown()
        httpd.server_close()


# ---------------------------------------------------------------------------
# 5. deterministic schedule / tick with injected now
# ---------------------------------------------------------------------------
def test_compute_schedule_deterministic_and_auto_tick_injection(client, admin_headers, db_session):
    _allow_http(db_session)
    t0 = datetime(2026, 12, 15, 8, 0, 0, tzinfo=timezone.utc)
    src_a = _create_source(client, admin_headers, "http://127.0.0.1:9/a.json", "t36-sched-a", interval_minutes=60)
    src_b = _create_source(client, admin_headers, "http://127.0.0.1:9/b.json", "t36-sched-b", interval_minutes=120)
    db_session.expire_all()
    a = db_session.get(UpgradeSource, src_a["id"])
    b = db_session.get(UpgradeSource, src_b["id"])
    a.last_checked_at = t0 - timedelta(minutes=10)
    a.created_at = t0 - timedelta(hours=3)
    b.last_checked_at = t0 - timedelta(minutes=110)
    b.created_at = t0 - timedelta(hours=3)
    a.last_status = "ok"
    b.last_status = "failed"
    b.last_error = "boom"
    db_session.commit()

    sched = upgrade_service.compute_schedule(db_session, now=t0)
    assert sched["auto_enabled"] is True
    assert sched["source_count"] == 2
    assert sched["enabled_source_count"] == 2
    assert sched["auto_source_count"] == 2
    assert sched["next_check"] == upgrade_service.to_iso(t0 + timedelta(minutes=10))
    assert sched["next_check_source_id"] == src_b["id"]
    assert sched["eligible"] == []
    by_id = {x["source_id"]: x for x in sched["sources"]}
    assert by_id[src_a["id"]]["due"] is False
    assert by_id[src_a["id"]]["next_check"] == upgrade_service.to_iso(t0 + timedelta(minutes=50))
    assert by_id[src_b["id"]]["due"] is False
    assert by_id[src_b["id"]]["next_check"] == upgrade_service.to_iso(t0 + timedelta(minutes=10))
    assert sched["last_source_check"]["source_id"] == src_a["id"]
    assert sched["last_source_check"]["last_status"] == "ok"
    assert sched["last_check"] is None

    # not due -> tick must not start anything
    upgrade_service.auto_upgrade_tick(now=t0)
    assert db_session.scalars(select(UpgradeHistory)).all() == []

    # 10 minutes later source B becomes due
    sched2 = upgrade_service.compute_schedule(db_session, now=t0 + timedelta(minutes=10))
    assert [x["source_id"] for x in sched2["eligible"]] == [src_b["id"]]
    assert sched2["next_check"] == upgrade_service.to_iso(t0 + timedelta(minutes=10))
    assert sched2["next_check_source_id"] == src_b["id"]

    # disabled auto: no eligible, no next_check, tick is a no-op even when overdue
    update_settings(db_session, [{"key": "upgrade.auto_enabled", "value": False}])
    db_session.commit()
    sched3 = upgrade_service.compute_schedule(db_session, now=t0 + timedelta(hours=20))
    assert sched3["auto_enabled"] is False
    assert sched3["next_check"] is None
    assert sched3["eligible"] == []
    upgrade_service.auto_upgrade_tick(now=t0 + timedelta(hours=20))
    db_session.expire_all()
    assert db_session.scalars(select(UpgradeHistory)).all() == []

    # global interval_minutes drives sources without explicit interval (fallback path)
    db_session.expire_all()
    b2 = db_session.get(UpgradeSource, src_b["id"])
    b2.interval_minutes = 0
    b2.last_checked_at = t0 - timedelta(minutes=30)
    db_session.commit()
    update_settings(db_session, [{"key": "upgrade.auto_enabled", "value": True}, {"key": "upgrade.interval_minutes", "value": 90}])
    db_session.commit()
    sched4 = upgrade_service.compute_schedule(db_session, now=t0)
    assert sched4["interval_minutes"] == 90
    by_id4 = {x["source_id"]: x for x in sched4["sources"]}
    assert by_id4[src_b["id"]]["interval_minutes"] == 90
    assert by_id4[src_b["id"]]["next_check"] == upgrade_service.to_iso(t0 + timedelta(minutes=60))
    assert by_id4[src_b["id"]]["due"] is False


# ---------------------------------------------------------------------------
# 6. builtin restore after upgrade / after inactive package deletion
# ---------------------------------------------------------------------------
def test_builtin_restore_after_upgrade_and_deleted_package(client, admin_headers, viewer_headers, analyst_headers, db_session):
    _allow_http(db_session)
    v7 = _package("ips", "7.0.0-up", [_ips_rule(190950, pattern="seven-marker")])
    v8 = _package("ips", "8.0.0-up", [_ips_rule(190951, pattern="eight-marker")])
    httpd, base = _start_server({
        "/v7.json": (200, v7, {}),
        "/v8.json": (200, v8, {}),
    })
    try:
        src = _create_source(client, admin_headers, base + "/v7.json", "t36-restore-src")
        hist = _run_upgrade(client, admin_headers, kind="ips")
        assert hist["status"] == "success", hist
        st = client.get(API + "/status", headers=viewer_headers).json()
        assert st["ids"]["version"] == "7.0.0-up"
        assert st["builtin"]["ips"]["active"] is False
        assert st["builtin"]["ips"]["status"] == "superseded"
        builtin_pkg_id = st["builtin"]["ips"]["package_id"]
        assert builtin_pkg_id
        assert st["builtin"]["av"]["active"] is True

        # permissions and validation
        assert client.post(API + "/builtin/ips/restore", headers=analyst_headers).status_code == 403
        assert client.post(API + "/builtin/ips/restore", headers=viewer_headers).status_code == 403
        assert client.post(API + "/builtin/xyz/restore", headers=admin_headers).status_code == 422

        r = client.post(API + "/builtin/ips/restore", headers=admin_headers)
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["kind"] == "ips"
        assert body["already_active"] is False
        assert body["package"]["source"] == "builtin"
        assert body["package"]["status"] == "active"
        assert body["package"]["version"] == "1.0.0-builtin"
        assert body["ids_version"] == "1.0.0-builtin"
        assert body["av_version"] == "1.0.0-builtin"
        assert body["builtin"]["active"] is True
        assert body["builtin"]["status"] == "active"
        st = client.get(API + "/status", headers=viewer_headers).json()
        assert st["ids"]["version"] == "1.0.0-builtin"
        assert st["ids"]["rule_count"] == 105
        assert st["builtin"]["ips"]["active"] is True
        # 7.0.0 package is no longer active
        pkgs = client.get(API + "/packages", headers=viewer_headers, params={"kind": "ips", "page_size": 50}).json()["items"]
        p7 = next(p for p in pkgs if p["version"] == "7.0.0-up")
        assert p7["status"] == "inactive"
        assert client.get("/api/v1/detection/ids-rules", headers=viewer_headers, params={"q": "190950"}).json()["total"] == 1

        # idempotent when the builtin is already active
        act_before = client.get(API + "/upgrade-history", headers=viewer_headers, params={"action": "activate", "page_size": 1}).json()["total"]
        r2 = client.post(API + "/builtin/ips/restore", headers=admin_headers)
        assert r2.status_code == 200, r2.text
        assert r2.json()["already_active"] is True
        assert r2.json()["ids_version"] == "1.0.0-builtin"
        act_after = client.get(API + "/upgrade-history", headers=viewer_headers, params={"action": "activate", "page_size": 1}).json()["total"]
        assert act_after == act_before

        # upgrade again -> builtin becomes inactive; delete that inactive builtin package record/file
        client.patch(API + "/upgrade-sources/" + str(src["id"]), headers=admin_headers, json={"url": base + "/v8.json"})
        hist8 = _run_upgrade(client, admin_headers, kind="ips")
        assert hist8["status"] == "success", hist8
        st = client.get(API + "/status", headers=viewer_headers).json()
        assert st["ids"]["version"] == "8.0.0-up"
        builtin_pkg_id2 = st["builtin"]["ips"]["package_id"]
        assert builtin_pkg_id2
        d = client.delete(API + "/packages/" + str(builtin_pkg_id2), headers=admin_headers)
        assert d.status_code == 204, d.text
        st = client.get(API + "/status", headers=viewer_headers).json()
        assert st["builtin"]["ips"]["active"] is False
        assert st["builtin"]["ips"]["installed"] is False
        assert st["builtin"]["ips"]["package_id"] is None
        assert st["builtin"]["ips"]["status"] == "superseded"

        # restore recreates the builtin package and re-activates it
        r3 = client.post(API + "/builtin/ips/restore", headers=admin_headers)
        assert r3.status_code == 200, r3.text
        b3 = r3.json()
        assert b3["already_active"] is False
        assert b3["package"]["source"] == "builtin"
        assert b3["package"]["status"] == "active"
        assert b3["package"]["id"] != builtin_pkg_id2
        assert b3["ids_version"] == "1.0.0-builtin"
        assert b3["builtin"]["active"] is True and b3["builtin"]["installed"] is True
        st = client.get(API + "/status", headers=viewer_headers).json()
        assert st["ids"]["version"] == "1.0.0-builtin"
        assert st["ids"]["rule_count"] == 105
        assert st["builtin"]["ips"]["active"] is True

        audit = db_session.scalars(select(AuditLog).where(AuditLog.action == "signatures.builtin.restore")).all()
        assert len(audit) >= 3
        hist_row = db_session.scalars(
            select(UpgradeHistory).where(UpgradeHistory.action == "activate").order_by(UpgradeHistory.id.desc())
        ).first()
        assert hist_row is not None and hist_row.to_version == "1.0.0-builtin"
    finally:
        httpd.shutdown()
        httpd.server_close()
