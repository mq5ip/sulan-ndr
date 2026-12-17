"""Signature package lifecycle, offline import/export, activation, rollback and auto upgrade tests."""
from __future__ import annotations

import hashlib
import http.server
import json
import threading
import time

from sqlalchemy import select

from app.core import update_settings, utcnow
from app.models.auth import AuditLog
from app.models.signature import IdsRule, SignaturePackage, UpgradeHistory, UpgradeSource

API = "/api/v1/signatures"


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
def _canon(rules):
    blob = json.dumps(rules, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def _package(kind, version, rules, *, checksum=None, fmt="sulan-signature-package"):
    doc = {
        "format": fmt,
        "format_version": 1,
        "kind": kind,
        "version": version,
        "description": "test package " + version,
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


def _upload(client, headers, raw, name="pkg.json", kind=None):
    data = {"kind": kind} if kind else None
    return client.post(API + "/packages/import", headers=headers, files={"file": (name, raw, "application/json")}, data=data)


def _allow_http(db):
    update_settings(db, [{"key": "upgrade.allow_http", "value": True}])
    db.commit()


def _rule_by_sid(client, headers, sid):
    items = client.get("/api/v1/detection/ids-rules", params={"q": str(sid), "page_size": 200}, headers=headers).json()["items"]
    for item in items:
        if str(item["sid"]) == str(sid):
            return item
    return None


class _Handler(http.server.BaseHTTPRequestHandler):
    routes = {}

    def do_GET(self):  # noqa: N802
        path = self.path.split("?")[0]
        status, body, ctype = self.routes.get(path, (404, b'{"error":"not found"}', "application/json"))
        self.send_response(status)
        self.send_header("Content-Type", ctype)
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


def _wait_history(client, headers, hid, timeout=15.0):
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


# ---------------------------------------------------------------------------
# tests
# ---------------------------------------------------------------------------
def test_status_and_builtin_packages(client, viewer_headers, analyst_headers):
    r = client.get(API + "/status", headers=viewer_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["ids"]["version"] == "1.0.0-builtin"
    assert body["ids"]["rule_count"] >= 60
    assert body["ids"]["package_id"]
    assert body["ids"]["activated_at"]
    assert body["av"]["version"] == "1.0.0-builtin"
    assert body["av"]["rule_count"] >= 30
    assert body["av"]["package_id"]
    assert body["app"]["version"] == "1.0.0-builtin"
    assert body["app"]["rule_count"] == 93
    assert body["app"]["package_id"]
    assert body["app"]["activated_at"]
    assert len(body["active_packages"]) == 3
    kinds = {p["kind"] for p in body["active_packages"]}
    assert kinds == {"ips", "av", "app"}
    for p in body["active_packages"]:
        assert p["status"] == "active"
        assert p["source"] == "builtin"
        assert "file_path" not in p
    assert isinstance(body["sources"], list)

    # packages list + detail
    pkgs = client.get(API + "/packages", headers=viewer_headers)
    assert pkgs.status_code == 200, pkgs.text
    pb = pkgs.json()
    assert pb["total"] >= 3 and pb["page"] == 1
    for p in pb["items"]:
        assert "file_path" not in p
    av_list = client.get(API + "/packages", params={"kind": "av"}, headers=viewer_headers).json()
    assert av_list["total"] == 1 and av_list["items"][0]["kind"] == "av"
    act_list = client.get(API + "/packages", params={"status": "active", "source": "builtin"}, headers=viewer_headers).json()
    assert act_list["total"] == 3

    active_ips = next(p for p in body["active_packages"] if p["kind"] == "ips")
    detail = client.get(API + "/packages/" + str(active_ips["id"]), headers=viewer_headers)
    assert detail.status_code == 200, detail.text
    db_ = detail.json()
    assert "file_path" not in db_
    assert isinstance(db_["manifest"], dict)
    assert isinstance(db_["manifest"]["rules"], list) and len(db_["manifest"]["rules"]) >= 60
    assert client.get(API + "/packages/999999", headers=viewer_headers).status_code == 404

    # writes are admin-only, viewers/analysts refused
    raw = _package("ips", "2.0.0-perm", [_ips_rule("190001")])
    assert _upload(client, viewer_headers, raw).status_code == 403
    assert _upload(client, analyst_headers, raw).status_code == 403
    assert client.post(API + "/packages/" + str(active_ips["id"]) + "/activate", headers=analyst_headers).status_code == 403
    assert client.post(API + "/packages/" + str(active_ips["id"]) + "/rollback", headers=analyst_headers).status_code == 403
    assert client.delete(API + "/packages/" + str(active_ips["id"]), headers=analyst_headers).status_code == 403


def test_offline_import_validation(client, admin_headers):
    raw = _package("ips", "2.0.0-offline", [_ips_rule("190010", name="Offline rule one"), _ips_rule("190011", name="Offline rule two", pattern="select sleep(")])
    r = _upload(client, admin_headers, raw)
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["kind"] == "ips" and body["version"] == "2.0.0-offline"
    assert body["status"] == "inactive"
    assert body["source"] == "offline_import"
    assert body["rule_count"] == 2
    assert body["checksum_sha256"] == hashlib.sha256(raw).hexdigest()
    assert body["manifest"]["version"] == "2.0.0-offline"
    pkg_id = body["id"]
    # rules from an imported (not yet activated) package are not applied
    assert _rule_by_sid(client, admin_headers, "190010") is None

    # invalid JSON
    bad = _upload(client, admin_headers, b"{not valid json")
    assert bad.status_code == 422 and bad.json()["error"]["code"] == "SIGNATURE_INVALID", bad.text
    # wrong format marker
    wrong_fmt = _package("ips", "2.0.0-badfmt", [_ips_rule("190012")], fmt="other-format")
    b2 = _upload(client, admin_headers, wrong_fmt)
    assert b2.status_code == 422 and b2.json()["error"]["code"] == "SIGNATURE_INVALID", b2.text
    # internal checksum mismatch
    bad_sum = _package("ips", "2.0.0-badsum", [_ips_rule("190013")], checksum="0" * 64)
    b3 = _upload(client, admin_headers, bad_sum)
    assert b3.status_code == 422 and b3.json()["error"]["code"] == "CHECKSUM_MISMATCH", b3.text
    # missing required rule field
    missing = _ips_rule("190014")
    missing.pop("pattern")
    b4 = _upload(client, admin_headers, _package("ips", "2.0.0-missing", [missing]))
    assert b4.status_code == 422 and b4.json()["error"]["code"] == "SIGNATURE_INVALID", b4.text
    # explicit kind mismatch
    b5 = _upload(client, admin_headers, _package("av", "2.0.0-avkind", [_av_rule("290001")]), kind="ips")
    assert b5.status_code == 422, b5.text
    # same kind+version as the active builtin -> conflict
    b6 = _upload(client, admin_headers, _package("ips", "1.0.0-builtin", [_ips_rule("190015")]))
    assert b6.status_code == 409, b6.text
    # valid AV package can also be imported
    av_raw = _package("av", "2.0.0-av", [_av_rule("290002", name="Offline AV rule")])
    b7 = _upload(client, admin_headers, av_raw)
    assert b7.status_code == 201, b7.text
    assert b7.json()["kind"] == "av" and b7.json()["status"] == "inactive"
    # imported package still present and untouched
    detail = client.get(API + "/packages/" + str(pkg_id), headers=admin_headers)
    assert detail.status_code == 200 and detail.json()["status"] == "inactive"


def test_activate_and_rollback_restores_rules(client, db_session, admin_headers, analyst_headers):
    status = client.get(API + "/status", headers=admin_headers).json()
    builtin_pkg = next(p for p in status["active_packages"] if p["kind"] == "ips")
    builtin_id = builtin_pkg["id"]
    original_100001 = _rule_by_sid(client, admin_headers, "100001")
    assert original_100001 and original_100001["enabled"] is True
    assert _rule_by_sid(client, admin_headers, "100002")["enabled"] is True

    # custom rule must survive package activations / rollbacks
    cr = client.post(
        "/api/v1/detection/ids-rules",
        json={"name": "Custom keep me", "severity": "medium", "protocol": "http", "pattern_type": "contains", "pattern": "CUSTOM-KEEP-ME", "category": "custom"},
        headers=analyst_headers,
    )
    assert cr.status_code == 201, cr.text
    custom_sid = cr.json()["sid"]

    rules = [
        _ips_rule("100001", name="Builtin one modified", pattern="union select modified", severity="critical"),
        _ips_rule("190020", name="Brand new rule", pattern="new-rule-pattern-xyz", severity="medium"),
    ]
    raw = _package("ips", "2.0.0-act", rules)
    imp = _upload(client, admin_headers, raw)
    assert imp.status_code == 201, imp.text
    pkg_id = imp.json()["id"]

    # analyst may not activate
    assert client.post(API + "/packages/" + str(pkg_id) + "/activate", headers=analyst_headers).status_code == 403

    act = client.post(API + "/packages/" + str(pkg_id) + "/activate", headers=admin_headers)
    assert act.status_code == 200, act.text
    ab = act.json()
    assert ab["package"]["id"] == pkg_id and ab["package"]["status"] == "active"
    assert ab["ids_version"] == "2.0.0-act"
    assert ab["av_version"] == "1.0.0-builtin"
    assert ab["app_version"] == "1.0.0-builtin"
    assert "file_path" not in ab["package"]

    st = client.get(API + "/status", headers=admin_headers).json()
    assert st["ids"]["version"] == "2.0.0-act"
    assert st["ids"]["package_id"] == pkg_id
    assert st["ids"]["rule_count"] == 2
    assert next(p for p in st["active_packages"] if p["kind"] == "ips")["id"] == pkg_id
    assert next(p for p in st["active_packages"] if p["kind"] == "av")["status"] == "active"
    builtin_after = client.get(API + "/packages/" + str(builtin_id), headers=admin_headers).json()
    assert builtin_after["status"] == "inactive"

    r_100001 = _rule_by_sid(client, admin_headers, "100001")
    assert r_100001["name"] == "Builtin one modified" and r_100001["severity"] == "critical"
    assert r_100001["pattern"] == "union select modified" and r_100001["is_builtin"] is True
    r_new = _rule_by_sid(client, admin_headers, "190020")
    assert r_new is not None and r_new["is_builtin"] is True and r_new["enabled"] is True
    r_old = _rule_by_sid(client, admin_headers, "100002")
    assert r_old is not None and r_old["enabled"] is False  # not in new package -> disabled, not deleted
    r_custom = _rule_by_sid(client, admin_headers, custom_sid)
    assert r_custom is not None and r_custom["enabled"] is True and r_custom["is_builtin"] is False

    # re-activating an already active package -> 409
    again = client.post(API + "/packages/" + str(pkg_id) + "/activate", headers=admin_headers)
    assert again.status_code == 409, again.text

    # rollback the v2 package -> builtin becomes active again
    rb = client.post(API + "/packages/" + str(pkg_id) + "/rollback", headers=admin_headers)
    assert rb.status_code == 200, rb.text
    rbb = rb.json()
    assert rbb["rolled_back_package_id"] == pkg_id
    assert rbb["package"]["id"] == builtin_id and rbb["package"]["status"] == "active"
    assert rbb["ids_version"] == "1.0.0-builtin"
    assert rbb["av_version"] == "1.0.0-builtin"
    assert rbb["app_version"] == "1.0.0-builtin"

    v2_after = client.get(API + "/packages/" + str(pkg_id), headers=admin_headers).json()
    assert v2_after["status"] == "rolled_back"
    st2 = client.get(API + "/status", headers=admin_headers).json()
    assert st2["ids"]["version"] == "1.0.0-builtin" and st2["ids"]["package_id"] == builtin_id

    r_100001_restored = _rule_by_sid(client, admin_headers, "100001")
    assert r_100001_restored["name"] == original_100001["name"]
    assert r_100001_restored["pattern"] == original_100001["pattern"]
    assert r_100001_restored["enabled"] is True
    assert _rule_by_sid(client, admin_headers, "100002")["enabled"] is True
    r_new_after = _rule_by_sid(client, admin_headers, "190020")
    assert r_new_after is not None and r_new_after["enabled"] is False
    r_custom_after = _rule_by_sid(client, admin_headers, custom_sid)
    assert r_custom_after is not None and r_custom_after["enabled"] is True

    # rollback on a non-active package -> 409
    rb_bad = client.post(API + "/packages/" + str(pkg_id) + "/rollback", headers=admin_headers)
    assert rb_bad.status_code == 409, rb_bad.text

    # package referenced by rollback history cannot be deleted
    d = client.delete(API + "/packages/" + str(pkg_id), headers=admin_headers)
    assert d.status_code == 409, d.text

    # history recorded for activate and rollback
    hist = client.get(API + "/upgrade-history", params={"kind": "ips"}, headers=admin_headers).json()
    actions = [h["action"] for h in hist["items"]]
    assert "activate" in actions and "rollback" in actions
    rb_hist = [h for h in hist["items"] if h["action"] == "rollback"]
    assert rb_hist and rb_hist[0]["package_id"] == pkg_id
    assert rb_hist[0]["to_version"] == "1.0.0-builtin"

    # DB sanity: old builtin rules kept in table (disabled ones remain)
    db_session.expire_all()
    sids = set(db_session.scalars(select(IdsRule.sid)).all())
    assert {"100001", "100002", "190020", custom_sid} <= sids


def test_export_and_delete(client, db_session, admin_headers, viewer_headers):
    raw = _package("av", "3.1.0-export", [_av_rule("290100", name="Export AV rule", pattern="EXPORT-ME-MARKER")])
    imp = _upload(client, admin_headers, raw, name="export.av.json")
    assert imp.status_code == 201, imp.text
    pkg_id = imp.json()["id"]

    exp = client.get(API + "/packages/" + str(pkg_id) + "/export", headers=viewer_headers)
    assert exp.status_code == 200, exp.text
    assert "attachment" in exp.headers.get("content-disposition", "").lower()
    assert "3.1.0-export" in exp.headers.get("content-disposition", "")
    assert exp.content == raw or json.loads(exp.content) == json.loads(raw)
    assert exp.headers.get("content-type", "").startswith("application/json")

    db_session.expire_all()
    audit = db_session.scalars(select(AuditLog).where(AuditLog.action == "signatures.package.export")).all()
    assert len(audit) >= 1 and audit[0].resource_id == str(pkg_id)

    # missing package -> 404
    assert client.get(API + "/packages/999999/export", headers=viewer_headers).status_code == 404

    # delete an unused inactive package
    assert client.delete(API + "/packages/" + str(pkg_id), headers=viewer_headers).status_code == 403
    d = client.delete(API + "/packages/" + str(pkg_id), headers=admin_headers)
    assert d.status_code == 204, d.text
    assert client.get(API + "/packages/" + str(pkg_id), headers=admin_headers).status_code == 404
    db_session.expire_all()
    db_session.expire_all()
    assert db_session.get(SignaturePackage, pkg_id) is None

    # active package cannot be deleted
    status = client.get(API + "/status", headers=admin_headers).json()
    av_active = next(p for p in status["active_packages"] if p["kind"] == "av")
    d2 = client.delete(API + "/packages/" + str(av_active["id"]), headers=admin_headers)
    assert d2.status_code == 409, d2.text
    assert client.delete(API + "/packages/999999", headers=admin_headers).status_code == 404


def test_upgrade_source_crud_and_permissions(client, db_session, admin_headers, analyst_headers, viewer_headers):
    assert client.get(API + "/upgrade-sources", headers=viewer_headers).status_code == 200
    payload = {"name": "corp-feed", "kind": "ips", "url": "https://feed.example.com/ips.json"}

    assert client.post(API + "/upgrade-sources", json=payload, headers=analyst_headers).status_code == 403
    assert client.post(API + "/upgrade-sources", json=payload, headers=viewer_headers).status_code == 403

    # http is refused unless upgrade.allow_http (or demo mode) is on
    http_payload = {"name": "http-feed", "kind": "ips", "url": "http://127.0.0.1:9/feed.json"}
    r_http = client.post(API + "/upgrade-sources", json=http_payload, headers=admin_headers)
    assert r_http.status_code == 422, r_http.text
    # bad scheme / bad auth type / bad interval -> 422
    assert client.post(API + "/upgrade-sources", json={"name": "ftp-feed", "kind": "ips", "url": "ftp://x.example.com/a.json"}, headers=admin_headers).status_code == 422
    assert client.post(API + "/upgrade-sources", json={"name": "bad-int", "kind": "ips", "url": "https://a.example.com/x.json", "interval_minutes": 10}, headers=admin_headers).status_code == 422
    assert client.post(API + "/upgrade-sources", json={"name": "bad-int2", "kind": "ips", "url": "https://a.example.com/x.json", "interval_minutes": 20000}, headers=admin_headers).status_code == 422
    assert client.post(API + "/upgrade-sources", json={"name": "bad-auth", "kind": "ips", "url": "https://a.example.com/x.json", "auth_type": "digest"}, headers=admin_headers).status_code == 422

    _allow_http(db_session)
    token = "super-secret-token-123"
    r = client.post(
        API + "/upgrade-sources",
        json={"name": "http-feed", "kind": "all", "url": "http://127.0.0.1:9/feed.json", "mirror_url": "http://127.0.0.1:9/mirror.json", "auth_type": "bearer", "auth_token": token, "interval_minutes": 120},
        headers=admin_headers,
    )
    assert r.status_code == 201, r.text
    src = r.json()
    sid = src["id"]
    assert src["name"] == "http-feed" and src["kind"] == "all" and src["interval_minutes"] == 120
    assert src["has_auth_token"] is True
    assert "auth_token" not in src
    assert token not in r.text
    assert "warning" in src
    assert src["enabled"] is True and src["auto_update"] is True

    # list never leaks token
    lst = client.get(API + "/upgrade-sources", headers=viewer_headers)
    assert lst.status_code == 200
    assert token not in lst.text
    assert all("auth_token" not in item for item in lst.json()["items"])
    assert all("has_auth_token" in item for item in lst.json()["items"])

    # duplicate name -> 409
    dup = client.post(API + "/upgrade-sources", json={"name": "http-feed", "kind": "ips", "url": "http://127.0.0.1:9/other.json"}, headers=admin_headers)
    assert dup.status_code == 409, dup.text

    # patch: omit auth_token keeps it; explicit empty clears it
    p1 = client.patch(API + "/upgrade-sources/" + str(sid), json={"enabled": False}, headers=admin_headers)
    assert p1.status_code == 200, p1.text
    assert p1.json()["enabled"] is False and p1.json()["has_auth_token"] is True
    db_session.expire_all()
    row = db_session.get(UpgradeSource, sid)
    assert row.auth_token == token and row.enabled is False
    assert client.patch(API + "/upgrade-sources/" + str(sid), json={"enabled": True}, headers=analyst_headers).status_code == 403

    p2 = client.patch(API + "/upgrade-sources/" + str(sid), json={"auth_token": "", "interval_minutes": 600}, headers=admin_headers)
    assert p2.status_code == 200, p2.text
    assert p2.json()["has_auth_token"] is False and p2.json()["interval_minutes"] == 600
    db_session.expire_all()
    assert db_session.get(UpgradeSource, sid).auth_token is None

    g = client.get(API + "/upgrade-sources/" + str(sid), headers=viewer_headers)
    assert g.status_code == 200 and g.json()["id"] == sid and "auth_token" not in g.json()
    assert client.get(API + "/upgrade-sources/999999", headers=viewer_headers).status_code == 404

    # delete
    assert client.delete(API + "/upgrade-sources/" + str(sid), headers=analyst_headers).status_code == 403
    d = client.delete(API + "/upgrade-sources/" + str(sid), headers=admin_headers)
    assert d.status_code == 204, d.text
    assert client.get(API + "/upgrade-sources/" + str(sid), headers=admin_headers).status_code == 404


def test_upgrade_source_test_endpoint_and_delete_running(client, db_session, admin_headers, viewer_headers):
    _allow_http(db_session)
    pkg = _package("ips", "2.5.0-probe", [_ips_rule("190200")])
    httpd, base = _start_server({"/feed.json": (200, pkg, "application/json")})
    try:
        ok_src = client.post(API + "/upgrade-sources", json={"name": "probe-ok", "kind": "ips", "url": base + "/feed.json"}, headers=admin_headers)
        assert ok_src.status_code == 201, ok_src.text
        ok_id = ok_src.json()["id"]
        t = client.post(API + "/upgrade-sources/" + str(ok_id) + "/test", headers=admin_headers)
        assert t.status_code == 200, t.text
        tb = t.json()
        assert tb["ok"] is True and tb["status"] == "ok" and tb["http_status"] == 200
        assert tb["kind"] == "ips" and tb["checked_at"] and isinstance(tb["latency_ms"], int)
        assert "message" in tb
        db_session.expire_all()
        row = db_session.get(UpgradeSource, ok_id)
        assert row.last_status == "ok" and row.last_checked_at is not None and row.last_error is None

        bad_src = client.post(API + "/upgrade-sources", json={"name": "probe-bad", "kind": "ips", "url": base + "/missing.json"}, headers=admin_headers)
        assert bad_src.status_code == 201, bad_src.text
        bad_id = bad_src.json()["id"]
        tb2 = client.post(API + "/upgrade-sources/" + str(bad_id) + "/test", headers=admin_headers)
        assert tb2.status_code == 200, tb2.text
        tb2b = tb2.json()
        assert tb2b["ok"] is False and tb2b["status"] == "failed" and tb2b["http_status"] == 404
        db_session.expire_all()
        row2 = db_session.get(UpgradeSource, bad_id)
        assert row2.last_status == "failed" and row2.last_error

        # viewer cannot test; unknown source 404
        assert client.post(API + "/upgrade-sources/" + str(ok_id) + "/test", headers=viewer_headers).status_code == 403
        assert client.post(API + "/upgrade-sources/999999/test", headers=admin_headers).status_code == 404

        # a source with a running history cannot be deleted
        db_session.add(UpgradeHistory(source_id=ok_id, kind="ips", action="download", status="running", message="running", started_at=utcnow()))
        db_session.commit()
        d = client.delete(API + "/upgrade-sources/" + str(ok_id), headers=admin_headers)
        assert d.status_code == 409, d.text
        hist = db_session.scalars(select(UpgradeHistory).where(UpgradeHistory.source_id == ok_id, UpgradeHistory.status == "running")).first()
        hist.status = "failed"
        db_session.commit()
        d2 = client.delete(API + "/upgrade-sources/" + str(ok_id), headers=admin_headers)
        assert d2.status_code == 204, d2.text
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_upgrade_run_via_direct_package(client, db_session, admin_headers, viewer_headers):
    _allow_http(db_session)
    rules = [_ips_rule("190500", name="Upgrade marker rule", pattern="unique-upgrade-marker-xyz", severity="high")]
    pkg = _package("ips", "3.0.0-up", rules)
    httpd, base = _start_server({"/feed.json": (200, pkg, "application/json")})
    try:
        src = client.post(API + "/upgrade-sources", json={"name": "local-direct", "kind": "ips", "url": base + "/feed.json"}, headers=admin_headers)
        assert src.status_code == 201, src.text
        src_id = src.json()["id"]

        # viewer may not trigger an upgrade
        assert client.post(API + "/upgrade/run", json={"kind": "ips"}, headers=viewer_headers).status_code == 403

        before = client.get(API + "/status", headers=admin_headers).json()
        target_version = "3.0.0-up"

        r = client.post(API + "/upgrade/run", json={"kind": "ips", "source_id": src_id}, headers=admin_headers)
        assert r.status_code == 202, r.text
        body = r.json()
        assert body["status"] == "running" and body["kind"] == "ips" and body["source_id"] == src_id
        assert body["history_id"] and body["started_at"]
        hid = body["history_id"]

        hist = _wait_history(client, admin_headers, hid)
        assert hist["status"] == "success", hist
        assert hist["to_version"] == target_version
        assert hist["checksum"] == hashlib.sha256(pkg).hexdigest()
        assert hist["package_id"]
        assert hist["kind"] == "ips"
        assert hist["started_at"] and hist["finished_at"]
        assert isinstance(hist["detail"], dict)

        st = client.get(API + "/status", headers=admin_headers).json()
        assert st["ids"]["version"] == target_version
        assert st["ids"]["package_id"] == hist["package_id"]
        assert st["ids"]["rule_count"] == 1
        assert st["av"]["version"] == before["av"]["version"]
        pkg_row = client.get(API + "/packages/" + str(hist["package_id"]), headers=admin_headers).json()
        assert pkg_row["source"] == "upgrade" and pkg_row["status"] == "active"
        assert pkg_row["version"] == target_version
        assert pkg_row["checksum_sha256"] == hashlib.sha256(pkg).hexdigest()
        # rule applied and enabled
        rule = _rule_by_sid(client, admin_headers, "190500")
        assert rule is not None and rule["enabled"] is True and rule["pattern"] == "unique-upgrade-marker-xyz"
        # builtin rule not in the new package is disabled
        assert _rule_by_sid(client, admin_headers, "100002")["enabled"] is False

        # running the same feed again is a no-op success (already current)
        r2 = client.post(API + "/upgrade/run", json={"kind": "ips", "source_id": src_id}, headers=admin_headers)
        assert r2.status_code == 202, r2.text
        hist2 = _wait_history(client, admin_headers, r2.json()["history_id"])
        assert hist2["status"] == "success", hist2
        assert client.get(API + "/status", headers=admin_headers).json()["ids"]["version"] == target_version

        # history list filters
        hl = client.get(API + "/upgrade-history", headers=viewer_headers)
        assert hl.status_code == 200
        items = hl.json()["items"]
        assert len(items) >= 2 and all("detail" not in it for it in items)
        assert all(it["kind"] == "ips" for it in items)
        hf = client.get(API + "/upgrade-history", params={"status": "success", "source_id": src_id}, headers=viewer_headers).json()
        assert hf["total"] >= 2
        assert client.get(API + "/upgrade-history/999999", headers=viewer_headers).status_code == 404
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_upgrade_sha_mismatch_keeps_active_and_in_progress_conflict(client, db_session, admin_headers):
    _allow_http(db_session)
    pkg = _package("ips", "4.0.0-bad", [_ips_rule("190600", name="Bad sha rule", pattern="bad-sha-marker")])
    manifest = json.dumps({"packages": [{"kind": "ips", "version": "4.0.0-bad", "url": "/pkg.json", "sha256": "0" * 64}]}).encode("utf-8")
    httpd, base = _start_server({"/pkg.json": (200, pkg, "application/json"), "/manifest.json": (200, manifest, "application/json")})
    try:
        src = client.post(API + "/upgrade-sources", json={"name": "bad-sha", "kind": "ips", "url": base + "/manifest.json"}, headers=admin_headers)
        assert src.status_code == 201, src.text
        src_id = src.json()["id"]
        before = client.get(API + "/status", headers=admin_headers).json()
        before_version = before["ids"]["version"]
        before_pkg_id = before["ids"]["package_id"]

        r = client.post(API + "/upgrade/run", json={"kind": "ips", "source_id": src_id}, headers=admin_headers)
        assert r.status_code == 202, r.text
        hist = _wait_history(client, admin_headers, r.json()["history_id"])
        assert hist["status"] == "failed", hist
        msg = hist["message"] or ""
        assert ("SHA256" in msg) or ("校验" in msg), msg
        assert hist["package_id"] is None

        # current active package untouched
        st = client.get(API + "/status", headers=admin_headers).json()
        assert st["ids"]["version"] == before_version
        assert st["ids"]["package_id"] == before_pkg_id
        assert next(p for p in st["active_packages"] if p["kind"] == "ips")["id"] == before_pkg_id
        bad_rows = db_session.scalars(select(SignaturePackage).where(SignaturePackage.version == "4.0.0-bad")).all()
        assert all(p.status != "active" for p in bad_rows)
        # builtin rule still enabled
        assert _rule_by_sid(client, admin_headers, "100002")["enabled"] is True

        # an existing running history blocks new runs with 409 upgrade_in_progress
        db_session.add(UpgradeHistory(source_id=src_id, kind="ips", action="download", status="running", message="running", started_at=utcnow()))
        db_session.commit()
        conflict = client.post(API + "/upgrade/run", json={"kind": "ips", "source_id": src_id}, headers=admin_headers)
        assert conflict.status_code == 409, conflict.text
        assert conflict.json()["error"]["details"]["reason"] == "upgrade_in_progress"
        # unknown source -> 404; invalid kind -> 422
        assert client.post(API + "/upgrade/run", json={"kind": "ips", "source_id": 999999}, headers=admin_headers).status_code == 404
        assert client.post(API + "/upgrade/run", json={"kind": "bogus"}, headers=admin_headers).status_code == 422
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_upgrade_via_manifest_from_mirror(client, db_session, admin_headers):
    _allow_http(db_session)
    pkg = _package("ips", "5.0.0-mirror", [_ips_rule("190700", name="Mirror rule", pattern="mirror-upgrade-marker")])
    manifest = json.dumps({"packages": [{"kind": "ips", "version": "5.0.0-mirror", "url": "/files/pkg.json", "sha256": hashlib.sha256(pkg).hexdigest()}]}).encode("utf-8")
    routes = {
        "/files/pkg.json": (200, pkg, "application/json"),
        "/manifest.json": (200, manifest, "application/json"),
    }
    httpd, base = _start_server(routes)
    try:
        src = client.post(
            API + "/upgrade-sources",
            json={"name": "mirror-only", "kind": "ips", "url": base + "/primary-404.json", "mirror_url": base + "/manifest.json"},
            headers=admin_headers,
        )
        assert src.status_code == 201, src.text
        src_id = src.json()["id"]
        r = client.post(API + "/upgrade/run", json={"kind": "ips", "source_id": src_id}, headers=admin_headers)
        assert r.status_code == 202, r.text
        hist = _wait_history(client, admin_headers, r.json()["history_id"])
        assert hist["status"] == "success", hist
        assert hist["to_version"] == "5.0.0-mirror"
        st = client.get(API + "/status", headers=admin_headers).json()
        assert st["ids"]["version"] == "5.0.0-mirror"
        rule = _rule_by_sid(client, admin_headers, "190700")
        assert rule is not None and rule["enabled"] is True and rule["pattern"] == "mirror-upgrade-marker"
        # step detail records the package download and activation
        steps = hist["detail"].get("steps") or []
        assert any(x.get("step") == "activate" and x.get("version") == "5.0.0-mirror" for x in steps)
        assert any(x.get("step") == "download" and str(x.get("url", "")).endswith("/files/pkg.json") for x in steps)
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_auto_upgrade_tick_respects_interval(client, db_session, admin_headers):
    from app.domains.signatures import upgrade_service

    _allow_http(db_session)
    pkg = _package("ips", "6.0.0-auto", [_ips_rule("190800", name="Auto rule", pattern="auto-upgrade-marker")])
    httpd, base = _start_server({"/feed.json": (200, pkg, "application/json")})
    try:
        # a brand new source (never checked yet) must not fire immediately
        src = client.post(API + "/upgrade-sources", json={"name": "auto-src", "kind": "ips", "url": base + "/feed.json", "interval_minutes": 600}, headers=admin_headers)
        assert src.status_code == 201, src.text
        upgrade_service.auto_upgrade_tick()
        time.sleep(0.3)
        db_session.expire_all()
        assert client.get(API + "/status", headers=admin_headers).json()["ids"]["version"] == "1.0.0-builtin"

        # once the interval elapsed the scheduler-triggered tick starts a real upgrade
        row = db_session.get(UpgradeSource, src.json()["id"])
        from datetime import timedelta
        row.last_checked_at = utcnow() - timedelta(minutes=700)
        db_session.commit()
        upgrade_service.auto_upgrade_tick()
        deadline = time.time() + 15
        version = None
        while time.time() < deadline:
            db_session.expire_all()
            version = client.get(API + "/status", headers=admin_headers).json()["ids"]["version"]
            if version == "6.0.0-auto":
                break
            time.sleep(0.1)
        assert version == "6.0.0-auto"
        hist = client.get(API + "/upgrade-history", params={"kind": "ips"}, headers=admin_headers).json()["items"]
        assert any(h["status"] == "success" and (h["triggered_by"] or "").startswith("system") for h in hist)
    finally:
        httpd.shutdown()
        httpd.server_close()
